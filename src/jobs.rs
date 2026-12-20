//! Background work. Every copy runs it; the database decides who does what,
//! so nothing depends on which copy is up (docs/DESIGN.md §8).

use std::time::{Duration, Instant};

use hoie_database_client::{days, hours, now, Bound, Client, Delete, Expr, KeyRange};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::alerts::Alert;
use crate::app::App;
use crate::db::Q;
use crate::error::Result;
use crate::events::deliver_due;
use crate::keys::rotate_keys;

/// Drops what has expired (§8 Housekeeping), in one copy at a time: the
/// copy that takes the lock. Each delete stands alone; one cut short is
/// finished by the next pass.
pub async fn housekeep(client: &Client, audit_retention_days: i32) -> Result<bool> {
    let Some(lock) = client.try_lock("auth.housekeeping").await? else { return Ok(false) };
    let swept = async {
        let q = Q::Pool(client);
        let before = |table: &str, index: &str, cutoff: Expr| q.delete(Delete::from(table).index(index, KeyRange::new(Bound::Unbounded, Bound::excluded([cutoff]))));
        before("auth_codes", "auth_codes_expires", now() - hours(1)).await?;
        before("one_time_tokens", "one_time_tokens_expires", now() - days(1)).await?;
        before("sessions", "sessions_expires", now()).await?;
        before("sessions", "sessions_ends", now()).await?;
        before("refresh_tokens", "refresh_tokens_expires", now()).await?;
        before("refresh_tokens", "refresh_tokens_revoked", now() - days(1)).await?;
        before("invites", "invites_pending_expires", now() - days(30)).await?;
        before("throttle", "throttle_window", now() - days(1)).await?;
        before("outbox", "outbox_delivered", now() - days(7)).await?;
        before("outbox", "outbox_failed", now() - days(7)).await?;
        before("audit", "audit_at", now() - days(i64::from(audit_retention_days))).await?;
        Ok(true)
    }
    .await;
    let _ = lock.unlock().await;
    swept
}

const OUTBOX_EVERY: Duration = Duration::from_millis(1000);
const OUTBOX_DB_GRACE: Duration = Duration::from_secs(10);
const HOURLY: Duration = Duration::from_secs(60 * 60);

/// Holds off alerting on consecutive transient database reachability failures
/// during brief database restarts while still logging each failed tick.
#[derive(Default)]
struct TransientGrace {
    since: Option<Instant>,
}

impl TransientGrace {
    fn ok(&mut self) {
        self.since = None;
    }

    fn should_alert(&mut self, transient: bool, tick_started: Instant, now: Instant, grace: Duration) -> bool {
        if !transient {
            self.since = None;
            return true;
        }
        let since = *self.since.get_or_insert(tick_started);
        now.saturating_duration_since(since) >= grace
    }
}

pub struct Jobs {
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Jobs {
    /// Lets the pass in flight finish, and starts no other.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

pub fn start_jobs(app: &App) -> Jobs {
    let (stop, stopped) = watch::channel(false);

    let (outbox_app, mut outbox_stop) = (app.clone(), stopped.clone());
    let outbox = tokio::spawn(async move {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + OUTBOX_EVERY, OUTBOX_EVERY);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut grace = TransientGrace::default();
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = outbox_stop.changed() => return,
            }
            let started = Instant::now();
            match deliver_due(&outbox_app, 20).await {
                Ok(_) => grace.ok(),
                Err(e) => {
                    let reason = format!("outbox delivery failed: {}", e.name());
                    if grace.should_alert(e.is_transient_db(), started, Instant::now(), OUTBOX_DB_GRACE) {
                        let alert = Alert::server_error("job.failed", format!("job:outbox:{}", e.name()), reason);
                        outbox_app.error(alert.field("job", "outbox").field("error", e.name()));
                    } else {
                        outbox_app.log(&reason);
                    }
                }
            }
        }
    });

    let (hourly_app, mut hourly_stop) = (app.clone(), stopped);
    let hourly = tokio::spawn(async move {
        let mut tick = tokio::time::interval(HOURLY);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = hourly_stop.changed() => return,
            }
            let pass: Result<()> = async {
                rotate_keys(&hourly_app.client, &hourly_app.crypt).await?;
                housekeep(&hourly_app.client, hourly_app.config.audit_retention_days).await?;
                Ok(())
            }
            .await;
            if let Err(e) = pass {
                let alert = Alert::server_error("job.failed", format!("job:housekeeping:{}", e.name()), format!("housekeeping failed: {}", e.name()));
                hourly_app.error(alert.field("job", "housekeeping").field("error", e.name()));
            }
        }
    });

    Jobs { stop, tasks: vec![outbox, hourly] }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Error, HttpError};
    use hoie_database_client::{DbError, ErrorCode};

    #[test]
    fn transient_grace_holds_brief_outage_then_alerts() {
        let mut grace = TransientGrace::default();
        let t0 = Instant::now();
        assert!(!grace.should_alert(true, t0, t0 + Duration::from_millis(5), OUTBOX_DB_GRACE));
        assert!(!grace.should_alert(true, t0 + Duration::from_secs(1), t0 + Duration::from_secs(1) + Duration::from_millis(5), OUTBOX_DB_GRACE));
        assert!(!grace.should_alert(true, t0 + Duration::from_secs(9), t0 + Duration::from_millis(9_999), OUTBOX_DB_GRACE));
        assert!(grace.should_alert(true, t0 + Duration::from_secs(10), t0 + Duration::from_secs(10), OUTBOX_DB_GRACE));
        assert!(grace.should_alert(true, t0 + Duration::from_secs(11), t0 + Duration::from_secs(11), OUTBOX_DB_GRACE));
    }

    #[test]
    fn transient_grace_resets_after_recovery() {
        let mut grace = TransientGrace::default();
        let t0 = Instant::now();
        assert!(!grace.should_alert(true, t0, t0 + Duration::from_secs(9), OUTBOX_DB_GRACE));
        grace.ok();
        let t1 = t0 + Duration::from_secs(12);
        assert!(!grace.should_alert(true, t1, t1 + Duration::from_secs(2), OUTBOX_DB_GRACE));
        assert!(grace.should_alert(true, t1 + Duration::from_secs(10), t1 + Duration::from_secs(10), OUTBOX_DB_GRACE));
    }

    #[test]
    fn transient_grace_alerts_at_once_when_single_tick_exceeds_grace() {
        let mut grace = TransientGrace::default();
        let t0 = Instant::now();
        assert!(grace.should_alert(true, t0, t0 + OUTBOX_DB_GRACE, OUTBOX_DB_GRACE));
    }

    #[test]
    fn transient_grace_alerts_at_once_for_non_transient_errors_and_clears_clock() {
        let mut grace = TransientGrace::default();
        let t0 = Instant::now();
        assert!(!grace.should_alert(true, t0, t0 + Duration::from_secs(8), OUTBOX_DB_GRACE));
        assert!(grace.should_alert(false, t0 + Duration::from_secs(9), t0 + Duration::from_secs(9), OUTBOX_DB_GRACE));
        let t1 = t0 + Duration::from_secs(10);
        assert!(!grace.should_alert(true, t1, t1 + Duration::from_secs(1), OUTBOX_DB_GRACE));
    }

    #[test]
    fn only_connection_and_unavailable_db_errors_are_transient() {
        for code in [ErrorCode::Connection, ErrorCode::Unavailable] {
            assert!(Error::Db(DbError::new(code, "transient")).is_transient_db(), "{code:?} should be transient");
        }
        for code in [
            ErrorCode::UniqueViolation,
            ErrorCode::ForeignKeyViolation,
            ErrorCode::NotNullViolation,
            ErrorCode::CheckViolation,
            ErrorCode::TypeMismatch,
            ErrorCode::NotFound,
            ErrorCode::AlreadyExists,
            ErrorCode::InvalidRequest,
            ErrorCode::KeyTooLong,
            ErrorCode::LockTimeout,
            ErrorCode::Timeout,
            ErrorCode::TransactionAborted,
            ErrorCode::AccessDenied,
            ErrorCode::ProtocolMismatch,
            ErrorCode::Io,
            ErrorCode::Corrupt,
            ErrorCode::Internal,
            ErrorCode::Arithmetic,
            ErrorCode::OutOfRange,
            ErrorCode::Conflict,
            ErrorCode::NotPrepared,
            ErrorCode::Unmet,
        ] {
            assert!(!Error::Db(DbError::new(code, "non-transient")).is_transient_db(), "{code:?} should not be transient");
        }
        assert!(!Error::Http(HttpError::new(500, "server_error", "err")).is_transient_db());
        assert!(!Error::UnreadableKey("k1".into()).is_transient_db());
        assert!(!Error::Other("Error").is_transient_db());
    }
}
