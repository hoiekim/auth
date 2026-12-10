//! Background work. Every copy runs it; the database decides who does what,
//! so nothing depends on which copy is up (docs/DESIGN.md §8).

use std::time::Duration;

use hoie_database_client::{col, days, hours, now, Client, Delete, Expr};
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
        let gone = |table: &str, condition: Expr| q.delete(Delete::from(table).filter(condition));
        gone("auth_codes", col("expires_at").lt(now() - hours(1))).await?;
        gone("one_time_tokens", col("expires_at").lt(now() - days(1))).await?;
        gone("sessions", col("expires_at").lt(now()).or(col("ends_at").lt(now()))).await?;
        gone("refresh_tokens", col("expires_at").lt(now()).or(col("revoked_at").lt(now() - days(1)))).await?;
        gone("invites", col("accepted_at").is_null().and(col("expires_at").lt(now() - days(30)))).await?;
        gone("throttle", col("window_start").lt(now() - days(1))).await?;
        gone("outbox", col("delivered_at").lt(now() - days(7)).or(col("failed_at").lt(now() - days(7)))).await?;
        gone("audit", col("at").lt(now() - days(i64::from(audit_retention_days)))).await?;
        Ok(true)
    }
    .await;
    let _ = lock.unlock().await;
    swept
}

const OUTBOX_EVERY: Duration = Duration::from_millis(1000);
const HOURLY: Duration = Duration::from_secs(60 * 60);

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
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = outbox_stop.changed() => return,
            }
            if let Err(e) = deliver_due(&outbox_app, 20).await {
                let alert = Alert::server_error("job.failed", format!("job:outbox:{}", e.name()), format!("outbox delivery failed: {}", e.name()));
                outbox_app.error(alert.field("job", "outbox").field("error", e.name()));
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
