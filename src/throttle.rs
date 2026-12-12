//! Rate limits (docs/DESIGN.md §9.4), counted in the shared `throttle` table so
//! every copy sees the same numbers and a restart doesn't reset them.

use hoie_database_client::{col, now, seconds, when, Insert, Query, Row, Timestamp, PRIMARY};

use crate::db::Q;
use crate::error::Result;

pub struct Verdict {
    pub allowed: bool,
    pub retry_after: i64,
}

/// A key as stored. A key can carry what someone typed (an unknown login),
/// and a NUL in it is kept as U+FFFD, as it always has been: Postgres's
/// text, where the keys were first kept, could not hold one.
fn stored(key: &str) -> String {
    key.replace('\0', "\u{FFFD}")
}

/// Whole seconds from `now` until `until`, rounded up.
fn seconds_until(until: i64, now: Timestamp) -> i64 {
    (until - now.micros()).div_euclid(1_000_000) + i64::from((until - now.micros()).rem_euclid(1_000_000) != 0)
}

/// The row's window start, in microseconds, and its hits.
fn window(r: &Row) -> Result<(i64, i64)> {
    Ok((r.get::<Timestamp>("window_start")?.micros(), r.get("hits")?))
}

/// A fixed window: `limit` hits per `window_seconds`, counted per key.
pub async fn hit(q: Q<'_>, key: &str, limit: i32, window_seconds: i64) -> Result<Verdict> {
    let over = col("window_start").le(now() - seconds(window_seconds));
    let rows = q
        .insert(
            Insert::into("throttle")
                .set("key", stored(key))
                .set("window_start", now())
                .set("hits", 1)
                .on_conflict_update(PRIMARY)
                .update("window_start", when(over.clone(), now(), col("window_start")))
                .update("hits", when(over, 1, col("hits") + 1))
                .returning(["window_start", "hits"])
                .returning_expr("now", now()),
        )
        .await?;
    let r = rows.first().ok_or(crate::error::Error::Other("NoRowError"))?;
    let (start, hits) = window(r)?;
    let retry_after = seconds_until(start + window_seconds * 1_000_000, r.get("now")?).max(1);
    Ok(Verdict { allowed: hits <= i64::from(limit), retry_after })
}

/// Sign-in failures per account: five, then one attempt a minute, doubling up
/// to fifteen minutes. There is no lockout, so nobody can lock another person
/// out; a success or a reset clears it.
pub async fn failure_wait(q: Q<'_>, key: &str) -> Result<Verdict> {
    let row = q.first(Query::table("throttle").key([stored(key)]).columns(["window_start", "hits"]).select("now", now())).await?;
    let wait = match row {
        Some(r) => {
            let (start, hits) = window(&r)?;
            if hits < 5 {
                0
            } else {
                // 60 × 2^(hits − 5) seconds, at most 900.
                let wait = if hits - 5 >= 4 { 900 } else { (60_i64 << (hits - 5)).min(900) };
                seconds_until(start + wait * 1_000_000, r.get("now")?).max(0)
            }
        }
        None => 0,
    };
    Ok(Verdict { allowed: wait == 0, retry_after: wait })
}

pub async fn record_failure(q: Q<'_>, key: &str) -> Result<()> {
    q.insert(Insert::into("throttle").set("key", stored(key)).set("window_start", now()).set("hits", 1).on_conflict_update(PRIMARY).update("window_start", now()).update("hits", col("hits") + 1))
        .await?;
    Ok(())
}

pub async fn clear(q: Q<'_>, key: &str) -> Result<()> {
    q.delete(hoie_database_client::Delete::from("throttle").key([stored(key)])).await?;
    Ok(())
}

/// True the first time a key is seen: a WebAuthn challenge used once.
/// Housekeeping drops the row after a day, longer than anything it guards lives.
pub async fn once(q: Q<'_>, key: &str) -> Result<bool> {
    let rows = q.insert(Insert::into("throttle").set("key", stored(key)).set("window_start", now()).set("hits", 1).on_conflict_do_nothing().returning(["key"])).await?;
    Ok(rows.len() == 1)
}

/// The hits counted under a key in its current window, without adding one:
/// for limits that count failures only.
pub async fn peek(q: Q<'_>, key: &str, limit: i32, window_seconds: i64) -> Result<Verdict> {
    let row = q.first(Query::table("throttle").key([stored(key)]).filter(col("window_start").gt(now() - seconds(window_seconds))).columns(["window_start", "hits"]).select("now", now())).await?;
    Ok(match row {
        Some(r) => {
            let (start, hits) = window(&r)?;
            let retry_after = seconds_until(start + window_seconds * 1_000_000, r.get("now")?).max(1);
            Verdict { allowed: hits < i64::from(limit), retry_after }
        }
        None => Verdict { allowed: true, retry_after: 0 },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seconds_until_rounds_up() {
        let now = Timestamp(10_000_000);
        assert_eq!(seconds_until(10_000_000, now), 0);
        assert_eq!(seconds_until(10_000_001, now), 1);
        assert_eq!(seconds_until(11_000_000, now), 1);
        assert_eq!(seconds_until(11_000_001, now), 2);
        assert_eq!(seconds_until(9_500_000, now), 0);
        assert_eq!(seconds_until(8_000_000, now), -2);
    }
}
