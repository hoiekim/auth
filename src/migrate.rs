//! Plain SQL migrations, applied at start under an advisory lock so two copies
//! starting together apply each one once (docs/DESIGN.md §8). Each is
//! expand-only: the copy still running the previous image keeps working. The
//! files are those in src/migrations, which build.rs builds in.

use std::ops::Deref;
use std::time::{Duration, Instant};

use deadpool_postgres::{Object, Pool};

use crate::error::{Error, Result};

include!(concat!(env!("OUT_DIR"), "/migrations.rs"));

/// How often a copy asks for the lock, says it is still waiting, and how
/// long it waits before it gives up (the server then starts over).
const LOCK_POLL: Duration = Duration::from_secs(1);
const LOCK_SAY_EVERY: Duration = Duration::from_secs(10);
const LOCK_WAIT: Duration = Duration::from_secs(60);

/// The lock's session asks Postgres to notice within about a minute that
/// its copy is gone: idle, waiting for an answer to be acknowledged, or in
/// the middle of a statement. Postgres otherwise keeps a vanished host's lock
/// for as long as the operating system's keepalive takes, two hours and more.
const SESSION_SETTINGS: &str = "SET tcp_keepalives_idle = 30; SET tcp_keepalives_interval = 10; \
                                SET tcp_keepalives_count = 3; SET tcp_user_timeout = 60000; \
                                SET client_connection_check_interval = 10000";

pub async fn migrate(pool: &Pool, log: impl Fn(&str)) -> Result<()> {
    let conn = Detached(Some(pool.get().await?));
    conn.batch_execute(SESSION_SETTINGS).await?;
    lock(&conn, &log).await?;
    let applied = async {
        conn.batch_execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
               version    text PRIMARY KEY,
               applied_at timestamptz NOT NULL DEFAULT now()
             )",
        )
        .await?;
        let mut done: Vec<String> = Vec::new();
        for r in &conn.query("SELECT version FROM schema_migrations", &[]).await? {
            done.push(r.try_get("version")?);
        }
        for (version, text) in MIGRATIONS {
            if done.iter().any(|d| d == version) {
                continue;
            }
            conn.batch_execute("BEGIN").await?;
            let one: Result<()> = async {
                conn.batch_execute(text).await?;
                conn.execute("INSERT INTO schema_migrations (version) VALUES ($1)", &[version]).await?;
                Ok(())
            }
            .await;
            if let Err(e) = one {
                let _ = conn.batch_execute("ROLLBACK").await;
                return Err(e);
            }
            conn.batch_execute("COMMIT").await?;
            log(&format!("migration {version} applied"));
        }
        Ok(())
    }
    .await;
    // Released here so a waiting copy goes on at once; if this fails, the
    // session's end releases it.
    let _ = conn.batch_execute("SELECT pg_advisory_unlock(hashtext('auth.migrate'))").await;
    applied
}

/// Takes the lock without queueing for it: a copy stopped while it waits
/// leaves no waiter behind, and one that waits says so, with the backend
/// that holds the lock.
async fn lock(conn: &Object, log: &impl Fn(&str)) -> Result<()> {
    let start = Instant::now();
    let mut said: Option<Instant> = None;
    loop {
        if conn.query_one("SELECT pg_try_advisory_lock(hashtext('auth.migrate'))", &[]).await?.try_get::<_, bool>(0)? {
            return Ok(());
        }
        let holder = conn
            .query_opt(
                "SELECT pid FROM pg_locks
                  WHERE locktype = 'advisory' AND granted AND objsubid = 1
                    AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
                    AND objid = (hashtext('auth.migrate')::bigint & 4294967295)::oid",
                &[],
            )
            .await?
            .map(|r| r.try_get::<_, i32>(0))
            .transpose()?;
        let holder = holder.map_or_else(|| "a backend that just let it go".to_string(), |pid| format!("Postgres backend {pid}"));
        if start.elapsed() >= LOCK_WAIT {
            log(&format!("migrate: gave up waiting for the migration lock, held by {holder}"));
            return Err(Error::Other("MigrationLockTimeout"));
        }
        if said.is_none_or(|t| t.elapsed() >= LOCK_SAY_EVERY) {
            log(&format!("migrate: waiting for the migration lock, held by {holder}"));
            said = Some(Instant::now());
        }
        tokio::time::sleep(LOCK_POLL).await;
    }
}

/// A connection that never goes back to the pool. The lock belongs to its
/// session, so however migrate ends (an error, a panic, a dropped future)
/// the session ends with it, and the lock too.
struct Detached(Option<Object>);

impl Deref for Detached {
    type Target = Object;

    fn deref(&self) -> &Object {
        self.0.as_ref().expect("held until drop")
    }
}

impl Drop for Detached {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            drop(Object::take(conn));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    // The lock is one per database, so these take turns.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    // Against TEST_DATABASE_URL, in a schema of its own; skipped without it,
    // as conformance/ is.
    async fn with_schema<F: std::future::Future<Output = ()>>(name: &str, test: impl FnOnce(Pool, Pool) -> F) {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else { return };
        let _turn = SERIAL.lock().await;
        let admin = crate::db::connect(&url).unwrap();
        let schema = format!("migrate_{name}_{}", std::process::id());
        admin.get().await.unwrap().batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}")).await.unwrap();
        let sep = if url.contains('?') { '&' } else { '?' };
        let pool = crate::db::connect(&format!("{url}{sep}options=-c%20search_path%3D{schema}")).unwrap();
        test(admin.clone(), pool).await;
        admin.get().await.unwrap().batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).await.unwrap();
    }

    // Whether another session can take the lock within a few seconds.
    async fn lock_is_free(admin: &Pool) -> bool {
        let conn = admin.get().await.unwrap();
        for _ in 0..50 {
            if conn.query_one("SELECT pg_try_advisory_lock(hashtext('auth.migrate'))", &[]).await.unwrap().get::<_, bool>(0) {
                conn.batch_execute("SELECT pg_advisory_unlock(hashtext('auth.migrate'))").await.unwrap();
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    async fn applied(pool: &Pool) -> i64 {
        pool.get().await.unwrap().query_one("SELECT count(*) FROM schema_migrations", &[]).await.unwrap().get(0)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_panic_while_migrating_leaves_the_lock_free() {
        with_schema("panic", |admin, pool| async move {
            // A log line that can't be written panics, as println! does on a
            // closed standard output, with the lock held. The task dies; the
            // pool lives on, as the server's does.
            let task = tokio::spawn({
                let pool = pool.clone();
                async move { migrate(&pool, |_| panic!("failed printing to stdout")).await }
            });
            assert!(task.await.unwrap_err().is_panic());
            assert_eq!(applied(&pool).await, 1, "the panic came under the lock, after the first migration");
            assert!(lock_is_free(&admin).await, "the migration lock outlived the panic");
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_migration_dropped_while_it_holds_the_lock_leaves_it_free() {
        with_schema("dropped", |admin, pool| async move {
            let gate = Arc::new(tokio::sync::Notify::new());
            let task = tokio::spawn({
                let (pool, gate) = (pool.clone(), gate.clone());
                async move {
                    migrate(&pool, |_| {
                        gate.notify_one();
                        std::thread::sleep(Duration::from_millis(200));
                    })
                    .await
                }
            });
            // Aborted after the first migration, before the second.
            gate.notified().await;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(applied(&pool).await, 1, "the stop came under the lock, after the first migration");
            assert!(lock_is_free(&admin).await, "the migration lock outlived the dropped future");
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_copy_waiting_for_the_lock_says_who_holds_it_and_leaves_no_waiter() {
        with_schema("waiting", |admin, pool| async move {
            let holder = admin.get().await.unwrap();
            holder.batch_execute("SELECT pg_advisory_lock(hashtext('auth.migrate'))").await.unwrap();
            let pid: i32 = holder.query_one("SELECT pg_backend_pid()", &[]).await.unwrap().get(0);
            let lines = Mutex::new(Vec::new());
            let waited = tokio::time::timeout(Duration::from_millis(1500), migrate(&pool, |l| lines.lock().unwrap().push(l.to_string()))).await;
            assert!(waited.is_err(), "migrate went on while the lock was held");
            assert_eq!(*lines.lock().unwrap(), [format!("migrate: waiting for the migration lock, held by Postgres backend {pid}")]);
            holder.batch_execute("SELECT pg_advisory_unlock(hashtext('auth.migrate'))").await.unwrap();
            drop(holder);
            // The copy stopped waiting: nothing of it queues for the lock.
            assert!(lock_is_free(&admin).await, "a copy that stopped waiting took the lock after all");
            migrate(&pool, |_| {}).await.unwrap();
        })
        .await;
    }
}
