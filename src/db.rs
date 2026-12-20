//! hoie-database: a pool of five connections (docs/DESIGN.md §10),
//! transactions whose outside effects wait for the commit, the values and
//! columns the rest of the server reads and writes, and the health check's
//! ping.
//!
//! There is no SQL: a statement is a value built with the client's
//! `Query`, `Insert`, `Update` and `Delete`, and names the key or index it
//! reads.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use hoie_database_client::{call, val, Client, Config, Db, Delete, Expr, Func, Insert, Query, Row, Rows, Timestamp, Transaction, Update, Value};
use tokio::sync::watch;

use crate::error::{Error, Result};

/// The client on DATABASE_URL (`database://<database>:<password>@<host>`),
/// with a pool of five connections unless the URL sets `pool`. It opens no
/// connection until one is asked for.
pub fn connect(url: &str) -> std::result::Result<Client, Error> {
    Ok(Client::lazy(config(url)?))
}

/// DATABASE_URL read as the client reads it. Never shown with the URL: it
/// carries a password.
pub fn config(url: &str) -> std::result::Result<Config, Error> {
    let mut config = Config::from_url(url).map_err(|_| Error::Other("ConfigError"))?;
    if config.database.is_empty() {
        return Err(Error::Other("ConfigError"));
    }
    if !has_param(url, "pool") {
        config.pool_size = 5;
    }
    Ok(config)
}

fn has_param(url: &str, name: &str) -> bool {
    let Some((_, query)) = url.split_once('?') else { return false };
    query.split('&').any(|pair| pair.split_once('=').map_or(pair, |(key, _)| key) == name)
}

// ---------------------------------------------------------------------------
// Values bound into statements

/// A moment, to the microsecond.
pub fn time(at: DateTime<Utc>) -> Value {
    Value::Timestamp(at.timestamp_micros())
}

/// A value that may be absent: NULL when it is.
pub fn opt<T: Into<Value>>(value: Option<T>) -> Value {
    value.map_or(Value::Null, Into::into)
}

/// A list of text, for a text-list column or `in_list`.
pub fn texts<S: AsRef<str>>(values: &[S]) -> Value {
    Value::List(values.iter().map(|v| Value::Text(v.as_ref().to_string())).collect())
}

/// The moment a text names (RFC 3339, already checked), read by the
/// database; NULL for none.
pub fn parse_time(text: Option<&str>) -> Expr {
    match text {
        Some(text) => call(Func::ParseTimestamp, [val(text)]),
        None => Expr::Value(Value::Null),
    }
}

/// A moment read from the database.
pub fn chrono(t: Timestamp) -> DateTime<Utc> {
    Utc.timestamp_micros(t.micros()).single().unwrap_or(DateTime::<Utc>::MIN_UTC)
}

/// The columns of a row, read as the server's code uses them.
pub trait Columns {
    fn text(&self, column: &str) -> Result<String>;
    fn opt_text(&self, column: &str) -> Result<Option<String>>;
    fn int(&self, column: &str) -> Result<i64>;
    fn flag(&self, column: &str) -> Result<bool>;
    fn bytes(&self, column: &str) -> Result<Vec<u8>>;
    fn texts(&self, column: &str) -> Result<Vec<String>>;
    fn time(&self, column: &str) -> Result<DateTime<Utc>>;
    fn opt_time(&self, column: &str) -> Result<Option<DateTime<Utc>>>;
    fn json(&self, column: &str) -> Result<serde_json::Value>;
}

impl Columns for Row {
    fn text(&self, column: &str) -> Result<String> {
        Ok(self.get(column)?)
    }

    fn opt_text(&self, column: &str) -> Result<Option<String>> {
        Ok(self.get(column)?)
    }

    fn int(&self, column: &str) -> Result<i64> {
        Ok(self.get(column)?)
    }

    fn flag(&self, column: &str) -> Result<bool> {
        Ok(self.get(column)?)
    }

    fn bytes(&self, column: &str) -> Result<Vec<u8>> {
        Ok(self.get(column)?)
    }

    /// A list of text; NULL reads as empty.
    fn texts(&self, column: &str) -> Result<Vec<String>> {
        Ok(self.get::<Option<Vec<String>>>(column)?.unwrap_or_default())
    }

    fn time(&self, column: &str) -> Result<DateTime<Utc>> {
        Ok(chrono(self.get(column)?))
    }

    fn opt_time(&self, column: &str) -> Result<Option<DateTime<Utc>>> {
        Ok(self.get::<Option<Timestamp>>(column)?.map(chrono))
    }

    fn json(&self, column: &str) -> Result<serde_json::Value> {
        Ok(from_db_json(self.get::<hoie_database_client::Json>(column)?))
    }
}

pub fn to_db_json(value: &serde_json::Value) -> hoie_database_client::Json {
    match value {
        serde_json::Value::Null => hoie_database_client::Json::Null,
        serde_json::Value::Bool(b) => hoie_database_client::Json::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                hoie_database_client::Json::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                hoie_database_client::Json::Number(u.into())
            } else {
                hoie_database_client::Json::Number(
                    n.as_f64().and_then(hoie_database_client::JsonNumber::from_f64).unwrap_or_else(|| 0.into()),
                )
            }
        }
        serde_json::Value::String(s) => hoie_database_client::Json::String(s.clone()),
        serde_json::Value::Array(arr) => hoie_database_client::Json::Array(arr.iter().map(to_db_json).collect()),
        serde_json::Value::Object(obj) => {
            let mut map = hoie_database_client::JsonMap::new();
            for (k, v) in obj {
                map.insert(k.clone(), to_db_json(v));
            }
            hoie_database_client::Json::Object(map)
        }
    }
}

pub fn from_db_json(value: hoie_database_client::Json) -> serde_json::Value {
    match value {
        hoie_database_client::Json::Null => serde_json::Value::Null,
        hoie_database_client::Json::Bool(b) => serde_json::Value::Bool(b),
        hoie_database_client::Json::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_json::Value::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                serde_json::Value::Number(u.into())
            } else if let Some(f) = n.as_f64().and_then(serde_json::Number::from_f64) {
                serde_json::Value::Number(f)
            } else {
                serde_json::Value::Null
            }
        }
        hoie_database_client::Json::String(s) => serde_json::Value::String(s),
        hoie_database_client::Json::Array(arr) => serde_json::Value::Array(arr.into_iter().map(from_db_json).collect()),
        hoie_database_client::Json::Object(obj) => {
            let mut map = serde_json::Map::new();
            for (k, v) in obj {
                map.insert(k, from_db_json(v));
            }
            serde_json::Value::Object(map)
        }
    }
}

// ---------------------------------------------------------------------------
// Statements

/// Where a statement runs: on any pooled connection, or inside a transaction.
/// Functions that can be called from either take one of these.
#[derive(Clone, Copy)]
pub enum Q<'a> {
    Pool(&'a Client),
    Tx(&'a Tx),
}

impl Q<'_> {
    pub async fn query(self, query: Query) -> Result<Vec<Row>> {
        let rows = match self {
            Q::Pool(client) => client.query(query).await?,
            Q::Tx(tx) => tx.tx().query(query).await?,
        };
        Ok(rows.into_vec())
    }

    /// The first row, if there is one.
    pub async fn first(self, query: Query) -> Result<Option<Row>> {
        Ok(self.query(query).await?.into_iter().next())
    }

    /// The one row a statement always returns.
    pub async fn one(self, query: Query) -> Result<Row> {
        self.first(query).await?.ok_or(Error::Other("NoRowError"))
    }

    /// Whether the query finds a row.
    pub async fn exists(self, query: Query) -> Result<bool> {
        Ok(self.first(query.limit(1)).await?.is_some())
    }

    /// The database's clock: in a transaction, the moment it began.
    pub async fn now(self) -> Result<Timestamp> {
        let row = self.one(Query::row().select("now", hoie_database_client::now())).await?;
        Ok(row.get("now")?)
    }

    pub async fn insert(self, insert: Insert) -> Result<Rows> {
        Ok(match self {
            Q::Pool(client) => client.insert(insert).await?,
            Q::Tx(tx) => tx.tx().insert(insert).await?,
        })
    }

    pub async fn update(self, update: Update) -> Result<Rows> {
        Ok(match self {
            Q::Pool(client) => client.update(update).await?,
            Q::Tx(tx) => tx.tx().update(update).await?,
        })
    }

    pub async fn delete(self, delete: Delete) -> Result<Rows> {
        Ok(match self {
            Q::Pool(client) => client.delete(delete).await?,
            Q::Tx(tx) => tx.tx().delete(delete).await?,
        })
    }
}

type Effect = Box<dyn FnOnce() + Send>;

/// A transaction whose side effects outside the database (emails, alerts)
/// run only once it has committed, so nothing announces a change that
/// rolled back. It has the database's write lock from its start to its
/// end: what it reads cannot change under it, and other writers wait for
/// it, so it holds nothing slower than the database (a password hash, a
/// request elsewhere) while it is open. A write through the pool while one
/// is open waits for it to end. Dropped without `commit` or `finish`, it
/// rolls back.
pub struct Tx {
    tx: Option<Transaction>,
    effects: Mutex<Vec<Effect>>,
}

impl Tx {
    pub async fn begin(client: &Client) -> Result<Tx> {
        Ok(Tx { tx: Some(client.begin().await?), effects: Mutex::new(Vec::new()) })
    }

    fn tx(&self) -> &Transaction {
        self.tx.as_ref().expect("the transaction is open")
    }

    pub fn q(&self) -> Q<'_> {
        Q::Tx(self)
    }

    /// Runs `effect` once the transaction has committed.
    pub fn after(&self, effect: impl FnOnce() + Send + 'static) {
        self.effects.lock().unwrap().push(Box::new(effect));
    }

    pub async fn commit(mut self) -> Result<()> {
        let tx = self.tx.take().expect("the transaction is open");
        tx.commit().await?;
        for effect in std::mem::take(&mut *self.effects.lock().unwrap()) {
            effect();
        }
        Ok(())
    }

    pub async fn rollback(mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.rollback().await;
        }
    }

    /// Commits when the work succeeded and rolls back when it failed, as
    /// `sql.begin(callback)` does with what its callback returns or throws.
    pub async fn finish<T>(self, outcome: Result<T>) -> Result<T> {
        match outcome {
            Ok(value) => {
                self.commit().await?;
                Ok(value)
            }
            Err(e) => {
                self.rollback().await;
                Err(e)
            }
        }
    }
}

// Below the pool's 5, so stalled pings never take every connection.
const MAX_PINGS: usize = 2;

/// Answers within a bounded time, with at most MAX_PINGS requests in the pool.
///
/// A caller that stops waiting can't cancel its request, which keeps its
/// place in the pool until the database answers. So callers that arrive
/// while a ping runs share it, and share one answer that settles when the
/// ping does or when the timeout passes, whichever comes first. After a
/// timeout the next caller sends a fresh ping, which another connection can
/// answer when only one is stuck; once MAX_PINGS are stuck, callers get the
/// last timed-out answer at once.
pub struct Pinger {
    client: Client,
    timeout: Duration,
    pings: Arc<AtomicUsize>,
    answer: Mutex<watch::Receiver<Option<bool>>>,
}

impl Pinger {
    pub fn new(client: Client, timeout: Duration) -> Pinger {
        let (_, settled) = watch::channel(Some(true));
        Pinger { client, timeout, pings: Arc::new(AtomicUsize::new(0)), answer: Mutex::new(settled) }
    }

    pub async fn ping(&self) -> bool {
        let mut answer = {
            let mut current = self.answer.lock().unwrap();
            let answering = current.borrow().is_none();
            if !answering && self.pings.load(Ordering::SeqCst) < MAX_PINGS {
                let (tx, rx) = watch::channel(None);
                let tx = Arc::new(tx);
                self.pings.fetch_add(1, Ordering::SeqCst);
                let (client, pings, done) = (self.client.clone(), self.pings.clone(), tx.clone());
                tokio::spawn(async move {
                    let ok = client.ping().await.is_ok();
                    pings.fetch_sub(1, Ordering::SeqCst);
                    done.send_if_modified(|v| v.is_none().then(|| *v = Some(ok)).is_some());
                });
                let timeout = self.timeout;
                tokio::spawn(async move {
                    tokio::time::sleep(timeout).await;
                    tx.send_if_modified(|v| v.is_none().then(|| *v = Some(false)).is_some());
                });
                *current = rx;
            }
            current.clone()
        };
        let settled = answer.wait_for(|v| v.is_some()).await.map(|v| *v);
        matches!(settled, Ok(Some(true)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pool_is_five_unless_the_url_says() {
        assert_eq!(config("database://auth:pw@127.0.0.1:5454").unwrap().pool_size, 5);
        assert_eq!(config("database://auth:pw@127.0.0.1:5454?pool=3").unwrap().pool_size, 3);
    }

    #[test]
    fn only_a_database_url_that_names_a_database_is_taken() {
        assert!(config("postgres://auth:pw@localhost:5432/auth").is_err());
        assert!(config("database://:admin@127.0.0.1:5454").is_err());
        assert_eq!(config("database://pw@127.0.0.1/auth").unwrap().database, "auth");
    }

    #[test]
    fn moments_keep_their_microseconds() {
        let at = Utc.timestamp_micros(1_767_268_800_123_456).single().unwrap();
        assert_eq!(time(at), Value::Timestamp(1_767_268_800_123_456));
        assert_eq!(chrono(Timestamp(1_767_268_800_123_456)), at);
    }
}
