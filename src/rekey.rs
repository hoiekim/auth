//! Re-encryption after the encryption key changes (docs/DESIGN.md §9.3): every
//! TOTP secret and private signing key, each under its row id as additional
//! data, moves to the current key. Each row is rewritten in a transaction of
//! its own, so the server can keep running alongside.

use std::collections::BTreeMap;

use hoie_database_client::{col, Bound, Client, KeyRange, Query, Update};

use crate::crypto::Encrypter;
use crate::db::{Columns, Tx, Q};
use crate::error::Result;

struct Column {
    label: &'static str,
    table: &'static str,
    /// The table's primary key: the row id the value is sealed under.
    id: &'static str,
    sealed: &'static str,
}

const COLUMNS: [Column; 2] =
    [Column { label: "TOTP secrets", table: "totp", id: "user_id", sealed: "secret_enc" }, Column { label: "signing keys", table: "signing_keys", id: "kid", sealed: "private_key_enc" }];

async fn ids(q: Q<'_>, column: &Column) -> Result<Vec<String>> {
    if column.table == "signing_keys" {
        return q.query(Query::table(column.table).whole().columns([column.id])).await?.iter().map(|r| r.text(column.id)).collect();
    }
    const PAGE: usize = 500;
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let range = match &after {
            None => KeyRange::new(Bound::included([""]), Bound::Unbounded),
            Some(last) => KeyRange::new(Bound::excluded([last.as_str()]), Bound::Unbounded),
        };
        let rows = q.query(Query::table(column.table).range(range).order_by(col(column.id)).limit(PAGE as u64).columns([column.id])).await?;
        let count = rows.len();
        for r in &rows {
            out.push(r.text(column.id)?);
        }
        if count < PAGE {
            break;
        }
        after = out.last().cloned();
    }
    Ok(out)
}

async fn read(q: Q<'_>, column: &Column, id: &str) -> Result<Option<Vec<u8>>> {
    match q.first(Query::table(column.table).key([id]).columns([column.sealed])).await? {
        Some(r) => Ok(Some(r.bytes(column.sealed)?)),
        None => Ok(None),
    }
}

pub struct ColumnStatus {
    pub label: &'static str,
    /// Rows per key version.
    pub by_version: BTreeMap<u32, usize>,
    /// Rows with no version at all.
    pub unversioned: usize,
    /// Rows whose version has no configured key.
    pub unreadable: usize,
}

pub async fn encryption_status(client: &Client, crypt: &Encrypter) -> Result<Vec<ColumnStatus>> {
    let q = Q::Pool(client);
    let mut out = Vec::new();
    for column in &COLUMNS {
        let mut status = ColumnStatus { label: column.label, by_version: BTreeMap::new(), unversioned: 0, unreadable: 0 };
        for id in ids(q, column).await? {
            let Some(sealed) = read(q, column, &id).await? else { continue };
            match Encrypter::version_of(&sealed) {
                Some(version) => {
                    *status.by_version.entry(version).or_default() += 1;
                    if !crypt.versions().contains(&version) {
                        status.unreadable += 1;
                    }
                }
                None => {
                    status.unversioned += 1;
                    status.unreadable += 1;
                }
            }
        }
        out.push(status);
    }
    Ok(out)
}

pub struct ColumnResult {
    pub label: &'static str,
    pub rewritten: usize,
    pub current: usize,
    /// Rows no configured key could read, left as they were.
    pub failed: Vec<String>,
}

enum Outcome {
    Gone,
    Current,
    Failed,
    Rewritten,
}

pub async fn reencrypt(client: &Client, crypt: &Encrypter) -> Result<Vec<ColumnResult>> {
    let mut out = Vec::new();
    for column in &COLUMNS {
        let mut result = ColumnResult { label: column.label, rewritten: 0, current: 0, failed: Vec::new() };
        for id in ids(Q::Pool(client), column).await? {
            let tx = Tx::begin(client).await?;
            let work = async {
                let Some(sealed) = read(tx.q(), column, &id).await? else { return Ok(Outcome::Gone) };
                if Encrypter::version_of(&sealed) == Some(crypt.version()) {
                    return Ok(Outcome::Current);
                }
                let Ok(plaintext) = crypt.decrypt(&sealed, &id) else { return Ok(Outcome::Failed) };
                tx.q().update(Update::table(column.table).key([id.as_str()]).set(column.sealed, crypt.encrypt(&plaintext, &id))).await?;
                Ok(Outcome::Rewritten)
            }
            .await;
            match tx.finish(work).await? {
                Outcome::Rewritten => result.rewritten += 1,
                Outcome::Current => result.current += 1,
                Outcome::Failed => result.failed.push(id),
                Outcome::Gone => {}
            }
        }
        out.push(result);
    }
    Ok(out)
}
