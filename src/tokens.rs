//! One-time tokens (docs/DESIGN.md §7.3): reset 30 minutes, email
//! verification 24 hours, activation 14 days like an invitation. Single use,
//! stored as SHA-256.

use hoie_database_client::{col, now, seconds, Insert, Query, Row, Update};

use crate::crypto::{random_token, sha256};
use crate::db::{Columns, Q};
use crate::error::Result;
use crate::throttle::{hit, Verdict};
use crate::util::utf16_len;

#[derive(Clone, Copy, PartialEq)]
pub enum Purpose {
    Reset,
    VerifyEmail,
    Activate,
}

impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Purpose::Reset => "reset",
            Purpose::VerifyEmail => "verify_email",
            Purpose::Activate => "activate",
        }
    }

    fn lifetime_seconds(self) -> i64 {
        match self {
            Purpose::Reset => 30 * 60,
            Purpose::VerifyEmail => 24 * 60 * 60,
            Purpose::Activate => 14 * 24 * 60 * 60,
        }
    }
}

pub async fn issue_token(q: Q<'_>, purpose: Purpose, user_id: &str, email: Option<&str>) -> Result<String> {
    let token = random_token();
    q.insert(
        Insert::into("one_time_tokens")
            .set("token_hash", sha256(token.as_bytes()))
            .set("purpose", purpose.as_str())
            .set("user_id", user_id)
            .set("email", email)
            .set("expires_at", now() + seconds(purpose.lifetime_seconds())),
    )
    .await?;
    Ok(token)
}

pub struct TokenRow {
    pub user_id: String,
    pub email: Option<String>,
}

/// The hash a presented token is looked up by; an over-long one matches nothing.
pub fn token_hash(token: Option<&str>) -> Vec<u8> {
    sha256(token.filter(|t| !t.is_empty() && utf16_len(t) <= 128).unwrap_or("").as_bytes())
}

fn row(r: Option<&Row>) -> Result<Option<TokenRow>> {
    Ok(match r {
        Some(r) => Some(TokenRow { user_id: r.text("user_id")?, email: r.opt_text("email")? }),
        None => None,
    })
}

/// The live token of this purpose with this hash.
fn live(purpose: Purpose, token: Option<&str>) -> Query {
    Query::table("one_time_tokens").key([token_hash(token)]).filter(col("purpose").eq(purpose.as_str()).and(col("used_at").is_null()).and(col("expires_at").gt(now())))
}

/// A live token without using it up: to show the form it leads to.
pub async fn peek_token(q: Q<'_>, purpose: Purpose, token: Option<&str>) -> Result<Option<TokenRow>> {
    row(q.first(live(purpose, token).columns(["user_id", "email"])).await?.as_ref())
}

/// Uses a token up, once, however many requests race for it.
pub async fn consume_token(q: Q<'_>, purpose: Purpose, token: Option<&str>) -> Result<Option<TokenRow>> {
    let rows = q.update(Update::rows(live(purpose, token)).set("used_at", now()).returning(["user_id", "email"])).await?;
    row(rows.first())
}

/// Reset, invite and sign-up emails: 3 an hour per address, 10 an hour per
/// sender (§9.4), counted whether or not the address has an account.
pub async fn email_allowed(q: Q<'_>, address: &str, sender: &str) -> Result<Verdict> {
    let per_address = hit(q, &format!("mail:to:{}", address.to_lowercase()), 3, 3600).await?;
    let per_sender = hit(q, &format!("mail:from:{sender}"), 10, 3600).await?;
    Ok(if per_address.allowed { per_sender } else { per_address })
}
