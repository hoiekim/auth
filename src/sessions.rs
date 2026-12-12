//! SSO sessions at the issuer (docs/DESIGN.md §9.2). The cookie holds 32
//! random bytes and only their SHA-256 is stored. A session lasts 7 days idle
//! and 30 days absolute; its token is replaced at every sign-in and step-up.

use hoie_database_client::{col, days, least, minutes, now, Delete, Insert, KeyRange, Query, Update};
use serde_json::json;

use crate::app::App;
use crate::crypto::{is_token, new_id, random_token, sha256};
use crate::db::{texts, Columns, Q};
use crate::error::{http, Result};
use crate::events::{emit, emit_session_ended, services_of_clients};
use crate::http::{clear_cookie, from_issuer, host_cookie, set_cookie, Request};
use crate::util::utf16_prefix;

pub const COOKIE: &str = "auth";
const IDLE_DAYS: i64 = 7;
const ABSOLUTE_DAYS: i64 = 30;
/// Changing a credential needs a full sign-in this recent (§7.5).
pub const REAUTH_SECONDS: i64 = 15 * 60;

#[derive(Clone)]
pub struct Session {
    pub id: String,
    pub token: String,
    pub user_id: String,
    pub username: String,
    pub name: String,
    pub email: Option<String>,
    pub amr: Vec<String>,
    /// Seconds since the last full sign-in, by the database's clock.
    pub auth_age: i64,
}

impl Session {
    pub fn has_mfa(&self) -> bool {
        has_mfa(&self.amr)
    }
}

pub fn has_mfa(amr: &[String]) -> bool {
    amr.iter().any(|m| m == "mfa")
}

pub async fn load_session(app: &App, req: &Request) -> Result<Option<Session>> {
    let Some(token) = host_cookie(req, COOKIE).filter(|t| is_token(t)) else { return Ok(None) };
    let row = app
        .db()
        .first(
            Query::table("sessions")
                .alias("s")
                .index("sessions_token_hash_key", KeyRange::eq([sha256(token.as_bytes())]))
                .filter(col("s.expires_at").gt(now()).and(col("s.ends_at").gt(now())))
                .join(Query::table("users").alias("u").key([col("s.user_id")]).filter(col("u.disabled_at").is_null().and(col("u.kind").eq("person"))))
                .select("id", col("s.id"))
                .select("user_id", col("s.user_id"))
                .select("amr", col("s.amr"))
                .select("auth_age", now() - col("s.auth_time"))
                .select("stale", col("s.last_seen_at").lt(now() - minutes(1)))
                .select("username", col("u.username"))
                .select("name", col("u.name"))
                .select("email", col("u.email")),
        )
        .await?;
    let Some(row) = row else { return Ok(None) };
    let id = row.text("id")?;
    if row.flag("stale")? {
        touch(app.db(), &id).await?;
    }
    Ok(Some(Session {
        id,
        token,
        user_id: row.text("user_id")?,
        username: row.text("username")?,
        name: row.text("name")?,
        email: row.opt_text("email")?,
        amr: row.texts("amr")?,
        auth_age: whole_seconds(row.int("auth_age")?),
    }))
}

/// Microseconds as whole seconds, to the nearest.
pub fn whole_seconds(micros: i64) -> i64 {
    (micros + 500_000).div_euclid(1_000_000)
}

/// Use at auth or by an app's refresh keeps the session alive, up to its
/// absolute end.
pub async fn touch(q: Q<'_>, session_id: &str) -> Result<()> {
    q.update(Update::table("sessions").key([session_id]).set("last_seen_at", now()).set("expires_at", least([now() + days(IDLE_DAYS), col("ends_at")]))).await?;
    Ok(())
}

pub fn session_cookie(token: &str) -> String {
    set_cookie(COOKIE, token, Some(ABSOLUTE_DAYS * 24 * 60 * 60), "Lax")
}

pub fn clear_session_cookie() -> String {
    clear_cookie(COOKIE)
}

/// A full sign-in. The same user signing in again keeps the session's id, the
/// `sid` apps hold, with a new token, sign-in time and lifetime; anyone else
/// gets a new session, and the previous one ends. Answers the session's id
/// and its new token.
pub async fn sign_in_session(q: Q<'_>, app: &App, user_id: &str, amr: &[String], previous: Option<(&str, &str)>, ip: Option<&str>, user_agent: Option<&str>) -> Result<(String, String)> {
    let token = random_token();
    let hash = sha256(token.as_bytes());
    let ua = user_agent.map(|u| utf16_prefix(u, 512));
    match previous {
        Some((previous_id, previous_user)) if previous_user == user_id => {
            let renewed = q
                .update(
                    Update::table("sessions")
                        .key([previous_id])
                        .set("token_hash", hash.clone())
                        .set("auth_time", now())
                        .set("amr", texts(amr))
                        .set("ip", ip)
                        .set("user_agent", ua)
                        .set("last_seen_at", now())
                        .set("expires_at", now() + days(IDLE_DAYS))
                        .set("ends_at", now() + days(ABSOLUTE_DAYS)),
                )
                .await?;
            if renewed.affected() == 1 {
                return Ok((previous_id.to_string(), token));
            }
        }
        Some((previous_id, _)) => end_session(q, app, previous_id).await?,
        None => {}
    }
    let id = new_id("ses");
    q.insert(
        Insert::into("sessions")
            .set("id", id.as_str())
            .set("user_id", user_id)
            .set("token_hash", hash)
            .set("auth_time", now())
            .set("amr", texts(amr))
            .set("ip", ip)
            .set("user_agent", ua)
            .set("expires_at", now() + days(IDLE_DAYS))
            .set("ends_at", now() + days(ABSOLUTE_DAYS)),
    )
    .await?;
    Ok((id, token))
}

/// A second factor added to a signed-in session: new methods, new token,
/// same sign-in time.
pub async fn step_up(q: Q<'_>, session_id: &str, amr: &[String]) -> Result<String> {
    let token = random_token();
    q.update(Update::table("sessions").key([session_id]).set("token_hash", sha256(token.as_bytes())).set("amr", texts(amr))).await?;
    Ok(token)
}

/// Ends one SSO session, and with it the refresh tokens of the confidential
/// clients that used it; each app that holds tokens under it is told.
pub async fn end_session(q: Q<'_>, app: &App, session_id: &str) -> Result<()> {
    emit_session_ended(q, app, session_id).await?;
    q.delete(Delete::from("sessions").key([session_id])).await?;
    Ok(())
}

/// Ends a public client's refresh-token family, which outlives the SSO session
/// it started from; its id is the `sid` of the tokens it issued. A rotation
/// and an ending never interleave: each runs in a transaction, and those
/// take turns.
pub async fn end_family(q: Q<'_>, app: &App, family_id: &str, user_id: &str) -> Result<bool> {
    let rows = q
        .update(
            Update::rows(
                Query::table("refresh_tokens")
                    .index("refresh_tokens_family", KeyRange::eq([family_id]))
                    .filter(col("user_id").eq(user_id).and(col("session_id").is_null()).and(col("revoked_at").is_null())),
            )
            .set("revoked_at", now())
            .returning(["client_id"]),
        )
        .await?;
    let mut ids = Vec::new();
    for r in rows.iter() {
        ids.push(r.text("client_id")?);
    }
    for service in services_of_clients(app, ids.into_iter()) {
        emit(q, app, &service, "session.ended", json!({ "sid": family_id })).await?;
    }
    Ok(!rows.is_empty())
}

/// Signs a user out everywhere: every SSO session and every public client's
/// family, except the one session named.
pub async fn end_user_sessions(q: Q<'_>, app: &App, user_id: &str, except: Option<&str>) -> Result<()> {
    for s in &q.query(Query::table("sessions").index("sessions_user", KeyRange::eq([user_id])).columns(["id"])).await? {
        let id = s.text("id")?;
        if Some(id.as_str()) != except {
            end_session(q, app, &id).await?;
        }
    }
    let families = q
        .query(
            Query::table("refresh_tokens").index("refresh_tokens_user", KeyRange::eq([user_id])).filter(col("session_id").is_null().and(col("revoked_at").is_null())).columns(["family_id"]).distinct(),
        )
        .await?;
    for f in &families {
        end_family(q, app, &f.text("family_id")?, user_id).await?;
    }
    Ok(())
}

/// The synchronizer token of §9.2, derived from the session's own token, so
/// it changes whenever the session's token does and needs no storage.
pub fn csrf_token(app: &App, session: &Session) -> String {
    app.crypt.hmac("csrf", &session.token)
}

/// A signed-in browser's state-changing request: Origin must be the issuer's,
/// and the synchronizer token must match.
pub fn require_csrf(app: &App, req: &Request, session: &Session) -> Result<()> {
    require_origin(app, req)?;
    let sent = req.header("X-CSRF-Token").unwrap_or_default();
    if !app.crypt.hmac_matches("csrf", &session.token, &sent) {
        return Err(http(403, "forbidden", "The CSRF token is missing or wrong."));
    }
    Ok(())
}

pub fn require_origin(app: &App, req: &Request) -> Result<()> {
    if !from_issuer(&app.config.issuer, req) {
        return Err(http(403, "forbidden", "The request's Origin is not this issuer."));
    }
    Ok(())
}
