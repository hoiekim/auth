//! Passkeys (docs/DESIGN.md §9.1). The RP ID is the issuer's host, not its
//! parent domain, so a sibling subdomain can never ask for an assertion.
//! User verification is required, so a passkey is two factors by itself.
//! Attestation is "none". The challenge travels sealed and is accepted once.

use chrono::{DateTime, Utc};
use hoie_database_client::{col, now, Insert, KeyRange, Query, Update};
use serde_json::{json, Value};

use crate::app::App;
use crate::crypto::new_id;
use crate::db::{Columns, Q};
use crate::error::Result;
use crate::throttle::once;
use crate::util::{from_b64, iso, iso_opt};
use crate::webauthn::{creation_options, new_challenge, request_options, verify_assertion, verify_registration, RelyingParty};

const CHALLENGE_SECONDS: i64 = 5 * 60;

fn rp(app: &App) -> RelyingParty {
    let host = url::Url::parse(&app.config.issuer).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    RelyingParty { id: host, origin: app.config.issuer.clone() }
}

pub fn passkey_json(id: &str, name: &str, created_at: &DateTime<Utc>, last_used_at: &Option<DateTime<Utc>>) -> Value {
    json!({ "id": id, "name": name, "created_at": iso(created_at), "last_used_at": iso_opt(last_used_at) })
}

fn user_passkeys(user_id: &str) -> Query {
    Query::table("passkeys").index("passkeys_user", KeyRange::eq([user_id]))
}

pub async fn list_passkeys(q: Q<'_>, user_id: &str) -> Result<Vec<Value>> {
    let rows = q.query(user_passkeys(user_id).order_by(col("created_at")).columns(["id", "name", "created_at", "last_used_at"])).await?;
    let mut out = Vec::new();
    for r in &rows {
        out.push(passkey_json(&r.text("id")?, &r.text("name")?, &r.time("created_at")?, &r.opt_time("last_used_at")?));
    }
    Ok(out)
}

pub async fn registration_options(app: &App, user_id: &str, username: &str, name: &str, attachment: Option<&str>) -> Result<Value> {
    let rows = app.db().query(user_passkeys(user_id).columns(["credential_id"])).await?;
    let mut existing: Vec<Vec<u8>> = Vec::new();
    for r in &rows {
        existing.push(r.bytes("credential_id")?);
    }
    let challenge = new_challenge();
    let options = creation_options(&rp(app), &challenge, user_id.as_bytes(), username, if name.is_empty() { username } else { name }, &existing, attachment);
    let registration = app.crypt.seal_value("passkey-reg", &json!({ "u": user_id, "c": challenge }), CHALLENGE_SECONDS);
    Ok(json!({ "options": options, "registration": registration }))
}

/// The new passkey's id, or None when the response doesn't verify.
pub async fn finish_registration(q: Q<'_>, app: &App, user_id: &str, registration: Option<&Value>, response: Option<&Value>, name: &str) -> Result<Option<String>> {
    let Some(sealed) = app.crypt.open_value("passkey-reg", registration.and_then(Value::as_str)) else { return Ok(None) };
    let (Some(challenge), Some(response)) = (sealed.get("c").and_then(Value::as_str), response.filter(|r| r.is_object())) else { return Ok(None) };
    if sealed.get("u").and_then(Value::as_str) != Some(user_id) {
        return Ok(None);
    }
    if !once(q, &format!("once:webauthn:{challenge}")).await? {
        return Ok(None);
    }
    let Some(cred) = verify_registration(&rp(app), challenge, response) else { return Ok(None) };
    let id = new_id("pk");
    let rows = q
        .insert(
            Insert::into("passkeys")
                .set("id", id.as_str())
                .set("user_id", user_id)
                .set("credential_id", cred.id)
                .set("public_key", cred.public_key)
                .set("sign_count", cred.sign_count)
                .set("name", name)
                .on_conflict_do_nothing_on("passkeys_credential_id_key")
                .returning(["id"]),
        )
        .await?;
    Ok((rows.len() == 1).then_some(id))
}

/// Options for a discoverable-credential sign-in: no username, so nothing
/// about who has passkeys is revealed. The sealed challenge goes in a cookie.
pub fn authentication_options(app: &App) -> (Value, String) {
    let challenge = new_challenge();
    (request_options(&rp(app), &challenge), app.crypt.seal_value("passkey-auth", &json!({ "c": challenge }), CHALLENGE_SECONDS))
}

/// The user a passkey assertion proves, or None. Updates the signature
/// counter, which verify_assertion refuses to see go backwards.
pub async fn finish_authentication(app: &App, state: Option<&str>, response: Option<&Value>) -> Result<Option<String>> {
    let Some(sealed) = app.crypt.open_value("passkey-auth", state) else { return Ok(None) };
    let Some(challenge) = sealed.get("c").and_then(Value::as_str) else { return Ok(None) };
    let Some(response) = response.filter(|r| r.is_object()) else { return Ok(None) };
    let Some(credential_id) = response.get("id").and_then(Value::as_str) else { return Ok(None) };
    let q = app.db();
    let row = q
        .first(
            Query::table("passkeys")
                .alias("p")
                .index("passkeys_credential_id_key", KeyRange::eq([from_b64(credential_id)]))
                .join(Query::table("users").alias("u").key([col("p.user_id")]).filter(col("u.disabled_at").is_null().and(col("u.kind").eq("person"))))
                .select("id", col("p.id"))
                .select("user_id", col("p.user_id"))
                .select("public_key", col("p.public_key"))
                .select("sign_count", col("p.sign_count")),
        )
        .await?;
    let Some(row) = row else { return Ok(None) };
    if !once(q, &format!("once:webauthn:{challenge}")).await? {
        return Ok(None);
    }
    let Some(sign_count) = verify_assertion(&rp(app), challenge, &row.bytes("public_key")?, row.int("sign_count")?, response) else { return Ok(None) };
    q.update(Update::table("passkeys").key([row.text("id")?]).set("sign_count", sign_count).set("last_used_at", now())).await?;
    Ok(Some(row.text("user_id")?))
}
