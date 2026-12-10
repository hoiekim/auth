//! Invitations (docs/DESIGN.md §7.5, §12.6): an email that lets its holder
//! create an account, or use the one they have, and get a role on a service.

use chrono::{DateTime, Utc};
use hoie_database_client::{col, now, seconds, Insert, KeyRange, Query, Row, Update};
use serde_json::{json, Value};

use crate::access::{put_access, Grant};
use crate::app::App;
use crate::audit::{audit, Audit};
use crate::crypto::{new_id, random_token, sha256};
use crate::db::{Columns, Tx, Q};
use crate::emails::invite_email;
use crate::error::{bail, http, Result};
use crate::events::emit;
use crate::registry::lock_service;
use crate::services::{Service, Signup};
use crate::tokens::token_hash;
use crate::util::{iso, iso_opt};

const INVITE_SECONDS: i64 = 14 * 24 * 60 * 60;

pub struct InviteRow {
    pub id: String,
    pub email: String,
    pub service: String,
    pub role: String,
    pub invited_by: String,
    pub expires_at: DateTime<Utc>,
    pub accepted_by: Option<String>,
    pub accepted_at: Option<DateTime<Utc>>,
}

pub const INVITE_COLUMNS: [&str; 8] = ["id", "email", "service", "role", "invited_by", "expires_at", "accepted_by", "accepted_at"];

impl InviteRow {
    pub fn from_row(r: &Row) -> Result<InviteRow> {
        Ok(InviteRow {
            id: r.text("id")?,
            email: r.text("email")?,
            service: r.text("service")?,
            role: r.text("role")?,
            invited_by: r.text("invited_by")?,
            expires_at: r.time("expires_at")?,
            accepted_by: r.opt_text("accepted_by")?,
            accepted_at: r.opt_time("accepted_at")?,
        })
    }
}

/// The live invitation with this token's hash.
fn live(hash: Vec<u8>) -> Query {
    Query::table("invites").index("invites_token_hash_key", KeyRange::eq([hash])).filter(col("accepted_at").is_null().and(col("expires_at").gt(now())))
}

pub fn invite_json(i: &InviteRow) -> Value {
    json!({
        "id": i.id,
        "email": i.email,
        "service": i.service,
        "role": i.role,
        "invited_by": i.invited_by,
        "expires_at": iso(&i.expires_at),
        "accepted_by": i.accepted_by,
        "accepted_at": iso_opt(&i.accepted_at),
    })
}

pub async fn create_invite(tx: &Tx, app: &App, email: &str, service: &Service, role: &str, actor: &str, ip: Option<&str>) -> Result<InviteRow> {
    let q = tx.q();
    let locked = lock_service(q, service).await?;
    if locked.signup == Signup::Closed {
        bail!(409, "conflict", "{} is closed to sign-up, so it takes no invitations; an admin grants access to existing accounts.", locked.name);
    }
    if !locked.has_role(role) {
        bail!(400, "invalid_request", "\"{role}\" is not a role of {}: use {}.", locked.name, locked.roles.join(", "));
    }
    let token = random_token();
    let rows = q
        .insert(
            Insert::into("invites")
                .set("id", new_id("inv"))
                .set("email", email)
                .set("service", service.name.as_str())
                .set("role", role)
                .set("token_hash", sha256(token.as_bytes()))
                .set("invited_by", actor)
                .set("expires_at", now() + seconds(INVITE_SECONDS))
                .returning(INVITE_COLUMNS),
        )
        .await?;
    let invite = InviteRow::from_row(rows.first().ok_or(crate::error::Error::Other("NoRowError"))?)?;
    audit(q, Audit::new(Some(actor), "invite.create").ip(ip).detail(json!({ "id": invite.id, "service": service.name, "role": role }))).await?;
    let (app, message) = (app.clone(), invite_email(&app.config.issuer, email, &service.name, &token));
    tx.after(move || app.mail(message));
    Ok(invite)
}

pub async fn find_live_invite(q: Q<'_>, token: Option<&str>) -> Result<Option<InviteRow>> {
    let row = q.first(live(token_hash(token)).columns(INVITE_COLUMNS)).await?;
    match row {
        Some(r) => Ok(Some(InviteRow::from_row(&r)?)),
        None => Ok(None),
    }
}

/// Marks the invitation accepted by `user_id`, once, and gives the invited
/// role without lowering one the user already holds. The service learns who
/// accepted, so it can give them what it tied to the invitation.
pub async fn accept_invite(tx: &Tx, app: &App, token: Option<&str>, user_id: &str, ip: Option<&str>) -> Result<InviteRow> {
    let q = tx.q();
    let hash = token_hash(token);
    // The service is checked as it is now, before the invitation is used.
    let pending = q.first(live(hash.clone()).columns(["service"])).await?.map(|r| r.text("service")).transpose()?;
    let known = pending.as_deref().and_then(|name| app.services.get(name));
    let service = match known {
        Some(known) => match lock_service(q, known).await {
            Ok(s) => Some(s),
            Err(e) if e.http_status() == Some(404) => return Err(http(409, "conflict", "This invitation is no longer valid.")),
            Err(e) => return Err(e),
        },
        None => None,
    };
    let rows = q.update(Update::rows(live(hash)).set("accepted_by", user_id).set("accepted_at", now()).returning(INVITE_COLUMNS)).await?;
    let Some(row) = rows.first() else { bail!(409, "conflict", "This invitation has expired or was already used.") };
    let invite = InviteRow::from_row(row)?;
    let Some(service) = service.filter(|s| s.name == invite.service && s.signup != Signup::Closed && s.has_role(&invite.role)) else { bail!(409, "conflict", "This invitation is no longer valid.") };
    put_access(tx, app, &Grant { user_id, service: &service, role: &invite.role, actor: user_id, ip, reason: Some("invite"), never_lower: true }).await?;
    audit(q, Audit::new(Some(user_id), "invite.accept").user(Some(user_id)).ip(ip).detail(json!({ "id": invite.id, "service": service.name }))).await?;
    emit(q, app, &service.name, "invite.accepted", json!({ "invite": invite.id, "sub": user_id })).await?;
    Ok(invite)
}
