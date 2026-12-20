//! The services in effect (docs/DESIGN.md §6.2): the services file's, read at
//! start, and those registered on the admin page, stored here. A copy keeps
//! them in memory under the revision it loaded them at, and each request reads
//! the revision first, so no copy serves a service another has changed.

use std::sync::{Arc, Mutex};

use hoie_database_client::{call, col, count, now, Client as Database, Delete, Func, Insert, KeyRange, Query, Row, Update};
use serde_json::{json, Value};

use crate::alerts::{Alert, Severity};
use crate::app::{log_line, App};
use crate::audit::{audit, Audit};
use crate::db::{texts, Columns, Q};
use crate::error::{bail, http, Result};
use crate::services::{Client, Service, Services, Signup, Source};

pub struct ServiceRegistry {
    file: Vec<Service>,
    log_to_stderr: bool,
    loaded: Mutex<Option<(i64, Arc<Services>)>>,
    loading: tokio::sync::Mutex<()>,
}

impl ServiceRegistry {
    pub fn new(file: Vec<Service>, log_to_stderr: bool) -> ServiceRegistry {
        ServiceRegistry { file, log_to_stderr, loaded: Mutex::new(None), loading: tokio::sync::Mutex::new(()) }
    }

    fn loaded_at(&self, revision: i64) -> Option<Arc<Services>> {
        self.loaded.lock().unwrap().as_ref().filter(|(r, _)| *r >= revision).map(|(_, s)| s.clone())
    }

    /// The services as of now: one single-row read, and one more query when
    /// another request, on any copy, has changed them since.
    pub async fn current(&self, database: &Database) -> Result<Arc<Services>> {
        let q = Q::Pool(database);
        let revision = q.one(Query::table("services_revision").key([true]).columns(["revision"])).await?.int("revision")?;
        loop {
            if let Some(services) = self.loaded_at(revision) {
                return Ok(services);
            }
            // Requests that arrive while a load runs wait for it, and take
            // what it loaded unless it started before the change they saw.
            let _loading = self.loading.lock().await;
            if let Some(services) = self.loaded_at(revision) {
                return Ok(services);
            }
            let (fresh_revision, services) = self.load(q).await?;
            let services = Arc::new(services);
            let mut loaded = self.loaded.lock().unwrap();
            if loaded.as_ref().is_none_or(|(r, _)| *r < fresh_revision) {
                *loaded = Some((fresh_revision, services.clone()));
            }
            if fresh_revision >= revision {
                return Ok(services);
            }
        }
    }

    // The revision and every registered service in one statement, so they
    // come from one snapshot.
    async fn load(&self, q: Q<'_>) -> Result<(i64, Services)> {
        let mut query = Query::table("services_revision")
            .alias("r")
            .key([true])
            .left_join(Query::table("services").alias("s").whole())
            .left_join(Query::table("clients").alias("c").index("clients_service", KeyRange::eq([col("s.name")])))
            .order_by(col("s.created_at"))
            .order_by(col("s.name"))
            .order_by(col("c.created_at"))
            .order_by(col("c.id"))
            .select("revision", col("r.revision"));
        for column in ["name", "roles", "mfa_roles", "signup", "default_role", "manages_own_members", "api_key_scopes", "app_password_scopes", "events_url"] {
            query = query.select(column, col(&format!("s.{column}")));
        }
        for (name, column) in [("client_id", "id"), ("client_type", "type"), ("redirect_uris", "redirect_uris"), ("post_logout_redirect_uris", "post_logout_redirect_uris")] {
            query = query.select(name, col(&format!("c.{column}")));
        }
        let rows = q.query(query).await?;
        let mut registered: Vec<Service> = Vec::new();
        for r in &rows {
            let Some(name) = r.opt_text("name")? else { continue };
            if !registered.iter().any(|s| s.name == name) {
                registered.push(Service {
                    name: name.clone(),
                    roles: r.texts("roles")?,
                    mfa_roles: r.texts("mfa_roles")?,
                    signup: Signup::parse(&r.text("signup")?),
                    default_role: r.opt_text("default_role")?,
                    manages_own_members: r.flag("manages_own_members")?,
                    api_key_scopes: r.texts("api_key_scopes")?,
                    app_password_scopes: r.texts("app_password_scopes")?,
                    clients: Vec::new(),
                    events_url: r.opt_text("events_url")?,
                    source: Source::Database,
                });
            }
            if let Some(id) = r.opt_text("client_id")? {
                let service = registered.iter_mut().find(|s| s.name == name).unwrap();
                service.clients.push(client_of(r, id, name)?);
            }
        }
        let (services, held) = merge(&self.file, registered);
        for s in &held {
            if !self.file.iter().any(|f| f.name == s.name) {
                log_line(self.log_to_stderr, &format!("service {} is held: the services file gives one of its client ids to another service", s.name));
            }
        }
        let revision = match rows.first() {
            Some(r) => r.int("revision")?,
            None => 0,
        };
        Ok((revision, Services::new(services, held)))
    }
}

/// A client as its row, or a joined row named as in `load`, holds it.
fn client_of(r: &Row, id: String, service: String) -> Result<Client> {
    let kind = if r.columns().iter().any(|c| c == "client_type") { "client_type" } else { "type" };
    Ok(Client { id, public: r.text(kind)? == "public", service, redirect_uris: r.texts("redirect_uris")?, post_logout_redirect_uris: r.texts("post_logout_redirect_uris")? })
}

/// The file's services win: a registered service is held when the file
/// declares its name, or gives one of its client ids to another service.
pub fn merge(file: &[Service], registered: Vec<Service>) -> (Vec<Service>, Vec<Service>) {
    let owner = |client_id: &str| file.iter().find(|s| s.clients.iter().any(|c| c.id == client_id)).map(|s| s.name.as_str());
    let mut in_effect: Vec<Service> = file.to_vec();
    let mut held = Vec::new();
    for s in registered {
        let clash = file.iter().any(|f| f.name == s.name) || s.clients.iter().any(|c| owner(&c.id).unwrap_or(&s.name) != s.name);
        if clash {
            held.push(s);
        } else {
            in_effect.push(s);
        }
    }
    (in_effect, held)
}

// ------------------------------------------------------------------ writes
//
// Each runs in the caller's transaction, with the change's audit row, and
// starts by bumping the revision: that serializes every change to the
// services, and makes every copy reload them at its next request.

// So every copy can hold every service (§6).
const MAX_REGISTERED: i64 = 100;

async fn bump(q: Q<'_>) -> Result<()> {
    q.update(Update::table("services_revision").key([true]).set("revision", col("revision") + 1)).await?;
    Ok(())
}

// A client id is free for `service` unless another service uses it: a
// registered one, held or not, or one in the file. A held copy of a file
// service keeps each of its clients' types.
async fn require_free_client_id(q: Q<'_>, current: &Services, service: &str, c: &Client) -> Result<()> {
    let row = q.first(Query::table("clients").key([c.id.as_str()]).columns(["service"])).await?;
    let file_client = current.client(&c.id).filter(|in_effect| current.get(&in_effect.service).is_some_and(|s| s.source == Source::File));
    let owner: Option<String> = match row {
        Some(r) => Some(r.text("service")?),
        None => file_client.map(|f| f.service.clone()),
    };
    if let Some(owner) = owner.filter(|o| o != service) {
        bail!(409, "conflict", "The client id \"{}\" is used by {owner}.", c.id);
    }
    if let Some(f) = file_client.filter(|f| f.public != c.public) {
        bail!(400, "invalid_request", "The services file's client {} is {}, and a client's type can't change.", c.id, f.kind());
    }
    Ok(())
}

async fn insert_client(q: Q<'_>, service: &str, c: &Client) -> Result<()> {
    q.insert(
        Insert::into("clients")
            .set("id", c.id.as_str())
            .set("service", service)
            .set("type", c.kind())
            .set("redirect_uris", texts(&c.redirect_uris))
            .set("post_logout_redirect_uris", texts(&c.post_logout_redirect_uris)),
    )
    .await?;
    Ok(())
}

/// Registers a service; held when the file declares its name (§6.2).
pub async fn insert_service(q: Q<'_>, current: &Services, s: &Service, actor: &str) -> Result<bool> {
    bump(q).await?;
    if q.exists(Query::table("services").key([s.name.as_str()])).await? {
        bail!(409, "conflict", "A service named {} is registered already.", s.name);
    }
    let registered = q.one(Query::table("services").whole().select("n", count())).await?.int("n")?;
    if registered >= MAX_REGISTERED {
        bail!(409, "conflict", "{MAX_REGISTERED} services are registered, the most there can be; delete one first.");
    }
    for c in &s.clients {
        require_free_client_id(q, current, &s.name, c).await?;
    }
    let held = current.get(&s.name).is_some_and(|f| f.source == Source::File);
    q.insert(
        Insert::into("services")
            .set("name", s.name.as_str())
            .set("roles", texts(&s.roles))
            .set("mfa_roles", texts(&s.mfa_roles))
            .set("signup", s.signup.as_str())
            .set("default_role", s.default_role.as_deref())
            .set("manages_own_members", s.manages_own_members)
            .set("api_key_scopes", texts(&s.api_key_scopes))
            .set("app_password_scopes", texts(&s.app_password_scopes))
            .set("events_url", s.events_url.as_deref())
            .set("held", held)
            .set("created_by", actor),
    )
    .await?;
    for c in &s.clients {
        insert_client(q, &s.name, c).await?;
    }
    Ok(held)
}

pub struct ServiceChange {
    /// The fields of §6 that differ, by their JSON names.
    pub fields: Vec<String>,
    pub added_clients: Vec<String>,
    pub removed_clients: Vec<String>,
    /// Redirect and sign-out URIs that no client of the service had before.
    pub added_uris: Vec<String>,
}

/// Replaces a registered service's definition. Its name and its clients' ids
/// and types are fixed (§6.2).
pub async fn replace_service(q: Q<'_>, current: &Services, s: &Service) -> Result<ServiceChange> {
    bump(q).await?;
    let row = q
        .first(Query::table("services").key([s.name.as_str()]).columns([
            "name",
            "roles",
            "mfa_roles",
            "signup",
            "default_role",
            "manages_own_members",
            "api_key_scopes",
            "app_password_scopes",
            "events_url",
        ]))
        .await?
        .ok_or_else(|| http(404, "not_found", format!("There is no registered service \"{}\".", s.name)))?;
    // In this transaction, so no token request for one of them is half done
    // (lock_client).
    let old_rows = q.query(clients_of(&s.name).order_by(col("created_at")).order_by(col("id")).columns(["id", "type", "redirect_uris", "post_logout_redirect_uris"])).await?;
    let mut old_clients: Vec<Client> = Vec::new();
    for r in &old_rows {
        old_clients.push(client_of(r, r.text("id")?, s.name.clone())?);
    }

    for c in &s.clients {
        match old_clients.iter().find(|o| o.id == c.id) {
            None => require_free_client_id(q, current, &s.name, c).await?,
            Some(old) if old.public != c.public => {
                bail!(400, "invalid_request", "A client's type can't change: add a {} client with a new id, and remove {}.", c.kind(), c.id)
            }
            Some(_) => {}
        }
    }

    let old_roles = row.texts("roles")?;
    let removed_roles: Vec<String> = old_roles.iter().filter(|r| !s.roles.contains(r)).cloned().collect();
    if !removed_roles.is_empty() {
        require_unused(q, &s.name, &removed_roles).await?;
    }

    q.update(
        Update::table("services")
            .key([s.name.as_str()])
            .set("roles", texts(&s.roles))
            .set("mfa_roles", texts(&s.mfa_roles))
            .set("signup", s.signup.as_str())
            .set("default_role", s.default_role.as_deref())
            .set("manages_own_members", s.manages_own_members)
            .set("api_key_scopes", texts(&s.api_key_scopes))
            .set("app_password_scopes", texts(&s.app_password_scopes))
            .set("events_url", s.events_url.as_deref())
            .set("updated_at", now()),
    )
    .await?;
    let removed_clients: Vec<String> = old_clients.iter().filter(|o| !s.clients.iter().any(|c| c.id == o.id)).map(|o| o.id.clone()).collect();
    for id in &removed_clients {
        retire_client(q, id).await?;
        q.delete(Delete::from("clients").key([id.as_str()])).await?;
    }
    let mut added_clients = Vec::new();
    for c in &s.clients {
        match old_clients.iter().find(|o| o.id == c.id) {
            Some(old) => {
                q.update(Update::table("clients").key([c.id.as_str()]).set("redirect_uris", texts(&c.redirect_uris)).set("post_logout_redirect_uris", texts(&c.post_logout_redirect_uris))).await?;
                // A code issued for a URI that's gone goes with it.
                let dropped: Vec<String> = old.redirect_uris.iter().filter(|u| !c.redirect_uris.contains(u)).cloned().collect();
                if !dropped.is_empty() {
                    q.delete(Delete::from("auth_codes").index("auth_codes_client", KeyRange::eq([c.id.as_str()])).filter(col("redirect_uri").in_list(texts(&dropped)))).await?;
                }
            }
            None => {
                insert_client(q, &s.name, c).await?;
                added_clients.push(c.id.clone());
            }
        }
    }

    let known: Vec<&String> = old_clients.iter().flat_map(|c| c.redirect_uris.iter().chain(c.post_logout_redirect_uris.iter())).collect();
    let mut added_uris: Vec<String> = Vec::new();
    for u in s.clients.iter().flat_map(|c| c.redirect_uris.iter().chain(c.post_logout_redirect_uris.iter())) {
        if !known.contains(&u) && !added_uris.contains(u) {
            added_uris.push(u.clone());
        }
    }
    let clients_json = |clients: &[Client]| -> Value { clients.iter().map(|c| json!([c.id, c.kind(), c.redirect_uris, c.post_logout_redirect_uris])).collect() };
    let was = [
        ("roles", json!(old_roles)),
        ("mfa_roles", json!(row.texts("mfa_roles")?)),
        ("signup", json!(row.text("signup")?)),
        ("default_role", json!(row.opt_text("default_role")?)),
        ("manages_own_members", json!(row.flag("manages_own_members")?)),
        ("api_key_scopes", json!(row.texts("api_key_scopes")?)),
        ("app_password_scopes", json!(row.texts("app_password_scopes")?)),
        ("events_url", json!(row.opt_text("events_url")?)),
        ("clients", clients_json(&old_clients)),
    ];
    let is = [
        json!(s.roles),
        json!(s.mfa_roles),
        json!(s.signup.as_str()),
        json!(s.default_role),
        json!(s.manages_own_members),
        json!(s.api_key_scopes),
        json!(s.app_password_scopes),
        json!(s.events_url),
        clients_json(&s.clients),
    ];
    let fields = was.iter().zip(is.iter()).filter(|((_, before), after)| before != *after).map(|((name, _), _)| name.to_string()).collect();
    Ok(ServiceChange { fields, added_clients, removed_clients, added_uris })
}

// A role leaves a service only when no one holds it and no pending
// invitation offers it: a row with an undeclared role escapes mfa_roles.
async fn require_unused(q: Q<'_>, service: &str, roles: &[String]) -> Result<()> {
    let per_role = |query: Query| query.filter(col("role").in_list(texts(roles))).group_by([col("role")]).order_by(col("role")).select("role", col("role")).select("n", count());
    let holders = q.query(per_role(Query::table("access").index("access_service", KeyRange::eq([service])))).await?;
    let invited = q.query(per_role(Query::table("invites").index("invites_service", KeyRange::eq([service])).filter(col("accepted_at").is_null().and(col("expires_at").gt(now()))))).await?;
    let mut uses: Vec<String> = Vec::new();
    for h in &holders {
        let (role, n) = (h.text("role")?, h.int("n")?);
        uses.push(format!("{n} {} \"{role}\"", if n == 1 { "user holds" } else { "users hold" }));
    }
    for i in &invited {
        let (role, n) = (i.text("role")?, i.int("n")?);
        uses.push(format!("{n} pending {} \"{role}\"", if n == 1 { "invitation offers" } else { "invitations offer" }));
    }
    if !uses.is_empty() {
        bail!(409, "conflict", "A role still in use can't be removed: {}. Change their roles or delete the invitations first.", uses.join(", "));
    }
    Ok(())
}

/// Deletes a registered service (§6.2). What is keyed by its name or its
/// client ids goes with it, unless the file uses that name or id: then the
/// row was a held copy, and those belong to the file's service. Answers
/// whether it was a held copy.
pub async fn delete_service(q: Q<'_>, current: &Services, name: &str) -> Result<bool> {
    bump(q).await?;
    if !q.exists(Query::table("services").key([name])).await? {
        bail!(404, "not_found", "There is no registered service \"{name}\".");
    }
    let clients = q.query(clients_of(name).order_by(col("id")).columns(["id"])).await?;
    let file_owns = |id: &str| current.client(id).and_then(|c| current.get(&c.service)).is_some_and(|s| s.source == Source::File);
    let source = current.get(name).map(|s| s.source);
    if source != Some(Source::File) {
        q.delete(Delete::rows(Query::table("access").index("access_service", KeyRange::eq([name])))).await?;
        q.delete(Delete::rows(Query::table("invites").index("invites_service", KeyRange::eq([name])))).await?;
        q.update(Update::table("credentials").index("credentials_service", KeyRange::eq([name])).filter(col("revoked_at").is_null()).set("revoked_at", now())).await?;
        q.delete(Delete::from("outbox").index("outbox_service", KeyRange::eq([name])).filter(col("delivered_at").is_null().and(col("failed_at").is_null()))).await?;
    }
    for c in &clients {
        let id = c.text("id")?;
        if !file_owns(&id) {
            retire_client(q, &id).await?;
        }
    }
    q.delete(Delete::from("services").key([name])).await?;
    Ok(source != Some(Source::Database))
}

/// A service's registered clients.
fn clients_of(service: &str) -> Query {
    Query::table("clients").index("clients_service", KeyRange::eq([service]))
}

// A client that goes leaves nothing a later client of the same id could use.
async fn retire_client(q: Q<'_>, id: &str) -> Result<()> {
    q.update(Update::table("client_secrets").range(KeyRange::eq([id])).filter(col("revoked_at").is_null()).set("revoked_at", now())).await?;
    q.update(Update::table("refresh_tokens").index("refresh_tokens_client", KeyRange::eq([id])).filter(col("revoked_at").is_null()).set("revoked_at", now())).await?;
    q.delete(Delete::from("auth_codes").index("auth_codes_client", KeyRange::eq([id]))).await?;
    Ok(())
}

/// What a copy can't serve under its configuration, checked at start: a
/// registered service with API key scopes needs API_KEY_PREFIX (§6.2).
pub async fn registered_problems(q: Q<'_>, api_key_prefix: Option<&str>) -> Result<Vec<String>> {
    if api_key_prefix.is_some() {
        return Ok(Vec::new());
    }
    let rows = q.query(Query::table("services").whole().filter(call(Func::ListLen, [col("api_key_scopes")]).gt(0)).columns(["name"])).await?;
    let mut out = Vec::new();
    for r in &rows {
        out.push(format!("API_KEY_PREFIX is required: the registered service {} declares api_key_scopes", r.text("name")?));
    }
    Ok(out)
}

/// At start: remembers which registered services this copy holds, and audits
/// and alerts each held copy it finds in effect, naming its redirect URIs
/// (§6.2). Copies starting at once each update different rows, so each
/// take-over is reported once.
pub async fn note_held(app: &App) -> Result<Vec<String>> {
    let current = app.prepare().await?;
    let held: Vec<String> = current.services.held.iter().map(|s| s.name.clone()).collect();
    let in_effect: Vec<Arc<Service>> = current.services.all().iter().filter(|s| s.source == Source::Database).cloned().collect();
    let tx = app.begin().await?;
    let work = async {
        let q = tx.q();
        if !held.is_empty() {
            q.update(Update::rows(Query::table("services").keys(held.iter().map(|n| [n.as_str()])).filter(col("held").eq(false))).set("held", true)).await?;
        }
        if in_effect.is_empty() {
            return Ok(Vec::new());
        }
        let names = in_effect.iter().map(|s| [s.name.as_str()]);
        let rows = q.update(Update::rows(Query::table("services").keys(names).filter(col("held"))).set("held", false).returning(["name"])).await?;
        let mut took_effect: Vec<String> = Vec::new();
        for r in rows.iter() {
            took_effect.push(r.text("name")?);
        }
        let mut reported = Vec::new();
        for s in in_effect.iter().filter(|s| took_effect.contains(&s.name)) {
            let uris = redirect_uris_of(s);
            audit(q, Audit::new(None, "service.held_copy_in_effect").detail(json!({ "service": s.name, "redirect_uris": uris }))).await?;
            let (app, name) = (app.clone(), s.name.clone());
            tx.after(move || {
                let listed = if uris.is_empty() { "none".to_string() } else { uris.join(", ") };
                let alert = Alert::new(
                    "service.held_copy_in_effect",
                    Severity::Warning,
                    format!("the held copy of the service {name} took effect, the services file no longer declaring it; redirect URIs: {listed}"),
                );
                app.alert(alert.key(format!("service.held_copy_in_effect:{name}")).field("service", name.as_str()));
            });
            reported.push(s.name.clone());
        }
        Ok(reported)
    }
    .await;
    tx.finish(work).await
}

pub fn redirect_uris_of(s: &Service) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for u in s.clients.iter().flat_map(|c| c.redirect_uris.iter().chain(c.post_logout_redirect_uris.iter())) {
        if !out.contains(u) {
            out.push(u.clone());
        }
    }
    out
}

// ------------------------------------------------------------------- locks
//
// A request loaded its services when it started; a registered one may have
// changed or gone since. Its row, read again in the request's transaction, is
// what a grant, an invitation or a credential is checked against; that
// transaction holds the database's write lock, so a change to the service
// commits before it or after it, never in between. The file's services can't
// change while the process runs.

pub async fn lock_service(q: Q<'_>, service: &Service) -> Result<Service> {
    if service.source != Source::Database {
        return Ok(service.clone());
    }
    let row = q
        .first(Query::table("services").key([service.name.as_str()]).columns(["roles", "mfa_roles", "signup", "default_role", "api_key_scopes", "app_password_scopes"]))
        .await?
        .ok_or_else(|| http(404, "not_found", format!("There is no service \"{}\".", service.name)))?;
    Ok(Service {
        roles: row.texts("roles")?,
        mfa_roles: row.texts("mfa_roles")?,
        signup: Signup::parse(&row.text("signup")?),
        default_role: row.opt_text("default_role")?,
        api_key_scopes: row.texts("api_key_scopes")?,
        app_password_scopes: row.texts("app_password_scopes")?,
        ..service.clone()
    })
}

/// Checked in a token grant's transaction: either the grant commits first
/// and a client's removal revokes what it issued, or the grant finds the
/// client gone.
pub async fn lock_client(q: Q<'_>, service: &Service, client: &Client) -> Result<()> {
    if service.source != Source::Database {
        return Ok(());
    }
    if !q.exists(Query::table("clients").key([client.id.as_str()]).filter(col("service").eq(service.name.as_str()))).await? {
        bail!(401, "invalid_client", "Client authentication failed.");
    }
    Ok(())
}
