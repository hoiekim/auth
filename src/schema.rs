//! The tables, as the database is to hold them, and what brings a database
//! up to them (docs/DESIGN.md §8).
//!
//! The schema is declared here once, whole: [`tables`] is every table with
//! its columns, keys, indexes, checks and foreign keys. [`migrate`] runs at
//! every start, under a named lock so that two copies starting together take
//! turns: a table that is not there is created, and a table that is there
//! gets the columns and indexes it lacks. Nothing is dropped or changed, so
//! the copy still running the previous image keeps working. A check or a
//! foreign key can only be declared when its table is created (the database
//! cannot add one to a table that exists), so a new one on an existing table
//! needs a table of its own, copied over.

use std::time::{Duration, Instant};

use hoie_database_client::{col, list, Client, ColumnDef, Db, Expr, IndexDef, Insert, Json, JsonMap, OnDelete, TableDef, Type, Value};

use crate::error::{Error, Result};

/// The name of the lock [`migrate`] holds.
const MIGRATE_LOCK: &str = "auth.migrate";

/// How often a copy asks for the lock, says it is still waiting, and how
/// long it waits before it gives up (the server then starts over).
const LOCK_POLL: Duration = Duration::from_secs(1);
const LOCK_SAY_EVERY: Duration = Duration::from_secs(10);
const LOCK_WAIT: Duration = Duration::from_secs(60);

fn text(name: &str) -> ColumnDef {
    ColumnDef::new(name, Type::Text)
}

fn bytes(name: &str) -> ColumnDef {
    ColumnDef::new(name, Type::Bytes)
}

fn int(name: &str) -> ColumnDef {
    ColumnDef::new(name, Type::Int)
}

fn flag(name: &str) -> ColumnDef {
    ColumnDef::new(name, Type::Bool).default(false)
}

fn time(name: &str) -> ColumnDef {
    ColumnDef::new(name, Type::Timestamp)
}

fn created_at() -> ColumnDef {
    time("created_at").default_now()
}

/// A list of text, with no default: every insert names it.
fn texts(name: &str) -> ColumnDef {
    ColumnDef::new(name, Type::list(Type::Text))
}

/// A list of text that starts empty.
fn texts_or_none(name: &str) -> ColumnDef {
    texts(name).default(Value::List(Vec::new()))
}

/// A user's id, the table's foreign key to users.
fn user_id() -> ColumnDef {
    text("user_id")
}

fn one_of(column: &str, values: &[&str]) -> Expr {
    col(column).in_list(list(values.iter().map(|v| Expr::from(*v))))
}

/// Every table, each after the tables its foreign keys point at.
pub fn tables() -> Vec<TableDef> {
    // A person or a bot (§6). The username is checked for its form by the
    // server (users::is_username); the database holds it to the length.
    let users = TableDef::new("users")
        .column(text("id")) // usr_…
        .column(text("username"))
        .column(text("name").default(""))
        .column(text("email").nullable()) // recovery and notices
        .column(time("email_verified_at").nullable())
        .column(text("kind").default("person"))
        .column(text("owner_id").nullable()) // bots only
        .column(text("password_hash").nullable()) // PHC string; NULL for bots and passkey-only users
        .column(time("disabled_at").nullable())
        .column(created_at())
        .column(time("updated_at").default_now())
        .primary_key(["id"])
        .unique("users_username_key", ["username"])
        .index(IndexDef::new("users_email").on_expr(col("email").lower()).unique().filter(col("email").is_not_null()))
        .index(IndexDef::new("users_owner").on(["owner_id"]).filter(col("owner_id").is_not_null()))
        .foreign_key(["owner_id"], "users", OnDelete::Restrict)
        .check("users_username_check", col("username").length().between(3, 32))
        .check("users_kind_check", one_of("kind", &["person", "bot"]));

    // Platform sign-in (§12.3).
    let identities = TableDef::new("identities")
        .column(text("provider")) // 'apple', …
        .column(text("subject")) // the provider's stable user id
        .column(user_id())
        .column(created_at())
        .primary_key(["provider", "subject"])
        .index(IndexDef::new("identities_user").on(["user_id"]))
        .foreign_key(["user_id"], "users", OnDelete::Cascade);

    let access = TableDef::new("access")
        .column(user_id())
        .column(text("service")) // checked against the services (§6)
        .column(text("role"))
        .column(text("granted_by")) // usr_… or cli_<service>
        .column(time("granted_at").default_now())
        .primary_key(["user_id", "service"])
        .index(IndexDef::new("access_service").on(["service", "user_id"]))
        .foreign_key(["user_id"], "users", OnDelete::Cascade);

    let totp = TableDef::new("totp")
        .column(user_id())
        .column(bytes("secret_enc")) // AES-256-GCM, see §9.3
        .column(int("last_step").default(0)) // blocks replay of a code
        .column(created_at())
        .primary_key(["user_id"])
        .foreign_key(["user_id"], "users", OnDelete::Cascade);

    let passkeys = TableDef::new("passkeys")
        .column(text("id"))
        .column(user_id())
        .column(bytes("credential_id"))
        .column(bytes("public_key")) // COSE
        .column(int("sign_count").default(0))
        .column(text("name"))
        .column(created_at())
        .column(time("last_used_at").nullable())
        .primary_key(["id"])
        .unique("passkeys_credential_id_key", ["credential_id"])
        .index(IndexDef::new("passkeys_user").on(["user_id"]))
        .foreign_key(["user_id"], "users", OnDelete::Cascade);

    let recovery_codes = TableDef::new("recovery_codes")
        .column(user_id())
        .column(bytes("code_hash")) // SHA-256 (§9.1)
        .column(time("used_at").nullable())
        .primary_key(["user_id", "code_hash"])
        .foreign_key(["user_id"], "users", OnDelete::Cascade);

    // SSO sessions at the issuer.
    let sessions = TableDef::new("sessions")
        .column(text("id")) // ses_…, the token's sid
        .column(user_id())
        .column(bytes("token_hash"))
        .column(time("auth_time")) // last full sign-in (max_age, 15-min re-auth)
        .column(texts("amr"))
        .column(text("ip").nullable())
        .column(text("user_agent").nullable())
        .column(created_at())
        .column(time("last_seen_at").default_now())
        .column(time("expires_at")) // idle
        .column(time("ends_at")) // absolute
        .primary_key(["id"])
        .unique("sessions_token_hash_key", ["token_hash"])
        .index(IndexDef::new("sessions_user").on(["user_id"]))
        .index(IndexDef::new("sessions_expires").on(["expires_at"]))
        .index(IndexDef::new("sessions_ends").on(["ends_at"]))
        .foreign_key(["user_id"], "users", OnDelete::Cascade);

    let refresh_tokens = TableDef::new("refresh_tokens")
        .column(bytes("token_hash"))
        .column(text("family_id")) // rotation family (public clients)
        .column(text("session_id").nullable()) // confidential clients: dies with the SSO session
        .column(user_id())
        .column(text("client_id"))
        .column(created_at())
        .column(time("expires_at"))
        .column(time("rotated_at").nullable())
        .column(time("revoked_at").nullable())
        // The sign-in's methods, for a public client's family, which outlives
        // the SSO session; a confidential client's token reads its session's.
        .column(texts_or_none("amr"))
        .primary_key(["token_hash"])
        .index(IndexDef::new("refresh_tokens_session").on(["session_id"]).filter(col("session_id").is_not_null()))
        .index(IndexDef::new("refresh_tokens_family").on(["family_id"]))
        .index(IndexDef::new("refresh_tokens_user").on(["user_id"]))
        .index(IndexDef::new("refresh_tokens_client").on(["client_id"]))
        .index(IndexDef::new("refresh_tokens_expires").on(["expires_at"]))
        .index(IndexDef::new("refresh_tokens_revoked").on(["revoked_at"]).filter(col("revoked_at").is_not_null()))
        .foreign_key(["session_id"], "sessions", OnDelete::Cascade)
        .foreign_key(["user_id"], "users", OnDelete::Cascade);

    let auth_codes = TableDef::new("auth_codes")
        .column(bytes("code_hash"))
        .column(text("client_id"))
        .column(text("session_id"))
        .column(text("redirect_uri"))
        .column(text("code_challenge"))
        .column(text("nonce").nullable())
        .column(time("expires_at"))
        .column(time("used_at").nullable())
        .primary_key(["code_hash"])
        .index(IndexDef::new("auth_codes_session").on(["session_id"]))
        .index(IndexDef::new("auth_codes_client").on(["client_id"]))
        .index(IndexDef::new("auth_codes_expires").on(["expires_at"]))
        .foreign_key(["session_id"], "sessions", OnDelete::Cascade);

    // App passwords and API keys.
    let credentials = TableDef::new("credentials")
        .column(text("id")) // apw_… / key_…; not secret (§7.3)
        .column(user_id())
        .column(text("kind"))
        .column(text("service"))
        .column(texts("scopes"))
        .column(text("name"))
        .column(bytes("secret_hash"))
        .column(created_at())
        .column(time("last_used_at").nullable())
        .column(time("expires_at").nullable())
        .column(time("revoked_at").nullable())
        .primary_key(["id"])
        .unique("credentials_secret_hash_key", ["secret_hash"])
        .index(IndexDef::new("credentials_user").on(["user_id"]))
        .index(IndexDef::new("credentials_service").on(["service"]))
        .foreign_key(["user_id"], "users", OnDelete::Cascade)
        .check("credentials_kind_check", one_of("kind", &["app_password", "api_key"]));

    // Two may be live during a rotation.
    let client_secrets =
        TableDef::new("client_secrets").column(text("client_id")).column(bytes("secret_hash")).column(created_at()).column(time("revoked_at").nullable()).primary_key(["client_id", "secret_hash"]);

    let invites = TableDef::new("invites")
        .column(text("id")) // inv_…
        .column(text("email"))
        .column(text("service"))
        .column(text("role"))
        .column(bytes("token_hash"))
        .column(text("invited_by"))
        .column(time("expires_at"))
        .column(text("accepted_by").nullable())
        .column(time("accepted_at").nullable())
        .primary_key(["id"])
        .unique("invites_token_hash_key", ["token_hash"])
        .index(IndexDef::new("invites_service").on(["service", "id"]))
        .index(IndexDef::new("invites_accepted_by").on(["accepted_by"]).filter(col("accepted_by").is_not_null()))
        .index(IndexDef::new("invites_pending_expires").on(["expires_at"]).filter(col("accepted_at").is_null()))
        .foreign_key(["accepted_by"], "users", OnDelete::SetNull);

    // Reset, email verification, activation.
    let one_time_tokens = TableDef::new("one_time_tokens")
        .column(bytes("token_hash"))
        .column(text("purpose"))
        .column(user_id())
        .column(text("email").nullable())
        .column(time("expires_at"))
        .column(time("used_at").nullable())
        .primary_key(["token_hash"])
        .index(IndexDef::new("one_time_tokens_user").on(["user_id"]))
        .index(IndexDef::new("one_time_tokens_expires").on(["expires_at"]))
        .foreign_key(["user_id"], "users", OnDelete::Cascade)
        .check("one_time_tokens_purpose_check", one_of("purpose", &["reset", "verify_email", "activate"]));

    let signing_keys = TableDef::new("signing_keys")
        .column(text("kid"))
        .column(ColumnDef::new("public_jwk", Type::Json))
        .column(bytes("private_key_enc"))
        .column(time("publish_at")) // in JWKS from here
        .column(time("sign_from")) // publish_at + 1 day
        .column(time("retire_at").nullable()) // dropped from JWKS
        .primary_key(["kid"]);

    // Events to apps.
    let outbox = TableDef::new("outbox")
        .column(int("id").auto_increment())
        .column(text("service"))
        .column(text("token")) // the signed SET
        .column(int("attempts").default(0))
        .column(time("next_attempt_at").default_now())
        .column(time("delivered_at").nullable())
        .column(time("failed_at").nullable())
        .primary_key(["id"])
        .index(IndexDef::new("outbox_pending").on(["next_attempt_at"]).filter(col("delivered_at").is_null().and(col("failed_at").is_null())))
        .index(IndexDef::new("outbox_service").on(["service"]))
        .index(IndexDef::new("outbox_delivered").on(["delivered_at"]).filter(col("delivered_at").is_not_null()))
        .index(IndexDef::new("outbox_failed").on(["failed_at"]).filter(col("failed_at").is_not_null()));

    let audit = TableDef::new("audit")
        .column(int("id").auto_increment())
        .column(time("at").default_now())
        .column(text("actor").nullable()) // usr_…, cli_<service>, 'host-cli', NULL for anonymous
        .column(text("action")) // 'login.ok', 'login.fail', 'access.put', 'mfa.cleared', …
        .column(text("user_id").nullable()) // the subject; no foreign key, so the log outlives a deleted user
        .column(text("ip").nullable())
        .column(ColumnDef::new("detail", Type::Json).default(Value::Json(Json::Object(JsonMap::new())))) // never a secret, a token or a password
        .primary_key(["id"])
        .index(IndexDef::new("audit_user").on(["user_id", "id"]))
        .index(IndexDef::new("audit_at").on(["at"]));

    // Shared across every copy. Kept through a restart of the database, as
    // Postgres's unlogged table was through a clean one: a restart is no
    // reason to forget who was guessing passwords.
    let throttle = TableDef::new("throttle")
        .column(text("key")) // 'ip:1.2.3.4:login', 'user:usr_…:login'
        .column(time("window_start"))
        .column(int("hits"))
        .primary_key(["key"])
        .index(IndexDef::new("throttle_window").on(["window_start"]));

    // Services registered on the admin page (§6.2). The services file's are
    // read at start and never stored here. The server checks a name's form
    // (services::is_service_name); the database holds it to the length and
    // keeps out 'auth'.
    let services = TableDef::new("services")
        .column(text("name"))
        .column(texts("roles"))
        .column(texts("mfa_roles"))
        .column(text("signup"))
        .column(text("default_role").nullable())
        .column(flag("manages_own_members"))
        .column(texts_or_none("api_key_scopes"))
        .column(texts_or_none("app_password_scopes"))
        .column(text("events_url").nullable())
        // Held at the last start (§6.2): a copy that starts with it in effect
        // after that alerts it.
        .column(flag("held"))
        .column(text("created_by"))
        .column(created_at())
        .column(time("updated_at").default_now())
        .primary_key(["name"])
        .check("services_name_check", col("name").length().between(1, 63).and(col("name").ne("auth")))
        .check("services_signup_check", one_of("signup", &["closed", "invite", "open"]));

    let clients = TableDef::new("clients")
        .column(text("id"))
        .column(text("service"))
        .column(text("type"))
        .column(texts("redirect_uris"))
        .column(texts_or_none("post_logout_redirect_uris"))
        .column(created_at())
        .primary_key(["id"])
        .index(IndexDef::new("clients_service").on(["service"]))
        .foreign_key(["service"], "services", OnDelete::Cascade)
        .check("clients_type_check", one_of("type", &["confidential", "public"]));

    // One row, bumped in the transaction of every change to the two tables
    // above: each request reads it and reloads the services when it has
    // moved. [`migrate`] puts the row in.
    let services_revision = TableDef::new("services_revision")
        .column(ColumnDef::new("id", Type::Bool).default(true))
        .column(int("revision").default(0))
        .primary_key(["id"])
        .check("services_revision_id_check", col("id").eq(true));

    vec![
        users,
        identities,
        access,
        totp,
        passkeys,
        recovery_codes,
        sessions,
        refresh_tokens,
        auth_codes,
        credentials,
        client_secrets,
        invites,
        one_time_tokens,
        signing_keys,
        outbox,
        audit,
        throttle,
        services,
        clients,
        services_revision,
    ]
}

/// Brings the database up to [`tables`]: creates the tables that are not
/// there, and adds the columns and indexes that existing tables lack. Each
/// change is logged. Two copies starting together take turns.
pub async fn migrate(client: &Client, log: impl Fn(&str)) -> Result<()> {
    let lock = lock(client, &log).await?;
    let applied = apply(client, &log).await;
    // Released here so a waiting copy goes on at once. However migrate
    // ends (an error, a panic, a dropped future) the guard closes its
    // connection, and the lock goes with it.
    let _ = lock.unlock().await;
    applied
}

async fn apply(client: &Client, log: &impl Fn(&str)) -> Result<()> {
    let existing = client.describe().await?;
    for table in tables() {
        let Some(held) = existing.iter().find(|t| t.name == table.name) else {
            let name = table.name.clone();
            client.create_table(table).await?;
            log(&format!("migrate: table {name} created"));
            continue;
        };
        for column in &table.columns {
            if !held.columns.iter().any(|c| c.name == column.name) {
                client.add_column(&table.name, column.clone()).await?;
                log(&format!("migrate: column {}.{} added", table.name, column.name));
            }
        }
        for index in &table.indexes {
            if held.find_index(&index.name).is_none() {
                client.create_index(&table.name, index.clone()).await?;
                log(&format!("migrate: index {} created on {}", index.name, table.name));
            }
        }
    }
    client.insert(Insert::into("services_revision").set("id", true).set("revision", 0).on_conflict_do_nothing()).await?;
    Ok(())
}

/// Takes the lock without queueing for it: a copy stopped while it waits
/// leaves no waiter behind, and one that waits says so.
async fn lock(client: &Client, log: &impl Fn(&str)) -> Result<hoie_database_client::LockGuard> {
    let start = Instant::now();
    let mut said: Option<Instant> = None;
    loop {
        if let Some(guard) = client.try_lock(MIGRATE_LOCK).await? {
            return Ok(guard);
        }
        if start.elapsed() >= LOCK_WAIT {
            log("migrate: gave up waiting for the migration lock, held by another copy");
            return Err(Error::Other("MigrationLockTimeout"));
        }
        if said.is_none_or(|t| t.elapsed() >= LOCK_SAY_EVERY) {
            log("migrate: waiting for the migration lock, held by another copy");
            said = Some(Instant::now());
        }
        tokio::time::sleep(LOCK_POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_foreign_key_points_at_a_table_declared_before_it_or_itself() {
        let tables = tables();
        for (i, table) in tables.iter().enumerate() {
            for fk in &table.foreign_keys {
                let target = tables.iter().position(|t| t.name == fk.ref_table).unwrap_or_else(|| panic!("{} points at {}", table.name, fk.ref_table));
                assert!(target <= i, "{} points at {}, declared after it", table.name, fk.ref_table);
            }
        }
    }

    #[test]
    fn names_are_unique() {
        let tables = tables();
        let mut names: Vec<&str> = tables.iter().map(|t| t.name.as_str()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), tables.len());
        let mut indexes: Vec<&str> = tables.iter().flat_map(|t| t.indexes.iter().map(|i| i.name.as_str())).collect();
        let count = indexes.len();
        indexes.sort();
        indexes.dedup();
        assert_eq!(indexes.len(), count);
    }

    #[test]
    fn every_column_a_foreign_key_names_is_indexed_first() {
        // A deleted parent finds its children through an index, not by
        // reading the whole child table.
        for table in tables() {
            for fk in &table.foreign_keys {
                let first = &fk.columns[0];
                let leads = table.primary_key.first() == Some(first) || table.indexes.iter().any(|i| i.keys.first().is_some_and(|k| matches!(&k.expr, Expr::Column(None, c) if c == first)));
                assert!(leads, "{}.{} has no index it leads", table.name, first);
            }
        }
    }
}

// Against a database of their own on TEST_DATABASE_URL (the administrator's
// URL); skipped without it, as conformance/ is.
#[cfg(test)]
mod database_tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    async fn with_database<F: std::future::Future<Output = ()>>(name: &str, test: impl FnOnce(Client, Client) -> F) {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else { return };
        let admin = Client::connect_url(&url).await.unwrap();
        let database = format!("migrate_{name}_{}", std::process::id());
        let password = format!("pw{}", std::process::id());
        admin.admin().drop_database_if_exists(&database).await.unwrap();
        admin.admin().create_database(&database, &password).await.unwrap();
        let (_, server) = url.split_once('@').unwrap();
        let on = || crate::db::connect(&format!("database://{database}:{password}@{server}")).unwrap();
        // One client migrates; the other stands for a second copy.
        test(on(), on()).await;
        admin.admin().drop_database(&database).await.unwrap();
    }

    // Whether another copy can take the lock within a few seconds.
    async fn lock_is_free(other: &Client) -> bool {
        for _ in 0..50 {
            if let Some(guard) = other.try_lock(MIGRATE_LOCK).await.unwrap() {
                guard.unlock().await.unwrap();
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    async fn table_count(client: &Client) -> usize {
        client.describe().await.unwrap().len()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_panic_while_migrating_leaves_the_lock_free() {
        with_database("panic", |client, other| async move {
            // A log line that can't be written panics, as println! does on a
            // closed standard output, with the lock held. The task dies; the
            // client lives on, as the server's does.
            let task = tokio::spawn({
                let client = client.clone();
                async move { migrate(&client, |_| panic!("failed printing to stdout")).await }
            });
            assert!(task.await.unwrap_err().is_panic());
            assert_eq!(table_count(&client).await, 1, "the panic came under the lock, after the first table");
            assert!(lock_is_free(&other).await, "the migration lock outlived the panic");
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_migration_dropped_while_it_holds_the_lock_leaves_it_free() {
        with_database("dropped", |client, other| async move {
            let gate = Arc::new(tokio::sync::Notify::new());
            let task = tokio::spawn({
                let (client, gate) = (client.clone(), gate.clone());
                async move {
                    migrate(&client, |_| {
                        gate.notify_one();
                        std::thread::sleep(Duration::from_millis(200));
                    })
                    .await
                }
            });
            // Stopped after the first table, before the last.
            gate.notified().await;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            let made = table_count(&client).await;
            assert!((1..tables().len()).contains(&made), "the stop came under the lock, part way: {made} tables");
            assert!(lock_is_free(&other).await, "the migration lock outlived the dropped future");
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_copy_waiting_for_the_lock_says_so_and_leaves_no_waiter() {
        with_database("waiting", |client, other| async move {
            let held = other.lock(MIGRATE_LOCK).await.unwrap();
            let lines = Mutex::new(Vec::new());
            let mut migrating = Box::pin(migrate(&client, |l| lines.lock().unwrap().push(l.to_string())));
            // It says it waits after its first try, which comes after its first connection: a slow one can take seconds.
            let said = async {
                while lines.lock().unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::select! {
                done = &mut migrating => panic!("migrate went on while the lock was held: {done:?}"),
                () = said => {}
                () = tokio::time::sleep(Duration::from_secs(30)) => panic!("migrate didn't say it was waiting within 30 s"),
            }
            // Through its next try it keeps waiting, and doesn't say so again.
            let waited = tokio::time::timeout(LOCK_POLL + Duration::from_millis(500), &mut migrating).await;
            assert!(waited.is_err(), "migrate went on while the lock was held: {waited:?}");
            assert_eq!(*lines.lock().unwrap(), ["migrate: waiting for the migration lock, held by another copy"]);
            assert_eq!(table_count(&client).await, 0);
            drop(migrating);
            held.unlock().await.unwrap();
            // The copy stopped waiting: nothing of it holds or takes the lock.
            assert!(lock_is_free(&other).await, "a copy that stopped waiting took the lock after all");
            migrate(&client, |_| {}).await.unwrap();
            assert_eq!(table_count(&client).await, tables().len());
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_table_that_lacks_a_column_and_an_index_gets_them() {
        with_database("expand", |client, _| async move {
            migrate(&client, |_| {}).await.unwrap();
            // As if they came with a later release.
            client.drop_index("users", "users_email").await.unwrap();
            client.drop_column("users", "disabled_at").await.unwrap();
            let lines = Mutex::new(Vec::new());
            migrate(&client, |l| lines.lock().unwrap().push(l.to_string())).await.unwrap();
            assert_eq!(*lines.lock().unwrap(), ["migrate: column users.disabled_at added", "migrate: index users_email created on users"]);
            let users = client.describe().await.unwrap().into_iter().find(|t| t.name == "users").unwrap();
            let declared = tables().into_iter().find(|t| t.name == "users").unwrap();
            assert_eq!(users.columns.iter().find(|c| c.name == "disabled_at"), declared.columns.iter().find(|c| c.name == "disabled_at"));
            assert_eq!(users.find_index("users_email"), declared.indexes.iter().find(|i| i.name == "users_email"));
            // Nothing is left to do.
            let again = Mutex::new(Vec::new());
            migrate(&client, |l| again.lock().unwrap().push(l.to_string())).await.unwrap();
            assert!(again.lock().unwrap().is_empty());
        })
        .await;
    }
}
