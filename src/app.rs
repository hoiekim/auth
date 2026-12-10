//! Everything a handler needs, built once at start: configuration, the database,
//! keys, the mail queue and the alerts. A request works on an `App` of its
//! own, whose services stay the same from its start to its end.

use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hoie_database_client::Client;
use tokio::sync::Semaphore;

use crate::alerts::{Alert, Alerts};
use crate::config::Config;
use crate::crypto::Encrypter;
use crate::db::{Pinger, Tx, Q};
use crate::error::Result;
use crate::keys::KeyStore;
use crate::mail::{MailMessage, Mailer};
use crate::passwords::{is_breached, Hasher};
use crate::registry::ServiceRegistry;
use crate::services::Services;

pub struct Shared {
    pub config: Config,
    pub client: Client,
    pub crypt: Encrypter,
    pub keys: KeyStore,
    pub registry: ServiceRegistry,
    pub hasher: Hasher,
    pub http: reqwest::Client,
    pub mailer: Mailer,
    pub alerts: Arc<Alerts>,
    pub pinger: Pinger,
    /// Not healthy until the schema and a signing key are in place.
    pub ready: AtomicBool,
    mail_slots: Arc<Semaphore>,
    mails_in_flight: Arc<AtomicUsize>,
    log_to_stderr: bool,
}

/// The app as one request, or one pass of a job, sees it.
#[derive(Clone)]
pub struct App {
    shared: Arc<Shared>,
    /// The services as this request loaded them; at start, the file's only.
    pub services: Arc<Services>,
}

impl Deref for App {
    type Target = Shared;

    fn deref(&self) -> &Shared {
        &self.shared
    }
}

const MAX_QUEUED_EMAILS: usize = 200;

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).use_preconfigured_tls(crate::tls::client_config()).build().expect("an HTTP client")
}

pub fn log_line(to_stderr: bool, line: &str) {
    if to_stderr {
        eprintln!("{line}");
    } else {
        println!("{line}");
    }
}

impl App {
    /// `log_to_stderr`: the CLI keeps its standard output for what it prints.
    pub fn new(config: Config, client: Client, mailer: Mailer, log_to_stderr: bool) -> App {
        let services = config.services.clone();
        let file = services.all().iter().filter(|s| s.source == crate::services::Source::File).map(|s| (**s).clone()).collect();
        let crypt = Encrypter::new(config.encryption_key.clone(), config.decryption_keys.clone());
        let http = http_client();
        let shared = Shared {
            crypt,
            keys: KeyStore::new(),
            registry: ServiceRegistry::new(file, log_to_stderr),
            hasher: Hasher::new(),
            alerts: Arc::new(Alerts::new(config.monitor_events.clone(), config.alert_webhook_url.clone(), http.clone())),
            http,
            mailer,
            pinger: Pinger::new(client.clone(), Duration::from_millis(2000)),
            ready: AtomicBool::new(false),
            mail_slots: Arc::new(Semaphore::new(2)),
            mails_in_flight: Arc::new(AtomicUsize::new(0)),
            log_to_stderr,
            client,
            config,
        };
        App { shared: Arc::new(shared), services }
    }

    /// A copy of the app with the services as they are now (registry.rs).
    pub async fn prepare(&self) -> Result<App> {
        Ok(App { shared: self.shared.clone(), services: self.shared.registry.current(&self.shared.client).await? })
    }

    pub fn db(&self) -> Q<'_> {
        Q::Pool(&self.shared.client)
    }

    pub async fn begin(&self) -> Result<Tx> {
        Tx::begin(&self.shared.client).await
    }

    pub fn log(&self, line: &str) {
        log_line(self.shared.log_to_stderr, line);
    }

    /// Logs a server error and alerts it (alerts.rs): pushed to the monitor
    /// each time, and posted to the webhook at most once per key per minute
    /// so a broken dependency cannot flood it.
    pub fn error(&self, alert: Alert) {
        self.log(alert.title());
        self.alert(alert);
    }

    /// Queues an email; sending happens after the caller's response, so an
    /// answer never waits on, or reveals, whether a message went out.
    pub fn mail(&self, msg: MailMessage) {
        let shared = self.shared.clone();
        if shared.mails_in_flight.load(Ordering::SeqCst) >= MAX_QUEUED_EMAILS {
            self.error(Alert::server_error("mail.queue_full", "mail:queue-full".into(), "email dropped: the send queue is full".into()));
            return;
        }
        shared.mails_in_flight.fetch_add(1, Ordering::SeqCst);
        let app = self.clone();
        tokio::spawn(async move {
            let slot = shared.mail_slots.clone().acquire_owned().await;
            // The mail module's own errors name an SMTP code and command and nothing else.
            if let Err(e) = shared.mailer.send(&msg).await {
                app.error(Alert::server_error("mail.failed", format!("mail:{}", e.0), format!("email failed: {}", e.0)));
            }
            drop(slot);
            shared.mails_in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }

    /// Settles once every queued email has been sent or has failed.
    pub async fn drain_mail(&self) {
        while self.shared.mails_in_flight.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Sends an alert to the deployment's monitor or webhook (alerts.rs),
    /// after the caller's response.
    pub fn alert(&self, alert: Alert) {
        let to_stderr = self.shared.log_to_stderr;
        self.shared.alerts.spawn(alert, move |line| log_line(to_stderr, line));
    }

    /// Settles once every alert raised has been sent.
    pub async fn drain_alerts(&self) {
        self.shared.alerts.drain().await;
    }

    pub async fn breached(&self, password: &str) -> bool {
        is_breached(&self.shared.http, &self.shared.config.breached_passwords_url, password).await
    }
}
