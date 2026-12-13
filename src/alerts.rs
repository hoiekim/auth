//! Alerts: what a deployment's operator is told of at once (docs/DESIGN.md
//! §11). Each goes first, as an event, to the monitor `MONITOR_EVENTS_URL`
//! names, when it and `MONITOR_EVENTS_TOKEN` are set; with no monitor, or
//! when the monitor can't take it, to `ALERT_WEBHOOK_URL` as `{"text": …}`.
//! Neither URL nor the token is ever logged: a webhook's URL can carry a
//! token of its own.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::header::HeaderValue;
use serde_json::{json, Map, Value};
use tokio::sync::Semaphore;

use crate::config::MonitorEvents;
use crate::crypto::new_id;
use crate::util::{is_digits, utf16_len, utf16_prefix};

const ERROR_ALERT_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_ERROR_ALERT_KEYS: usize = 256;
const PUSH_TIMEOUT: Duration = Duration::from_millis(5000);
const PUSH_RETRY_DELAY: Duration = Duration::from_millis(1000);
/// Pushes waiting on the monitor at once; an alert past them goes to the
/// webhook, as it would if the monitor had failed it.
const MAX_PUSHES_IN_FLIGHT: usize = 16;
/// How long a 429 without a usable `Retry-After` holds pushes back, and the
/// most any `Retry-After` does.
const DEFAULT_HOLD: Duration = Duration::from_secs(10);
const MAX_HOLD: Duration = Duration::from_secs(300);
/// The monitor's push problems are logged at most this often.
const MONITOR_LOG_EVERY: Duration = Duration::from_secs(60);
/// What a monitor keeps of an event, in UTF-16 units: a longer title, detail,
/// key or text field it cuts to this, so an event is cut here the same way and
/// its body stays well within the monitor's 64 KiB.
const TITLE_SHOWN: usize = 200;
const DETAIL_KEPT: usize = 4_000;
const KEY_KEPT: usize = 200;
const FIELD_KEPT: usize = 500;
/// The threshold that has the monitor alarm on every event, under its
/// cooldown per key, not once a count of them passes one.
const EVERY_EVENT: &str = ">0";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

/// One alert: the event a monitor is pushed, and the text the webhook is
/// posted in its place.
pub struct Alert {
    kind: &'static str,
    severity: Severity,
    title: String,
    key: Option<String>,
    fields: Map<String, Value>,
    text: String,
    /// A server error's: the webhook gets one per key per minute at most.
    throttled: bool,
    /// When the monitor tells the operator of it, not only records it: `>0`,
    /// on each one, for every alert auth raises, which so goes to the
    /// webhook while the monitor holds pushes back. One that alarmed on a
    /// count of its key (`>N/<window>`), which only the monitor keeps, would
    /// be dropped.
    threshold: &'static str,
}

impl Alert {
    /// The webhook's text is the title after `auth: `.
    pub fn new(kind: &'static str, severity: Severity, title: String) -> Alert {
        let text = format!("auth: {title}");
        Alert { kind, severity, title, key: None, fields: Map::new(), text, throttled: false, threshold: EVERY_EVENT }
    }

    /// A change an `auth:admin` made through the administration endpoints
    /// (§9.5): `action` is its name in the audit log, and `target` what it
    /// changed, by name, where it changed one thing. The monitor's cooldown
    /// keeps each action on each target apart.
    pub fn admin_action(admin: &str, action: &str, target: Option<&str>, said: &str) -> Alert {
        let key = match target {
            Some(target) => format!("admin:{action}:{target}"),
            None => format!("admin:{action}"),
        };
        let alert = Alert::new("admin.action", Severity::Info, format!("{admin} {said}")).key(key).field("admin", admin).field("action", action);
        match target {
            Some(target) => alert.field("target", target),
            None => alert,
        }
    }

    /// A change the break-glass CLI made (§9.6), by `actor`, as the audit
    /// log names it.
    pub fn cli_action(actor: &str, action: &str, target: Option<&str>, said: &str) -> Alert {
        let mut alert = Alert::admin_action(actor, action, target, said);
        alert.text = format!("auth (break-glass CLI): {said}");
        alert
    }

    /// An unhandled server error, `reason` being its log line: the monitor's
    /// cooldown groups by `key`, and the webhook gets one per key per minute.
    pub fn server_error(kind: &'static str, key: String, reason: String) -> Alert {
        let mut alert = Alert::new(kind, Severity::Error, reason).key(key);
        alert.throttled = true;
        alert
    }

    /// What the monitor's cooldown groups by, in place of the kind.
    pub fn key(mut self, key: String) -> Alert {
        self.key = Some(key);
        self
    }

    pub fn field(mut self, name: &str, value: impl Into<Value>) -> Alert {
        self.fields.insert(name.to_string(), value.into());
        self
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    /// Whether the monitor alarms on it alone (`>0`), not on a count of its
    /// key: such an alert is one the webhook can tell in the monitor's place.
    fn alarms_alone(&self) -> bool {
        self.threshold == EVERY_EVENT
    }

    /// The event a monitor is pushed, cut to what a monitor keeps. A title
    /// too long for a monitor to show whole goes in `detail` too, which keeps
    /// far more of it (a list of redirect URIs, say); the webhook gets the
    /// whole text.
    fn event(&self, id: &str) -> Value {
        let mut event = json!({ "id": id, "kind": self.kind, "severity": self.severity.as_str(), "title": cut(&self.title, TITLE_SHOWN) });
        if utf16_len(&self.title) > TITLE_SHOWN {
            event["detail"] = json!(cut(&self.title, DETAIL_KEPT));
        }
        if let Some(key) = &self.key {
            event["key"] = json!(cut(key, KEY_KEPT));
        }
        if !self.fields.is_empty() {
            let fields = self.fields.iter().map(|(name, value)| {
                let value = match value {
                    Value::String(text) => json!(cut(text, FIELD_KEPT)),
                    other => other.clone(),
                };
                (name.clone(), value)
            });
            event["fields"] = Value::Object(fields.collect());
        }
        event["threshold"] = json!(self.threshold);
        event
    }
}

/// `text` whole when it is at most `max` UTF-16 units, else its first
/// `max - 1` and an ellipsis, as a monitor cuts it.
fn cut(text: &str, max: usize) -> String {
    if utf16_len(text) <= max {
        return text.to_string();
    }
    format!("{}…", utf16_prefix(text, max - 1))
}

/// How one push went, after its retry.
#[derive(Debug, PartialEq)]
enum Pushed {
    Taken,
    /// A 429: the monitor is up, and takes no event that doesn't alarm alone
    /// from this deployment for this long. (A push holding one that does,
    /// with the threshold `>0`, it refuses with a 503, a failure like any
    /// other.)
    HeldBack(Duration),
    Failed(String),
}

impl Pushed {
    /// Whether the alert goes to the webhook: one the monitor failed, and one
    /// it held back that alarms alone.
    fn falls_back(&self, alarms_alone: bool) -> bool {
        match self {
            Pushed::Taken => false,
            Pushed::HeldBack(_) => alarms_alone,
            Pushed::Failed(_) => true,
        }
    }
}

/// Whether an alert is pushed to the monitor.
#[derive(Debug, PartialEq)]
enum Route {
    Push,
    /// Held back by a 429, and alarms alone.
    Webhook,
    /// Held back by a 429, and doesn't alarm alone.
    Drop,
}

/// What the monitor pushes have come to since its last log line.
#[derive(Default)]
struct MonitorState {
    held_until: Option<Instant>,
    failed: u64,
    /// Alerts held back by a 429 that alarm alone, and so went to the webhook.
    held: u64,
    /// Alerts held back by a 429 that don't alarm alone, and so were dropped.
    dropped: u64,
    logged_at: Option<Instant>,
}

impl MonitorState {
    /// Whether an alert is pushed now: not while a 429 holds pushes back.
    fn admit(&mut self, alarms_alone: bool, now: Instant) -> Route {
        match self.held_until {
            Some(until) if now < until => {
                self.hold(alarms_alone);
                if alarms_alone {
                    Route::Webhook
                } else {
                    Route::Drop
                }
            }
            _ => {
                self.held_until = None;
                Route::Push
            }
        }
    }

    fn hold(&mut self, alarms_alone: bool) {
        if alarms_alone {
            self.held += 1;
        } else {
            self.dropped += 1;
        }
    }

    /// Records a push's outcome, and answers a line to log, at most one per
    /// minute: what happened, and what else has since the last line.
    fn record(&mut self, pushed: &Pushed, alarms_alone: bool, now: Instant) -> Option<String> {
        let what = match pushed {
            Pushed::Taken if self.failed + self.held + self.dropped == 0 => return None,
            Pushed::Taken => "resumed".to_string(),
            Pushed::HeldBack(hold) => {
                self.held_until = Some(now + *hold);
                self.hold(alarms_alone);
                format!("answered 429: holding alerts back for {} s", hold.as_secs())
            }
            Pushed::Failed(why) => {
                self.failed += 1;
                format!("failed: {why}")
            }
        };
        if self.logged_at.is_some_and(|at| now.saturating_duration_since(at) < MONITOR_LOG_EVERY) {
            return None;
        }
        let this_one = u64::from(*pushed != Pushed::Taken);
        let line = if self.failed + self.held + self.dropped > this_one {
            let counts: Vec<String> = [(self.failed, "failed"), (self.held, "held back"), (self.dropped, "dropped")].iter().filter(|(n, _)| *n > 0).map(|(n, what)| format!("{n} {what}")).collect();
            format!("monitor push {what} ({} since the last line)", counts.join(", "))
        } else {
            format!("monitor push {what}")
        };
        (self.failed, self.held, self.dropped, self.logged_at) = (0, 0, 0, Some(now));
        Some(line)
    }
}

/// A 429's `Retry-After`, in seconds, held to between 1 s and `MAX_HOLD`.
fn hold_for(retry_after: Option<&HeaderValue>) -> Duration {
    let seconds = retry_after.and_then(|v| v.to_str().ok()).map(str::trim).filter(|v| is_digits(v)).map(|v| v.parse::<u64>().unwrap_or(u64::MAX));
    match seconds {
        Some(s) => Duration::from_secs(s.clamp(1, MAX_HOLD.as_secs())),
        None => DEFAULT_HOLD,
    }
}

/// One event, tried again once after a second on a network error, a
/// timeout or a 5xx, with the same body and so the same id. A 503's
/// `Retry-After`, from a monitor over its limits for this deployment, can be
/// hours: the retry doesn't wait for it, and the webhook takes the alert.
async fn push(http: &reqwest::Client, monitor: &MonitorEvents, body: &str) -> Pushed {
    let mut why = String::new();
    for attempt in 0..2 {
        if attempt > 0 {
            tokio::time::sleep(PUSH_RETRY_DELAY).await;
        }
        let request = http.post(&monitor.url).bearer_auth(&monitor.token).header("Content-Type", "application/json").body(body.to_string()).timeout(PUSH_TIMEOUT);
        match request.send().await {
            Ok(res) if res.status().is_success() => return Pushed::Taken,
            Ok(res) if res.status().as_u16() == 429 => return Pushed::HeldBack(hold_for(res.headers().get("Retry-After"))),
            Ok(res) if res.status().is_server_error() => why = format!("answered {}", res.status().as_u16()),
            Ok(res) => return Pushed::Failed(format!("answered {}", res.status().as_u16())),
            Err(e) => why = if e.is_timeout() { "TimeoutError" } else { "Error" }.to_string(),
        }
    }
    Pushed::Failed(why)
}

/// Posts `{"text": …}`, the shape chat webhooks take. The URL is never logged:
/// it can carry a token.
pub async fn post_alert(client: &reqwest::Client, url: &str, text: &str, log: impl Fn(&str)) {
    let request = client.post(url).header("Content-Type", "application/json").body(json!({ "text": text }).to_string()).timeout(Duration::from_millis(5000));
    match request.send().await {
        Ok(res) if res.status().is_success() => {}
        Ok(res) => log(&format!("alert webhook answered {}", res.status().as_u16())),
        Err(e) => log(&format!("alert webhook failed: {}", if e.is_timeout() { "TimeoutError" } else { "Error" })),
    }
}

fn should_alert_error(last: &mut HashMap<String, Instant>, key: &str, now: Instant) -> bool {
    if last.get(key).is_some_and(|&at| now.saturating_duration_since(at) < ERROR_ALERT_COOLDOWN) {
        return false;
    }
    if last.len() >= MAX_ERROR_ALERT_KEYS {
        last.retain(|_, &mut at| now.saturating_duration_since(at) < ERROR_ALERT_COOLDOWN);
        if last.len() >= MAX_ERROR_ALERT_KEYS {
            if let Some(oldest) = last.iter().min_by_key(|(_, &at)| at).map(|(k, _)| k.clone()) {
                last.remove(&oldest);
            }
        }
    }
    last.insert(key.to_string(), now);
    true
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Where a deployment's alerts go, and what their delivery has come to.
pub struct Alerts {
    monitor: Option<MonitorEvents>,
    webhook: Option<String>,
    http: reqwest::Client,
    in_flight: AtomicUsize,
    push_slots: Semaphore,
    monitor_state: Mutex<MonitorState>,
    error_alerts: Mutex<HashMap<String, Instant>>,
}

impl Alerts {
    pub fn new(monitor: Option<MonitorEvents>, webhook: Option<String>, http: reqwest::Client) -> Alerts {
        Alerts {
            monitor,
            webhook,
            http,
            in_flight: AtomicUsize::new(0),
            push_slots: Semaphore::new(MAX_PUSHES_IN_FLIGHT),
            monitor_state: Mutex::new(MonitorState::default()),
            error_alerts: Mutex::new(HashMap::new()),
        }
    }

    /// Whether the deployment has anywhere to send alerts.
    pub fn wanted(&self) -> bool {
        self.monitor.is_some() || self.webhook.is_some()
    }

    /// Sends one alert, and settles once the monitor has taken it, or it has
    /// been dropped, or the webhook has answered it or failed.
    pub async fn send(&self, alert: Alert, log: impl Fn(&str)) {
        if let Some(monitor) = &self.monitor {
            let route = lock(&self.monitor_state).admit(alert.alarms_alone(), Instant::now());
            match route {
                Route::Push => {}
                Route::Webhook => return self.post(&alert, log).await,
                Route::Drop => return,
            }
            let pushed = match self.push_slots.try_acquire() {
                Ok(_slot) => push(&self.http, monitor, &alert.event(&new_id("alr")).to_string()).await,
                Err(_) => Pushed::Failed(format!("{MAX_PUSHES_IN_FLIGHT} pushes already in flight")),
            };
            if let Some(line) = lock(&self.monitor_state).record(&pushed, alert.alarms_alone(), Instant::now()) {
                log(&line);
            }
            if !pushed.falls_back(alert.alarms_alone()) {
                return;
            }
        }
        self.post(&alert, log).await;
    }

    /// Posts an alert to the webhook, a server error at most once per key
    /// per minute.
    async fn post(&self, alert: &Alert, log: impl Fn(&str)) {
        if alert.throttled && !should_alert_error(&mut lock(&self.error_alerts), alert.key.as_deref().unwrap_or(alert.kind), Instant::now()) {
            return;
        }
        if let Some(url) = &self.webhook {
            post_alert(&self.http, url, &alert.text, log).await;
        }
    }

    /// Sends an alert on a task of its own, so the caller's response never
    /// waits on it.
    pub fn spawn(self: &Arc<Self>, alert: Alert, log: impl Fn(&str) + Send + Sync + 'static) {
        if !self.wanted() {
            return;
        }
        let alerts = self.clone();
        alerts.in_flight.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            alerts.send(alert, log).await;
            alerts.in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }

    /// Settles once every alert spawned has been sent.
    pub async fn drain(&self) {
        while self.in_flight.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_alerts_dedupe_per_key_for_a_minute() {
        let mut last = HashMap::new();
        let t0 = Instant::now();
        assert!(should_alert_error(&mut last, "mail:535", t0));
        assert!(!should_alert_error(&mut last, "mail:535", t0 + Duration::from_secs(59)));
        assert!(should_alert_error(&mut last, "http:POST:v1.users:Error", t0 + Duration::from_secs(10)));
        assert!(should_alert_error(&mut last, "mail:535", t0 + ERROR_ALERT_COOLDOWN));
    }

    #[test]
    fn error_alert_map_stays_bounded() {
        let mut last = HashMap::new();
        let t0 = Instant::now();
        for i in 0..(MAX_ERROR_ALERT_KEYS + 32) {
            assert!(should_alert_error(&mut last, &format!("k:{i}"), t0 + Duration::from_millis(i as u64)));
        }
        assert!(last.len() <= MAX_ERROR_ALERT_KEYS);
    }

    #[test]
    fn an_admin_action_is_an_info_event_naming_the_admin_the_action_and_the_target() {
        let alert = Alert::admin_action("alice", "user.disable", Some("bob"), "disabled bob");
        assert_eq!(
            alert.event("alr_1"),
            json!({ "id": "alr_1", "kind": "admin.action", "severity": "info", "title": "alice disabled bob", "key": "admin:user.disable:bob",
                    "fields": { "admin": "alice", "action": "user.disable", "target": "bob" }, "threshold": ">0" })
        );
        assert_eq!(alert.text, "auth: alice disabled bob");
        assert!(!alert.throttled);
    }

    #[test]
    fn a_cli_action_keeps_its_webhook_text_and_its_counts() {
        let alert = Alert::cli_action("host-cli", "encryption.reencrypt", None, "re-encrypted 3 values under key v2").field("rewritten", 3);
        assert_eq!(
            alert.event("alr_1"),
            json!({ "id": "alr_1", "kind": "admin.action", "severity": "info", "title": "host-cli re-encrypted 3 values under key v2", "key": "admin:encryption.reencrypt",
                    "fields": { "admin": "host-cli", "action": "encryption.reencrypt", "rewritten": 3 }, "threshold": ">0" })
        );
        assert_eq!(alert.text, "auth (break-glass CLI): re-encrypted 3 values under key v2");
    }

    #[test]
    fn a_server_error_is_an_error_event_under_its_key_and_throttled_on_the_webhook() {
        let alert = Alert::server_error("mail.failed", "mail:535".into(), "email failed: 535".into());
        assert_eq!(alert.event("alr_1"), json!({ "id": "alr_1", "kind": "mail.failed", "severity": "error", "title": "email failed: 535", "key": "mail:535", "threshold": ">0" }));
        assert_eq!(alert.text, "auth: email failed: 535");
        assert!(alert.throttled);
    }

    #[test]
    fn a_title_a_monitor_would_cut_goes_in_detail_too() {
        // 200 UTF-16 units, 400 bytes: shown whole.
        let shown = "\u{1F600}".repeat(100);
        let event = Alert::new("k", Severity::Warning, shown.clone()).event("alr_1");
        assert_eq!((&event["title"], event.get("detail")), (&json!(shown), None));
        // One unit more: the title is cut as a monitor cuts it, and the detail has it whole.
        let long = format!("{shown}a");
        let event = Alert::new("k", Severity::Warning, long.clone()).event("alr_1");
        assert_eq!(event["title"], json!(format!("{}…", "\u{1F600}".repeat(99))));
        assert_eq!(event["detail"], json!(long));
    }

    #[test]
    fn an_event_stays_within_a_monitors_64_kib_whatever_the_alert_holds() {
        // A valid registration of 4 clients with 9 redirect URIs of 950 bytes each.
        let uri = format!("https://app.example.com/{}", "u".repeat(926));
        let uris = vec![uri; 36].join(", ");
        let alert = Alert::admin_action("alice", "service.registered", Some(&"s".repeat(600)), &format!("registered wiki with redirect URIs {uris}"))
            .key(format!("admin:service.registered:{uris}"))
            .field("uris", uris.clone());
        let event = alert.event("alr_1");
        assert!(event.to_string().len() < 16 * 1024, "{}", event.to_string().len());
        let units = |field: &Value| utf16_len(field.as_str().unwrap());
        assert_eq!((units(&event["title"]), units(&event["detail"]), units(&event["key"])), (TITLE_SHOWN, DETAIL_KEPT, KEY_KEPT));
        assert!(event["detail"].as_str().unwrap().starts_with("alice registered wiki with redirect URIs https://app.example.com/uuu"));
        assert!(event["detail"].as_str().unwrap().ends_with('…'));
        assert_eq!((units(&event["fields"]["uris"]), units(&event["fields"]["target"])), (FIELD_KEPT, FIELD_KEPT));
        // Even text that JSON escapes to six bytes a unit stays well within it.
        let escaped = Alert::new("k", Severity::Error, "\u{1}".repeat(70_000)).key("\u{1}".repeat(70_000)).field("f", "\u{1}".repeat(70_000));
        assert!(escaped.event("alr_1").to_string().len() < 40 * 1024);
        // A number is sent as it is.
        assert_eq!(Alert::new("k", Severity::Info, "t".into()).field("count", 3).event("alr_1")["fields"]["count"], json!(3));
    }

    #[test]
    fn retry_after_is_whole_seconds_held_within_bounds() {
        let hold = |v: &str| hold_for(Some(&HeaderValue::from_str(v).unwrap()));
        assert_eq!(hold_for(None), DEFAULT_HOLD);
        assert_eq!(hold("3"), Duration::from_secs(3));
        assert_eq!(hold("0"), Duration::from_secs(1));
        assert_eq!(hold("86400"), MAX_HOLD);
        assert_eq!(hold("99999999999999999999999"), MAX_HOLD);
        for unusable in ["1.5", "-1", "", "Wed, 21 Oct 2015 07:28:00 GMT"] {
            assert_eq!(hold(unusable), DEFAULT_HOLD, "{unusable}");
        }
    }

    #[test]
    fn a_429_holds_pushes_back_until_its_retry_after_has_passed_sending_what_alarms_alone_to_the_webhook() {
        let mut state = MonitorState::default();
        let t0 = Instant::now();
        let held = t0 + Duration::from_millis(1999);
        assert_eq!(state.admit(true, t0), Route::Push);
        assert_eq!(state.record(&Pushed::HeldBack(Duration::from_secs(2)), true, t0).as_deref(), Some("monitor push answered 429: holding alerts back for 2 s"));
        assert_eq!(state.admit(true, held), Route::Webhook);
        assert_eq!(state.admit(false, held), Route::Drop);
        assert_eq!(state.admit(false, t0 + Duration::from_secs(2)), Route::Push);
        assert_eq!(state.admit(true, t0 + Duration::from_secs(2)), Route::Push);
        assert_eq!((state.held, state.dropped), (1, 1));
    }

    #[test]
    fn the_webhook_gets_what_the_monitor_failed_and_what_it_held_back_that_alarms_alone() {
        let held_back = Pushed::HeldBack(Duration::from_secs(2));
        for alarms_alone in [true, false] {
            assert!(!Pushed::Taken.falls_back(alarms_alone));
            assert!(Pushed::Failed("answered 503".into()).falls_back(alarms_alone));
            assert_eq!(held_back.falls_back(alarms_alone), alarms_alone);
        }
    }

    #[test]
    fn push_problems_are_logged_at_most_once_a_minute_with_what_happened_since() {
        let mut state = MonitorState::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let failed = |why: &str| Pushed::Failed(why.into());
        assert_eq!(state.record(&Pushed::Taken, true, t0), None);
        assert_eq!(state.record(&failed("answered 404"), true, t0).as_deref(), Some("monitor push failed: answered 404"));
        assert_eq!(state.record(&failed("Error"), true, at(1)), None);
        assert_eq!(state.record(&Pushed::HeldBack(Duration::from_secs(3)), true, at(2)), None);
        assert_eq!(state.admit(true, at(3)), Route::Webhook);
        assert_eq!(state.admit(false, at(3)), Route::Drop);
        assert_eq!(state.record(&Pushed::Taken, true, at(10)), None);
        assert_eq!(state.record(&failed("TimeoutError"), true, at(60)).as_deref(), Some("monitor push failed: TimeoutError (2 failed, 2 held back, 1 dropped since the last line)"));
        assert_eq!(state.record(&Pushed::Taken, true, at(200)), None);
        assert_eq!(state.record(&failed("answered 500"), true, at(201)).as_deref(), Some("monitor push failed: answered 500"));
        assert_eq!(state.record(&failed("answered 500"), true, at(202)), None);
        assert_eq!(state.record(&Pushed::Taken, true, at(261)).as_deref(), Some("monitor push resumed (1 failed since the last line)"));
    }

    const TOO_MANY: &str =
        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Type: application/json\r\nContent-Length: 33\r\nConnection: close\r\n\r\n{\"error\":\"over the rate limit.\"}\n";
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    /// A local stand-in for the monitor or the webhook: it reads each request
    /// whole, answers `answer`, and counts the requests.
    async fn stand_in(answer: &'static str) -> (String, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut read = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    read.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&read);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end].lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
                        if read.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = socket.write_all(answer.as_bytes()).await;
            }
        });
        (url, requests)
    }

    /// A local stand-in for a monitor that takes each request and never answers.
    async fn hanging() -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let accepted = Arc::new(AtomicUsize::new(0));
        let counted = accepted.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                held.push(socket);
            }
        });
        (url, accepted)
    }

    #[tokio::test]
    async fn past_16_pushes_waiting_on_the_monitor_an_alert_goes_to_the_webhook_at_once() {
        let (monitor, accepted) = hanging().await;
        let (webhook, posts) = stand_in(OK).await;
        let alerts = Arc::new(Alerts::new(Some(MonitorEvents { url: monitor, token: "t0ken".into() }), Some(webhook), reqwest::Client::new()));
        for i in 0..MAX_PUSHES_IN_FLIGHT {
            let alerts = alerts.clone();
            tokio::spawn(async move { alerts.send(Alert::new("k", Severity::Error, format!("waiting {i}")), |_| {}).await });
        }
        let waited = Instant::now();
        while accepted.load(Ordering::SeqCst) < MAX_PUSHES_IN_FLIGHT {
            assert!(waited.elapsed() < Duration::from_secs(4), "only {} pushes reached the monitor", accepted.load(Ordering::SeqCst));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let lines = Arc::new(Mutex::new(Vec::new()));
        let logged = lines.clone();
        let started = Instant::now();
        alerts.send(Alert::new("k", Severity::Error, "one too many".into()), move |line| lock(&logged).push(line.to_string())).await;
        assert!(started.elapsed() < PUSH_RETRY_DELAY, "{:?}", started.elapsed());
        assert_eq!(posts.load(Ordering::SeqCst), 1);
        assert_eq!(accepted.load(Ordering::SeqCst), MAX_PUSHES_IN_FLIGHT);
        assert_eq!(*lock(&lines), ["monitor push failed: 16 pushes already in flight"]);
    }

    #[tokio::test]
    async fn while_a_429_holds_pushes_back_what_alarms_alone_goes_to_the_webhook_and_what_doesnt_is_dropped() {
        let quiet = |title: &str| Alert { threshold: ">20/1h", ..Alert::new("k", Severity::Info, title.into()) };
        let loud = |title: &str| Alert::new("k", Severity::Info, title.into());
        let counts = |a: &Arc<AtomicUsize>, b: &Arc<AtomicUsize>| (a.load(Ordering::SeqCst), b.load(Ordering::SeqCst));
        for (first, first_posted) in [(quiet("first"), 0), (loud("first"), 1)] {
            let (monitor, pushes) = stand_in(TOO_MANY).await;
            let (webhook, posts) = stand_in(OK).await;
            let alerts = Alerts::new(Some(MonitorEvents { url: monitor, token: "t0ken".into() }), Some(webhook), reqwest::Client::new());
            alerts.send(first, |_| {}).await;
            assert_eq!(counts(&pushes, &posts), (1, first_posted));
            alerts.send(quiet("held back"), |_| {}).await;
            assert_eq!(counts(&pushes, &posts), (1, first_posted));
            alerts.send(loud("held back"), |_| {}).await;
            assert_eq!(counts(&pushes, &posts), (1, first_posted + 1));
            // Through the webhook's limit on server errors, as ever.
            for _ in 0..2 {
                alerts.send(Alert::server_error("mail.failed", "mail:535".into(), "email failed: 535".into()), |_| {}).await;
            }
            assert_eq!(counts(&pushes, &posts), (1, first_posted + 2));
        }
    }
}
