//! The alert notifier: signs in to the Argus Alerter web UI server (`/ui/login`), follows the daemon's live feed
//! (`/api/v1/events`, server-sent events) and hands every new alert to a [`Sink`] (on Android: a notification).
//!
//! Nothing is lost when the connection drops: after every (re)connection the alerts written since the last moment the
//! feed was known to be up are read from `/api/v1/alerts` and the ones not seen yet are notified. Alert ids already
//! notified are kept (`state.json`), so an alert doc rewritten by the daemon (pending, then sent) is notified once.
//!
//! Files in the app's data folder: `settings.json` (server, account) and `state.json` (feed position, ids seen),
//! `status.json` (what the home screen shows).

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

/// How many notified alert ids are remembered.
const SEEN_MAX: usize = 5000;
/// Overlap of the catch-up query with the last moment the feed was up, for writeback delays.
const OVERLAP_SECS: u64 = 120;
/// First run, or a feed position older than this: no catch-up flood, the alerts of this window only.
const CATCH_UP_MAX_SECS: u64 = 24 * 3600;
/// No byte for this long (the server's keep-alive comes every 15 s): the connection is dead.
const IDLE: Duration = Duration::from_secs(45);

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    /// Base URL of the web UI server, e.g. `https://argus.example.org`.
    pub url: String,
    pub username: String,
    pub password: String,
    /// Alert notifications turned off on the home screen: the notifier does not follow the feed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub muted: bool,
}

impl Settings {
    pub fn base(&self) -> String {
        self.url.trim().trim_end_matches('/').to_string()
    }

    pub fn is_complete(&self) -> bool {
        !self.base().is_empty() && !self.username.trim().is_empty() && !self.password.is_empty()
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    /// Unix seconds: the feed was up until then.
    pub up_until: Option<u64>,
    pub seen: VecDeque<String>,
}

impl State {
    /// Marks `id` as seen; false if it already was.
    pub fn mark(&mut self, id: &str) -> bool {
        if self.seen.iter().any(|s| s == id) {
            return false;
        }
        self.seen.push_back(id.to_string());
        while self.seen.len() > SEEN_MAX {
            self.seen.pop_front();
        }
        true
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Status {
    /// `stopped`, `idle` (no account), `muted` (notifications off), `connecting`, `connected`, `auth_failed`, `error`.
    pub state: String,
    pub detail: String,
    /// Unix seconds of the last change.
    pub since: u64,
    pub last_alert: Option<Value>,
    pub notified: u64,
}

/// What a new alert becomes.
#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub id: String,
    pub rule: String,
    /// The notification title: the alert subject (`alert_subject`), else the rule name.
    pub title: String,
    pub text: String,
    /// Page of the alert in the web UI.
    pub url: String,
    /// The daemon could not deliver it (`alert_exception`).
    pub failed: bool,
}

pub trait Sink: Send + Sync {
    fn alert(&self, a: &Alert);
    fn status(&self, _s: &Status) {}
}

// ---- files ----

pub struct Files {
    dir: PathBuf,
}

impl Files {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Files { dir: dir.into() }
    }

    fn read<T: for<'de> Deserialize<'de> + Default>(&self, name: &str) -> T {
        std::fs::read(self.dir.join(name)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn write<T: Serialize>(&self, name: &str, v: &T) {
        let _ = std::fs::create_dir_all(&self.dir);
        let tmp = self.dir.join(format!(".{name}.tmp"));
        if let Ok(b) = serde_json::to_vec(v)
            && std::fs::write(&tmp, b).is_ok()
        {
            let _ = std::fs::rename(&tmp, self.dir.join(name));
        }
    }

    /// The settings, the password opened with the [`Vault`] when one is set. A password still in clear (written before
    /// the vault, or on the desktop) is sealed on the way.
    pub fn settings(&self) -> Settings {
        let mut s: Settings = self.read("settings.json");
        if let Some(v) = VAULT.get() {
            if let Some(sealed) = s.password.strip_prefix(SEALED) {
                s.password = v.open(sealed).unwrap_or_default();
            } else if !s.password.is_empty() {
                self.write_settings(&s);
            }
        }
        s
    }

    fn write_settings(&self, s: &Settings) {
        let mut stored = s.clone();
        if let Some(v) = VAULT.get()
            && !s.password.is_empty()
        {
            match v.seal(&s.password) {
                Some(sealed) => stored.password = format!("{SEALED}{sealed}"),
                // Never write it in clear when a vault is there: the account has to be entered again.
                None => stored.password.clear(),
            }
        }
        self.write("settings.json", &stored);
    }

    pub fn save_settings(&self, s: &Settings) {
        self.write_settings(s);
        // A new account or server: start from now, nothing to catch up on.
        self.write("state.json", &State::default());
    }

    pub fn state(&self) -> State {
        self.read("state.json")
    }

    pub fn save_state(&self, s: &State) {
        self.write("state.json", s)
    }

    pub fn status(&self) -> Status {
        self.read("status.json")
    }

    pub fn save_status(&self, s: &Status) {
        self.write("status.json", s)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

// ---- secrets ----

/// Encrypts the password at rest. On Android: an AES-GCM key of the Android Keystore that never leaves it
/// (`Secrets.kt`), so a copy of the app's files does not give the password.
pub trait Vault: Send + Sync {
    /// The secret encrypted, as text; `None` if it cannot be.
    fn seal(&self, secret: &str) -> Option<String>;
    fn open(&self, sealed: &str) -> Option<String>;
}

/// Marks a sealed password in `settings.json`.
const SEALED: &str = "sealed:v1:";
static VAULT: std::sync::OnceLock<Box<dyn Vault>> = std::sync::OnceLock::new();

pub fn set_vault(v: Box<dyn Vault>) {
    let _ = VAULT.set(v);
}

// ---- control ----

/// Bumped when the settings change: the running notifier signs in again.
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// Bumped when the network comes back or changes: reconnect now, without waiting for the backoff or for the dead
/// connection to time out. A refused account is not tried again for that (the server locks accounts).
static NETWORK: AtomicU64 = AtomicU64::new(0);
static WAKE: Notify = Notify::const_new();

/// Tells a running notifier that the settings changed.
pub fn reload() {
    GENERATION.fetch_add(1, Ordering::SeqCst);
    WAKE.notify_waiters();
}

/// Tells a running notifier that the network changed.
pub fn network_changed() {
    NETWORK.fetch_add(1, Ordering::SeqCst);
    WAKE.notify_waiters();
}

/// Waits until the settings change, or with `network` until the network changes too.
async fn wait_change(generation: u64, network: Option<u64>) {
    loop {
        let notified = WAKE.notified();
        if GENERATION.load(Ordering::SeqCst) != generation || network.is_some_and(|n| NETWORK.load(Ordering::SeqCst) != n) {
            return;
        }
        notified.await;
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// RFC 3339 UTC, second precision, for the `from` / `to` query parameters.
pub fn iso(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil from days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

// ---- alert text ----

/// French texts (the phone's language), else English.
static FRENCH: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_language(lang: &str) {
    FRENCH.store(lang.to_ascii_lowercase().starts_with("fr"), Ordering::Relaxed);
}

pub fn french() -> bool {
    FRENCH.load(Ordering::Relaxed)
}

/// Fields shown first when the match has them.
const PREFERRED: &[&str] = &[
    "message",
    "host.name",
    "host.hostname",
    "host_name",
    "host_hostname",
    "user.name",
    "user_name",
    "source.ip",
    "source_ip",
    "destination.ip",
    "destination_ip",
    "process.command_line",
    "process_command_line",
    "process.name",
    "process_name",
    "event.action",
    "event_action",
    "url.full",
    "url_full",
];
/// Fields never shown.
const SKIPPED: &[&str] = &["@timestamp", "_id", "_index", "_type", "num_hits", "num_matches"];
/// Prefixes of fields never shown: the collector's own metadata, not the event.
const SKIPPED_PREFIXES: &[&str] =
    &["agent.", "agent_", "ecs.", "ecs_", "log.offset", "input.", "fields.", "event.ingested", "event.created", "gl2_", "beats_", "host.ip", "host_ip"];

/// The LLM verdict in the phone's language.
pub fn verdict_label(v: &str) -> &'static str {
    let fr = french();
    match v {
        "true_positive" => if fr { "Vrai positif" } else { "True positive" },
        "false_positive" => if fr { "Faux positif" } else { "False positive" },
        "benign_true_positive" => if fr { "Vrai positif bénin" } else { "Benign true positive" },
        "needs_review" => if fr { "À vérifier" } else { "Needs review" },
        _ => "",
    }
}

fn shown(key: &str, value: &str) -> bool {
    !SKIPPED.contains(&key)
        && !key.starts_with('_')
        && !key.starts_with("llm")
        && !SKIPPED_PREFIXES.iter().any(|p| key.starts_with(p))
        && !matches!(value.trim(), "" | "-" | "null" | "N/A")
}

fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                let key = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                flatten(&key, v, out);
            }
        }
        Value::String(s) if !s.is_empty() => out.push((prefix.to_string(), s.clone())),
        Value::Number(n) => out.push((prefix.to_string(), n.to_string())),
        Value::Bool(b) => out.push((prefix.to_string(), b.to_string())),
        _ => {}
    }
}

fn clip(s: &str, max: usize) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= max { s } else { format!("{}…", s.chars().take(max - 1).collect::<String>()) }
}

/// The alert of a writeback alert doc, or `None` for what is not one yet: risk-only docs, and pending docs (the
/// matches of an aggregation waiting for their send time; they are deleted or rewritten as sent, same `_id`).
/// An alert counts once sent, or once its delivery failed (`alert_exception`), like the daemon's own alerters.
pub fn alert_of(base: &str, id: &str, doc: &Value) -> Option<Alert> {
    if doc["risk_only"].as_bool() == Some(true) {
        return None;
    }
    let failed = doc["alert_exception"].as_str().is_some_and(|e| !e.is_empty());
    if doc["alert_sent"].as_bool() != Some(true) && !failed {
        return None;
    }
    let rule = doc["rule_name"].as_str()?.to_string();
    let title = doc["alert_subject"].as_str().map(str::trim).filter(|t| !t.is_empty()).map_or_else(|| rule.clone(), |t| clip(t, 140));
    let mut fields = vec![];
    flatten("", &doc["match_body"], &mut fields);
    fields.retain(|(k, v)| shown(k, v));
    fields.sort_by_key(|(k, _)| PREFERRED.iter().position(|p| p == k).unwrap_or(PREFERRED.len()));
    let mut lines: Vec<String> = fields.iter().take(4).map(|(k, v)| format!("{k}: {}", clip(v, 120))).collect();
    let llm = &doc["match_body"]["llm"];
    if let Some(v) = llm["verdict"].as_str().map(verdict_label).filter(|l| !l.is_empty()) {
        let conf = llm["confidence"].as_f64().map(|c| format!(" {:.0} %", c * 100.0)).unwrap_or_default();
        let summary = llm["summary"].as_str().map(|s| format!(" — {}", clip(s, 160))).unwrap_or_default();
        lines.insert(0, format!("{} {v}{conf}{summary}", if french() { "IA :" } else { "AI:" }));
    }
    if failed {
        let label = if french() { "⚠ non livrée" } else { "⚠ not delivered" };
        lines.insert(0, format!("{label}: {}", clip(doc["alert_exception"].as_str().unwrap_or(""), 100)));
    }
    if let Some(n) = doc["match_body"]["num_hits"].as_u64() {
        lines.push(format!("{n} hits"));
    }
    Some(Alert { id: id.to_string(), rule, title, text: lines.join("\n"), url: format!("{base}/alerts?id={id}"), failed })
}

// ---- client ----

#[derive(Debug)]
pub enum Error {
    /// Wrong account: do not try again until the settings change (the server locks an account after failed sign-ins).
    Auth(String),
    /// The session ended: sign in again.
    Session,
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::Auth(m) => write!(f, "sign-in refused: {m}"),
            Error::Session => write!(f, "session ended"),
            Error::Other(m) => write!(f, "{m}"),
        }
    }
}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        let mut m = e.to_string();
        let mut src = std::error::Error::source(&e);
        while let Some(s) = src {
            m.push_str(": ");
            m.push_str(&s.to_string());
            src = s.source();
        }
        Error::Other(m)
    }
}

pub struct Client {
    http: reqwest::Client,
    base: String,
}

impl Client {
    /// A client with its own cookie jar (the session cookie).
    pub fn new(base: &str) -> Result<Self, Error> {
        let http = reqwest::Client::builder()
            .cookie_store(true)
            .connect_timeout(Duration::from_secs(15))
            .user_agent(concat!("argus-android/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Client { http, base: base.to_string() })
    }

    /// Signs in; returns the account (`{"authenticated": true, "user", "role", ...}`).
    pub async fn login(&self, s: &Settings) -> Result<Value, Error> {
        let r = self
            .http
            .post(format!("{}/ui/login", self.base))
            .header("x-argus", "1")
            .json(&json!({"username": s.username.trim(), "password": s.password}))
            .timeout(Duration::from_secs(30))
            .send()
            .await?;
        let status = r.status();
        let body: Value = r.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            Ok(body)
        } else if status.as_u16() == 401 || status.as_u16() == 429 {
            Err(Error::Auth(body["error"].as_str().unwrap_or(status.as_str()).to_string()))
        } else {
            Err(Error::Other(format!("sign-in: HTTP {status} {}", body["error"].as_str().unwrap_or(""))))
        }
    }

    async fn get(&self, path: &str) -> Result<Value, Error> {
        let r = self.http.get(format!("{}/api/v1{path}", self.base)).timeout(Duration::from_secs(30)).send().await?;
        match r.status().as_u16() {
            401 => Err(Error::Session),
            200..=299 => Ok(r.json().await?),
            s => Err(Error::Other(format!("GET {path}: HTTP {s}"))),
        }
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value, Error> {
        let r = self.http.post(format!("{}/api/v1{path}", self.base)).header("x-argus", "1").json(body).timeout(Duration::from_secs(30)).send().await?;
        let status = r.status().as_u16();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        match status {
            401 => Err(Error::Session),
            200..=299 => Ok(v),
            s => Err(Error::Other(v["error"].as_str().map_or_else(|| format!("HTTP {s}"), String::from))),
        }
    }

    /// The number of alerts to triage over the last 24 hours and of open cases.
    pub async fn summary(&self) -> Result<Value, Error> {
        let to_triage = self.get("/alerts?size=0&from=now-24h&triage=new").await?;
        let cases = self.get("/cases?size=0&status=open,in_progress").await?;
        Ok(json!({"to_triage": to_triage["total"], "cases": cases["total"], "by_status": cases["by_status"]}))
    }

    /// Alerts written since `from` (unix seconds), oldest first.
    pub async fn alerts_since(&self, from: u64) -> Result<Vec<Value>, Error> {
        // Pending aggregated alerts carry a future `alert_time`.
        let path = format!("/alerts?size=500&from={}&to={}", iso(from), iso(now() + 7 * 86_400));
        let v = self.get(&path).await?;
        let mut alerts: Vec<Value> = v["alerts"].as_array().cloned().unwrap_or_default();
        alerts.reverse();
        Ok(alerts)
    }

    pub async fn events(&self) -> Result<reqwest::Response, Error> {
        let r = self
            .http
            .get(format!("{}/api/v1/events", self.base))
            .header("accept", "text/event-stream")
            .send()
            .await?;
        match r.status().as_u16() {
            401 => Err(Error::Session),
            200..=299 => Ok(r),
            s => Err(Error::Other(format!("live feed: HTTP {s}"))),
        }
    }
}

/// Triages one alert (`POST /alerts/triage`) with the account of the settings: a notification action.
pub async fn triage(files: &Files, id: &str, status: &str) -> Result<(), String> {
    let s = files.settings();
    if !s.is_complete() {
        return Err("no account".into());
    }
    let client = Client::new(&s.base()).map_err(|e| e.to_string())?;
    client.login(&s).await.map_err(|e| e.to_string())?;
    client.post("/alerts/triage", &json!({"ids": [id], "status": status})).await.map_err(|e| e.to_string())?;
    Ok(())
}

// ---- the loop ----

pub struct Notifier {
    files: Files,
    sink: std::sync::Arc<dyn Sink>,
    status: Status,
}

impl Notifier {
    pub fn new(files: Files, sink: std::sync::Arc<dyn Sink>) -> Self {
        let old = files.status();
        let status = Status { notified: old.notified, last_alert: old.last_alert, ..Default::default() };
        Notifier { files, sink, status }
    }

    fn set(&mut self, state: &str, detail: impl Into<String>) {
        let detail = detail.into();
        if self.status.state != state || self.status.detail != detail {
            log::info!("notifier: {state} {detail}");
            self.status.state = state.into();
            self.status.detail = detail;
            self.status.since = now();
            self.files.save_status(&self.status);
            self.sink.status(&self.status);
        }
    }

    fn notify(&mut self, base: &str, state: &mut State, id: &str, doc: &Value) {
        let Some(a) = alert_of(base, id, doc) else { return };
        if !state.mark(id) {
            return;
        }
        // Saved before notifying: a crash must not notify it twice.
        state.up_until = Some(now());
        self.files.save_state(state);
        self.sink.alert(&a);
        self.status.notified += 1;
        self.status.last_alert = Some(json!({"id": a.id, "rule": a.rule, "title": a.title, "text": a.text, "url": a.url, "at": now()}));
        self.files.save_status(&self.status);
        self.sink.status(&self.status);
    }

    /// Runs until the process ends.
    pub async fn run(mut self) {
        let mut backoff = 2u64;
        loop {
            let generation = GENERATION.load(Ordering::SeqCst);
            let network = NETWORK.load(Ordering::SeqCst);
            let settings = self.files.settings();
            if !settings.is_complete() {
                self.set("idle", "no account");
                WAKE.notified().await;
                continue;
            }
            if settings.muted {
                self.set("muted", "");
                wait_change(generation, None).await;
                continue;
            }
            match self.session(&settings, generation, network).await {
                Ok(()) => backoff = 2,
                Err(Error::Auth(m)) => {
                    self.set("auth_failed", m);
                    // Wait for new settings.
                    wait_change(generation, None).await;
                    continue;
                }
                Err(Error::Session) => backoff = 2,
                Err(Error::Other(m)) => {
                    self.set("error", format!("{m} (retry in {backoff} s)"));
                    let woken = tokio::time::timeout(Duration::from_secs(backoff), wait_change(generation, Some(network))).await;
                    backoff = if woken.is_ok() { 2 } else { (backoff * 2).min(60) };
                }
            }
        }
    }

    /// One session: sign in, catch up, follow the feed until it ends or the settings change.
    async fn session(&mut self, settings: &Settings, generation: u64, network: u64) -> Result<(), Error> {
        let base = settings.base();
        self.set("connecting", base.clone());
        let client = Client::new(&base)?;
        client.login(settings).await?;
        let resp = client.events().await?;
        let mut state = self.files.state();
        // Catch up after opening the feed, so nothing falls between the two.
        let first = state.up_until.is_none();
        let from = state.up_until.unwrap_or(now()).saturating_sub(OVERLAP_SECS).max(now() - CATCH_UP_MAX_SECS);
        for doc in client.alerts_since(from).await? {
            if let Some(id) = doc["_id"].as_str() {
                if first {
                    // First connection: what is already there is history, not news (pending docs stay news).
                    if alert_of(&base, id, &doc).is_some() {
                        state.mark(id);
                    }
                } else {
                    self.notify(&base, &mut state, id, &doc);
                }
            }
        }
        state.up_until = Some(now());
        self.files.save_state(&state);
        self.set("connected", base.clone());

        let mut stream = resp.bytes_stream();
        let mut buf = Vec::<u8>::new();
        let mut saved = now();
        loop {
            let chunk = tokio::select! {
                c = tokio::time::timeout(IDLE, stream.next()) => c,
                () = wait_change(generation, Some(network)) => return Ok(()),
            };
            let chunk = match chunk {
                Err(_) => return Err(Error::Other("live feed silent".into())),
                Ok(None) => return Err(Error::Other("live feed closed".into())),
                Ok(Some(Err(e))) => return Err(e.into()),
                Ok(Some(Ok(c))) => c,
            };
            buf.extend_from_slice(&chunk);
            while let Some(event) = next_event(&mut buf) {
                let Ok(v) = serde_json::from_str::<Value>(&event) else { continue };
                if v["kind"] == "alert"
                    && let Some(id) = v["id"].as_str()
                {
                    self.notify(&base, &mut state, id, &v["doc"]);
                }
            }
            if now() - saved >= 10 {
                saved = now();
                state.up_until = Some(saved);
                self.files.save_state(&state);
            } else {
                state.up_until = Some(now());
            }
        }
    }
}

/// Takes the next complete server-sent event out of `buf`: its `data:` lines joined, or `None` if none is complete.
/// Events without data (keep-alive comments) are skipped.
pub fn next_event(buf: &mut Vec<u8>) -> Option<String> {
    loop {
        // Split on bytes: a chunk may end inside a UTF-8 character.
        let (end, sep) = [&b"\r\n\r\n"[..], b"\n\n"]
            .iter()
            .filter_map(|sep| buf.windows(sep.len()).position(|w| w == *sep).map(|p| (p, sep.len())))
            .min()?;
        let block = String::from_utf8_lossy(&buf[..end]).into_owned();
        buf.drain(..end + sep);
        let data: Vec<&str> =
            block.lines().filter_map(|l| l.strip_prefix("data:")).map(|d| d.strip_prefix(' ').unwrap_or(d)).collect();
        if !data.is_empty() {
            return Some(data.join("\n"));
        }
    }
}

#[cfg(test)]
mod tests;
