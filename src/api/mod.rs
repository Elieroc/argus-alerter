//! Web API (`web_api_listen`, extension): a JSON REST API over the running daemon for the `web-ui` front end.
//! Rules are changed by writing their files; the hot-reload loop picks them up (woken at once by `reload`).
//! Alerts, statistics, silences and errors are read from the writeback indices. Every route needs
//! `Authorization: Bearer <web_api_token>`.

mod cases;
mod data;
mod explore;
mod generate;
mod hunts;
mod llm;
mod playbooks;
mod rules;
mod schedules;
mod settings;

use crate::config::Config;
use crate::engine::Ctx;
use crate::time::{Ts, now};
use anyhow::{Context, Result, bail};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, broadcast};

/// What the reload loop knows about one rule file.
#[derive(Clone, serde::Serialize)]
pub struct RuleStatus {
    pub name: String,
    /// `running`, `disabled` (`is_enabled: false`) or `invalid` (never loaded).
    pub state: &'static str,
    /// Why the file (or its last change) could not be loaded.
    pub error: Option<String>,
}

pub type StatusMap = Arc<Mutex<BTreeMap<PathBuf, RuleStatus>>>;

/// Everything the API reads from the daemon.
pub struct Shared {
    pub conf_path: PathBuf,
    pub conf: Arc<Config>,
    pub ctx: Arc<Ctx>,
    pub status: StatusMap,
    pub reload: Arc<Notify>,
    pub pinned: bool,
    pub only: Option<String>,
    pub started: Ts,
    pub events: broadcast::Sender<Value>,
    token: String,
    /// Second token that reads and tests but changes nothing.
    read_token: Option<String>,
    history: PathBuf,
    /// Campaigns this process is running, with their cancel flag.
    campaigns: Mutex<BTreeMap<String, Arc<std::sync::atomic::AtomicBool>>>,
    /// Rule summaries by file, with the `file_hash` they were built from.
    summaries: Mutex<BTreeMap<PathBuf, (u64, Value)>>,
}

/// The API options of `config.yaml`: `None` when `web_api_listen` is not set.
pub struct Options {
    pub listen: String,
    pub token: String,
    pub read_token: Option<String>,
    pub history: PathBuf,
}

impl Options {
    pub fn from_conf(conf: &Config, conf_path: &Path) -> Result<Option<Options>> {
        let Some(listen) = conf.raw.get("web_api_listen") else { return Ok(None) };
        let listen = match listen {
            Value::String(s) => s.clone(),
            Value::Number(n) => format!("127.0.0.1:{n}"),
            _ => bail!("web_api_listen must be an address like 127.0.0.1:3030"),
        };
        let token = std::env::var("ARGUS_WEB_API_TOKEN")
            .ok()
            .filter(|t| !t.is_empty())
            .or_else(|| conf.raw.get("web_api_token").and_then(Value::as_str).map(String::from))
            .context("web_api_listen needs web_api_token (or the ARGUS_WEB_API_TOKEN variable)")?;
        if token.len() < 16 {
            bail!("web_api_token must be at least 16 characters long");
        }
        let read_token = std::env::var("ARGUS_WEB_API_READ_TOKEN")
            .ok()
            .filter(|t| !t.is_empty())
            .or_else(|| conf.raw.get("web_api_read_token").and_then(Value::as_str).map(String::from));
        if let Some(r) = &read_token
            && (r.len() < 16 || *r == token)
        {
            bail!("web_api_read_token must be at least 16 characters long and differ from web_api_token");
        }
        let history = match conf.raw.get("web_api_history").and_then(Value::as_str) {
            Some(p) => PathBuf::from(p),
            None => conf_path.parent().unwrap_or(Path::new(".")).join(".argus-history"),
        };
        Ok(Some(Options { listen, token, read_token, history }))
    }
}

pub struct Init {
    pub conf_path: PathBuf,
    pub conf: Arc<Config>,
    pub ctx: Arc<Ctx>,
    pub status: StatusMap,
    pub reload: Arc<Notify>,
    pub pinned: bool,
    pub only: Option<String>,
    pub events: broadcast::Sender<Value>,
}

/// An API error: a status code and a message, sent as `{"error": message}`.
pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::BAD_REQUEST, format!("{e:#}"))
    }
}

pub type ApiResult<T = Json<Value>> = std::result::Result<T, ApiError>;

pub fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

pub fn not_found(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, msg.into())
}

pub fn conflict(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::CONFLICT, msg.into())
}

/// An Elasticsearch failure.
pub fn upstream(e: anyhow::Error) -> ApiError {
    ApiError(StatusCode::BAD_GATEWAY, format!("Elasticsearch: {e:#}"))
}

/// Compares in time independent of where the first difference is.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

tokio::task_local! {
    /// The web UI account behind the call (`X-ARGUS-User`, set by the web UI server), for the history and the log.
    static USER: Option<String>;
}

/// The account that made the current call, when the web UI named one.
pub fn user() -> Option<String> {
    USER.try_with(Clone::clone).ok().flatten()
}

/// A user name safe in a file name: letters, digits, `.`, `_`, `-`, `@`; at most 64.
fn clean_user(v: &str) -> Option<String> {
    let v = v.trim();
    (!v.is_empty() && v.len() <= 64 && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))).then(|| v.to_string())
}

/// Whether the call came with the read token.
#[derive(Clone, Copy)]
pub struct ReadOnly(pub bool);

/// What the read token may call: every GET, and the checks that change nothing.
fn read_allows(method: &Method, path: &str) -> bool {
    let path = path.strip_prefix("/api/v1").unwrap_or(path);
    method == Method::GET
        || method == Method::HEAD
        || (method == Method::POST
            && (matches!(path, "/rule/validate" | "/rule/test" | "/playbook/validate" | "/sigma/convert") || (path.starts_with("/indices/") && path.ends_with("/search"))))
}

async fn auth(State(s): State<Arc<Shared>>, mut req: Request, next: Next) -> Response {
    let given = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let admin = same(given.as_bytes(), s.token.as_bytes());
    let read = !admin && s.read_token.as_ref().is_some_and(|r| same(given.as_bytes(), r.as_bytes()));
    if !admin && !read {
        return ApiError(StatusCode::UNAUTHORIZED, "missing or wrong API token".into()).into_response();
    }
    if read && !read_allows(req.method(), req.uri().path()) {
        return ApiError(StatusCode::FORBIDDEN, "the read token cannot change anything".into()).into_response();
    }
    req.extensions_mut().insert(ReadOnly(read));
    let user = req.headers().get("x-argus-user").and_then(|v| v.to_str().ok()).and_then(clean_user);
    if req.method() != Method::GET {
        log::info!("Web API: {} {} by {}", req.method(), req.uri().path(), user.as_deref().unwrap_or("API token"));
    }
    USER.scope(user, next.run(req)).await
}

pub fn router(shared: Arc<Shared>) -> Router {
    let api = Router::new()
        .route("/health", get(settings::health))
        .route("/metrics", get(settings::metrics))
        .route("/events", get(data::events))
        .route("/reload", post(rules::reload))
        .route("/rules", get(rules::list))
        .route("/rules/import", post(rules::import))
        .route("/rules/enable", post(rules::enable))
        .route("/rules/delete", post(rules::delete_many))
        .route("/rule", get(rules::read).put(rules::update).post(rules::create).delete(rules::delete))
        .route("/rule/exception", post(rules::add_exception))
        .route("/rule/validate", post(rules::validate))
        .route("/rule/generate", get(generate::poll).post(generate::start))
        .route("/rule/test", post(rules::test))
        .route("/rule/test-alert", post(rules::test_alert))
        .route("/rule/history", get(rules::history))
        .route("/rule/state", get(rules::state))
        .route("/rule/version", get(rules::version))
        .route("/rule/restore", post(rules::restore))
        .route("/trash", get(rules::trash))
        .route("/playbooks", get(playbooks::list))
        .route("/playbook", get(playbooks::read).put(playbooks::update).post(playbooks::create).delete(playbooks::delete))
        .route("/playbook/validate", post(playbooks::validate))
        .route("/playbook/restore", post(playbooks::restore))
        .route("/hunts", get(hunts::list))
        .route("/campaigns", get(hunts::campaigns).post(hunts::create))
        .route("/campaign", get(hunts::campaign).delete(hunts::delete))
        .route("/campaign/cancel", post(hunts::cancel))
        .route("/schedules", get(schedules::list).post(schedules::create))
        .route("/schedule", axum::routing::delete(schedules::delete))
        .route("/schedule/enable", post(schedules::enable))
        .route("/schedule/run", post(schedules::run_now))
        .route("/alerts", get(data::alerts))
        .route("/alert", get(data::alert))
        .route("/alert/playbook", post(playbooks::run))
        .route("/alert/playbook/ai", post(playbooks::run_ai))
        .route("/alerts/triage", post(cases::triage))
        .route("/cases", get(cases::list).post(cases::create))
        .route("/case", get(cases::read).put(cases::update).delete(cases::delete))
        .route("/case/comment", post(cases::comment))
        .route("/case/alerts", post(cases::alerts))
        .route("/case/observables", post(cases::observables_edit))
        .route("/stats", get(data::stats))
        .route("/silences", get(data::silences).post(data::silence))
        .route("/silences/lift", post(data::lift))
        .route("/errors", get(data::errors))
        .route("/config", get(settings::config).put(settings::save_config))
        .route("/config/validate", post(settings::validate_config))
        .route("/runs", get(data::runs))
        .route("/rule-types", get(explore::rule_types))
        .route("/rule-types/{type}", get(explore::rule_type))
        .route("/indices", get(explore::indices))
        .route("/indices/{pattern}/fields", get(explore::fields))
        .route("/indices/{pattern}/search", post(explore::search))
        .route("/llm", get(llm::info))
        .route("/llm/stats", get(llm::stats))
        .route("/llm/triages", get(llm::triages))
        .route("/llm/test", post(llm::test))
        .route("/mitre", get(settings::mitre))
        .route("/sigma/convert", post(settings::sigma_convert))
        .layer(axum::middleware::from_fn_with_state(shared.clone(), auth))
        .layer(DefaultBodyLimit::max(32 << 20))
        .with_state(shared);
    Router::new().nest("/api/v1", api)
}

/// Starts the API server in the background.
pub async fn serve(opts: Options, init: Init) -> Result<()> {
    let shared = Arc::new(Shared {
        conf_path: init.conf_path,
        conf: init.conf,
        ctx: init.ctx,
        status: init.status,
        reload: init.reload,
        pinned: init.pinned,
        only: init.only,
        started: now(),
        events: init.events,
        token: opts.token,
        read_token: opts.read_token,
        history: opts.history,
        campaigns: Mutex::default(),
        summaries: Mutex::default(),
    });
    let listener = tokio::net::TcpListener::bind(&opts.listen).await.with_context(|| format!("web_api_listen {}", opts.listen))?;
    log::info!("Web API on http://{}/api/v1", opts.listen);
    schedules::spawn(shared.clone());
    let app = router(shared);
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            log::error!("Web API stopped: {e:#}");
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn user_names_are_safe_in_file_names() {
        assert_eq!(super::clean_user(" alice@corp.fr ").as_deref(), Some("alice@corp.fr"));
        assert_eq!(super::clean_user("../etc"), None);
        assert_eq!(super::clean_user("a b"), None);
        assert_eq!(super::clean_user(""), None);
    }

    use super::*;

    #[test]
    fn read_token_changes_nothing() {
        for (m, p) in [(Method::GET, "/api/v1/rules"), (Method::POST, "/api/v1/rule/test"), (Method::POST, "/indices/logs-*/search")] {
            assert!(read_allows(&m, p), "{p}");
        }
        for (m, p) in [(Method::PUT, "/api/v1/config"), (Method::POST, "/api/v1/rule"), (Method::POST, "/api/v1/rule/test-alert"), (Method::DELETE, "/api/v1/rule"), (Method::POST, "/api/v1/llm/test"), (Method::POST, "/api/v1/silences")] {
            assert!(!read_allows(&m, p), "{p}");
        }
    }

    #[test]
    fn token_compare() {
        assert!(same(b"abcdefabcdefabcdef", b"abcdefabcdefabcdef"));
        assert!(!same(b"abcdefabcdefabcdef", b"abcdefabcdefabcdeX"));
        assert!(!same(b"abc", b"abcd"));
        assert!(!same(b"", b"x"));
    }
}
