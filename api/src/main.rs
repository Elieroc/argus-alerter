//! elastalert3 REST API with Swagger: a program of its own, run next to the daemon, that the web interface uses.
//! It shares `config.yaml` and the rule folders with the daemon (which reloads changed files), reads and writes the
//! writeback indices, reads the daemon's Prometheus metrics, and checks, tests and converts rules with the daemon's own
//! code (the `elastalert` library).

mod daemon;
mod data;
mod explore;
mod jobs;
mod llm;
mod rules;
mod settings;

use anyhow::{Context, Result, bail};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use elastalert::config::Config;
use elastalert::es::Es;
use elastalert::time::{Ts, now, to_iso};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme};
use utoipa_axum::{router::OpenApiRouter, routes};
use utoipa_swagger_ui::SwaggerUi;

pub struct Shared {
    pub conf_path: PathBuf,
    pub conf: Arc<Config>,
    pub es: Es,
    pub http: reqwest::Client,
    /// The daemon's Prometheus endpoint (`ELASTALERT_METRICS_URL`): rule counters, latencies, start time.
    pub metrics_url: Option<String>,
    /// The daemon runs with `--pin_rules` (`ELASTALERT_PIN_RULES=1`): rules are read-only here too.
    pub pinned: bool,
    pub only: Option<String>,
    pub started: Ts,
    pub events: broadcast::Sender<Value>,
    pub jobs: Mutex<HashMap<String, jobs::Job>>,
    write_token: String,
    /// Second token that reads and tests but changes nothing.
    read_token: Option<String>,
    history: PathBuf,
    /// Rule summaries by file, with the `file_hash` they were built from.
    summaries: Mutex<BTreeMap<PathBuf, (u64, Value)>>,
}

impl Shared {
    /// After a rule file changed: the Sigma documents are read again.
    fn changed(&self) {
        *self.conf.sigma_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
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
    /// The web UI account behind the call (`X-EA3-User`, set by the web UI server), for the history and the audit.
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
        || (method == Method::DELETE && path.starts_with("/jobs/"))
        || (method == Method::POST
            && (matches!(path, "/rule/validate" | "/rule/test" | "/rule/test/jobs" | "/sigma/convert") || (path.starts_with("/indices/") && path.ends_with("/search"))))
}

async fn auth(State(s): State<Arc<Shared>>, mut req: Request, next: Next) -> Response {
    let given = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let write = same(given.as_bytes(), s.write_token.as_bytes());
    let read = !write && s.read_token.as_ref().is_some_and(|r| same(given.as_bytes(), r.as_bytes()));
    let user = req.headers().get("x-ea3-user").and_then(|v| v.to_str().ok()).and_then(clean_user);
    let (method, path) = (req.method().clone(), req.uri().path().to_string());
    let ip = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string());
    let response = if !write && !read {
        ApiError(StatusCode::UNAUTHORIZED, "missing or wrong API token".into()).into_response()
    } else if read && !read_allows(&method, &path) {
        ApiError(StatusCode::FORBIDDEN, "the read token cannot change anything".into()).into_response()
    } else {
        req.extensions_mut().insert(ReadOnly(read));
        USER.scope(user.clone(), next.run(req)).await
    };
    // Audit: one JSON line for every change and every refusal. Bodies and tokens are never logged.
    let status = response.status();
    if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) || matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        let role = if write { Some("write") } else { read.then_some("read") };
        println!("{}", json!({"audit": true, "ts": to_iso(now()), "ip": ip, "role": role, "user": user, "method": method.as_str(), "path": path, "status": status.as_u16()}));
    }
    response
}

fn router(shared: Arc<Shared>) -> Router {
    let api: OpenApiRouter<Arc<Shared>> = OpenApiRouter::new()
        .routes(routes!(settings::health))
        .routes(routes!(settings::metrics))
        .routes(routes!(daemon::status))
        .routes(routes!(daemon::rules_stats))
        .routes(routes!(data::events))
        .routes(routes!(rules::reload))
        .routes(routes!(rules::list))
        .routes(routes!(rules::import))
        .routes(routes!(rules::enable))
        .routes(routes!(rules::delete_many))
        .routes(routes!(rules::read, rules::update, rules::create, rules::delete))
        .routes(routes!(rules::validate))
        .routes(routes!(rules::test))
        .routes(routes!(rules::test_alert))
        .routes(routes!(rules::history))
        .routes(routes!(rules::version))
        .routes(routes!(rules::restore))
        .routes(routes!(rules::trash))
        .routes(routes!(jobs::start))
        .routes(routes!(jobs::list))
        .routes(routes!(jobs::get, jobs::cancel))
        .routes(routes!(data::alerts))
        .routes(routes!(data::alert))
        .routes(routes!(data::stats))
        .routes(routes!(data::silences, data::silence))
        .routes(routes!(data::lift))
        .routes(routes!(data::runs))
        .routes(routes!(data::errors))
        .routes(routes!(settings::config, settings::save_config))
        .routes(routes!(settings::validate_config))
        .routes(routes!(settings::mitre))
        .routes(routes!(settings::mitre_layer))
        .routes(routes!(settings::sigma_convert))
        .routes(routes!(explore::rule_types))
        .routes(routes!(explore::rule_type))
        .routes(routes!(explore::indices))
        .routes(routes!(explore::fields))
        .routes(routes!(explore::search))
        .routes(routes!(llm::info))
        .routes(routes!(llm::stats))
        .routes(routes!(llm::triages))
        .routes(routes!(llm::test));
    let (api, mut doc) = OpenApiRouter::new().nest("/api/v1", api).split_for_parts();
    doc.info.title = "elastalert3 API".into();
    doc.info.version = env!("CARGO_PKG_VERSION").into();
    doc.info.description = Some("Rules, alerts, silences, statistics and LLM triages of an elastalert3 daemon. The write token does everything; the read token reads, validates and tests.".into());
    doc.components
        .get_or_insert_default()
        .add_security_scheme("bearer", SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build()));
    doc.security = Some(vec![SecurityRequirement::new("bearer", Vec::<String>::new())]);
    let api = api.layer(axum::middleware::from_fn_with_state(shared.clone(), auth)).layer(DefaultBodyLimit::max(32 << 20)).with_state(shared);
    Router::new().merge(api).merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", doc))
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn shared() -> Result<Arc<Shared>> {
    let conf_path = PathBuf::from(env("ELASTALERT_CONFIG").unwrap_or_else(|| "config.yaml".into()));
    // Relative folders of the config (`rules_folder`) are read from where the daemon runs.
    let workdir = env("ELASTALERT_WORKDIR").map(PathBuf::from).or_else(|| conf_path.parent().map(Path::to_path_buf)).filter(|d| !d.as_os_str().is_empty());
    let conf_path = std::path::absolute(&conf_path).context("ELASTALERT_CONFIG")?;
    if let Some(d) = &workdir {
        std::env::set_current_dir(d).with_context(|| format!("ELASTALERT_WORKDIR {}", d.display()))?;
    }
    let conf = Config::load(&conf_path)?;
    let write_token = env("API_WRITE_TOKEN").context("API_WRITE_TOKEN is required")?;
    let read_token = env("API_READ_TOKEN");
    if write_token.len() < 16 || read_token.as_ref().is_some_and(|r| r.len() < 16) {
        bail!("API tokens must be at least 16 characters long");
    }
    if read_token.as_ref() == Some(&write_token) {
        bail!("API_READ_TOKEN and API_WRITE_TOKEN must differ");
    }
    let configured = env("API_HISTORY").or_else(|| conf.raw.get("web_api_history").and_then(Value::as_str).map(String::from));
    let history = configured.map(PathBuf::from).unwrap_or_else(|| conf_path.parent().unwrap_or(Path::new(".")).join(".elastalert3-history"));
    Ok(Arc::new(Shared {
        es: Es::from_conf(&conf.raw)?,
        http: reqwest::Client::builder().timeout(std::time::Duration::from_secs(5)).build()?,
        metrics_url: env("ELASTALERT_METRICS_URL"),
        pinned: env("ELASTALERT_PIN_RULES").is_some_and(|v| v != "0"),
        only: None,
        started: now(),
        events: broadcast::channel(1024).0,
        jobs: Mutex::default(),
        write_token,
        read_token,
        history,
        summaries: Mutex::default(),
        conf: Arc::new(conf),
        conf_path,
    }))
}

#[tokio::main]
async fn main() -> Result<()> {
    let level = elastalert::logger::Logger::parse_level(env("API_LOG_LEVEL").as_deref()).unwrap_or(log::LevelFilter::Info);
    elastalert::logger::Logger::new(level, false).install(false);
    let listen = env("API_LISTEN").unwrap_or_else(|| "127.0.0.1:3030".into());
    let shared = shared()?;
    tokio::spawn(daemon::follow(shared.clone()));
    let listener = tokio::net::TcpListener::bind(&listen).await.with_context(|| format!("API_LISTEN {listen}"))?;
    log::info!("elastalert3 API on http://{listen}/swagger-ui/");
    axum::serve(listener, router(shared).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_names_are_safe_in_file_names() {
        assert_eq!(clean_user(" alice@corp.fr ").as_deref(), Some("alice@corp.fr"));
        assert_eq!(clean_user("../etc"), None);
        assert_eq!(clean_user("a b"), None);
        assert_eq!(clean_user(""), None);
    }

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
