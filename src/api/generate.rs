//! A rule written by the LLM of `llm:` from a description (`POST /rule/generate`). It takes a minute or so, longer
//! than reverse proxies wait: the call starts a job and returns its id, `GET /rule/generate?id=` shows its progress.

use super::{ApiError, ApiResult, Shared, bad, not_found, rules};
use crate::llm::generate::{Env, ExceptionCtx, Progress, Request, generate};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type S = State<Arc<Shared>>;

/// Jobs by id, with when they started: kept an hour, so a page that comes back still finds its result.
type Jobs = HashMap<String, (Instant, Arc<Mutex<Progress>>)>;
static JOBS: Mutex<Option<Jobs>> = Mutex::new(None);
const MAX_RUNNING: usize = 3;

#[derive(Deserialize)]
pub struct Start {
    description: String,
    /// A threat hunt instead of a detection rule.
    hunt: Option<bool>,
    /// Where the rule will be saved: its folder decides the defaults and the name check.
    path: Option<String>,
    current: Option<String>,
    lang: Option<String>,
    /// The id of an alert: the LLM writes an exception of the alert's rule for it, `current` being the entry so far.
    alert: Option<String>,
}

/// The rule of an alert and what the exception LLM needs to know about it.
async fn exception_context(s: &Shared, id: &str) -> Result<(PathBuf, ExceptionCtx), ApiError> {
    let alert = super::data::alert_doc(s, id).await?;
    let name = alert["rule_name"].as_str().unwrap_or_default();
    let path = s.status.lock().unwrap().iter().find(|(_, st)| st.name == name).map(|(p, _)| p.clone()).ok_or_else(|| not_found(format!("the rule {name} of this alert is not loaded")))?;
    let rule = std::fs::read_to_string(&path).map_err(|e| bad(format!("{}: {e}", path.display())))?;
    let index = match &rules::summary(s, &path)["index"] {
        Value::String(i) => i.clone(),
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","),
        _ => return Err(bad("the rule has no index")),
    };
    let ctx = ExceptionCtx { rule_path: path.display().to_string(), rule, index, alert: alert["match_body"].clone() };
    Ok((path, ctx))
}

pub async fn start(State(s): S, Json(b): Json<Start>) -> ApiResult {
    let description = b.description.trim().to_string();
    let exception = match b.alert.as_deref() {
        Some(id) => Some(exception_context(&s, id).await?),
        None => None,
    };
    if exception.is_none() && description.len() < 10 {
        return Err(bad("describe the rule in a sentence or more"));
    }
    if description.len() > 4000 {
        return Err(bad("the description is limited to 4000 characters"));
    }
    let llm = s.conf.raw.get("llm").filter(|v| v.is_object()).cloned().ok_or_else(|| bad("no `llm:` block in config.yaml: the rule generator needs an LLM provider"))?;
    let hunt = b.hunt == Some(true);
    if hunt && s.conf.hunts_folders.is_empty() {
        return Err(bad("no hunts_folder in config.yaml: set it to create hunts"));
    }
    let folders: Vec<PathBuf> = if hunt { s.conf.hunts_folders.clone() } else { s.conf.rules_folders.iter().chain(&s.conf.sigma_folders).cloned().collect() };
    let path = b.path.as_deref().map(PathBuf::from).filter(|p| folders.iter().any(|d| p.starts_with(d)) && !p.components().any(|c| matches!(c, std::path::Component::ParentDir)));
    let path = match &exception {
        Some((p, _)) => p.clone(),
        None => path.unwrap_or_else(|| folders.first().cloned().unwrap_or_default().join(if hunt { "new-hunt.yaml" } else { "new-rule.yaml" })),
    };
    let shared = s.clone();
    let validate = Arc::new(move |text: &str| rules::check(&shared, &path, text).map(|r| json!({"name": r.name})).map_err(|e| format!("{e:#}")));
    let env = Env {
        es: s.ctx.es.clone(),
        timestamp_field: s.conf.raw.get("timestamp_field").and_then(Value::as_str).unwrap_or("@timestamp").to_string(),
        // The hunts for a hunt (their house style, and the names that are taken), the rules for a rule.
        rules: if hunt {
            rules::hunt_files(&s).iter().map(|p| (p.display().to_string(), rules::summary(&s, p)["name"].as_str().unwrap_or_default().to_string())).collect()
        } else {
            s.status.lock().unwrap().iter().map(|(p, st)| (p.display().to_string(), st.name.clone())).collect()
        },
        validate,
    };
    let req = Request { description, hunt, current: b.current, lang: b.lang.unwrap_or_else(|| "en".into()), exception: exception.map(|(_, c)| c) };
    let id = uuid::Uuid::now_v7().simple().to_string();
    let progress = Arc::new(Mutex::new(Progress::default()));
    {
        let mut jobs = JOBS.lock().unwrap();
        let jobs = jobs.get_or_insert_with(HashMap::new);
        jobs.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(3600));
        if jobs.values().filter(|(_, p)| !p.lock().unwrap().done).count() >= MAX_RUNNING {
            return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, format!("{MAX_RUNNING} rules are being written already: try again in a minute")));
        }
        jobs.insert(id.clone(), (Instant::now(), progress.clone()));
    }
    log::info!("Web API: rule generation {id} started by {}", super::user().as_deref().unwrap_or("API token"));
    tokio::spawn(async move { generate(&llm, env, req, progress).await });
    Ok(Json(json!({"id": id})))
}

#[derive(Deserialize)]
pub struct Poll {
    id: String,
}

pub async fn poll(Query(q): Query<Poll>) -> ApiResult {
    let p = JOBS.lock().unwrap().as_ref().and_then(|j| j.get(&q.id).map(|(_, p)| p.clone())).ok_or_else(|| not_found("no such generation (they are kept an hour)"))?;
    let p = p.lock().unwrap().clone();
    Ok(Json(serde_json::to_value(p).unwrap_or_default()))
}
