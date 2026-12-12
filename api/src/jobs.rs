//! Dry runs in the background, for periods too long for one request. Kept in memory: a restart forgets them.

use super::{ApiError, ApiResult, Shared, not_found};
use crate::rules::{TestReq, prepare};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use elastalert::time::{Ts, now, to_iso};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::task::AbortHandle;

type S = State<Arc<Shared>>;

const RUNNING: usize = 4;
const KEPT: usize = 100;

pub struct Job {
    status: &'static str,
    path: Option<String>,
    started: Ts,
    finished: Option<Ts>,
    error: Option<String>,
    result: Option<Value>,
    task: Option<AbortHandle>,
}

fn view(id: &str, j: &Job) -> Value {
    json!({"id": id, "status": j.status, "path": j.path, "started": to_iso(j.started), "finished": j.finished.map(to_iso), "error": j.error})
}

#[utoipa::path(post, path = "/rule/test/jobs", tag = "rules", description = "Start a dry run in the background (4 at once)", request_body = TestReq, responses((status = 200, body = Value)))]
pub async fn start(State(s): S, Json(b): Json<TestReq>) -> ApiResult {
    let path = b.path().map(String::from);
    let (rule, from, to) = prepare(&s, b)?;
    let id = uuid::Uuid::now_v7().simple().to_string();
    let mut jobs = s.jobs.lock().unwrap();
    if jobs.values().filter(|j| j.status == "running").count() >= RUNNING {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, format!("{RUNNING} tests are already running")));
    }
    while jobs.len() >= KEPT {
        let Some(old) = jobs.iter().filter(|(_, j)| j.status != "running").min_by_key(|(_, j)| j.started).map(|(k, _)| k.clone()) else { break };
        jobs.remove(&old);
    }
    let (s2, id2) = (s.clone(), id.clone());
    let task = tokio::spawn(async move {
        let out = elastalert::testrule::dry_run(&s2.conf, &s2.es, rule, from, to).await;
        if let Some(j) = s2.jobs.lock().unwrap().get_mut(&id2) {
            j.finished = Some(now());
            match out {
                Ok(v) => (j.status, j.result) = ("done", Some(v)),
                Err(e) => (j.status, j.error) = ("failed", Some(format!("{e:#}"))),
            }
        }
    });
    let job = Job { status: "running", path, started: now(), finished: None, error: None, result: None, task: Some(task.abort_handle()) };
    let out = view(&id, &job);
    jobs.insert(id, job);
    Ok(Json(out))
}

#[utoipa::path(get, path = "/jobs", tag = "rules", description = "Background tests, newest first", responses((status = 200, body = Value)))]
pub async fn list(State(s): S) -> ApiResult {
    let jobs = s.jobs.lock().unwrap();
    let mut all: Vec<(&String, &Job)> = jobs.iter().collect();
    all.sort_by_key(|(_, j)| std::cmp::Reverse(j.started));
    Ok(Json(json!({"jobs": all.into_iter().map(|(id, j)| view(id, j)).collect::<Vec<_>>()})))
}

#[utoipa::path(get, path = "/jobs/{id}", tag = "rules", description = "One background test with its result", params(("id" = String, Path, description = "Job id")), responses((status = 200, body = Value)))]
pub async fn get(State(s): S, Path(id): Path<String>) -> ApiResult {
    let jobs = s.jobs.lock().unwrap();
    let j = jobs.get(&id).ok_or_else(|| not_found(format!("no job {id}")))?;
    let mut out = view(&id, j);
    out["result"] = j.result.clone().unwrap_or(Value::Null);
    Ok(Json(out))
}

#[utoipa::path(delete, path = "/jobs/{id}", tag = "rules", description = "Cancel a running test, or forget a finished one", params(("id" = String, Path, description = "Job id")), responses((status = 200, body = Value)))]
pub async fn cancel(State(s): S, Path(id): Path<String>) -> ApiResult {
    let job = s.jobs.lock().unwrap().remove(&id).ok_or_else(|| not_found(format!("no job {id}")))?;
    if let Some(t) = job.task {
        t.abort();
    }
    Ok(Json(json!({"ok": true})))
}
