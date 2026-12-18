//! Playbooks (`playbooks_folder`): what an analyst does when a rule fires, one file per family of rules, a folder per pack,
//! and `actions.yaml` at the root (the response actions with their risk, approval and rollback). Read only: playbooks are
//! written in the repository. `POST /alert/playbook` runs the read-only steps of an alert's playbook and keeps the result in the alert.

use super::data::alert_doc;
use super::rules::{files, summary};
use super::{ApiResult, Shared, bad, not_found};
use crate::playbook::{self, Exec};
use crate::rule;
use axum::Json;
use axum::extract::{Query, State};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

type S = State<Arc<Shared>>;

pub async fn list(State(s): S) -> ApiResult {
    Ok(Json(json!({"folders": s.conf.playbooks_folders.iter().map(|d| d.display().to_string()).collect::<Vec<_>>(), "playbooks": playbook::list_in(&s.conf.playbooks_folders)})))
}

#[derive(Deserialize)]
pub struct Id {
    id: String,
}

pub async fn read(State(s): S, Query(q): Query<Id>) -> ApiResult {
    if s.conf.playbooks_folders.is_empty() {
        return Err(not_found("no playbooks_folder in config.yaml"));
    }
    match playbook::read_in(&s.conf.playbooks_folders, &q.id) {
        Ok(v) => Ok(Json(v)),
        Err("missing") => Err(not_found(format!("no playbook {}", q.id))),
        Err(_) => Err(bad("playbook id: lowercase letters, digits and dashes; the file must be readable YAML")),
    }
}

#[derive(Deserialize)]
pub struct RunBody {
    /// The alert (its `_id`).
    id: String,
}

/// Runs the read-only steps of the playbook of an alert's rule now, over the alert's own data, and keeps the result in the
/// alert (`match_body.playbook`). Nothing is changed anywhere else.
pub async fn run(State(s): S, Json(b): Json<RunBody>) -> ApiResult {
    if s.conf.playbooks_folders.is_empty() {
        return Err(not_found("no playbooks_folder in config.yaml"));
    }
    let alert = alert_doc(&s, &b.id).await?;
    let name = alert["rule_name"].as_str().unwrap_or_default().to_string();
    let m = alert["match_body"].as_object().cloned().ok_or_else(|| bad("this alert has no match body"))?;
    // The rule as the daemon holds it: its playbook, its indices and its timestamp options.
    let mut found = None;
    for f in files(&s)? {
        if summary(&s, &f)["name"] == name.as_str() {
            found = Some(f);
            break;
        }
    }
    let file = found.ok_or_else(|| not_found(format!("no rule {name}")))?;
    let r = rule::load(&file, &s.conf).map_err(|e| bad(format!("{e:#}")))?;
    let id = r.raw.get("omega").and_then(|o| o.get("playbook")).and_then(Value::as_str).ok_or_else(|| bad("this rule has no playbook (omega.playbook)"))?;
    let (_, pb) = playbook::find_in(&s.conf.playbooks_folders, id).map_err(|_| not_found(format!("no playbook {id}")))?;
    let indices: Vec<String> = r.index.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    let stamp = crate::llm::Stamp::from_rule(&r.raw).map_err(|e| bad(format!("{e:#}")))?;
    let tools = playbook::toolbox(&r.raw, 4000);
    let x = Exec { ctx: &s.ctx, rule: &name, indices: &indices, stamp: &stamp, tools: &tools, timeout: std::time::Duration::from_secs(20), max_result: 4000 };
    let out = playbook::execute(&x, &pb, &m).await;
    super::data::set_alert_field(&s, &b.id, "playbook", &out).await?;
    Ok(Json(out))
}
