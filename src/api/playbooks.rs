//! Playbooks (`playbooks_folder`): what an analyst does when a rule fires, one file per family of rules, a folder per pack,
//! and `actions.yaml` at the root (the response actions with their risk, approval and rollback). Playbooks are edited like
//! rules (checked before they are written, every version kept; history and versions through `/rule/history` and
//! `/rule/version`); `actions.yaml` is not. `POST /alert/playbook` runs the read-only steps of an alert's playbook and keeps the result in the alert.

use super::data::alert_doc;
use super::rules::{files, save, store_version, summary, version_text};
use super::{ApiResult, Shared, bad, conflict, not_found};
use crate::playbook::{self, Exec};
use crate::rule;
use axum::Json;
use axum::extract::{Query, State};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::path::PathBuf;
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
        Ok(mut v) => {
            let path = file_of(&s, &q.id)?;
            v["content"] = json!(std::fs::read_to_string(&path).map_err(|e| bad(e.to_string()))?);
            v["path"] = json!(path.display().to_string());
            Ok(Json(v))
        }
        Err("missing") => Err(not_found(format!("no playbook {}", q.id))),
        Err(_) => Err(bad("playbook id: lowercase letters, digits and dashes; the file must be readable YAML")),
    }
}

fn file_of(s: &Shared, id: &str) -> ApiResult<PathBuf> {
    playbook::path_in(&s.conf.playbooks_folders, id).ok_or_else(|| not_found(format!("no playbook {id}")))
}

/// The pack of a playbook file: its folder.
fn pack_of(path: &std::path::Path) -> String {
    path.parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Where a new playbook goes: `<first playbooks_folder>/<pack>/<id>.yaml`.
fn new_file(s: &Shared, pack: &str, id: &str) -> ApiResult<PathBuf> {
    let root = s.conf.playbooks_folders.first().ok_or_else(|| not_found("no playbooks_folder in config.yaml"))?;
    if !playbook::valid_id(pack) || !playbook::valid_id(id) {
        return Err(bad("pack and id: lowercase letters, digits and dashes"));
    }
    if id == "actions" || playbook::path_in(&s.conf.playbooks_folders, id).is_some() {
        return Err(conflict(format!("the playbook {id} already exists")));
    }
    Ok(root.join(pack).join(format!("{id}.yaml")))
}

#[derive(Deserialize)]
pub struct Text {
    id: String,
    /// The folder of a new playbook.
    pack: Option<String>,
    content: String,
}

fn checked(s: &Shared, path: &std::path::Path, b: &Text) -> ApiResult {
    playbook::check(&s.conf.playbooks_folders, &pack_of(path), &b.id, &b.content).map(Json).map_err(|e| bad(format!("{e:#}")))
}

pub async fn validate(State(s): S, Json(b): Json<Text>) -> ApiResult {
    let path = match &b.pack {
        Some(p) => new_file(&s, p, &b.id),
        None => file_of(&s, &b.id),
    };
    Ok(Json(match path.and_then(|p| checked(&s, &p, &b)) {
        Ok(Json(view)) => json!({"ok": true, "view": view}),
        Err(e) => json!({"ok": false, "error": e.1}),
    }))
}

pub async fn create(State(s): S, Json(b): Json<Text>) -> ApiResult {
    let path = new_file(&s, b.pack.as_deref().ok_or_else(|| bad("pack is required"))?, &b.id)?;
    let _ = checked(&s, &path, &b)?;
    save(&s, &path, &b.content, "created")?;
    Ok(Json(json!({"ok": true, "path": path.display().to_string()})))
}

pub async fn update(State(s): S, Json(b): Json<Text>) -> ApiResult {
    let path = file_of(&s, &b.id)?;
    let _ = checked(&s, &path, &b)?;
    save(&s, &path, &b.content, "edited")?;
    Ok(Json(json!({"ok": true, "path": path.display().to_string()})))
}

pub async fn delete(State(s): S, Query(q): Query<Id>) -> ApiResult {
    let path = file_of(&s, &q.id)?;
    let old = std::fs::read_to_string(&path).map_err(|e| bad(e.to_string()))?;
    store_version(&s, &path, &old, "deleted")?;
    std::fs::remove_file(&path).map_err(|e| bad(e.to_string()))?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
pub struct Restore {
    path: String,
    /// The version.
    id: String,
}

pub async fn restore(State(s): S, Json(b): Json<Restore>) -> ApiResult {
    let path = PathBuf::from(&b.path);
    let id = path.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // Only an existing playbook file: the path comes from the caller.
    if file_of(&s, &id)? != path {
        return Err(bad("not a playbook file"));
    }
    let content = version_text(&s, &b.path, &b.id)?;
    let t = Text { id, pack: None, content };
    let _ = checked(&s, &path, &t)?;
    save(&s, &path, &t.content, "restored")?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
pub struct RunBody {
    /// The alert (its `_id`).
    id: String,
}

/// Runs the read-only steps of the playbook of an alert's rule now, over the alert's own data, and keeps the result in the
/// alert (`match_body.playbook`). Nothing is changed anywhere else.
pub async fn run(State(s): S, Json(b): Json<RunBody>) -> ApiResult {
    Ok(Json(run_steps(&s, &b.id).await?.out))
}

/// Like `run`, then the model goes through the playbook over those results (`rust.llm_triage`): its verdict replaces the
/// alert's (`match_body.llm`, `llm_verdict`). Nothing is run beyond the read-only tools. Finishes even if the caller
/// gives up waiting.
pub async fn run_ai(State(s): S, Json(b): Json<RunBody>) -> ApiResult {
    tokio::spawn(async move {
        let done = run_steps(&s, &b.id).await?;
        let mut m = done.matched;
        m.insert("playbook".into(), done.out.clone());
        let opts = super::llm::triage_options(done.raw.get("match_enhancements")).unwrap_or_else(|| json!({}));
        let llm = crate::llm::follow(&s.ctx, &opts, &done.raw, &m).await.map_err(|e| bad(format!("{e:#}")))?;
        if llm.get("status").and_then(Value::as_str) != Some("ok") {
            return Err(bad(llm.get("analysis").and_then(Value::as_str).unwrap_or("the analysis failed").to_string()));
        }
        super::data::set_llm(&s, &b.id, &llm).await?;
        Ok(Json(json!({"playbook": done.out, "llm": llm})))
    })
    .await
    .map_err(|e| bad(e.to_string()))?
}

struct Ran {
    /// The `playbook` object stored in the alert.
    out: Value,
    matched: Map<String, Value>,
    /// The rule as loaded.
    raw: Map<String, Value>,
}

async fn run_steps(s: &Shared, id: &str) -> ApiResult<Ran> {
    if s.conf.playbooks_folders.is_empty() {
        return Err(not_found("no playbooks_folder in config.yaml"));
    }
    let alert = alert_doc(s, id).await?;
    let name = alert["rule_name"].as_str().unwrap_or_default().to_string();
    let m = alert["match_body"].as_object().cloned().ok_or_else(|| bad("this alert has no match body"))?;
    // The rule as the daemon holds it: its playbook, its indices and its timestamp options.
    let mut found = None;
    for f in files(s)? {
        if summary(s, &f)["name"] == name.as_str() {
            found = Some(f);
            break;
        }
    }
    let file = found.ok_or_else(|| not_found(format!("no rule {name}")))?;
    let r = rule::load(&file, &s.conf).map_err(|e| bad(format!("{e:#}")))?;
    let pb_id = r.raw.get("omega").and_then(|o| o.get("playbook")).and_then(Value::as_str).ok_or_else(|| bad("this rule has no playbook (omega.playbook)"))?;
    let (_, pb) = playbook::find_in(&s.conf.playbooks_folders, pb_id).map_err(|_| not_found(format!("no playbook {pb_id}")))?;
    let indices: Vec<String> = r.index.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    let stamp = crate::llm::Stamp::from_rule(&r.raw).map_err(|e| bad(format!("{e:#}")))?;
    let tools = playbook::toolbox(&r.raw, 4000);
    let x = Exec { ctx: &s.ctx, rule: &name, indices: &indices, stamp: &stamp, tools: &tools, timeout: std::time::Duration::from_secs(20), max_result: 4000 };
    let out = playbook::execute(&x, &pb, &m).await;
    super::data::set_alert_field(s, id, "playbook", &out).await?;
    Ok(Ran { out, matched: m, raw: r.raw })
}
