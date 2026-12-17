//! Threat hunts (`hunts_folder`): rule files the daemon never runs. The catalogue is listed here; a hunt is edited, validated,
//! tested and versioned through the `/rule*` routes (they accept hunt files). A campaign runs a list of hunts one after
//! the other over a time range and keeps a journal of what each one found, as one JSON file per campaign in the history folder.

use super::rules::{existing, hunt_files, summary};
use super::{ApiResult, Shared, bad, not_found};
use crate::llm::hunt::{self, Job};
use crate::time::{SECOND, Ts, now, parse_iso, to_iso};
use axum::Json;
use futures_util::StreamExt;
use axum::extract::{Query, State};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

type S = State<Arc<Shared>>;

/// Hunts of one campaign, at most.
pub(super) const MAX_HUNTS: usize = 500;
/// Matches kept in the journal for one hunt.
const KEPT_ALERTS: usize = 5;
/// Hunts the LLM investigates in one campaign (the ones with most matches first), and how many at the same time.
const MAX_AI_RUNS: usize = 40;
const AI_PARALLEL: usize = 3;
/// Default range of a hunt without `omega.lookback`.
const DEFAULT_LOOKBACK: i64 = 7 * 86_400;

/// `omega.lookback` (`{days: 30}`, a timedelta) in seconds.
fn lookback(summary: &Value) -> i64 {
    let Some(m) = summary["omega"]["lookback"].as_object() else {
        return DEFAULT_LOOKBACK;
    };
    let secs: f64 = m
        .iter()
        .map(|(k, v)| {
            let unit = match k.as_str() {
                "weeks" => 604_800.0,
                "days" => 86_400.0,
                "hours" => 3_600.0,
                "minutes" => 60.0,
                "seconds" => 1.0,
                _ => 0.0,
            };
            v.as_f64().unwrap_or(0.0) * unit
        })
        .sum();
    if secs >= 60.0 { secs as i64 } else { DEFAULT_LOOKBACK }
}

/// The pack of a hunt: its folder under `hunts_folder` (`linux`), else the prefix of its name (`omega-hunt-lnx-...`).
fn pack(s: &Shared, path: &Path, name: &str) -> String {
    let by_dir = s
        .conf
        .hunts_folders
        .iter()
        .find_map(|d| path.strip_prefix(d).ok())
        .and_then(|rel| rel.parent())
        .and_then(|p| p.components().next())
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .filter(|d| !d.is_empty());
    by_dir.unwrap_or_else(|| {
        match name.strip_prefix("omega-hunt-").and_then(|n| n.split('-').next()) {
            Some("lnx") => "linux",
            Some("win") => "windows",
            Some("web") => "web",
            Some("fw") => "firewall",
            _ => "other",
        }
        .to_string()
    })
}

pub async fn list(State(s): S) -> ApiResult {
    let hunts: Vec<Value> = hunt_files(&s)
        .iter()
        .map(|f| {
            let mut v = summary(&s, f);
            let name = v["name"].as_str().unwrap_or_default().to_string();
            let o = v.as_object_mut().expect("summary is an object");
            o.insert("path".into(), json!(f.display().to_string()));
            o.insert("pack".into(), json!(pack(&s, f, &name)));
            o.insert("lookback".into(), json!(lookback(&Value::Object(o.clone()))));
            v
        })
        .collect();
    let folders: Vec<String> = s.conf.hunts_folders.iter().map(|d| d.display().to_string()).collect();
    Ok(Json(json!({"hunts": hunts, "folders": folders})))
}

// ---- campaigns ----

fn dir(s: &Shared) -> PathBuf {
    s.history.join("campaigns")
}

/// A campaign id is a UUID: nothing else reaches the file system.
pub(super) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 40 && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

fn file(s: &Shared, id: &str) -> ApiResult<PathBuf> {
    if !valid_id(id) {
        return Err(bad("bad campaign id"));
    }
    Ok(dir(s).join(format!("{id}.json")))
}

fn read_file(path: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn write(s: &Shared, id: &str, v: &Value) -> anyhow::Result<()> {
    let p = file(s, id).map_err(|e| anyhow::anyhow!(e.1))?;
    std::fs::create_dir_all(dir(s))?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(v)?)?;
    std::fs::rename(&tmp, &p)?;
    Ok(())
}

/// A campaign as the journal holds it, a `running` one that no task of this process drives being `interrupted`.
fn load(s: &Shared, id: &str) -> ApiResult<Value> {
    let mut v = read_file(&file(s, id)?).ok_or_else(|| not_found(format!("no campaign {id}")))?;
    if v["status"] == "running" && !s.campaigns.lock().unwrap().contains_key(id) {
        v["status"] = json!("interrupted");
    }
    Ok(v)
}

fn totals(v: &Value) -> Value {
    let runs = v["runs"].as_array().map(Vec::as_slice).unwrap_or_default();
    let finished = runs.iter().filter(|r| matches!(r["state"].as_str(), Some("done" | "error" | "skipped"))).count();
    let matches: i64 = runs.iter().filter_map(|r| r["matches"].as_i64()).sum();
    let with_matches = runs.iter().filter(|r| r["matches"].as_i64().unwrap_or(0) > 0).count();
    let errors = runs.iter().filter(|r| r["state"] == "error").count();
    let mut t = json!({"total": runs.len(), "finished": finished, "matches": matches, "hunts_with_matches": with_matches, "errors": errors});
    if v["ai"]["enabled"] == true {
        let planned = runs.iter().filter(|r| matches!(r["ai_state"].as_str(), Some("pending" | "running" | "done" | "error"))).count();
        let over = runs.iter().filter(|r| matches!(r["ai_state"].as_str(), Some("done" | "error"))).count();
        let verdict = |k: &str| runs.iter().filter(|r| r["ai"]["verdict"] == k).count();
        t["ai"] = json!({"planned": planned, "finished": over, "true_positive": verdict("true_positive"), "needs_review": verdict("needs_review"),
            "false_positive": verdict("false_positive"), "benign_true_positive": verdict("benign_true_positive")});
    }
    t
}

pub async fn campaigns(State(s): S) -> ApiResult {
    let mut out: Vec<Value> = Vec::new();
    for e in std::fs::read_dir(dir(&s)).into_iter().flatten().flatten() {
        let Some(id) = e.file_name().to_string_lossy().strip_suffix(".json").map(String::from) else {
            continue;
        };
        let Ok(mut v) = load(&s, &id) else { continue };
        let t = totals(&v);
        let o = v.as_object_mut().expect("campaign is an object");
        o.remove("runs");
        o.insert("totals".into(), t);
        out.push(v);
    }
    out.sort_by(|a, b| b["created"].as_str().cmp(&a["created"].as_str()));
    Ok(Json(json!({"campaigns": out})))
}

#[derive(Deserialize)]
pub struct IdQuery {
    id: String,
}

pub async fn campaign(State(s): S, Query(q): Query<IdQuery>) -> ApiResult {
    let mut v = load(&s, &q.id)?;
    let t = totals(&v);
    v["totals"] = t;
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct NewCampaign {
    pub(super) name: Option<String>,
    pub(super) paths: Vec<String>,
    /// Range shared by every hunt; without it each hunt runs over its own `omega.lookback`.
    pub(super) start: Option<String>,
    pub(super) end: Option<String>,
    pub(super) days: Option<f64>,
    /// The LLM of `llm:` investigates the hunts that returned something and writes the report.
    pub(super) ai: Option<bool>,
    /// Language of the user (`fr`, `en`), for the texts of the LLM.
    pub(super) lang: Option<String>,
}

fn ts(v: &Option<String>, what: &str) -> ApiResult<Option<Ts>> {
    v.as_deref().map(|v| parse_iso(v).ok_or_else(|| bad(format!("{what} is not an ISO8601 timestamp: {v}")))).transpose()
}

pub async fn create(State(s): S, Json(b): Json<NewCampaign>) -> ApiResult {
    let id = start_campaign(&s, b, super::user(), None)?;
    Ok(Json(json!({"ok": true, "id": id})))
}

/// Writes the journal of a campaign and starts it in the background. `schedule` (`{id, name}`) says which planning
/// launched it.
pub(super) fn start_campaign(s: &Arc<Shared>, b: NewCampaign, by: Option<String>, schedule: Option<Value>) -> ApiResult<String> {
    if b.paths.is_empty() {
        return Err(bad("a campaign needs at least one hunt"));
    }
    if b.paths.len() > MAX_HUNTS {
        return Err(bad(format!("a campaign runs {MAX_HUNTS} hunts at most")));
    }
    let end = ts(&b.end, "end")?;
    let start = ts(&b.start, "start")?;
    if let (Some(a), Some(z)) = (start, end)
        && a >= z
    {
        return Err(bad("start must be before end"));
    }
    if start.is_none() && b.days.is_some_and(|d| d <= 0.0) {
        return Err(bad("days must be positive"));
    }
    let ai = b.ai == Some(true);
    if ai && !s.conf.raw.get("llm").is_some_and(Value::is_object) {
        return Err(bad("no `llm:` block in config.yaml: the AI needs an LLM provider"));
    }
    let mut runs = Vec::new();
    for p in &b.paths {
        let path = existing(s, p)?;
        let sm = summary(s, &path);
        let name = sm["name"].as_str().unwrap_or_default().to_string();
        runs.push(json!({"path": p, "name": name, "pack": pack(s, &path, &name), "lookback": lookback(&sm), "state": "pending"}));
    }
    let id = uuid::Uuid::now_v7().to_string();
    let name = b.name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).unwrap_or_else(|| format!("Campaign of {}", to_iso(now())));
    let doc = json!({
        "id": id, "name": name, "created": to_iso(now()), "by": by, "status": "running",
        "start": start.map(to_iso), "end": end.map(to_iso), "days": b.days, "runs": runs,
    });
    let mut doc = doc;
    if let Some(sc) = schedule {
        doc["schedule"] = sc;
    }
    if ai {
        doc["ai"] = json!({"enabled": true, "lang": if b.lang.as_deref() == Some("fr") { "fr" } else { "en" }, "state": "pending"});
    }
    write(s, &id, &doc)?;
    let cancel = Arc::new(AtomicBool::new(false));
    s.campaigns.lock().unwrap().insert(id.clone(), cancel.clone());
    tokio::spawn(run_campaign(s.clone(), id.clone(), doc, cancel));
    Ok(id)
}

/// Runs the hunts of a campaign one after the other, writing the journal after each step.
async fn run_campaign(s: Arc<Shared>, id: String, mut doc: Value, cancel: Arc<AtomicBool>) {
    let shared_end = doc["end"].as_str().and_then(parse_iso);
    let shared_start = doc["start"].as_str().and_then(parse_iso);
    let days = doc["days"].as_f64();
    let n = doc["runs"].as_array().map_or(0, Vec::len);
    let mut cancelled = false;
    for i in 0..n {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            for r in doc["runs"].as_array_mut().into_iter().flatten().skip(i) {
                r["state"] = json!("skipped");
            }
            break;
        }
        let path = doc["runs"][i]["path"].as_str().unwrap_or_default().to_string();
        let span = match (shared_start, days) {
            (None, Some(d)) => (d * 86_400.0) as i64,
            _ => doc["runs"][i]["lookback"].as_i64().unwrap_or(DEFAULT_LOOKBACK),
        };
        let end = shared_end.unwrap_or_else(now);
        let start = shared_start.unwrap_or(end - span * SECOND);
        doc["runs"][i]["state"] = json!("running");
        doc["runs"][i]["started"] = json!(to_iso(now()));
        let _ = write(&s, &id, &doc);
        let t0 = std::time::Instant::now();
        let out = run_one(&s, &path, start, end).await;
        let r = &mut doc["runs"][i];
        r["seconds"] = json!((t0.elapsed().as_secs_f64() * 10.0).round() / 10.0);
        r["start"] = json!(to_iso(start));
        r["end"] = json!(to_iso(end));
        match out {
            Ok(v) => {
                let err = v["error"].as_str().or(v["query_error"].as_str()).map(String::from);
                r["state"] = json!(if err.is_some() { "error" } else { "done" });
                r["hits"] = v.get("hits").cloned().unwrap_or(Value::Null);
                r["matches"] = v.get("matches").cloned().unwrap_or(json!(0));
                r["error"] = json!(err);
                let alerts: Vec<Value> = v["alerts"].as_array().into_iter().flatten().take(KEPT_ALERTS).cloned().collect();
                r["alerts"] = Value::Array(alerts);
                r["sample"] = v.get("sample").cloned().unwrap_or(Value::Null);
            }
            Err(e) => {
                r["state"] = json!("error");
                r["error"] = json!(format!("{e:#}"));
            }
        }
        r["ended"] = json!(to_iso(now()));
        let _ = write(&s, &id, &doc);
    }
    if doc["ai"]["enabled"] == true && !cancelled {
        doc = pilot(&s, &id, doc, &cancel).await;
        cancelled = cancel.load(Ordering::Relaxed);
    }
    doc["status"] = json!(if cancelled { "cancelled" } else { "done" });
    doc.as_object_mut().map(|o| o.remove("phase"));
    doc["ended"] = json!(to_iso(now()));
    let _ = write(&s, &id, &doc);
    s.campaigns.lock().unwrap().remove(&id);
}

fn eligible(r: &Value) -> bool {
    r["state"] == "done" && (r["matches"].as_i64().unwrap_or(0) > 0 || r["hits"].as_i64().unwrap_or(0) > 0)
}

/// The LLM investigates the hunts that returned something, a few at a time, then writes the report of the campaign.
/// The journal is written after each step, so the page shows the queries as they run.
async fn pilot(s: &Arc<Shared>, id: &str, mut doc: Value, cancel: &Arc<AtomicBool>) -> Value {
    let Some(llm) = s.conf.raw.get("llm").filter(|v| v.is_object()).cloned() else {
        doc["ai"]["state"] = json!("error");
        doc["ai"]["error"] = json!("no `llm:` block in config.yaml");
        return doc;
    };
    let lang = doc["ai"]["lang"].as_str().unwrap_or("en").to_string();
    let mut order: Vec<usize> = (0..doc["runs"].as_array().map_or(0, Vec::len)).filter(|i| eligible(&doc["runs"][*i])).collect();
    order.sort_by_key(|i| (std::cmp::Reverse(doc["runs"][*i]["matches"].as_i64().unwrap_or(0)), std::cmp::Reverse(doc["runs"][*i]["hits"].as_i64().unwrap_or(0))));
    for (n, i) in order.iter().enumerate() {
        doc["runs"][*i]["ai_state"] = json!(if n < MAX_AI_RUNS { "pending" } else { "skipped" });
        if n >= MAX_AI_RUNS {
            doc["runs"][*i]["ai_reason"] = json!("limit");
        }
    }
    order.truncate(MAX_AI_RUNS);
    doc["phase"] = json!("analysis");
    doc["ai"]["state"] = json!("running");
    doc["ai"]["started"] = json!(to_iso(now()));
    let _ = write(s, id, &doc);
    let doc = Arc::new(Mutex::new(doc));
    let save = |f: &dyn Fn(&mut Value)| {
        let mut d = doc.lock().unwrap();
        f(&mut d);
        let _ = write(s, id, &d);
    };
    futures_util::stream::iter(order.clone())
        .for_each_concurrent(AI_PARALLEL, |i| {
            let (doc, llm, lang) = (doc.clone(), llm.clone(), lang.clone());
            async move {
                let save = |f: &dyn Fn(&mut Value)| {
                    let mut d = doc.lock().unwrap();
                    f(&mut d);
                    let _ = write(s, id, &d);
                };
                if cancel.load(Ordering::Relaxed) {
                    save(&|d| {
                        d["runs"][i]["ai_state"] = json!("skipped");
                        d["runs"][i]["ai_reason"] = json!("cancelled");
                    });
                    return;
                }
                save(&|d| {
                    d["runs"][i]["ai_state"] = json!("running");
                    d["runs"][i]["ai_started"] = json!(to_iso(now()));
                });
                let run = doc.lock().unwrap()["runs"][i].clone();
                let outcome = investigate(s, &llm, &lang, &run, |steps| {
                    save(&|d| d["runs"][i]["ai_live"] = json!(steps));
                })
                .await;
                save(&|d| {
                    let r = &mut d["runs"][i];
                    r.as_object_mut().map(|o| o.remove("ai_live"));
                    match &outcome {
                        Ok(v) => {
                            r["ai_state"] = json!("done");
                            r["ai"] = v.clone();
                        }
                        Err(e) => {
                            r["ai_state"] = json!("error");
                            r["ai_error"] = json!(e);
                        }
                    }
                    r["ai_ended"] = json!(to_iso(now()));
                });
            }
        })
        .await;
    let snapshot = doc.lock().unwrap().clone();
    let items: Vec<Value> = snapshot["runs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["ai_state"] == "done")
        .map(|r| json!({"name": r["name"], "pack": r["pack"], "matches": r["matches"], "hits": r["hits"], "verdict": r["ai"]["verdict"], "severity": r["ai"]["severity"],
            "confidence": r["ai"]["confidence"], "summary": r["ai"]["summary"], "mitre": r["ai"]["mitre"], "iocs": r["ai"]["iocs"]}))
        .collect();
    if cancel.load(Ordering::Relaxed) {
        save(&|d| d["ai"]["state"] = json!("cancelled"));
    } else if items.is_empty() {
        // Nothing to investigate is an answer, not a failure.
        save(&|d| {
            if order.is_empty() {
                d["ai"]["state"] = json!("nothing");
            } else {
                d["ai"]["state"] = json!("error");
                d["ai"]["error"] = json!("no investigation succeeded");
            }
            d["ai"]["ended"] = json!(to_iso(now()));
        });
    } else {
        save(&|d| d["ai"]["state"] = json!("reporting"));
        let name = snapshot["name"].as_str().unwrap_or_default().to_string();
        let r = hunt::report(&llm, &lang, &name, &items).await;
        save(&|d| {
            match &r {
                Ok(v) => {
                    d["ai"]["report"] = v.clone();
                    d["ai"]["state"] = json!("done");
                }
                Err(e) => {
                    d["ai"]["state"] = json!("error");
                    d["ai"]["error"] = json!(format!("report: {e}"));
                }
            }
            d["ai"]["ended"] = json!(to_iso(now()));
        });
    }
    doc.lock().unwrap().clone()
}

/// One hunt run of the journal, investigated by the LLM. `live` receives the steps as they happen.
async fn investigate(s: &Shared, llm: &Value, lang: &str, run: &Value, live: impl Fn(&[Value])) -> Result<Value, String> {
    let path = run["path"].as_str().unwrap_or_default();
    let p = existing(s, path).map_err(|e| e.1)?;
    let rule = crate::rule::load(&p, &s.conf).map_err(|e| format!("{e:#}"))?;
    let (start, end) = (run["start"].as_str().and_then(parse_iso), run["end"].as_str().and_then(parse_iso));
    let (Some(start), Some(end)) = (start, end) else { return Err("the run has no range".into()) };
    let alerts: Vec<Value> = run["alerts"].as_array().cloned().unwrap_or_default();
    let job = Job { rule: &rule, start, end, hits: run["hits"].as_i64(), matches: run["matches"].as_i64().unwrap_or(0), alerts: &alerts, sample: &run["sample"] };
    let progress = Mutex::new(hunt::Progress::default());
    let fut = hunt::investigate(llm, &s.ctx, &job, lang, &progress);
    tokio::pin!(fut);
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
    let mut shown = 0;
    let doc = loop {
        tokio::select! {
            r = &mut fut => break r,
            _ = tick.tick() => {
                let steps = progress.lock().unwrap_or_else(|e| e.into_inner()).steps.clone();
                if steps.len() != shown {
                    shown = steps.len();
                    live(&steps);
                }
            }
        }
    };
    doc.map(Value::Object)
}

async fn run_one(s: &Shared, path: &str, start: Ts, end: Ts) -> anyhow::Result<Value> {
    let p = existing(s, path).map_err(|e| anyhow::anyhow!(e.1))?;
    let rule = crate::rule::load(&p, &s.conf)?;
    crate::testrule::dry_run(&s.conf, &s.ctx.es, rule, start, end).await
}

#[derive(Deserialize)]
pub struct Cancel {
    id: String,
}

pub async fn cancel(State(s): S, Json(b): Json<Cancel>) -> ApiResult {
    load(&s, &b.id)?;
    match s.campaigns.lock().unwrap().get(&b.id) {
        Some(c) => c.store(true, Ordering::Relaxed),
        None => return Err(bad("the campaign is not running")),
    }
    Ok(Json(json!({"ok": true})))
}

pub async fn delete(State(s): S, Query(q): Query<IdQuery>) -> ApiResult {
    let p = file(&s, &q.id)?;
    if s.campaigns.lock().unwrap().contains_key(&q.id) {
        return Err(bad("cancel the campaign before deleting it"));
    }
    std::fs::remove_file(&p).map_err(|_| not_found(format!("no campaign {}", q.id)))?;
    Ok(Json(json!({"ok": true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookback_reads_the_omega_block() {
        assert_eq!(lookback(&json!({"omega": {"lookback": {"days": 30}}})), 30 * 86_400);
        assert_eq!(lookback(&json!({"omega": {"lookback": {"days": 1, "hours": 12}}})), 129_600);
        assert_eq!(lookback(&json!({"omega": {}})), DEFAULT_LOOKBACK);
        assert_eq!(lookback(&json!({"omega": {"lookback": {"days": 0}}})), DEFAULT_LOOKBACK);
    }

    #[test]
    fn totals_count_finished_runs() {
        let v = json!({"runs": [{"state": "done", "matches": 3}, {"state": "error"}, {"state": "pending"}, {"state": "done", "matches": 0}]});
        let t = totals(&v);
        assert_eq!((t["total"].as_u64(), t["finished"].as_u64(), t["matches"].as_i64(), t["hunts_with_matches"].as_u64(), t["errors"].as_u64()), (Some(4), Some(3), Some(3), Some(1), Some(1)));
    }

    #[test]
    fn campaign_ids_cannot_leave_the_folder() {
        assert!(valid_id(&uuid::Uuid::now_v7().to_string()));
        for bad in ["../x", "a/b", "", "a.json", &"a".repeat(41)] {
            assert!(!valid_id(bad), "{bad}");
        }
    }
}
