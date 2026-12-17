//! Scheduled hunting campaigns: a campaign (the same options as `POST /campaigns`, with or without the AI) that starts
//! once at a given time, or again and again every N hours, days or weeks. One JSON file per schedule in
//! `<history>/schedules`; a task of the API server starts the campaigns that are due, and each campaign it starts
//! carries `schedule: {id, name}` in its journal.

use super::hunts::{MAX_HUNTS, NewCampaign, start_campaign, valid_id};
use super::rules::existing;
use super::{ApiResult, Shared, bad, not_found};
use crate::time::{Dur, SECOND, Ts, now, parse_iso, to_iso};
use axum::Json;
use axum::extract::{Query, State};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type S = State<Arc<Shared>>;

/// One writer at a time: the scheduler task and the handlers edit the same files.
static LOCK: Mutex<()> = Mutex::new(());
/// How often the scheduler looks for a due schedule.
const TICK: Duration = Duration::from_secs(20);
/// A one-off schedule that is later than this when the daemon looks at it (it was down) is given up, not run.
const MISSED: Dur = 86_400 * SECOND;
/// Shortest interval of a repeated schedule.
const MIN_STEP: Dur = 3600 * SECOND;

fn dir(s: &Shared) -> PathBuf {
    s.history.join("schedules")
}

fn file(s: &Shared, id: &str) -> ApiResult<PathBuf> {
    if !valid_id(id) {
        return Err(bad("bad schedule id"));
    }
    Ok(dir(s).join(format!("{id}.json")))
}

fn read_file(path: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn write(s: &Shared, doc: &Value) -> anyhow::Result<()> {
    let id = doc["id"].as_str().unwrap_or_default();
    let p = file(s, id).map_err(|e| anyhow::anyhow!(e.1))?;
    std::fs::create_dir_all(dir(s))?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(doc)?)?;
    std::fs::rename(&tmp, &p)?;
    Ok(())
}

fn load(s: &Shared, id: &str) -> ApiResult<Value> {
    read_file(&file(s, id)?).ok_or_else(|| not_found(format!("no schedule {id}")))
}

fn all(s: &Shared) -> Vec<Value> {
    let mut out: Vec<Value> = std::fs::read_dir(dir(s)).into_iter().flatten().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "json")).filter_map(|e| read_file(&e.path())).collect();
    // The next to run first, then the ones with nothing left to run, the newest first.
    out.sort_by(|a, b| match (a["next_run"].as_str(), b["next_run"].as_str()) {
        (Some(x), Some(y)) => x.cmp(y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        _ => b["created"].as_str().cmp(&a["created"].as_str()),
    });
    out
}

#[derive(Deserialize, Clone)]
pub struct Every {
    n: u32,
    unit: String,
}

/// The interval of a repeated schedule.
fn step(e: &Every) -> Result<Dur, String> {
    let unit: Dur = match e.unit.as_str() {
        "hours" => 3600,
        "days" => 86_400,
        "weeks" => 604_800,
        u => return Err(format!("unit must be hours, days or weeks, not {u}")),
    };
    let d = i64::from(e.n) * unit * SECOND;
    if e.n == 0 || d < MIN_STEP {
        return Err("the interval is at least 1 hour".into());
    }
    Ok(d)
}

/// The first run of a repeated schedule anchored at `anchor` that is after `now`.
fn next_after(anchor: Ts, step: Dur, now: Ts) -> Ts {
    if anchor > now { anchor } else { anchor + ((now - anchor) / step + 1) * step }
}

pub async fn list(State(s): S) -> ApiResult {
    Ok(Json(json!({"schedules": all(&s)})))
}

#[derive(Deserialize)]
pub struct NewSchedule {
    name: Option<String>,
    paths: Vec<String>,
    /// Range of every hunt; without it each hunt runs over its own `omega.lookback`.
    days: Option<f64>,
    ai: Option<bool>,
    lang: Option<String>,
    /// `once` or `repeat`.
    kind: String,
    /// When it runs (once), or when the first run is and which time of the interval the next ones keep (repeat).
    at: String,
    every: Option<Every>,
}

pub async fn create(State(s): S, Json(b): Json<NewSchedule>) -> ApiResult {
    if b.paths.is_empty() {
        return Err(bad("a schedule needs at least one hunt"));
    }
    if b.paths.len() > MAX_HUNTS {
        return Err(bad(format!("a campaign runs {MAX_HUNTS} hunts at most")));
    }
    if b.days.is_some_and(|d| d <= 0.0) {
        return Err(bad("days must be positive"));
    }
    for p in &b.paths {
        existing(&s, p)?;
    }
    let ai = b.ai == Some(true);
    if ai && !s.conf.raw.get("llm").is_some_and(Value::is_object) {
        return Err(bad("no `llm:` block in config.yaml: the AI needs an LLM provider"));
    }
    let at = parse_iso(&b.at).ok_or_else(|| bad(format!("at is not an ISO8601 timestamp: {}", b.at)))?;
    if at < now() - 60 * SECOND {
        return Err(bad("the date is in the past"));
    }
    let every = match b.kind.as_str() {
        "once" => None,
        "repeat" => {
            let e = b.every.clone().ok_or_else(|| bad("a repeated schedule needs `every`"))?;
            step(&e).map_err(bad)?;
            Some(e)
        }
        k => return Err(bad(format!("kind must be once or repeat, not {k}"))),
    };
    let id = uuid::Uuid::now_v7().to_string();
    let name = b.name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).unwrap_or_else(|| format!("Schedule of {}", to_iso(now())));
    let doc = json!({
        "id": id, "name": name, "created": to_iso(now()), "by": super::user(), "enabled": true,
        "paths": b.paths, "days": b.days, "ai": ai, "lang": if b.lang.as_deref() == Some("fr") { "fr" } else { "en" },
        "kind": b.kind, "at": to_iso(at), "every": every.map(|e| json!({"n": e.n, "unit": e.unit})),
        "next_run": to_iso(at), "last_run": null, "last_campaign": null, "last_error": null, "runs": 0,
    });
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    write(&s, &doc)?;
    Ok(Json(json!({"ok": true, "id": id})))
}

#[derive(Deserialize)]
pub struct Enable {
    id: String,
    enabled: bool,
}

pub async fn enable(State(s): S, Json(b): Json<Enable>) -> ApiResult {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut doc = load(&s, &b.id)?;
    if b.enabled {
        let anchor = doc["at"].as_str().and_then(parse_iso).unwrap_or_else(now);
        let next = match doc["every"].as_object().and_then(|e| serde_json::from_value::<Every>(Value::Object(e.clone())).ok()) {
            Some(e) => Some(next_after(anchor, step(&e).map_err(bad)?, now())),
            None if doc["last_run"].is_null() && anchor > now() => Some(anchor),
            None => None,
        };
        let Some(next) = next else { return Err(bad("this one-off schedule has already run or its date has passed: create a new one")) };
        doc["next_run"] = json!(to_iso(next));
    } else {
        doc["next_run"] = Value::Null;
    }
    doc["enabled"] = json!(b.enabled);
    write(&s, &doc)?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
pub struct IdQuery {
    id: String,
}

pub async fn delete(State(s): S, Query(q): Query<IdQuery>) -> ApiResult {
    let p = file(&s, &q.id)?;
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::fs::remove_file(&p).map_err(|_| not_found(format!("no schedule {}", q.id)))?;
    Ok(Json(json!({"ok": true})))
}

/// Starts the campaign of a schedule. The hunts that were deleted since are left out.
fn launch(s: &Arc<Shared>, doc: &Value, by: Option<String>) -> Result<String, String> {
    let paths: Vec<String> = doc["paths"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|p| existing(s, p).is_ok()).map(String::from).collect();
    let name = doc["name"].as_str().unwrap_or("Schedule");
    let nc = NewCampaign {
        name: Some(format!("{name} · {}", to_iso(now()).get(..16).unwrap_or("").replace('T', " "))),
        paths,
        start: None,
        end: None,
        days: doc["days"].as_f64(),
        ai: Some(doc["ai"] == true),
        lang: doc["lang"].as_str().map(String::from),
    };
    start_campaign(s, nc, by, Some(json!({"id": doc["id"], "name": name}))).map_err(|e| e.1)
}

#[derive(Deserialize)]
pub struct Run {
    id: String,
}

/// Starts the campaign now, whatever the planning says; the planning is not changed.
pub async fn run_now(State(s): S, Json(b): Json<Run>) -> ApiResult {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut doc = load(&s, &b.id)?;
    let id = launch(&s, &doc, super::user()).map_err(bad)?;
    doc["last_run"] = json!(to_iso(now()));
    doc["last_campaign"] = json!(id);
    doc["last_error"] = Value::Null;
    write(&s, &doc)?;
    Ok(Json(json!({"ok": true, "id": id})))
}

/// Starts the campaigns that are due and moves each schedule to its next run.
fn tick(s: &Arc<Shared>) {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t = now();
    for mut doc in all(s) {
        let due = doc["enabled"] == true && doc["next_run"].as_str().and_then(parse_iso).is_some_and(|n| n <= t);
        if !due {
            continue;
        }
        let planned = doc["next_run"].as_str().and_then(parse_iso).unwrap_or(t);
        let every = doc["every"].as_object().and_then(|e| serde_json::from_value::<Every>(Value::Object(e.clone())).ok());
        if every.is_none() && t - planned > MISSED {
            doc["enabled"] = json!(false);
            doc["next_run"] = Value::Null;
            doc["last_error"] = json!("missed: the daemon was not running at that time");
        } else {
            match launch(s, &doc, Some("schedule".into())) {
                Ok(id) => {
                    log::info!("Schedule {}: campaign {id} started", doc["name"].as_str().unwrap_or(""));
                    doc["last_campaign"] = json!(id);
                    doc["last_error"] = Value::Null;
                }
                Err(e) => {
                    log::warn!("Schedule {}: {e}", doc["name"].as_str().unwrap_or(""));
                    doc["last_error"] = json!(e);
                }
            }
            doc["last_run"] = json!(to_iso(t));
            doc["runs"] = json!(doc["runs"].as_u64().unwrap_or(0) + 1);
            // A repeated schedule keeps its rhythm (and runs once for the runs it missed); a one-off one is over.
            match every.and_then(|e| step(&e).ok()) {
                Some(st) => doc["next_run"] = json!(to_iso(next_after(doc["at"].as_str().and_then(parse_iso).unwrap_or(planned), st, t))),
                None => {
                    doc["enabled"] = json!(false);
                    doc["next_run"] = Value::Null;
                }
            }
        }
        if let Err(e) = write(s, &doc) {
            log::error!("Schedule {}: cannot write the file: {e:#}", doc["name"].as_str().unwrap_or(""));
        }
    }
}

/// The task that starts the scheduled campaigns.
pub fn spawn(s: Arc<Shared>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(TICK).await;
            tick(&s);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals() {
        let e = |n, u: &str| Every { n, unit: u.into() };
        assert_eq!(step(&e(1, "weeks")), Ok(604_800 * SECOND));
        assert_eq!(step(&e(12, "hours")), Ok(43_200 * SECOND));
        assert!(step(&e(0, "days")).is_err());
        assert!(step(&e(1, "minutes")).is_err());
    }

    #[test]
    fn a_repeated_schedule_keeps_its_rhythm() {
        let (anchor, day) = (1_000 * SECOND, 86_400 * SECOND);
        // Not started yet: the anchor itself.
        assert_eq!(next_after(anchor, day, anchor - SECOND), anchor);
        // Just run: the next one is a step later, never now.
        assert_eq!(next_after(anchor, day, anchor), anchor + day);
        // Missed three runs: one run, then back on the rhythm.
        assert_eq!(next_after(anchor, day, anchor + 3 * day + 5 * SECOND), anchor + 4 * day);
    }
}
