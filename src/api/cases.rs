//! Alert triage and cases (extension). The triage of an alert is an additive `triage` object on its doc in the
//! writeback index (`status`, `by`, `at`, `note`); the case it belongs to is an additive `case_id`. Cases live in
//! `<writeback_index>_case` (created on first use with `mappings/elastalert_case.json`): the alerts they group,
//! the threat they describe (rules, ATT&CK techniques, observables, first and last seen) and a timeline.

use super::data::{empty_if_missing, hits, index, search, total};
use super::{ApiResult, Shared, bad, not_found, upstream, user};
use crate::time::{now, to_iso};
use axum::Json;
use axum::extract::{Query, State};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

type S = State<Arc<Shared>>;

pub const MAPPING: &str = include_str!("../../mappings/elastalert_case.json");

/// What an analyst says of an alert. `new` removes the triage.
pub const TRIAGE: &[&str] = &["new", "acknowledged", "true_positive", "false_positive", "benign_true_positive"];
const CASE_STATUS: &[&str] = &["open", "in_progress", "closed"];
const SEVERITY: &[&str] = &["low", "medium", "high", "critical"];
/// A case verdict; empty while undecided.
const VERDICT: &[&str] = &["", "true_positive", "false_positive", "benign_true_positive"];
/// The most alerts one call changes or one case holds.
const MAX_ALERTS: usize = 1000;

fn check(v: &str, allowed: &[&str], what: &str) -> ApiResult<()> {
    if allowed.contains(&v) { Ok(()) } else { Err(bad(format!("{what} must be one of {}", allowed.iter().filter(|a| !a.is_empty()).copied().collect::<Vec<_>>().join(", ")))) }
}

/// Doc ids go into URL paths: letters, digits, `-` and `_` only.
fn check_id(id: &str) -> ApiResult<()> {
    if !id.is_empty() && id.len() <= 128 && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) { Ok(()) } else { Err(bad(format!("bad id {id:?}"))) }
}

fn check_ids(ids: &[String]) -> ApiResult<()> {
    if ids.len() > MAX_ALERTS {
        return Err(bad(format!("at most {MAX_ALERTS} alerts at once")));
    }
    ids.iter().try_for_each(|i| check_id(i))
}

fn who() -> String {
    user().unwrap_or_else(|| "API".into())
}

// ---- alert triage ----

/// Runs a painless script over the alert docs `ids` of the writeback index.
async fn update_alerts(s: &Shared, ids: &[String], source: &str, params: Value) -> ApiResult<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    let body = json!({"query": {"ids": {"values": ids}}, "script": {"source": source, "lang": "painless", "params": params}});
    let r = s.ctx.es.post(&format!("{}/_update_by_query?refresh=true&conflicts=proceed", index(s, "")), &body).await.map_err(upstream)?;
    Ok(r["updated"].as_u64().unwrap_or(0))
}

async fn set_triage(s: &Shared, ids: &[String], status: &str, note: &str) -> ApiResult<u64> {
    let t = if status == "new" { Value::Null } else { json!({"status": status, "by": who(), "at": to_iso(now()), "note": note}) };
    update_alerts(s, ids, "if (params.t == null) { ctx._source.remove('triage') } else { ctx._source.triage = params.t }", json!({"t": t})).await
}

async fn set_case(s: &Shared, ids: &[String], case: Option<&str>) -> ApiResult<u64> {
    update_alerts(s, ids, "if (params.c == null) { ctx._source.remove('case_id') } else { ctx._source.case_id = params.c }", json!({"c": case})).await
}

#[derive(Deserialize)]
pub struct Triage {
    ids: Vec<String>,
    status: String,
    #[serde(default)]
    note: String,
}

/// `POST /alerts/triage`: the same triage for many alerts.
pub async fn triage(State(s): S, Json(b): Json<Triage>) -> ApiResult {
    check(&b.status, TRIAGE, "status")?;
    check_ids(&b.ids)?;
    let n = set_triage(&s, &b.ids, &b.status, &b.note).await?;
    Ok(Json(json!({"ok": true, "updated": n})))
}

// ---- cases ----

static ENSURED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
/// Case numbers are handed out one at a time.
static NUMBERS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn case_index(s: &Shared) -> String {
    index(s, "_case")
}

/// Creates the case index with its mapping the first time (`create-index` does not know it).
async fn ensure_index(s: &Shared) -> ApiResult<()> {
    let idx = case_index(s);
    if ENSURED.lock().unwrap_or_else(|e| e.into_inner()).contains(&idx) {
        return Ok(());
    }
    if !s.ctx.es.exists(&idx).await.map_err(upstream)? {
        let mapping: Value = serde_json::from_str(MAPPING).map_err(|e| bad(e.to_string()))?;
        if let Err(e) = s.ctx.es.put(&idx, &json!({"mappings": mapping})).await
            && !format!("{e:#}").contains("resource_already_exists")
        {
            return Err(upstream(e));
        }
    }
    ENSURED.lock().unwrap_or_else(|e| e.into_inner()).push(idx);
    Ok(())
}

async fn load_case(s: &Shared, id: &str) -> ApiResult<Value> {
    check_id(id)?;
    let r = empty_if_missing(s.ctx.es.search(&case_index(s), &json!({"query": {"ids": {"values": [id]}}, "size": 1})).await)?;
    hits(&r).into_iter().next().ok_or_else(|| not_found(format!("no case {id}")))
}

async fn save_case(s: &Shared, id: &str, mut doc: Value) -> ApiResult<Value> {
    if let Some(o) = doc.as_object_mut() {
        o.remove("_id");
        o.insert("updated_at".into(), json!(to_iso(now())));
    }
    s.ctx.es.put(&format!("{}/_doc/{id}?refresh=true", case_index(s)), &doc).await.map_err(upstream)?;
    doc["_id"] = json!(id);
    Ok(doc)
}

fn event(kind: &str, text: impl Into<String>) -> Value {
    json!({"at": to_iso(now()), "by": who(), "kind": kind, "text": text.into()})
}

fn push_event(case: &mut Value, e: Value) {
    if !case["timeline"].is_array() {
        case["timeline"] = json!([]);
    }
    if let Some(a) = case["timeline"].as_array_mut() {
        a.push(e);
    }
}

async fn alert_docs(s: &Shared, ids: &[String]) -> ApiResult<Vec<Value>> {
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let body = json!({"query": {"ids": {"values": ids}}, "size": ids.len().min(MAX_ALERTS), "sort": [{"alert_time": {"order": "desc", "unmapped_type": "date"}}]});
    Ok(hits(&empty_if_missing(search(s, &index(s, ""), &body).await)?))
}

/// The indicators of an alert: its risk objects, the LLM's IOCs, and the match fields that name an address, an
/// account, a host, a domain, a URL or a hash.
pub fn observables(alert: &Value) -> Vec<(String, String, &'static str)> {
    let mut out = vec![];
    for r in alert["risk_objects"].as_array().into_iter().flatten() {
        if let (Some(t), Some(v)) = (r["type"].as_str(), r["value"].as_str()) {
            out.push((t.to_string(), v.to_string(), "risk"));
        }
    }
    for i in alert["match_body"]["llm"]["iocs"].as_array().into_iter().flatten() {
        if let (Some(t), Some(v)) = (i["type"].as_str(), i["value"].as_str()) {
            out.push((t.to_string(), v.to_string(), "llm"));
        }
    }
    let mut flat = vec![];
    flatten("", &alert["match_body"], &mut flat);
    for (k, v) in flat {
        if let Some(t) = field_kind(&k, &v) {
            out.push((t.to_string(), v, "match"));
        }
    }
    out
}

fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                if prefix.is_empty() && (k.starts_with('_') || k == "llm") {
                    continue;
                }
                flatten(&if prefix.is_empty() { k.clone() } else { format!("{prefix}_{k}") }, x, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| flatten(prefix, x, out)),
        Value::String(s) => out.push((prefix.to_lowercase().replace('.', "_"), s.clone())),
        _ => {}
    }
}

fn field_kind(key: &str, v: &str) -> Option<&'static str> {
    let v = v.trim();
    // `host_ip` lists the interfaces of the host that logged; `gl2_*` are Graylog's own fields.
    if v.is_empty() || v == "-" || v.len() > 512 || key.contains(',') || key.starts_with("gl2_") || key == "host_ip" {
        return None;
    }
    let last = key.rsplit('_').next().unwrap_or(key);
    if last == "ip" || key.ends_with("_address") || key.ends_with("_addr") {
        let ip: std::net::IpAddr = v.parse().ok()?;
        let local = match ip {
            std::net::IpAddr::V4(a) => a.is_loopback() || a.is_link_local() || a.is_unspecified(),
            std::net::IpAddr::V6(a) => a.is_loopback() || a.is_unspecified() || (a.segments()[0] & 0xffc0) == 0xfe80,
        };
        return (!local).then_some("ip");
    }
    if matches!(last, "md5" | "sha1" | "sha256" | "sha512" | "hash" | "imphash") && v.chars().all(|c| c.is_ascii_hexdigit()) && v.len() >= 32 {
        return Some("hash");
    }
    if key.ends_with("user_name") || key.ends_with("username") || matches!(key, "user" | "account_name" | "subject_user_name" | "target_user_name") {
        return Some("user");
    }
    if key.ends_with("hostname") || matches!(key, "host_name" | "host" | "computer_name" | "computer" | "workstation_name" | "agent_name" | "source" | "gl2_remote_hostname") {
        return Some("host");
    }
    if matches!(key, "url" | "url_full" | "url_original" | "http_url" | "request_url") {
        return Some("url");
    }
    if matches!(key, "domain" | "dns_question_name" | "url_domain" | "server_name" | "http_host" | "tls_server_name" | "destination_domain") {
        return Some("domain");
    }
    None
}

/// Rules, ATT&CK techniques and tactics, observables, first and last seen, recomputed from the case's alerts.
/// Observables added by hand (`source: manual`) stay.
fn summarize(case: &mut Value, alerts: &[Value]) {
    let mut rules = std::collections::BTreeSet::new();
    let (mut techniques, mut tactics) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
    let mut obs: BTreeMap<(String, String), (u64, &'static str)> = BTreeMap::new();
    let (mut first, mut last): (Option<String>, Option<String>) = (None, None);
    for a in alerts {
        if let Some(r) = a["rule_name"].as_str() {
            rules.insert(r.to_string());
        }
        for (k, set) in [("techniques", &mut techniques), ("tactics", &mut tactics)] {
            set.extend(a["mitre_attack"][k].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from));
        }
        for t in a["match_body"]["llm"]["mitre"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            techniques.insert(t.to_string());
        }
        // Each indicator counts once per alert.
        let mut seen = std::collections::BTreeSet::new();
        for (t, v, src) in observables(a) {
            if seen.insert((t.clone(), v.clone())) {
                let e = obs.entry((t, v)).or_insert((0, src));
                e.0 += 1;
            }
        }
        let ts = a["match_time"].as_str().or(a["alert_time"].as_str()).map(String::from);
        if let Some(ts) = ts {
            if first.as_ref().is_none_or(|f| ts < *f) {
                first = Some(ts.clone());
            }
            if last.as_ref().is_none_or(|l| ts > *l) {
                last = Some(ts);
            }
        }
    }
    let manual: Vec<Value> = case["observables"].as_array().into_iter().flatten().filter(|o| o["source"] == "manual").cloned().collect();
    let mut list: Vec<Value> = manual.clone();
    let mut auto: Vec<_> = obs.into_iter().filter(|((t, v), _)| !manual.iter().any(|m| m["type"] == t.as_str() && m["value"] == v.as_str())).collect();
    auto.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.cmp(&b.0)));
    list.extend(auto.into_iter().take(200).map(|((t, v), (n, src))| json!({"type": t, "value": v, "count": n, "source": src})));
    case["rules"] = json!(rules);
    case["mitre"] = json!({"techniques": techniques, "tactics": tactics});
    case["observables"] = json!(list);
    case["first_seen"] = json!(first);
    case["last_seen"] = json!(last);
}

fn alert_ids(case: &Value) -> Vec<String> {
    case["alert_ids"].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect()
}

#[derive(Deserialize)]
pub struct CaseQuery {
    /// One status or several separated by commas.
    status: Option<String>,
    severity: Option<String>,
    q: Option<String>,
    /// The cases that hold this alert.
    alert: Option<String>,
    size: Option<u64>,
    offset: Option<u64>,
}

/// `GET /cases`: newest change first, with the count per status.
pub async fn list(State(s): S, Query(q): Query<CaseQuery>) -> ApiResult {
    let mut filter = vec![];
    if let Some(st) = q.status.as_deref().filter(|x| !x.is_empty()) {
        filter.push(json!({"terms": {"status": st.split(',').collect::<Vec<_>>()}}));
    }
    if let Some(sev) = q.severity.as_deref().filter(|x| !x.is_empty()) {
        filter.push(json!({"terms": {"severity": sev.split(',').collect::<Vec<_>>()}}));
    }
    if let Some(a) = q.alert.as_deref().filter(|x| !x.is_empty()) {
        filter.push(json!({"term": {"alert_ids": a}}));
    }
    let mut must = vec![];
    if let Some(text) = q.q.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        let pat = format!("*{}*", text.replace(['*', '?', '\\'], ""));
        let mut should = vec![
            json!({"match": {"title": text}}),
            json!({"wildcard": {"title.keyword": {"value": pat, "case_insensitive": true}}}),
            json!({"match": {"description": text}}),
            json!({"term": {"observables.value": text}}),
            json!({"term": {"rules": text}}),
            json!({"term": {"tags": text}}),
            json!({"term": {"mitre.techniques": text.to_uppercase()}}),
        ];
        if let Ok(n) = text.trim_start_matches('#').parse::<u64>() {
            should.push(json!({"term": {"number": n}}));
        }
        must.push(json!({"bool": {"should": should, "minimum_should_match": 1}}));
    }
    let size = q.size.unwrap_or(50).min(500);
    let body = json!({
        "query": {"bool": {"filter": filter, "must": must}},
        "sort": [{"updated_at": {"order": "desc", "unmapped_type": "date"}}],
        "size": size,
        "from": q.offset.unwrap_or(0).min(10_000 - size),
        "track_total_hits": true,
        "_source": {"excludes": ["timeline"]},
        "aggs": {"status": {"terms": {"field": "status", "size": 10}}, "severity": {"terms": {"field": "severity", "size": 10}}},
    });
    let r = empty_if_missing(s.ctx.es.search(&case_index(&s), &body).await)?;
    let counts = |k: &str| -> Map<String, Value> { r["aggregations"][k]["buckets"].as_array().into_iter().flatten().filter_map(|b| Some((b["key"].as_str()?.to_string(), b["doc_count"].clone()))).collect() };
    let cases: Vec<Value> = hits(&r)
        .into_iter()
        .map(|mut c| {
            c["alert_count"] = json!(c["alert_ids"].as_array().map_or(0, Vec::len));
            if let Some(o) = c.as_object_mut() {
                o.remove("alert_ids");
            }
            c
        })
        .collect();
    Ok(Json(json!({"total": total(&r), "cases": cases, "by_status": counts("status"), "by_severity": counts("severity")})))
}

#[derive(Deserialize)]
pub struct IdQuery {
    id: String,
}

/// `GET /case?id=`: the case and its alerts.
pub async fn read(State(s): S, Query(q): Query<IdQuery>) -> ApiResult {
    let case = load_case(&s, &q.id).await?;
    let alerts = alert_docs(&s, &alert_ids(&case)).await?;
    Ok(Json(json!({"case": case, "alerts": alerts})))
}

#[derive(Deserialize)]
pub struct NewCase {
    title: String,
    #[serde(default)]
    description: String,
    severity: Option<String>,
    #[serde(default)]
    assignee: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    alert_ids: Vec<String>,
}

/// `POST /cases`: a new case, `open`, numbered, with the alerts given (they leave any other case).
pub async fn create(State(s): S, Json(b): Json<NewCase>) -> ApiResult {
    let title = b.title.trim();
    if title.is_empty() {
        return Err(bad("title is empty"));
    }
    let severity = b.severity.unwrap_or_else(|| "medium".into());
    check(&severity, SEVERITY, "severity")?;
    check_ids(&b.alert_ids)?;
    ensure_index(&s).await?;
    let mut ids = b.alert_ids.clone();
    ids.dedup();
    let alerts = alert_docs(&s, &ids).await?;
    let ids: Vec<String> = alerts.iter().filter_map(|a| a["_id"].as_str().map(String::from)).collect();
    let _guard = NUMBERS.lock().await;
    let r = empty_if_missing(s.ctx.es.search(&case_index(&s), &json!({"size": 0, "aggs": {"n": {"max": {"field": "number"}}}})).await)?;
    let number = r["aggregations"]["n"]["value"].as_f64().unwrap_or(0.0) as u64 + 1;
    let t = to_iso(now());
    let mut case = json!({
        "@timestamp": t, "created_at": t, "created_by": who(), "number": number,
        "title": title, "description": b.description, "status": "open", "severity": severity, "verdict": "",
        "assignee": b.assignee.trim(), "tags": b.tags, "alert_ids": ids, "observables": [], "timeline": [],
    });
    summarize(&mut case, &alerts);
    push_event(&mut case, event("created", format!("#{number} {title}")));
    if !ids.is_empty() {
        push_event(&mut case, event("alerts_added", ids.len().to_string()));
    }
    let id = crate::writeback::Writeback::new_id();
    let case = save_case(&s, &id, case).await?;
    drop(_guard);
    detach_from_others(&s, &id, &alerts).await?;
    set_case(&s, &ids, Some(&id)).await?;
    Ok(Json(json!({"ok": true, "case": case})))
}

/// Alerts that join a case leave the case they were in.
async fn detach_from_others(s: &Shared, keep: &str, alerts: &[Value]) -> ApiResult<()> {
    let mut by_case: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for a in alerts {
        if let (Some(c), Some(id)) = (a["case_id"].as_str(), a["_id"].as_str())
            && c != keep
        {
            by_case.entry(c.to_string()).or_default().push(id.to_string());
        }
    }
    for (cid, gone) in by_case {
        let Ok(mut other) = load_case(s, &cid).await else { continue };
        let left: Vec<String> = alert_ids(&other).into_iter().filter(|i| !gone.contains(i)).collect();
        other["alert_ids"] = json!(left);
        let docs = alert_docs(s, &left).await?;
        summarize(&mut other, &docs);
        push_event(&mut other, event("alerts_moved", gone.len().to_string()));
        save_case(s, &cid, other).await?;
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct CaseUpdate {
    id: String,
    title: Option<String>,
    description: Option<String>,
    status: Option<String>,
    severity: Option<String>,
    verdict: Option<String>,
    assignee: Option<String>,
    tags: Option<Vec<String>>,
}

/// `PUT /case`: changes the fields given, each change in the timeline. A case closed with a verdict gives that
/// verdict to its alerts as their triage.
pub async fn update(State(s): S, Json(b): Json<CaseUpdate>) -> ApiResult {
    let mut case = load_case(&s, &b.id).await?;
    let changed = |case: &mut Value, k: &str, v: Value| {
        if case[k] != v {
            let text = match &v {
                Value::String(x) if k == "description" => x.chars().take(80).collect(),
                Value::String(x) => x.clone(),
                x => x.to_string(),
            };
            case[k] = v;
            push_event(case, event(k, text));
            true
        } else {
            false
        }
    };
    if let Some(t) = b.title.as_deref().map(str::trim) {
        if t.is_empty() {
            return Err(bad("title is empty"));
        }
        changed(&mut case, "title", json!(t));
    }
    if let Some(d) = b.description {
        changed(&mut case, "description", json!(d));
    }
    if let Some(sev) = b.severity {
        check(&sev, SEVERITY, "severity")?;
        changed(&mut case, "severity", json!(sev));
    }
    if let Some(v) = b.verdict {
        check(&v, VERDICT, "verdict")?;
        changed(&mut case, "verdict", json!(v));
    }
    if let Some(a) = b.assignee {
        changed(&mut case, "assignee", json!(a.trim()));
    }
    if let Some(tags) = b.tags {
        let mut tags: Vec<String> = tags.into_iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
        tags.dedup();
        changed(&mut case, "tags", json!(tags));
    }
    let mut closing = false;
    if let Some(st) = b.status {
        check(&st, CASE_STATUS, "status")?;
        if changed(&mut case, "status", json!(st)) {
            closing = st == "closed";
            case["closed_at"] = if closing { json!(to_iso(now())) } else { Value::Null };
        }
    }
    let verdict = case["verdict"].as_str().unwrap_or_default().to_string();
    let case = save_case(&s, &b.id, case).await?;
    if closing && !verdict.is_empty() {
        set_triage(&s, &alert_ids(&case), &verdict, &format!("case #{}", case["number"])).await?;
    }
    Ok(Json(json!({"ok": true, "case": case})))
}

/// `DELETE /case?id=`: the alerts stay, without their case.
pub async fn delete(State(s): S, Query(q): Query<IdQuery>) -> ApiResult {
    let case = load_case(&s, &q.id).await?;
    set_case(&s, &alert_ids(&case), None).await?;
    s.ctx.es.delete(&format!("{}/_doc/{}?refresh=true", case_index(&s), q.id)).await.map_err(upstream)?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
pub struct Comment {
    id: String,
    text: String,
}

/// `POST /case/comment`.
pub async fn comment(State(s): S, Json(b): Json<Comment>) -> ApiResult {
    let text = b.text.trim();
    if text.is_empty() {
        return Err(bad("comment is empty"));
    }
    let mut case = load_case(&s, &b.id).await?;
    push_event(&mut case, event("comment", text));
    let case = save_case(&s, &b.id, case).await?;
    Ok(Json(json!({"ok": true, "case": case})))
}

#[derive(Deserialize)]
pub struct CaseAlerts {
    id: String,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

/// `POST /case/alerts`: adds and removes alerts; the threat summary is recomputed.
pub async fn alerts(State(s): S, Json(b): Json<CaseAlerts>) -> ApiResult {
    check_ids(&b.add)?;
    check_ids(&b.remove)?;
    let mut case = load_case(&s, &b.id).await?;
    let mut ids = alert_ids(&case);
    let added_docs = alert_docs(&s, &b.add).await?;
    let added: Vec<String> = added_docs.iter().filter_map(|a| a["_id"].as_str().map(String::from)).filter(|i| !ids.contains(i)).collect();
    let removed: Vec<String> = b.remove.iter().filter(|i| ids.contains(i)).cloned().collect();
    ids.retain(|i| !removed.contains(i));
    ids.extend(added.iter().cloned());
    if ids.len() > MAX_ALERTS {
        return Err(bad(format!("a case holds at most {MAX_ALERTS} alerts")));
    }
    case["alert_ids"] = json!(ids);
    let docs = alert_docs(&s, &ids).await?;
    summarize(&mut case, &docs);
    if !added.is_empty() {
        push_event(&mut case, event("alerts_added", added.len().to_string()));
    }
    if !removed.is_empty() {
        push_event(&mut case, event("alerts_removed", removed.len().to_string()));
    }
    let case = save_case(&s, &b.id, case).await?;
    detach_from_others(&s, &b.id, &added_docs).await?;
    set_case(&s, &added, Some(&b.id)).await?;
    set_case(&s, &removed, None).await?;
    Ok(Json(json!({"ok": true, "case": case})))
}

#[derive(Deserialize)]
pub struct Observable {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Deserialize)]
pub struct CaseObservables {
    id: String,
    #[serde(default)]
    add: Vec<Observable>,
    #[serde(default)]
    remove: Vec<Observable>,
}

/// `POST /case/observables`: indicators added or removed by hand.
pub async fn observables_edit(State(s): S, Json(b): Json<CaseObservables>) -> ApiResult {
    let mut case = load_case(&s, &b.id).await?;
    let mut list: Vec<Value> = case["observables"].as_array().cloned().unwrap_or_default();
    for o in &b.remove {
        list.retain(|x| !(x["type"] == o.kind.as_str() && x["value"] == o.value.as_str()));
        push_event(&mut case, event("observable_removed", format!("{}: {}", o.kind, o.value)));
    }
    for o in &b.add {
        let (t, v) = (o.kind.trim(), o.value.trim());
        if t.is_empty() || v.is_empty() {
            return Err(bad("an observable needs a type and a value"));
        }
        list.retain(|x| !(x["type"] == t && x["value"] == v));
        list.insert(0, json!({"type": t, "value": v, "count": 0, "source": "manual"}));
        push_event(&mut case, event("observable_added", format!("{t}: {v}")));
    }
    case["observables"] = json!(list);
    let case = save_case(&s, &b.id, case).await?;
    Ok(Json(json!({"ok": true, "case": case})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observables_from_an_alert() {
        let a = json!({
            "risk_objects": [{"type": "host", "value": "web01", "score": 20}],
            "match_body": {
                "_id": "x", "source_ip": "10.0.0.6", "destination_ip": "not an ip", "user_name": "root", "host_hostname": "pve01", "host_ip": ["198.51.100.1"], "gl2_remote_ip": "192.168.2.252", "client_ip": "fe80::1",
                "file_hash_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "process_pid": "-",
                "url": {"full": "http://evil/x"}, "event_category": ["process"],
                "llm": {"iocs": [{"type": "ip", "value": "1.2.3.4"}]},
            },
        });
        let got: Vec<(String, String)> = observables(&a).into_iter().map(|(t, v, _)| (t, v)).collect();
        for want in [("host", "web01"), ("ip", "1.2.3.4"), ("ip", "10.0.0.6"), ("user", "root"), ("host", "pve01"), ("url", "http://evil/x")] {
            assert!(got.contains(&(want.0.into(), want.1.into())), "{want:?} not in {got:?}");
        }
        assert!(got.iter().any(|(t, _)| t == "hash"));
        assert!(!got.iter().any(|(_, v)| ["not an ip", "-", "process", "198.51.100.1", "192.168.2.252", "fe80::1"].contains(&v.as_str())), "{got:?}");
    }

    #[test]
    fn summary_keeps_manual_observables() {
        let mut case = json!({"observables": [{"type": "ip", "value": "9.9.9.9", "source": "manual"}]});
        let alerts = [
            json!({"rule_name": "r1", "match_time": "2026-12-14T10:00:00Z", "mitre_attack": {"techniques": ["T1105"], "tactics": ["execution"]}, "match_body": {"source_ip": "10.0.0.6"}}),
            json!({"rule_name": "r2", "match_time": "2026-12-14T09:00:00Z", "match_body": {"source_ip": "10.0.0.6", "llm": {"mitre": ["T1059.004"]}}}),
        ];
        summarize(&mut case, &alerts);
        assert_eq!(case["rules"], json!(["r1", "r2"]));
        assert_eq!(case["mitre"]["techniques"], json!(["T1059.004", "T1105"]));
        assert_eq!(case["first_seen"], "2026-12-14T09:00:00Z");
        assert_eq!(case["last_seen"], "2026-12-14T10:00:00Z");
        assert_eq!(case["observables"][0]["value"], "9.9.9.9");
        assert_eq!(case["observables"][1], json!({"type": "ip", "value": "10.0.0.6", "count": 2, "source": "match"}));
    }

    #[test]
    fn ids_are_safe_in_paths() {
        assert!(check_id("01a27424-1642-7475-bc05-8c38b52b0418").is_ok());
        assert!(check_id("abc_DEF-1").is_ok());
        assert!(check_id("../x").is_err());
        assert!(check_id("a?b").is_err());
        assert!(check_id("").is_err());
    }
}
