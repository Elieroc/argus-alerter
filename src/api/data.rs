//! What the daemon wrote: alerts, statistics, silences and errors from the writeback indices, and the live feed.

use super::{ApiResult, Shared, bad, not_found, upstream};
use crate::rule;
use crate::time::{SECOND, now, parse_iso, to_iso};
use axum::Json;
use axum::extract::{Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use serde::Deserialize;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;

type S = State<Arc<Shared>>;

pub(super) fn index(s: &Shared, suffix: &str) -> String {
    format!("{}{suffix}", s.conf.writeback_index)
}

/// A missing index (nothing written yet) reads as no documents.
pub(super) fn empty_if_missing(r: anyhow::Result<Value>) -> ApiResult<Value> {
    match r {
        Ok(v) => Ok(v),
        Err(e) if format!("{e:#}").contains("index_not_found") => Ok(json!({"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {}})),
        Err(e) => Err(upstream(e)),
    }
}

pub(super) fn hits(v: &Value) -> Vec<Value> {
    v["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|h| {
            let mut d = h["_source"].clone();
            d["_id"] = h["_id"].clone();
            d
        })
        .collect()
}

pub(super) fn total(v: &Value) -> u64 {
    v["hits"]["total"]["value"].as_u64().or_else(|| v["hits"]["total"].as_u64()).unwrap_or(0)
}

// ---- keyword fields ----

/// The fields the API filters, sorts or aggregates on as exact values.
const EXACT: &[&str] = &["rule_name", "alert_info.type", "alerters_sent", "aggregate_id", "alert_exception", "triage.status", "case_id", "llm_verdict", "risk_objects.value", "mitre_attack.techniques", "alert_subject"];

/// Exact field -> the field to query, per writeback index. `create-index` maps these fields as `keyword`; an index
/// that Elasticsearch / OpenSearch created on its own (dynamic mapping) has them as `text` with a `.keyword` sub-field.
type FieldMap = Vec<(String, String)>;
static KEYWORDS: std::sync::Mutex<Option<std::collections::HashMap<String, FieldMap>>> = std::sync::Mutex::new(None);

async fn keyword_fields(s: &Shared, idx: &str) -> Vec<(String, String)> {
    if let Some(m) = KEYWORDS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(idx)) {
        return m.clone();
    }
    let Ok(r) = s.ctx.es.get(&format!("{idx}/_mapping/field/{}", EXACT.join(","))).await else { return vec![] };
    let mut out = vec![];
    for f in EXACT {
        let leaf = f.rsplit('.').next().unwrap_or(f);
        let m = r.as_object().into_iter().flat_map(|o| o.values()).map(|i| &i["mappings"][*f]["mapping"][leaf]).find(|m| m.is_object());
        if let Some(m) = m
            && m["type"] == "text"
            && let Some((sub, _)) = m["fields"].as_object().into_iter().flatten().find(|(_, v)| v["type"] == "keyword")
        {
            out.push((f.to_string(), format!("{f}.{sub}")));
        }
    }
    // An index not created yet is looked up again next time.
    if r.as_object().is_some_and(|o| !o.is_empty()) {
        KEYWORDS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_default().insert(idx.to_string(), out.clone());
    }
    out
}

/// Points the exact-value clauses of a search body (`term`, `terms`, `wildcard`, `prefix`, `sort`, `terms` and
/// `cardinality` aggregations) at the keyword fields.
fn use_keywords(v: &mut Value, map: &[(String, String)]) {
    let rename = |o: &mut serde_json::Map<String, Value>| {
        for (from, to) in map {
            if let Some(x) = o.remove(from) {
                o.insert(to.clone(), x);
            }
        }
    };
    match v {
        Value::Object(o) => {
            for (k, x) in o.iter_mut() {
                match (k.as_str(), &mut *x) {
                    ("terms" | "cardinality", Value::Object(inner)) if inner.contains_key("field") => {
                        if let Some(Value::String(f)) = inner.get_mut("field")
                            && let Some((_, to)) = map.iter().find(|(from, _)| from == f)
                        {
                            *f = to.clone();
                        }
                    }
                    ("term" | "terms" | "wildcard" | "prefix", Value::Object(inner)) => rename(inner),
                    ("sort", Value::Array(items)) => items.iter_mut().filter_map(Value::as_object_mut).for_each(rename),
                    _ => {}
                }
                use_keywords(x, map);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| use_keywords(x, map)),
        _ => {}
    }
}

/// A search of a writeback index, with the exact-value fields pointed at their keyword form.
pub(super) async fn search(s: &Shared, idx: &str, body: &Value) -> anyhow::Result<Value> {
    let map = keyword_fields(s, idx).await;
    let mut body = body.clone();
    use_keywords(&mut body, &map);
    s.ctx.es.search(idx, &body).await
}

// ---- alerts ----

#[derive(Deserialize)]
pub struct AlertQuery {
    from: Option<String>,
    to: Option<String>,
    rule: Option<String>,
    /// `true` / `false`: only sent or only unsent alerts.
    sent: Option<bool>,
    /// Text searched in the rule name, the alert subject, the alert exception, the risk entities and the ATT&CK
    /// techniques; an alert id finds that alert.
    q: Option<String>,
    /// Triage status (`new` = not triaged yet, not judged harmless by the model, and not a repeat of an alert triaged
    /// `false_positive` over the last [`REPEAT_DAYS`] days); several separated by commas.
    triage: Option<String>,
    /// LLM verdict (`none` = no triage by the model); several separated by commas.
    verdict: Option<String>,
    /// `none`: in no case, `any`: in a case, else a case id.
    case: Option<String>,
    /// ATT&CK technique id.
    technique: Option<String>,
    /// A risk entity value (host, user, address ...).
    entity: Option<String>,
    size: Option<u64>,
    offset: Option<u64>,
}

/// LLM verdicts that need no human look.
const HARMLESS: [&str; 2] = ["false_positive", "benign_true_positive"];

/// How far back an alert triaged `false_positive` hides its repeats from "to triage".
const REPEAT_DAYS: u32 = 30;

/// The (rule, subject) pairs of the alerts triaged `false_positive` over the last [`REPEAT_DAYS`] days, as clauses that
/// match their repeats: a new alert of the same rule with the same subject is the same noise again.
async fn false_positive_repeats(s: &Shared, idx: &str) -> Vec<Value> {
    let mut out = vec![];
    let mut after: Option<Value> = None;
    // At most 10 pages of 1000 pairs: past that, a rule exception is the tool, not this filter.
    for _ in 0..10 {
        let mut comp = json!({"size": 1000, "sources": [
            {"rule": {"terms": {"field": "rule_name"}}},
            {"subject": {"terms": {"field": "alert_subject"}}},
        ]});
        if let Some(a) = &after {
            comp["after"] = a.clone();
        }
        let body = json!({
            "size": 0,
            "query": {"bool": {"filter": [
                {"term": {"triage.status": "false_positive"}},
                {"range": {"alert_time": {"gte": format!("now-{REPEAT_DAYS}d")}}},
            ]}},
            "aggs": {"pairs": {"composite": comp}},
        });
        let Ok(r) = search(s, idx, &body).await else { break };
        let buckets = r["aggregations"]["pairs"]["buckets"].as_array().cloned().unwrap_or_default();
        out.extend(buckets.iter().map(|b| json!({"bool": {"filter": [
            {"term": {"rule_name": b["key"]["rule"]}},
            {"term": {"alert_subject": b["key"]["subject"]}},
        ]}})));
        match r["aggregations"]["pairs"]["after_key"].clone() {
            Value::Null => break,
            a if buckets.len() == 1000 => after = Some(a),
            _ => break,
        }
    }
    out
}

/// `field` is one of `values` (comma separated); `empty` stands for a missing field.
fn one_of(field: &str, values: &str, empty: &str) -> Value {
    let (missing, vals): (Vec<&str>, Vec<&str>) = values.split(',').map(str::trim).filter(|v| !v.is_empty()).partition(|v| *v == empty);
    let mut should = vec![];
    if !vals.is_empty() {
        should.push(json!({"terms": {field: vals}}));
    }
    if !missing.is_empty() {
        should.push(json!({"bool": {"must_not": [{"exists": {"field": field}}]}}));
    }
    json!({"bool": {"should": should, "minimum_should_match": 1}})
}

pub async fn alerts(State(s): S, Query(q): Query<AlertQuery>) -> ApiResult {
    let mut filter = vec![json!({"range": {"alert_time": {"gte": q.from.as_deref().filter(|x| !x.is_empty()).unwrap_or("now-24h"), "lte": q.to.as_deref().filter(|x| !x.is_empty()).unwrap_or("now")}}})];
    if let Some(r) = q.rule.as_deref().filter(|r| !r.is_empty()) {
        filter.push(json!({"term": {"rule_name": r}}));
    }
    if let Some(sent) = q.sent {
        filter.push(json!({"term": {"alert_sent": sent}}));
    }
    if let Some(t) = q.triage.as_deref().filter(|t| !t.is_empty()) {
        let mut f = one_of("triage.status", t, "new");
        // "To triage" leaves out what the model judged harmless and the repeats of alerts triaged false positive,
        // unless a verdict is asked for explicitly.
        if q.verdict.as_deref().is_none_or(str::is_empty) && t.split(',').any(|v| v.trim() == "new") {
            let mut not = vec![json!({"exists": {"field": "triage.status"}}), json!({"terms": {"llm_verdict": HARMLESS}})];
            not.extend(false_positive_repeats(&s, &index(&s, "")).await);
            f = json!({"bool": {"should": [
                {"bool": {"must_not": not}},
                {"bool": {"filter": [{"exists": {"field": "triage.status"}}, f]}},
            ], "minimum_should_match": 1}});
        }
        filter.push(f);
    }
    if let Some(v) = q.verdict.as_deref().filter(|v| !v.is_empty()) {
        filter.push(one_of("llm_verdict", v, "none"));
    }
    match q.case.as_deref().unwrap_or("") {
        "" => {}
        "none" => filter.push(json!({"bool": {"must_not": [{"exists": {"field": "case_id"}}]}})),
        "any" => filter.push(json!({"exists": {"field": "case_id"}})),
        c => filter.push(json!({"term": {"case_id": c}})),
    }
    if let Some(t) = q.technique.as_deref().filter(|t| !t.is_empty()) {
        filter.push(json!({"term": {"mitre_attack.techniques": t}}));
    }
    if let Some(e) = q.entity.as_deref().filter(|e| !e.is_empty()) {
        filter.push(json!({"term": {"risk_objects.value": e}}));
    }
    let mut must = vec![];
    if let Some(text) = q.q.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        let pat = format!("*{}*", text.replace(['*', '?', '\\'], ""));
        must.push(json!({"bool": {"should": [
            {"wildcard": {"rule_name": {"value": pat, "case_insensitive": true}}},
            {"wildcard": {"alert_subject": {"value": pat, "case_insensitive": true}}},
            {"wildcard": {"alert_exception": {"value": pat, "case_insensitive": true}}},
            {"wildcard": {"risk_objects.value": {"value": pat, "case_insensitive": true}}},
            {"term": {"mitre_attack.techniques": text.to_uppercase()}},
            {"ids": {"values": [text]}},
        ], "minimum_should_match": 1}}));
    }
    let size = q.size.unwrap_or(50).min(500);
    let offset = q.offset.unwrap_or(0).min(10_000 - size);
    let body = json!({
        "query": {"bool": {"filter": filter, "must": must}},
        "sort": [{"alert_time": "desc"}],
        "size": size,
        "from": offset,
        "track_total_hits": true,
        "aggs": {
            "rules": {"terms": {"field": "rule_name", "size": 200}},
            "triage": {"terms": {"field": "triage.status", "size": 10, "missing": "new"}},
            "verdicts": {"terms": {"field": "llm_verdict", "size": 10, "missing": "none"}},
            "techniques": {"terms": {"field": "mitre_attack.techniques", "size": 100}},
            "in_case": {"filter": {"exists": {"field": "case_id"}}},
        },
    });
    let r = empty_if_missing(search(&s, &index(&s, ""), &body).await)?;
    let terms = |k: &str| -> Vec<Value> { r["aggregations"][k]["buckets"].as_array().into_iter().flatten().map(|b| json!({"name": b["key"], "count": b["doc_count"]})).collect() };
    Ok(Json(json!({
        "total": total(&r),
        "alerts": hits(&r),
        "rules": terms("rules"),
        "triage": terms("triage"),
        "verdicts": terms("verdicts"),
        "techniques": terms("techniques"),
        "in_case": r["aggregations"]["in_case"]["doc_count"],
    })))
}

#[derive(Deserialize)]
pub struct IdQuery {
    id: String,
}

/// One writeback alert by id.
pub(super) async fn alert_doc(s: &Shared, id: &str) -> ApiResult<Value> {
    let body = json!({"query": {"ids": {"values": [id]}}, "size": 1});
    let r = empty_if_missing(search(s, &index(s, ""), &body).await)?;
    hits(&r).into_iter().next().ok_or_else(|| not_found(format!("no alert {id}")))
}

/// Sets one key of an alert's `match_body` (what an enhancement would have added to the match).
pub(super) async fn set_alert_field(s: &Shared, id: &str, key: &str, value: &Value) -> ApiResult<()> {
    let body = json!({
        "query": {"ids": {"values": [id]}},
        "script": {"source": "if (ctx._source.match_body == null) { ctx._source.match_body = new HashMap() } ctx._source.match_body[params.k] = params.v", "lang": "painless", "params": {"k": key, "v": value}},
    });
    s.ctx.es.post(&format!("{}/_update_by_query?refresh=true&conflicts=proceed", index(s, "")), &body).await.map_err(upstream)?;
    Ok(())
}

/// Replaces the LLM analysis of an alert.
pub(super) async fn set_llm(s: &Shared, id: &str, llm: &serde_json::Map<String, Value>) -> ApiResult<()> {
    set_alert_field(s, id, "llm", &json!(llm)).await?;
    let body = json!({
        "query": {"ids": {"values": [id]}},
        "script": {"source": "ctx._source.llm_verdict = params.v", "lang": "painless", "params": {"v": llm.get("verdict")}},
    });
    s.ctx.es.post(&format!("{}/_update_by_query?refresh=true&conflicts=proceed", index(s, "")), &body).await.map_err(upstream)?;
    Ok(())
}

pub async fn alert(State(s): S, Query(q): Query<IdQuery>) -> ApiResult {
    let doc = alert_doc(&s, &q.id).await?;
    // The other matches of an aggregated alert point at it.
    let kids = json!({"query": {"term": {"aggregate_id": q.id}}, "size": 100, "sort": [{"@timestamp": "asc"}]});
    let children = hits(&empty_if_missing(search(&s, &index(&s, ""), &kids).await)?);
    Ok(Json(json!({"alert": doc, "children": children})))
}

// ---- statistics ----

#[derive(Deserialize)]
pub struct StatsQuery {
    /// `1h`, `24h`, `7d` or `30d`.
    range: Option<String>,
    /// IANA time zone of the browser, for the day/hour heatmap.
    tz: Option<String>,
}

pub async fn stats(State(s): S, Query(q): Query<StatsQuery>) -> ApiResult {
    let range = q.range.as_deref().unwrap_or("24h");
    let (interval, secs) = match range {
        "1h" => ("1m", 3600),
        "24h" => ("1h", 86_400),
        "7d" => ("6h", 7 * 86_400),
        "30d" => ("1d", 30 * 86_400),
        _ => return Err(bad("range must be 1h, 24h, 7d or 30d")),
    };
    let tz = q.tz.as_deref().filter(|t| t.parse::<chrono_tz::Tz>().is_ok()).unwrap_or("UTC");
    let gte = format!("now-{secs}s");
    let prev = json!({"range": {"alert_time": {"gte": format!("now-{}s", 2 * secs), "lt": gte}}});
    let cur = json!({"range": {"alert_time": {"gte": gte}}});
    let alert_body = json!({
        "size": 0,
        "query": cur,
        "track_total_hits": true,
        "aggs": {
            "over_time": {
                "date_histogram": {"field": "alert_time", "fixed_interval": interval, "time_zone": tz, "min_doc_count": 0, "extended_bounds": {"min": gte, "max": "now"}},
                "aggs": {"rules": {"terms": {"field": "rule_name", "size": 6}}},
            },
            "by_rule": {"terms": {"field": "rule_name", "size": 10}},
            "sent": {"terms": {"field": "alert_sent", "size": 2}},
            "alerters": {"terms": {"field": "alert_info.type", "size": 10}},
            "hourly": {"date_histogram": {"field": "alert_time", "calendar_interval": "1h", "time_zone": tz, "min_doc_count": 1}},
        },
    });
    let prev_body = json!({"size": 0, "query": prev, "track_total_hits": true});
    let status_body = json!({
        "size": 0,
        "query": {"range": {"@timestamp": {"gte": gte}}},
        "aggs": {
            "hits": {"sum": {"field": "hits"}},
            "matches": {"sum": {"field": "matches"}},
            "over_time": {
                "date_histogram": {"field": "@timestamp", "fixed_interval": interval, "time_zone": tz, "min_doc_count": 0, "extended_bounds": {"min": gte, "max": "now"}},
                "aggs": {"hits": {"sum": {"field": "hits"}}, "matches": {"sum": {"field": "matches"}}},
            },
            "slowest": {"terms": {"field": "rule_name", "size": 10, "order": {"avg_time": "desc"}}, "aggs": {"avg_time": {"avg": {"field": "time_taken"}}, "max_time": {"max": {"field": "time_taken"}}}},
            "busiest": {"terms": {"field": "rule_name", "size": 10, "order": {"hits": "desc"}}, "aggs": {"hits": {"sum": {"field": "hits"}}}},
        },
    });
    let error_body = json!({
        "size": 0,
        "query": {"range": {"@timestamp": {"gte": gte}}},
        "track_total_hits": true,
        "aggs": {"over_time": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval, "time_zone": tz, "min_doc_count": 0, "extended_bounds": {"min": gte, "max": "now"}}}},
    });
    let (ia, ist, ier) = (index(&s, ""), index(&s, "_status"), index(&s, "_error"));
    let (a, p, st, er) = tokio::join!(search(&s, &ia, &alert_body), search(&s, &ia, &prev_body), search(&s, &ist, &status_body), search(&s, &ier, &error_body));
    let (a, p, st, er) = (empty_if_missing(a)?, empty_if_missing(p)?, empty_if_missing(st)?, empty_if_missing(er)?);
    let buckets = |v: &Value| v["buckets"].as_array().cloned().unwrap_or_default();
    let over_time: Vec<Value> = buckets(&a["aggregations"]["over_time"])
        .iter()
        .map(|b| json!({"t": b["key"], "count": b["doc_count"], "rules": buckets(&b["rules"]).iter().map(|r| json!([r["key"], r["doc_count"]])).collect::<Vec<_>>()}))
        .collect();
    let terms = |v: &Value| -> Vec<Value> { buckets(v).iter().map(|b| json!({"key": b["key_as_string"].as_str().map(Value::from).unwrap_or(b["key"].clone()), "count": b["doc_count"]})).collect() };
    // Day of week (0 = Monday) x hour, in the browser's time zone.
    let mut heat = vec![vec![0u64; 24]; 7];
    for b in buckets(&a["aggregations"]["hourly"]) {
        if let Some(t) = b["key_as_string"].as_str().and_then(|k| chrono::DateTime::parse_from_rfc3339(k).ok()) {
            use chrono::{Datelike, Timelike};
            heat[t.weekday().num_days_from_monday() as usize][t.hour() as usize] += b["doc_count"].as_u64().unwrap_or(0);
        }
    }
    let status_over: Vec<Value> = buckets(&st["aggregations"]["over_time"]).iter().map(|b| json!({"t": b["key"], "hits": b["hits"]["value"], "matches": b["matches"]["value"]})).collect();
    let slowest: Vec<Value> = buckets(&st["aggregations"]["slowest"]).iter().map(|b| json!({"rule": b["key"], "avg": b["avg_time"]["value"], "max": b["max_time"]["value"], "runs": b["doc_count"]})).collect();
    let busiest: Vec<Value> = buckets(&st["aggregations"]["busiest"]).iter().map(|b| json!({"rule": b["key"], "hits": b["hits"]["value"], "runs": b["doc_count"]})).collect();
    let errors_over: Vec<Value> = buckets(&er["aggregations"]["over_time"]).iter().map(|b| json!({"t": b["key"], "count": b["doc_count"]})).collect();
    Ok(Json(json!({
        "range": range,
        "interval": interval,
        "alerts": {"total": total(&a), "previous": total(&p), "over_time": over_time, "by_rule": terms(&a["aggregations"]["by_rule"]), "sent": terms(&a["aggregations"]["sent"]), "alerters": terms(&a["aggregations"]["alerters"]), "heatmap": heat},
        "runs": {"hits": st["aggregations"]["hits"]["value"], "matches": st["aggregations"]["matches"]["value"], "over_time": status_over, "slowest": slowest, "busiest": busiest},
        "errors": {"total": total(&er), "over_time": errors_over},
    })))
}

// ---- silences ----

pub async fn silences(State(s): S) -> ApiResult {
    // Lift markers (`lifted: true`) are not silences.
    let body = json!({"size": 500, "sort": [{"@timestamp": "desc"}], "query": {"bool": {"filter": [{"range": {"until": {"gte": "now-7d"}}}], "must_not": [{"term": {"lifted": true}}]}}});
    let r = empty_if_missing(search(&s, &index(&s, "_silence"), &body).await)?;
    let t = now();
    // One line per key: its newest silence.
    let mut seen = std::collections::BTreeSet::new();
    let list: Vec<Value> = hits(&r)
        .into_iter()
        .filter(|d| seen.insert(d["rule_name"].as_str().unwrap_or_default().to_string()))
        .map(|mut d| {
            let active = d["until"].as_str().and_then(parse_iso).is_some_and(|u| u > t);
            d["active"] = json!(active);
            d["manual"] = json!(d["rule_name"].as_str().is_some_and(|k| k.ends_with("._silence")));
            d
        })
        .collect();
    Ok(Json(json!({"silences": list})))
}

#[derive(Deserialize)]
pub struct NewSilence {
    /// Rule file.
    path: String,
    /// Silence only this `query_key` value.
    query_key_value: Option<String>,
    minutes: f64,
}

pub async fn silence(State(s): S, Json(b): Json<NewSilence>) -> ApiResult {
    if b.minutes.is_nan() || b.minutes <= 0.0 {
        return Err(bad("minutes must be positive"));
    }
    let p = PathBuf::from(&b.path);
    if !rule::discover(&s.conf, s.only.as_deref())?.contains(&p) {
        return Err(not_found(format!("no rule file {}", b.path)));
    }
    let r = rule::load(&p, &s.conf)?;
    let key = match b.query_key_value.as_deref().filter(|v| !v.is_empty()) {
        Some(v) => format!("{}.{v}", r.realert_key),
        None => format!("{}._silence", r.name),
    };
    let until = now() + (b.minutes * 60.0 * SECOND as f64) as i64;
    let doc = json!({"exponent": 0, "rule_name": key, "@timestamp": to_iso(now()), "until": to_iso(until)});
    s.ctx.es.post(&format!("{}/_doc?refresh=true", index(&s, "_silence")), &doc).await.map_err(upstream)?;
    s.ctx.silences.raise(&key, until, 0);
    Ok(Json(json!({"ok": true, "key": key, "until": to_iso(until)})))
}

#[derive(Deserialize)]
pub struct Lift {
    rule_name: String,
}

/// Ends a silence now: the docs that still silence the key get `until` = now, and the in-memory entry goes.
pub async fn lift(State(s): S, Json(b): Json<Lift>) -> ApiResult {
    let t = to_iso(now());
    let body = json!({
        "query": {"bool": {"filter": [{"term": {"rule_name": b.rule_name}}, {"range": {"until": {"gt": "now"}}}]}},
        "script": {"source": "ctx._source.until = params.t", "lang": "painless", "params": {"t": t}},
    });
    let mut body = body;
    use_keywords(&mut body, &keyword_fields(&s, &index(&s, "_silence")).await);
    let r = s.ctx.es.post(&format!("{}/_update_by_query?refresh=true&conflicts=proceed", index(&s, "_silence")), &body).await.map_err(upstream)?;
    s.ctx.silences.set(&b.rule_name, now(), 0);
    // A marker for the other daemons that share the index: they forget the key at their next maintenance tick.
    let marker = json!({"rule_name": b.rule_name, "lifted": true, "exponent": 0, "@timestamp": to_iso(now()), "until": to_iso(now() + 86_400 * SECOND)});
    s.ctx.es.post(&format!("{}/_doc?refresh=true", index(&s, "_silence")), &marker).await.map_err(upstream)?;
    Ok(Json(json!({"ok": true, "updated": r["updated"]})))
}

// ---- runs ----

#[derive(Deserialize)]
pub struct RunQuery {
    rule: Option<String>,
    from: Option<String>,
    size: Option<u64>,
    offset: Option<u64>,
}

/// One document per rule run (`_status`), newest first.
pub async fn runs(State(s): S, Query(q): Query<RunQuery>) -> ApiResult {
    let mut filter = vec![json!({"range": {"@timestamp": {"gte": q.from.as_deref().unwrap_or("now-24h")}}})];
    if let Some(r) = q.rule.as_deref().filter(|r| !r.is_empty()) {
        filter.push(json!({"term": {"rule_name": r}}));
    }
    let size = q.size.unwrap_or(50).min(500);
    let body = json!({"query": {"bool": {"filter": filter}}, "sort": [{"@timestamp": "desc"}], "size": size, "from": q.offset.unwrap_or(0).min(10_000 - size), "track_total_hits": true});
    let r = empty_if_missing(search(&s, &index(&s, "_status"), &body).await)?;
    Ok(Json(json!({"total": total(&r), "runs": hits(&r)})))
}

// ---- errors ----

#[derive(Deserialize)]
pub struct ErrorQuery {
    size: Option<u64>,
    offset: Option<u64>,
    q: Option<String>,
}

pub async fn errors(State(s): S, Query(q): Query<ErrorQuery>) -> ApiResult {
    let size = q.size.unwrap_or(50).min(500);
    let query = match q.q.as_deref().filter(|t| !t.is_empty()) {
        Some(t) => json!({"match": {"message": t}}),
        None => json!({"match_all": {}}),
    };
    let body = json!({"size": size, "from": q.offset.unwrap_or(0).min(10_000 - size), "sort": [{"@timestamp": "desc"}], "query": query, "track_total_hits": true});
    let r = empty_if_missing(search(&s, &index(&s, "_error"), &body).await)?;
    Ok(Json(json!({"total": total(&r), "errors": hits(&r)})))
}

// ---- live feed ----

/// Server-sent events: every doc the daemon writes back (`{"kind": "alert" | "status" | "silence" | "error", ...}`).
pub async fn events(State(s): S) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let rx = s.events.subscribe();
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(v) => return Some((Ok(Event::default().data(v.to_string())), rx)),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod keyword_tests {
    use super::use_keywords;
    use serde_json::json;

    #[test]
    fn exact_clauses_use_the_keyword_field() {
        let map = vec![("rule_name".to_string(), "rule_name.keyword".to_string())];
        let mut b = json!({
            "query": {"bool": {"filter": [{"term": {"rule_name": "x"}}, {"range": {"alert_time": {"gte": "now"}}}],
                       "must": [{"wildcard": {"rule_name": {"value": "*a*"}}}]}},
            "sort": [{"rule_name": "asc"}],
            "aggs": {"r": {"terms": {"field": "rule_name", "size": 5}, "aggs": {"t": {"avg": {"field": "time_taken"}}}}},
        });
        use_keywords(&mut b, &map);
        assert_eq!(b["query"]["bool"]["filter"][0]["term"]["rule_name.keyword"], "x");
        assert_eq!(b["query"]["bool"]["must"][0]["wildcard"]["rule_name.keyword"]["value"], "*a*");
        assert_eq!(b["sort"][0]["rule_name.keyword"], "asc");
        assert_eq!(b["aggs"]["r"]["terms"]["field"], "rule_name.keyword");
        assert_eq!(b["aggs"]["r"]["aggs"]["t"]["avg"]["field"], "time_taken");
        assert!(b["query"]["bool"]["filter"][1]["range"]["alert_time"].is_object());
    }
}
