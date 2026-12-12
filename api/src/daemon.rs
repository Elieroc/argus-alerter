//! What the API knows of the running daemon: its Prometheus metrics, and the documents it writes back.

use super::{ApiResult, Shared};
use crate::data::{empty_if_missing, hits, index, search, total};
use axum::Json;
use axum::extract::{Query, State};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Arc;
use utoipa::IntoParams;

type S = State<Arc<Shared>>;

/// The daemon's metrics, `reachable: false` and empty without `ELASTALERT_METRICS_URL` or when it does not answer.
pub async fn scrape(s: &Shared) -> Value {
    let text = match &s.metrics_url {
        Some(url) => match s.http.get(url).send().await.and_then(reqwest::Response::error_for_status) {
            Ok(r) => r.text().await.ok(),
            Err(e) => {
                log::debug!("daemon metrics: {e}");
                None
            }
        },
        None => None,
    };
    let mut v = parse(text.as_deref().unwrap_or(""));
    v["reachable"] = json!(text.is_some());
    v
}

/// `name{k="v",...} value`.
fn sample(line: &str) -> Option<(&str, BTreeMap<String, String>, f64)> {
    if line.starts_with('#') {
        return None;
    }
    let (head, value) = line.rsplit_once(' ')?;
    let value = value.parse().ok()?;
    let Some((name, rest)) = head.split_once('{') else { return Some((head, BTreeMap::new(), value)) };
    let mut labels = BTreeMap::new();
    let mut chars = rest.strip_suffix('}')?.chars();
    loop {
        let key: String = chars.by_ref().take_while(|c| *c != '=').collect();
        if key.is_empty() || chars.next() != Some('"') {
            break;
        }
        let mut v = String::new();
        while let Some(c) = chars.next() {
            match c {
                '\\' => v.extend(chars.next().map(|c| if c == 'n' { '\n' } else { c })),
                '"' => break,
                c => v.push(c),
            }
        }
        labels.insert(key.trim_start_matches(',').to_string(), v);
    }
    Some((name, labels, value))
}

/// The Prometheus text as `{"rules": {name: counters}, "le": [..], "es": {kind: histogram}, "errors_total", "start"}`.
fn parse(text: &str) -> Value {
    let mut rules: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut es: BTreeMap<String, (Vec<(f64, f64)>, f64, f64, f64)> = BTreeMap::new();
    let (mut errors_total, mut start) = (0.0, Value::Null);
    for (name, labels, value) in text.lines().filter_map(sample) {
        if let Some(rule) = labels.get("rule_name") {
            let field = match name {
                "elastalert_scrapes_total" => "scrapes",
                "elastalert_hits_total" => "hits",
                "elastalert_matches_total" => "matches",
                "elastalert_time_taken_total" => "time_taken",
                "elastalert_alerts_sent_total" => "alerts_sent",
                "elastalert_alerts_not_sent_total" => "alerts_not_sent",
                "elastalert_alerts_silenced_total" => "alerts_silenced",
                "elastalert_rule_cpu_seconds_total" => "cpu_seconds",
                "elastalert_rule_memory_bytes" => "memory_bytes",
                "elastalert_rule_last_success_timestamp_seconds" => "last_success",
                "elastalert_rule_lag_seconds" => "lag",
                "elastalert_rule_parked" => "parked",
                _ => continue,
            };
            rules.entry(rule.clone()).or_default().insert(field.into(), json!(value));
        } else if let Some(kind) = labels.get("kind") {
            let h = es.entry(kind.clone()).or_default();
            match name {
                "elastalert_es_request_duration_seconds_bucket" => {
                    if let Some(le) = labels.get("le").and_then(|l| l.parse::<f64>().ok()).filter(|l| l.is_finite()) {
                        h.0.push((le, value));
                    }
                }
                "elastalert_es_request_duration_seconds_count" => h.1 = value,
                "elastalert_es_request_duration_seconds_sum" => h.2 = value,
                "elastalert_es_request_errors_total" => h.3 = value,
                _ => {}
            }
        } else if name == "elastalert_errors_total" {
            errors_total = value;
        } else if name == "elastalert_start_time_seconds" {
            start = json!(value);
        }
    }
    let le: Vec<f64> = es.values().next().map(|h| h.0.iter().map(|b| b.0).collect()).unwrap_or_default();
    let es: Map<String, Value> = es
        .into_iter()
        .map(|(kind, (buckets, count, sum, errors))| {
            // Prometheus buckets are cumulative.
            let mut before = 0.0;
            let own: Vec<f64> = buckets.iter().map(|(_, n)| { let d = n - before; before = *n; d }).collect();
            (kind, json!({"count": count, "sum": sum, "errors": errors, "buckets": own}))
        })
        .collect();
    json!({"rules": rules, "le": le, "es": es, "errors_total": errors_total, "start": start})
}

#[utoipa::path(get, path = "/status", tag = "daemon", description = "State of the daemon at a glance", responses((status = 200, body = Value)))]
pub async fn status(State(s): S) -> ApiResult {
    let m = scrape(&s).await;
    let rules: Vec<&Value> = m["rules"].as_object().map(|o| o.values().collect()).unwrap_or_default();
    let sum = |k: &str| rules.iter().filter_map(|r| r[k].as_f64()).sum::<f64>();
    let newest = json!({"size": 1, "sort": [{"@timestamp": "desc"}]});
    let pending = json!({"size": 0, "track_total_hits": true, "query": {"term": {"alert_sent": false}}});
    let errors = json!({"size": 0, "track_total_hits": true, "query": {"range": {"@timestamp": {"gte": "now-1h"}}}});
    let (status_index, alert_index, error_index) = (index(&s, "_status"), index(&s, ""), index(&s, "_error"));
    let (run, pending, errors) = tokio::join!(search(&s, &status_index, &newest), search(&s, &alert_index, &pending), search(&s, &error_index, &errors));
    Ok(Json(json!({
        "metrics_reachable": m["reachable"],
        "rules_loaded": rules.len(),
        "errors_total": m["errors_total"],
        "max_lag_seconds": rules.iter().filter_map(|r| r["lag"].as_f64()).fold(0.0, f64::max),
        "rules_never_succeeded": rules.iter().filter(|r| r["last_success"].is_null()).count(),
        "cpu_seconds_total": sum("cpu_seconds"),
        "memory_bytes_total": sum("memory_bytes"),
        "elasticsearch_requests": m["es"],
        "last_run": hits(&empty_if_missing(run)?).first().map(|d| d["@timestamp"].clone()),
        "pending_alerts": total(&empty_if_missing(pending)?),
        "errors_last_hour": total(&empty_if_missing(errors)?),
    })))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StatsSort {
    /// `cpu_seconds` (default), `memory_bytes`, `time_taken`, `lag`, `hits`, `matches` or `alerts_sent`.
    sort: Option<String>,
    limit: Option<usize>,
}

#[utoipa::path(get, path = "/rules/stats", tag = "daemon", description = "Rules by cost: CPU, memory, run time", params(StatsSort), responses((status = 200, body = Value)))]
pub async fn rules_stats(State(s): S, Query(q): Query<StatsSort>) -> ApiResult {
    let m = scrape(&s).await;
    let key = q.sort.unwrap_or_else(|| "cpu_seconds".into());
    let mut rows: Vec<Value> = m["rules"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, c)| {
            let mut c = c.clone();
            c["rule_name"] = json!(name);
            c
        })
        .collect();
    rows.sort_by(|a, b| b[&key].as_f64().unwrap_or(0.0).total_cmp(&a[&key].as_f64().unwrap_or(0.0)));
    rows.truncate(q.limit.unwrap_or(50).min(1000));
    Ok(Json(json!({"metrics_reachable": m["reachable"], "rules": rows})))
}

/// The live feed: while someone listens, the new documents of the writeback indices are published.
pub async fn follow(s: Arc<Shared>) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut order: VecDeque<String> = VecDeque::new();
    let mut listening = false;
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
    loop {
        tick.tick().await;
        if s.events.receiver_count() == 0 {
            listening = false;
            continue;
        }
        // Looks back far enough to cover the daemon's write delay and the index refresh; `seen` drops the repeats.
        let body = json!({"size": 200, "sort": [{"@timestamp": "asc"}], "query": {"range": {"@timestamp": {"gte": "now-30s"}}}});
        for (suffix, kind) in [("", "alert"), ("_status", "status"), ("_error", "error"), ("_llm", "llm")] {
            let Ok(r) = search(&s, &index(&s, suffix), &body).await else { continue };
            for mut doc in hits(&r) {
                let id = doc.as_object_mut().and_then(|d| d.remove("_id")).and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
                if !seen.insert(id.clone()) {
                    continue;
                }
                order.push_back(id.clone());
                // What was already there when the first listener came is not news.
                if listening {
                    let _ = s.events.send(json!({"kind": kind, "id": id, "doc": doc}));
                }
            }
        }
        listening = true;
        while order.len() > 5000 {
            if let Some(old) = order.pop_front() {
                seen.remove(&old);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elastalert::metrics::Metrics;

    #[test]
    fn reads_what_the_daemon_renders() {
        let m = Metrics::default();
        m.rule("a \"b\", c", |c| {
            c.hits = 7;
            c.last_success = Some(12.0);
        });
        m.es_request("search", 0.02, true);
        m.es_request("search", 100.0, false);
        let v = parse(&m.render());
        assert_eq!(v["rules"]["a \"b\", c"]["hits"], 7.0);
        assert_eq!(v["rules"]["a \"b\", c"]["last_success"], 12.0);
        assert_eq!((v["es"]["search"]["count"].as_f64(), v["es"]["search"]["errors"].as_f64()), (Some(2.0), Some(1.0)));
        assert_eq!(v["es"]["search"]["buckets"].as_array().unwrap().iter().filter_map(Value::as_f64).sum::<f64>(), 1.0);
        assert_eq!(v["le"].as_array().unwrap().len(), v["es"]["search"]["buckets"].as_array().unwrap().len());
        assert!(v["start"].as_f64().unwrap() > 0.0);
    }
}
