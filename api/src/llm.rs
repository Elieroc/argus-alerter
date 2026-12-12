//! LLM triage (`rust.llm_triage`): what is configured, the audit index `<writeback>_llm` as statistics and as a
//! list, and a connection test of the provider.

use super::data::{empty_if_missing, hits, index, search, total};
use super::{ApiResult, Shared, bad};
use elastalert::config::Config;
use elastalert::rule;
use axum::Json;
use axum::extract::{Query, State};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};

type S = State<Arc<Shared>>;

/// The `rust.llm_triage` options of a rule, when it has that enhancement.
fn triage_options(list: Option<&Value>) -> Option<Value> {
    list?.as_array()?.iter().find_map(|e| match e {
        Value::String(n) if n == "rust.llm_triage" => Some(json!({})),
        Value::Object(m) => m.get("rust.llm_triage").map(|o| if o.is_object() { o.clone() } else { json!({}) }),
        _ => None,
    })
}

/// What the daemon runs with. Never a secret: the keys are left out.
#[utoipa::path(get, path = "/llm", tag = "llm", description = "Provider, model, tools and the rules that use the triage (no key)", responses((status = 200, body = serde_json::Value)))]
pub async fn info(State(s): S) -> ApiResult {
    let llm = s.conf.raw.get("llm").filter(|v| v.is_object());
    let mut rules = vec![];
    for f in rule::discover(&s.conf, s.only.as_deref())? {
        let Ok(r) = rule::load(&f, &s.conf) else { continue };
        let Some(o) = triage_options(r.raw.get("match_enhancements")) else { continue };
        rules.push(json!({
            "name": r.name,
            "path": f.display().to_string(),
            "enabled": r.raw.get("is_enabled").and_then(Value::as_bool) != Some(false),
            "mode": o.get("mode").and_then(Value::as_str).unwrap_or("shadow"),
            "model": o.get("model").and_then(Value::as_str),
            "drop_confidence": o.get("drop_confidence").and_then(Value::as_f64).unwrap_or(0.9),
        }));
    }
    let get = |k: &str| llm.and_then(|l| l.get(k)).cloned().unwrap_or(Value::Null);
    let tools: Vec<String> = llm.and_then(|l| l["tools"].as_object()).map(|t| t.keys().cloned().collect()).unwrap_or_default();
    Ok(Json(json!({
        "configured": llm.is_some(),
        "provider": get("provider"),
        "model": get("model"),
        "url": get("url"),
        "max_concurrent": get("max_concurrent"),
        "max_triages_per_hour": get("max_triages_per_hour"),
        "tools": tools,
        "price_input": get("price_input"),
        "price_output": get("price_output"),
        "rules": rules,
    })))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StatsQuery {
    range: Option<String>,
    tz: Option<String>,
}

#[utoipa::path(get, path = "/llm/stats", tag = "llm", description = "Verdicts, provider requests, tokens, estimated cost, failures", params(StatsQuery), responses((status = 200, body = serde_json::Value)))]
pub async fn stats(State(s): S, Query(q): Query<StatsQuery>) -> ApiResult {
    let (interval, secs) = match q.range.as_deref().unwrap_or("24h") {
        "1h" => ("1m", 3600),
        "24h" => ("1h", 86_400),
        "7d" => ("6h", 7 * 86_400),
        "30d" => ("1d", 30 * 86_400),
        _ => return Err(bad("range must be 1h, 24h, 7d or 30d")),
    };
    let tz = q.tz.as_deref().filter(|t| t.parse::<chrono_tz::Tz>().is_ok()).unwrap_or("UTC");
    let gte = format!("now-{secs}s");
    let sums = json!({
        "requests": {"sum": {"field": "requests"}},
        "tokens_in": {"sum": {"field": "tokens_in"}},
        "tokens_out": {"sum": {"field": "tokens_out"}},
    });
    let terms = |field: &str, size: u32| json!({"terms": {"field": field, "size": size}});
    let mut over = sums.clone();
    over["verdicts"] = terms("verdict", 6);
    let mut by_rule = sums.clone();
    by_rule["verdicts"] = terms("verdict", 6);
    let mut aggs = sums.clone();
    for (name, field, size) in [("verdict", "verdict", 6), ("action", "action", 4), ("status", "status", 6), ("severity", "severity", 5), ("model", "model", 10), ("tools", "tools_used", 20), ("cached", "cached", 2), ("iocs", "iocs.value", 10), ("mitre", "mitre", 10)] {
        aggs[name] = terms(field, size);
    }
    aggs["tool_calls"] = json!({"sum": {"field": "tool_calls"}});
    // Cache hits and skipped triages took no time at the provider: they would hide how long a real one takes.
    aggs["real"] = json!({"filter": {"range": {"requests": {"gt": 0}}}, "aggs": {
        "duration": {"percentiles": {"field": "duration_ms", "percents": [50, 95]}},
        "confidence": {"avg": {"field": "confidence"}},
    }});
    aggs["by_rule"] = json!({"terms": {"field": "rule_name", "size": 15}, "aggs": by_rule});
    aggs["over_time"] = json!({
        "date_histogram": {"field": "@timestamp", "fixed_interval": interval, "time_zone": tz, "min_doc_count": 0, "extended_bounds": {"min": gte, "max": "now"}},
        "aggs": over,
    });
    let body = json!({"size": 0, "query": {"range": {"@timestamp": {"gte": gte}}}, "track_total_hits": true, "aggs": aggs});
    let r = empty_if_missing(search(&s, &index(&s, "_llm"), &body).await)?;
    let a = &r["aggregations"];
    let buckets = |v: &Value| v["buckets"].as_array().cloned().unwrap_or_default();
    let counts = |v: &Value| -> Vec<Value> { buckets(v).iter().map(|b| json!({"key": b["key_as_string"].as_str().map(Value::from).unwrap_or_else(|| b["key"].clone()), "count": b["doc_count"]})).collect() };
    let n = |v: &Value| v["value"].as_f64().unwrap_or(0.0);
    let usage = |b: &Value| json!({"count": b["doc_count"], "requests": n(&b["requests"]), "tokens_in": n(&b["tokens_in"]), "tokens_out": n(&b["tokens_out"]), "verdicts": counts(&b["verdicts"])});
    let price = |k: &str| s.conf.raw.get("llm").and_then(|l| l[k].as_f64());
    let (pi, po) = (price("price_input"), price("price_output"));
    let cost = (pi.is_some() || po.is_some()).then(|| (n(&a["tokens_in"]) * pi.unwrap_or(0.0) + n(&a["tokens_out"]) * po.unwrap_or(0.0)) / 1e6);
    let over_time: Vec<Value> = buckets(&a["over_time"]).iter().map(|b| { let mut u = usage(b); u["t"] = b["key"].clone(); u }).collect();
    let by_rule: Vec<Value> = buckets(&a["by_rule"]).iter().map(|b| { let mut u = usage(b); u["rule"] = b["key"].clone(); u }).collect();
    let mut out = json!({
        "total": total(&r),
        "requests": n(&a["requests"]),
        "tokens_in": n(&a["tokens_in"]),
        "tokens_out": n(&a["tokens_out"]),
        "tool_calls": n(&a["tool_calls"]),
        "cost": cost,
        "duration_p50": a["real"]["duration"]["values"]["50.0"],
        "duration_p95": a["real"]["duration"]["values"]["95.0"],
        "confidence": a["real"]["confidence"]["value"],
        "over_time": over_time,
        "by_rule": by_rule,
    });
    for k in ["verdict", "action", "status", "severity", "model", "tools", "cached", "iocs", "mitre"] {
        out[k] = json!(counts(&a[k]));
    }
    Ok(Json(out))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    from: Option<String>,
    rule: Option<String>,
    verdict: Option<String>,
    status: Option<String>,
    action: Option<String>,
    size: Option<u64>,
    offset: Option<u64>,
}

/// The audit documents, newest first.
#[utoipa::path(get, path = "/llm/triages", tag = "llm", description = "The audit documents of the triages, newest first", params(ListQuery), responses((status = 200, body = serde_json::Value)))]
pub async fn triages(State(s): S, Query(q): Query<ListQuery>) -> ApiResult {
    let mut filter = vec![json!({"range": {"@timestamp": {"gte": q.from.as_deref().unwrap_or("now-24h")}}})];
    for (field, v) in [("rule_name", &q.rule), ("verdict", &q.verdict), ("status", &q.status), ("action", &q.action)] {
        if let Some(v) = v.as_deref().filter(|v| !v.is_empty()) {
            filter.push(json!({"term": {field: v}}));
        }
    }
    let size = q.size.unwrap_or(25).min(500);
    let offset = q.offset.unwrap_or(0).min(10_000 - size);
    let body = json!({"query": {"bool": {"filter": filter}}, "sort": [{"@timestamp": "desc"}], "size": size, "from": offset, "track_total_hits": true});
    let r = empty_if_missing(search(&s, &index(&s, "_llm"), &body).await)?;
    Ok(Json(json!({"total": total(&r), "triages": hits(&r)})))
}

#[derive(Deserialize, ToSchema)]
#[schema(as = LlmTest)]
pub struct Test {
    /// A `config.yaml` not saved yet; without it the running configuration is tested.
    content: Option<String>,
}

#[utoipa::path(post, path = "/llm/test", tag = "llm", description = "One request to the provider of the running or given config.yaml", request_body = Test, responses((status = 200, body = serde_json::Value)))]
pub async fn test(State(s): S, Json(b): Json<Test>) -> ApiResult {
    let llm = match &b.content {
        Some(text) => {
            let name = s.conf_path.file_name().and_then(|n| n.to_str()).unwrap_or("config.yaml");
            let tmp = s.conf_path.with_file_name(format!(".{name}.{}.ea3tmp", uuid::Uuid::now_v7().simple()));
            std::fs::write(&tmp, text).map_err(anyhow::Error::from)?;
            let c = Config::load(&tmp);
            let _ = std::fs::remove_file(&tmp);
            c?.raw.get("llm").cloned()
        }
        None => s.conf.raw.get("llm").cloned(),
    };
    let llm = llm.ok_or_else(|| bad("no `llm:` block in the configuration"))?;
    let t0 = std::time::Instant::now();
    Ok(Json(match elastalert::llm::ping(&llm).await {
        Ok(model) => json!({"ok": true, "model": model, "ms": t0.elapsed().as_millis() as u64}),
        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_triage_options() {
        let l = json!([{"rust.add_field": {}}, {"rust.llm_triage": {"mode": "enforce"}}]);
        assert_eq!(triage_options(Some(&l)).unwrap()["mode"], "enforce");
        assert_eq!(triage_options(Some(&json!(["rust.llm_triage"]))), Some(json!({})));
        assert_eq!(triage_options(Some(&json!(["TimeEnhancement"]))), None);
        assert_eq!(triage_options(None), None);
    }
}
