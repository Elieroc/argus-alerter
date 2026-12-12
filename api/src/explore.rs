//! Helpers for writing rules: the catalogue of rule types and read-only views of the Elasticsearch indices.

use super::{ApiResult, Shared, bad, not_found};
use axum::Json;
use axum::extract::{Path, Query, State};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use utoipa::IntoParams;

type S = State<Arc<Shared>>;

#[utoipa::path(get, path = "/rule-types", tag = "detection", description = "The rule types with their summary", responses((status = 200, body = serde_json::Value)))]
pub async fn rule_types() -> ApiResult {
    Ok(Json(elastalert::rule_types::list()))
}

#[utoipa::path(get, path = "/rule-types/{type}", tag = "detection", description = "The options of a rule type", params(("type" = String, Path, description = "Rule type")), responses((status = 200, body = serde_json::Value)))]
pub async fn rule_type(Path(name): Path<String>) -> ApiResult {
    elastalert::rule_types::get(&name).map(Json).map_err(|e| not_found(e.to_string()))
}

/// An index pattern as the Elasticsearch URL takes it: letters, digits, `. _ - * , :`, not starting with `_`.
fn pattern(p: &str) -> ApiResult<&str> {
    let ok = !p.is_empty() && p.len() <= 256 && !p.starts_with('_') && p.chars().all(|c| c.is_ascii_alphanumeric() || ".-_*,:".contains(c));
    if ok { Ok(p) } else { Err(bad("invalid index pattern")) }
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct IndicesQuery {
    pattern: Option<String>,
}

/// Indices matching a pattern (hidden ones excluded).
#[utoipa::path(get, path = "/indices", tag = "detection", description = "Indices, document count and size", params(IndicesQuery), responses((status = 200, body = serde_json::Value)))]
pub async fn indices(State(s): S, Query(q): Query<IndicesQuery>) -> ApiResult {
    let p = q.pattern.unwrap_or_else(|| "*".into());
    let path = format!("_cat/indices/{}?format=json&h=index,health,status,docs.count,store.size&s=index", pattern(&p)?);
    Ok(Json(s.es.get(&path).await?))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FieldsQuery {
    /// Substring of the field name.
    q: Option<String>,
    limit: Option<usize>,
}

/// Fields and types of the matching indices; more than one type is a mapping conflict.
#[utoipa::path(get, path = "/indices/{pattern}/fields", tag = "detection", description = "Fields and types of the matching indices", params(("pattern" = String, Path, description = "Index pattern"), FieldsQuery), responses((status = 200, body = serde_json::Value)))]
pub async fn fields(State(s): S, Path(p): Path<String>, Query(q): Query<FieldsQuery>) -> ApiResult {
    let path = format!("{}/_field_caps?fields=*&ignore_unavailable=true&allow_no_indices=false", pattern(&p)?);
    let body = s.es.get(&path).await?;
    let needle = q.q.map(|n| n.to_lowercase());
    let mut out: Vec<(String, Value)> = body["fields"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(n, _)| !n.starts_with('_') && needle.as_ref().is_none_or(|q| n.to_lowercase().contains(q)))
        .map(|(n, types)| {
            let t = types.as_object().cloned().unwrap_or_default();
            let all = |k: &str| t.values().all(|v| v[k].as_bool().unwrap_or(false));
            (n.clone(), json!({"name": n, "types": t.keys().collect::<Vec<_>>(), "searchable": all("searchable"), "aggregatable": all("aggregatable")}))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.truncate(q.limit.unwrap_or(500).min(5000));
    Ok(Json(out.into_iter().map(|(_, v)| v).collect()))
}

const ALLOWED: [&str; 8] = ["query", "size", "from", "sort", "_source", "fields", "aggs", "aggregations"];

/// A body that only reads: whitelisted top-level keys, no script anywhere, size capped, short timeout.
fn checked_body(body: Value) -> Result<Value, String> {
    fn scripts(v: &Value) -> bool {
        match v {
            Value::Object(m) => m.iter().any(|(k, v)| k.contains("script") || scripts(v)),
            Value::Array(a) => a.iter().any(scripts),
            _ => false,
        }
    }
    let Value::Object(mut m) = body else { return Err("the body must be a JSON object".into()) };
    if let Some(k) = m.keys().find(|k| !ALLOWED.contains(&k.as_str())) {
        return Err(format!("`{k}` is not allowed; use {}", ALLOWED.join(", ")));
    }
    if m.values().any(scripts) {
        return Err("scripts are not allowed".into());
    }
    let size = m.get("size").and_then(Value::as_u64).unwrap_or(10).min(100);
    m.insert("size".into(), json!(size));
    m.insert("timeout".into(), json!("10s"));
    Ok(Value::Object(m))
}

/// A read-only search, to try a filter before putting it in a rule.
#[utoipa::path(post, path = "/indices/{pattern}/search", tag = "detection", description = "Read-only Query DSL search: no scripts, 100 hits at most", params(("pattern" = String, Path, description = "Index pattern")), request_body = serde_json::Value, responses((status = 200, body = serde_json::Value)))]
pub async fn search(State(s): S, Path(p): Path<String>, Json(body): Json<Value>) -> ApiResult {
    let body = checked_body(body).map_err(bad)?;
    let path = format!("{}/_search?ignore_unavailable=true&allow_no_indices=false", pattern(&p)?);
    Ok(Json(s.es.post(&path, &body).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        for ok in ["logs-*", "a,b", "winlogbeat-*", "cluster:idx"] {
            assert!(pattern(ok).is_ok(), "{ok}");
        }
        for bad in ["", "_all", "a/b", "a?b", "a b", "../x"] {
            assert!(pattern(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn search_body() {
        let b = checked_body(json!({"query": {"match_all": {}}, "size": 5000})).unwrap();
        assert_eq!((b["size"].as_u64(), b["timeout"].as_str()), (Some(100), Some("10s")));
        assert!(checked_body(json!({"query": {"script": {"script": "1"}}})).is_err());
        assert!(checked_body(json!({"runtime_mappings": {}})).is_err());
        assert!(checked_body(json!([1])).is_err());
    }
}
