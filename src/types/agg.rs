use super::*;

/// Name of the metric aggregation in the query and the match: `metric_<key>_<type>`.
pub(super) fn metric_key(rule: &Rule) -> String {
    let get = |k: &str| rule.raw.get(k).map(py_str).unwrap_or_default();
    format!("metric_{}_{}", get("metric_agg_key"), get("metric_agg_type"))
}

/// Metric(s) of an aggregation node: its `value`, or for percentiles the `values` by ascending percent.
pub(super) fn metric_values(ty: &str, node: &Value) -> Vec<Value> {
    if ty != "percentiles" {
        return vec![node["value"].clone()];
    }
    let mut v: Vec<(f64, &Value)> = node["values"].as_object().into_iter().flatten().map(|(k, v)| (k.parse().unwrap_or(f64::MAX), v)).collect();
    v.sort_by(|a, b| a.0.total_cmp(&b.0));
    v.into_iter().map(|(_, v)| v.clone()).collect()
}

/// Start of a `date_histogram` bucket.
fn bucket_ts(b: &Value) -> Option<Ts> {
    match b["key_as_string"].as_str() {
        Some(s) => crate::time::parse_iso(s),
        None => b["key"].as_f64().map(|ms| (ms * 1e3) as Ts),
    }
}

/// `BaseAggregationRule.add_aggregation_data`: calls `f(timestamp, query_key, bucket)` for every leaf bucket
/// (one per interval, per term, or the payload itself).
pub(super) fn walk_buckets(ts: Ts, payload: &Value, f: &mut dyn FnMut(Ts, Option<&Value>, &Value)) {
    let intervals = |qk: Option<&Value>, buckets: &Value, f: &mut dyn FnMut(Ts, Option<&Value>, &Value)| {
        for b in buckets.as_array().into_iter().flatten() {
            f(bucket_ts(b).unwrap_or(ts), qk, b);
        }
    };
    if let Some(iv) = payload.get("interval_aggs") {
        intervals(None, &iv["buckets"], f);
    } else if let Some(terms) = payload.get("bucket_aggs") {
        for term in terms["buckets"].as_array().into_iter().flatten() {
            match term.get("interval_aggs") {
                Some(iv) => intervals(Some(&term["key"]), &iv["buckets"], f),
                None => f(ts, Some(&term["key"]), term),
            }
        }
    } else {
        f(ts, None, payload);
    }
}

/// `query_key: a.b` + value -> `{a: {b: value}}` (upstream `expand_string_into_dict`). An object already at `a` is
/// kept and completed (`user.name` then `user.dept` give one `user`).
pub(super) fn expand_into(doc: &mut Doc, path: &str, v: Value) {
    match path.split_once('.') {
        Some((head, rest)) => {
            let child = doc.entry(head.to_string()).or_insert_with(|| json!({}));
            if !child.is_object() {
                *child = json!({});
            }
            if let Value::Object(m) = child {
                expand_into(m, rest, v);
            }
        }
        None => {
            doc.insert(path.into(), v);
        }
    }
}
