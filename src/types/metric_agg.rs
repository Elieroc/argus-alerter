use super::agg::*;
use super::*;

pub struct MetricAgg {
    pub(super) key: String,
    pub(super) ty: String,
    min: Option<f64>,
    max: Option<f64>,
}

impl MetricAgg {
    pub(super) fn new(rule: &Rule) -> Self {
        MetricAgg { key: metric_key(rule), ty: rule.raw.get("metric_agg_type").map(py_str).unwrap_or_default(), min: opt_f64(rule, "min_threshold"), max: opt_f64(rule, "max_threshold") }
    }

    fn crossed(&self, v: &Value) -> bool {
        v.as_f64().is_some_and(|v| self.max.is_some_and(|m| v > m) || self.min.is_some_and(|m| v < m))
    }

    fn formatted(&self, rule: &Rule, m: &mut Doc, v: &Value) {
        if let Some(f) = rule.raw.get("metric_format_string").and_then(Value::as_str) {
            m.insert(format!("{}_formatted", self.key), json!(format_number(f, v)));
            m.insert("metric_agg_value_formatted".into(), json!(format_number(f, v)));
        }
    }

    pub(super) fn check(&self, rule: &Rule, ts: Ts, qk: Option<&Value>, bucket: &Value, matches: &mut Vec<Doc>) {
        if !rule.compound_query_key.is_empty() {
            return self.check_nested(rule, ts, bucket, &rule.compound_query_key, &mut Doc::new(), matches);
        }
        let v = metric_values(&self.ty, &bucket[&self.key]).into_iter().next().unwrap_or(Value::Null);
        if !self.crossed(&v) {
            return;
        }
        let mut m = Doc::from_iter([(self.key.clone(), v.clone()), ("metric_agg_value".into(), v.clone())]);
        self.formatted(rule, &mut m, &v);
        if let (Some(q), Some(k)) = (&rule.query_key, qk) {
            expand_into(&mut m, q, k.clone());
        }
        matches.push(into_match(rule, Event { ts, doc: m }));
    }

    /// Compound `query_key`: one terms level per key, the metric sits in the innermost bucket.
    fn check_nested(&self, rule: &Rule, ts: Ts, node: &Value, keys: &[String], data: &mut Doc, matches: &mut Vec<Doc>) {
        let Some(k) = keys.first() else { return };
        data.insert(k.clone(), node["key"].clone());
        if let Some(terms) = node.get("bucket_aggs") {
            for t in terms["buckets"].as_array().into_iter().flatten() {
                self.check_nested(rule, ts, t, &keys[1..], data, matches);
            }
            return;
        }
        let values: Vec<Value> = match node.get("interval_aggs") {
            Some(iv) => iv["buckets"].as_array().into_iter().flatten().map(|b| b[&self.key]["value"].clone()).collect(),
            None => metric_values(&self.ty, &node[&self.key]),
        };
        for v in values.into_iter().filter(|v| self.crossed(v)) {
            data.insert(self.key.clone(), v.clone());
            let joined: Vec<String> = rule.compound_query_key.iter().map(|k| data.get(k).map_or_else(|| "None".into(), py_str)).collect();
            data.insert(rule.query_key.clone().unwrap_or_default(), json!(joined.join(",")));
            self.formatted(rule, data, &v);
            matches.push(into_match(rule, Event { ts, doc: data.clone() }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metric_aggregation_thresholds_and_query_key() {
        let rule = rule_from("type: metric_aggregation\nmetric_agg_key: cpu.load\nmetric_agg_type: avg\nmax_threshold: 80\nquery_key: host.name\nmetric_format_string: '{:.1f}%'\n");
        let payload = json!({"bucket_aggs": {"buckets": [
            {"key": "a", "doc_count": 3, "metric_cpu.load_avg": {"value": 91.25}},
            {"key": "b", "doc_count": 3, "metric_cpu.load_avg": {"value": 10.0}},
            {"key": "c", "doc_count": 0, "metric_cpu.load_avg": {"value": null}},
        ]}});
        let m = matches_of(&rule, 1_700_000_000_000_000, payload);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0]["host"], json!({"name": "a"}));
        assert_eq!(m[0]["metric_cpu.load_avg"], json!(91.25));
        assert_eq!(m[0]["metric_agg_value_formatted"], json!("91.2%"));
        assert_eq!(m[0]["@timestamp"], json!("2023-11-14T22:13:20Z"));
        let text = RuleType::new(&rule).unwrap().match_str(&rule, &m[0], None);
        assert_eq!(text, "Threshold violation, avg:cpu.load 91.2% (min: None max : 80) \n\n");
    }

    #[test]
    fn metric_aggregation_compound_key_and_intervals() {
        let rule = rule_from("type: metric_aggregation\nmetric_agg_key: bytes\nmetric_agg_type: sum\nmin_threshold: 5\nquery_key: [a, b]\nbucket_interval: {minutes: 5}\nbuffer_time: {minutes: 15}\n");
        let leaf = |k: &str, v: f64| json!({"key": k, "interval_aggs": {"buckets": [{"metric_bytes_sum": {"value": v}}, {"metric_bytes_sum": {"value": 9.0}}]}});
        let payload = json!({"bucket_aggs": {"buckets": [{"key": "x", "bucket_aggs": {"buckets": [leaf("y", 1.0), leaf("z", 7.0)]}}]}});
        let m = matches_of(&rule, 0, payload);
        assert_eq!(m.len(), 1);
        assert_eq!((&m[0]["a"], &m[0]["b"], &m[0]["a,b"]), (&json!("x"), &json!("y"), &json!("x,y")));
        assert_eq!(m[0]["metric_bytes_sum"], json!(1.0));
    }
}
