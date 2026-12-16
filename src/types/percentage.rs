use super::agg::*;
use super::*;

pub struct Percentage {
    min: Option<f64>,
    max: Option<f64>,
    min_denominator: f64,
}

impl Percentage {
    pub(super) fn new(rule: &Rule) -> Self {
        Percentage { min: opt_f64(rule, "min_percentage"), max: opt_f64(rule, "max_percentage"), min_denominator: opt_f64(rule, "min_denominator").unwrap_or(0.0) }
    }

    pub(super) fn check(&self, rule: &Rule, ts: Ts, qk: Option<&Value>, bucket: &Value, matches: &mut Vec<Doc>) {
        let b = &bucket["percentage_match_aggs"]["buckets"];
        let (Some(hit), Some(other)) = (b["match_bucket"]["doc_count"].as_i64(), b["_other_"]["doc_count"].as_i64()) else { return };
        let total = hit + other;
        if total == 0 || (total as f64) < self.min_denominator {
            return;
        }
        let pct = hit as f64 / total as f64 * 100.0;
        if !(self.max.is_some_and(|m| pct > m) || self.min.is_some_and(|m| pct < m)) {
            return;
        }
        let mut m = Doc::from_iter([("percentage".to_string(), json!(pct)), ("denominator".to_string(), json!(total))]);
        if let Some(f) = rule.raw.get("percentage_format_string").and_then(Value::as_str) {
            m.insert("percentage_formatted".into(), json!(format_number(f, &json!(pct))));
        }
        if let (Some(q), Some(k)) = (&rule.query_key, qk) {
            expand_into(&mut m, q, k.clone());
        }
        matches.push(into_match(rule, Event { ts, doc: m }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentage_match_bounds_and_denominator() {
        let rule = rule_from("type: percentage_match\nmatch_bucket_filter: [{term: {ok: true}}]\nmax_percentage: 60\nmin_denominator: 10\nbucket_interval: {minutes: 5}\n");
        let bucket = |key: &str, hit: i64, other: i64| json!({"key_as_string": key, "percentage_match_aggs": {"buckets": {"match_bucket": {"doc_count": hit}, "_other_": {"doc_count": other}}}});
        let payload = json!({"interval_aggs": {"buckets": [
            bucket("2024-03-01T10:00:00.000Z", 8, 2),  // 80% of 10: match
            bucket("2024-03-01T10:05:00.000Z", 3, 1),  // below min_denominator
            bucket("2024-03-01T10:10:00.000Z", 5, 5),  // 50%: fine
        ]}});
        let m = matches_of(&rule, 0, payload);
        assert_eq!(m.len(), 1);
        assert_eq!((&m[0]["percentage"], &m[0]["denominator"], &m[0]["@timestamp"]), (&json!(80.0), &json!(10), &json!("2024-03-01T10:00:00Z")));
        let text = RuleType::new(&rule).unwrap().match_str(&rule, &m[0], None);
        assert_eq!(text, "Percentage violation, value: 80.0 (min: None max : 60) of 10 items\n\n");
    }
}
