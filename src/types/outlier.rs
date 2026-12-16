use super::agg::*;
use super::*;

/// Linear-interpolated percentile `p` (0..=1) of a sorted slice.
fn percentile(xs: &[f64], p: f64) -> f64 {
    let pos = p * (xs.len() - 1) as f64;
    let (lo, hi) = (pos.floor() as usize, pos.ceil() as usize);
    xs[lo] + (xs[hi] - xs[lo]) * (pos - lo as f64)
}

/// `outlier`: one metric per `query_key` value over the last `timeframe`, each run; an entity matches when its value
/// is at least `outlier_factor` times the median (or the p99) of the whole population. No state: every run judges a
/// fresh population, `realert` keeps one alert per entity. With `peer_field` the population is split by that field
/// and each group is judged on its own.
pub struct Outlier {
    key: String,
    peer: Option<String>,
    ty: String,
    factor: f64,
    min_population: usize,
    p99: bool,
}

impl Outlier {
    pub(super) fn new(rule: &Rule) -> Self {
        Outlier {
            key: metric_key(rule),
            peer: rule.raw.get("peer_field").and_then(Value::as_str).map(String::from),
            ty: rule.raw.get("metric_agg_type").map(py_str).unwrap_or_default(),
            factor: opt_f64(rule, "outlier_factor").unwrap_or(1.0),
            min_population: rule.raw.get("min_population").and_then(Value::as_u64).unwrap_or(10) as usize,
            p99: rule.raw.get("outlier_reference").and_then(Value::as_str) == Some("p99"),
        }
    }

    /// `payload` is the `aggregations` of a terms aggregation on the `query_key` with the metric inside, itself inside
    /// a terms aggregation on the `peer_field` when there is one.
    pub(super) fn add_population(&mut self, rule: &Rule, ts: Ts, payload: &Value, matches: &mut Vec<Doc>) {
        if self.peer.is_none() {
            return self.judge(rule, ts, &payload["bucket_aggs"], None, matches);
        }
        for group in payload["peer_aggs"]["buckets"].as_array().into_iter().flatten() {
            self.judge(rule, ts, &group["bucket_aggs"], Some(&group["key"]), matches);
        }
    }

    /// One population: the `query_key` buckets of `terms`, all the entities or those of one peer `group`.
    fn judge(&self, rule: &Rule, ts: Ts, terms: &Value, group: Option<&Value>, matches: &mut Vec<Doc>) {
        let mut pop: Vec<(&Value, f64)> = terms["buckets"].as_array().into_iter().flatten().filter_map(|b| Some((&b["key"], b[&self.key]["value"].as_f64()?))).collect();
        let label = group.map_or_else(String::new, |g| format!(" in {}={}", self.peer.as_deref().unwrap_or_default(), py_str(g)));
        if pop.len() < self.min_population {
            log::debug!("Rule {}: {} entities{label}, fewer than min_population ({}), nothing to compare", rule.name, pop.len(), self.min_population);
            return;
        }
        pop.sort_by(|a, b| b.1.total_cmp(&a.1));
        let asc: Vec<f64> = pop.iter().rev().map(|(_, v)| *v).collect();
        let reference = if self.p99 { percentile(&asc, 0.99) } else { percentile(&asc, 0.5) };
        // Against a reference of 0 every entity with some value would be "infinitely" above its peers.
        if reference <= 0.0 {
            return;
        }
        let round = |x: f64| json!((x * 100.0).round() / 100.0);
        let qk = rule.query_key.clone().unwrap_or_default();
        for (key, value) in pop.iter().take_while(|(_, v)| *v >= self.factor * reference) {
            let mut doc = Doc::from_iter([(self.key.clone(), json!(value)), ("metric_agg_value".into(), json!(value))]);
            expand_into(&mut doc, &qk, (*key).clone());
            if let (Some(field), Some(g)) = (&self.peer, group) {
                expand_into(&mut doc, field, g.clone());
            }
            let mut m = into_match(rule, Event { ts, doc });
            let mut info = json!({
                "value": value,
                "reference": round(reference),
                "reference_kind": if self.p99 { "p99" } else { "median" },
                "ratio": round(value / reference),
                "factor": self.factor,
                "population": pop.len(),
                "metric": format!("{}({})", self.ty, rule.raw.get("metric_agg_key").map(py_str).unwrap_or_default()),
            });
            if let Some(g) = group {
                info["peer_group"] = g.clone();
            }
            m.insert("outlier".into(), info);
            matches.push(m);
        }
    }

    pub(super) fn match_str(rule: &Rule, m: &Doc, ts_fmt: Option<&str>) -> String {
        let (Some(info), Some(ts)) = (m.get("outlier"), field::lookup(m, &rule.timestamp_field).and_then(|v| parse_ts(rule, v))) else { return String::new() };
        let key = rule.query_key.as_ref().and_then(|q| field::lookup(m, q)).map_or_else(String::new, py_str);
        let n = |k: &str| info[k].as_f64().unwrap_or(0.0);
        let group = match (rule.raw.get("peer_field"), info.get("peer_group")) {
            (Some(field), Some(g)) => format!(" in {}={}", py_str(field), py_str(g)),
            _ => String::new(),
        };
        format!(
            "Outlier {key}: {} is {} between {} and {}, {}x the {} of its peers{group} ({}, {} entities)\n\n",
            py_str(&info["metric"]),
            py_num(n("value")),
            pretty(ts - tf(rule), rule.use_local_time, ts_fmt),
            pretty(ts, rule.use_local_time, ts_fmt),
            py_num(n("ratio")),
            py_str(&info["reference_kind"]),
            py_num(n("reference")),
            py_str(&info["population"]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outlier(extra: &str, values: &[(&str, f64)]) -> (Rule, Vec<Doc>) {
        let rule = rule_from(&format!("type: outlier\nquery_key: user\ntimeframe: {{hours: 24}}\nmetric_agg_key: bytes\nmetric_agg_type: sum\noutlier_factor: 10\n{extra}"));
        let mut rt = RuleType::new(&rule).unwrap();
        let buckets: Vec<Value> = values.iter().map(|(k, v)| json!({"key": k, "doc_count": 1, "metric_bytes_sum": {"value": v}})).collect();
        let mut out = Vec::new();
        rt.add_aggregation(&rule, 1_700_000_000_000_000, &json!({"bucket_aggs": {"buckets": buckets}}), &mut out);
        (rule, out)
    }

    fn peers(n: usize, extra: &[(&str, f64)]) -> Vec<(String, f64)> {
        (0..n).map(|i| (format!("u{i}"), 100.0 + i as f64)).chain(extra.iter().map(|(k, v)| (k.to_string(), *v))).collect()
    }

    fn run_outlier(extra: &str, pop: &[(String, f64)]) -> (Rule, Vec<Doc>) {
        outlier(extra, &pop.iter().map(|(k, v)| (k.as_str(), *v)).collect::<Vec<_>>())
    }

    #[test]
    fn outlier_one_entity_far_above_its_peers() {
        let (rule, out) = run_outlier("", &peers(12, &[("mallory", 5000.0)]));
        assert_eq!(out.len(), 1);
        let m = &out[0];
        assert_eq!((&m["user"], &m["metric_bytes_sum"], &m["outlier"]["reference_kind"], &m["outlier"]["population"]), (&json!("mallory"), &json!(5000.0), &json!("median"), &json!(13)));
        // 13 values (100..=111 and 5000), the median is the 7th: 106
        assert_eq!(m["outlier"]["reference"], json!(106.0));
        assert_eq!(m["outlier"]["ratio"], json!(47.17));
        let text = RuleType::new(&rule).unwrap().match_str(&rule, m, None);
        assert!(text.starts_with("Outlier mallory: sum(bytes) is 5000 between "), "{text}");
        assert!(text.contains("47.17x the median of its peers (106, 13 entities)"), "{text}");
    }

    #[test]
    fn outlier_peers_alike_or_population_too_small_match_nothing() {
        assert!(run_outlier("", &peers(12, &[])).1.is_empty());
        // 5 entities, one huge, but min_population defaults to 10
        assert!(run_outlier("", &peers(4, &[("mallory", 5000.0)])).1.is_empty());
        assert_eq!(run_outlier("min_population: 5\n", &peers(4, &[("mallory", 5000.0)])).1.len(), 1);
        // the factor is inclusive: exactly 10x the median matches, a hair under does not
        assert_eq!(run_outlier("", &peers(12, &[("x", 1060.0)])).1.len(), 1);
        assert!(run_outlier("", &peers(12, &[("x", 1059.0)])).1.is_empty());
    }

    #[test]
    fn outlier_median_of_zero_is_no_reference_and_several_outliers_come_largest_first() {
        let zeros: Vec<(String, f64)> = (0..11).map(|i| (format!("u{i}"), 0.0)).chain([("a".into(), 9.0)]).collect();
        assert!(run_outlier("", &zeros).1.is_empty());
        let out = run_outlier("", &peers(12, &[("big", 9000.0), ("bigger", 20000.0)])).1;
        assert_eq!(out.iter().map(|m| m["user"].clone()).collect::<Vec<_>>(), vec![json!("bigger"), json!("big")]);
    }

    #[test]
    fn outlier_p99_reference() {
        // p99 of 20 values 1..=20 is 19.81: factor 1 keeps only the top entity
        let pop: Vec<(String, f64)> = (1..=20).map(|i| (format!("u{i}"), i as f64)).collect();
        assert!(run_outlier("outlier_reference: p99\n", &pop).1.is_empty(), "factor 10 over p99 matches nothing");
        let rule = rule_from("type: outlier\nquery_key: user\ntimeframe: {hours: 1}\nmetric_agg_key: b\nmetric_agg_type: max\noutlier_factor: 1\noutlier_reference: p99\nmin_population: 10\n");
        let mut rt = RuleType::new(&rule).unwrap();
        let buckets: Vec<Value> = pop.iter().map(|(k, v)| json!({"key": k, "metric_b_max": {"value": v}})).collect();
        let mut out = Vec::new();
        rt.add_aggregation(&rule, 0, &json!({"bucket_aggs": {"buckets": buckets}}), &mut out);
        assert_eq!(out.iter().map(|m| m["user"].clone()).collect::<Vec<_>>(), vec![json!("u20")]);
        assert_eq!(out[0]["outlier"]["reference"], json!(19.81));
    }

    #[test]
    fn outlier_needs_its_options() {
        let ok = "query_key: user\ntimeframe: {hours: 24}\nmetric_agg_key: b\nmetric_agg_type: sum\noutlier_factor: 10\n";
        assert!(std::panic::catch_unwind(|| rule_from(&format!("type: outlier\n{ok}min_population: 3\nouTlier_reference: p99\n"))).is_ok());
        for yaml in [
            "timeframe: {hours: 1}\nmetric_agg_key: b\nmetric_agg_type: sum\noutlier_factor: 2\n".to_string(),
            "query_key: u\nmetric_agg_key: b\nmetric_agg_type: sum\noutlier_factor: 2\n".to_string(),
            "query_key: u\ntimeframe: {hours: 1}\nmetric_agg_type: sum\noutlier_factor: 2\n".to_string(),
            "query_key: u\ntimeframe: {hours: 1}\nmetric_agg_key: b\noutlier_factor: 2\n".to_string(),
            "query_key: u\ntimeframe: {hours: 1}\nmetric_agg_key: b\nmetric_agg_type: sum\n".to_string(),
        ]
        .into_iter()
        .chain(
            [
                "min_population: 2\n",
                "min_population: x\n",
                "outlier_factor: 0\n",
                "outlier_reference: p95\n",
                "query_key: [a, b]\n",
                "metric_agg_type: percentiles\npercentile_range: 99\n",
                "bucket_interval: {hours: 1}\n",
                "use_count_query: true\n",
                "ingest_timestamp_field: x\n",
                "peer_field: user\n",
                "peer_field: [a, b]\n",
                "peer_field: \"a,b\"\n",
                "peer_field: \"\"\n",
            ]
            .map(|x| format!("{ok}{x}")),
        ) {
            assert!(std::panic::catch_unwind(|| rule_from(&format!("type: outlier\n{yaml}"))).is_err(), "{yaml}");
        }
    }

    /// `groups`: (peer group, [(user, bytes)]) as the nested `peer_aggs` > `bucket_aggs` response.
    fn run_peers(extra: &str, groups: &[(&str, Vec<(String, f64)>)]) -> (Rule, Vec<Doc>) {
        let rule =
            rule_from(&format!("type: outlier\nquery_key: user.name\npeer_field: user.dept\ntimeframe: {{hours: 24}}\nmetric_agg_key: bytes\nmetric_agg_type: sum\noutlier_factor: 10\n{extra}"));
        let mut rt = RuleType::new(&rule).unwrap();
        let buckets: Vec<Value> =
            groups.iter().map(|(g, pop)| json!({"key": g, "bucket_aggs": {"buckets": pop.iter().map(|(k, v)| json!({"key": k, "metric_bytes_sum": {"value": v}})).collect::<Vec<_>>()}})).collect();
        let mut out = Vec::new();
        rt.add_aggregation(&rule, 1_700_000_000_000_000, &json!({"peer_aggs": {"buckets": buckets}}), &mut out);
        (rule, out)
    }

    #[test]
    fn outlier_peer_field_judges_each_group_on_its_own() {
        // Admins send ~5000, accountants ~100: the admin at 5000 is normal among admins, one at 90000 is not.
        // Judged together, every admin would be 40x+ the median of the whole population.
        let admins: Vec<(String, f64)> = (0..12).map(|i| (format!("a{i}"), 5000.0 + i as f64)).chain([("evil".to_string(), 90000.0)]).collect();
        let (rule, out) = run_peers("", &[("admin", admins.clone()), ("acct", peers(14, &[]))]);
        assert_eq!(out.len(), 1, "{out:?}");
        let m = &out[0];
        // query_key and peer_field share the `user` object: both must be in the match.
        assert_eq!((&m["user"]["name"], &m["user"]["dept"], &m["outlier"]["peer_group"], &m["outlier"]["population"]), (&json!("evil"), &json!("admin"), &json!("admin"), &json!(13)));
        assert_eq!(m["outlier"]["reference"], json!(5006.0));
        let text = Outlier::match_str(&rule, m, None);
        assert!(text.starts_with("Outlier evil: sum(bytes) is 90000 between "), "{text}");
        assert!(text.contains("of its peers in user.dept=admin (5006"), "{text}");
        // Same data without the groups: the median is an accountant, so all 13 admins are flagged.
        let all: Vec<(String, f64)> = admins.into_iter().chain(peers(14, &[])).collect();
        assert_eq!(run_outlier("", &all).1.len(), 13);
    }

    #[test]
    fn outlier_peer_field_min_population_is_per_group() {
        let small = ("small", peers(4, &[("x", 5000.0)]));
        let big = ("big", peers(12, &[("y", 5000.0)]));
        let out = run_peers("", &[small, big]).1;
        assert_eq!(out.iter().map(|m| m["user"]["name"].clone()).collect::<Vec<_>>(), vec![json!("y")], "the group of 5 is too small");
        assert!(run_peers("", &[]).1.is_empty());
    }
}
