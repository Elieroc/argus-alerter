use super::agg::*;
use super::*;

pub struct Spike {
    ref_windows: FxHashMap<String, EventWindow>,
    cur_windows: FxHashMap<String, EventWindow>,
    first_event: FxHashMap<String, Ts>,
    skip_checks: FxHashMap<String, Ts>,
    ref_filled_once: bool,
    pub(super) field_value: Option<String>,
    /// `metric_agg_type` of a spike_aggregation rule; the windows then hold aggregated values.
    pub(super) agg_type: Option<String>,
}

impl Spike {
    pub(super) fn new(rule: &Rule) -> Self {
        Spike {
            ref_windows: FxHashMap::default(),
            cur_windows: FxHashMap::default(),
            first_event: FxHashMap::default(),
            skip_checks: FxHashMap::default(),
            ref_filled_once: false,
            field_value: (rule.kind == Kind::Spike).then(|| rule.raw.get("field_value").and_then(Value::as_str).map(String::from)).flatten(),
            agg_type: (rule.kind == Kind::SpikeAggregation).then(|| rule.raw.get("metric_agg_type").map(py_str).unwrap_or_default()),
        }
    }

    pub(super) fn add_data(&mut self, rule: &Rule, events: Vec<Event>, matches: &mut Vec<Doc>) {
        for ev in events {
            let qk = match &rule.query_key {
                Some(q) => match field::lookup(&ev.doc, q) {
                    Some(v) if !v.is_null() => v.to_string(),
                    _ => json!("other").to_string(),
                },
                None => ALL.to_string(),
            };
            match &self.field_value {
                Some(f) => {
                    // Upstream checks the literal top-level key, then reads it by path.
                    if !ev.doc.contains_key(f) {
                        continue;
                    }
                    let Some(v) = field::lookup(&ev.doc, f).filter(|v| !v.is_null()) else { continue };
                    match num(v) {
                        Some(n) => self.handle_event(rule, ev, Num::I(n as i64), qk, matches),
                        None => log::warn!("{f} is not a number: {}", py_str(v)),
                    }
                }
                None => self.handle_event(rule, ev, Num::I(1), qk, matches),
            }
        }
    }

    fn values(&self, qk: &str) -> (Option<Num>, Option<Num>) {
        let (r, c) = (&self.ref_windows[qk], &self.cur_windows[qk]);
        let mean = |w: &EventWindow| w.mean().map(Num::F);
        match self.agg_type.as_deref() {
            Some("avg") => (mean(r), mean(c)),
            Some("min") => (r.min(), c.min()),
            Some("max") => (r.max(), c.max()),
            _ if self.field_value.is_some() => (mean(r), mean(c)),
            _ => (Some(r.count()), Some(c.count())),
        }
    }

    fn find_matches(&self, rule: &Rule, refv: Option<f64>, cur: Option<f64>) -> bool {
        if self.field_value.is_none() && cur.is_some() && refv.is_some() {
            if cur < Some(opt_f64(rule, "threshold_cur").unwrap_or(0.0)) || refv < Some(opt_f64(rule, "threshold_ref").unwrap_or(0.0)) {
                return false;
            }
        } else if refv.is_none_or(|r| r == 0.0) || cur.is_none_or(|c| c == 0.0) {
            return false;
        }
        let (r, c) = (refv.unwrap_or(0.0), cur.unwrap_or(0.0));
        let h = opt_f64(rule, "spike_height").unwrap_or(1.0);
        let (down, up) = (c <= r / h, c >= r * h);
        match rule.raw.get("spike_type").and_then(Value::as_str) {
            Some("up") => up,
            Some("down") => down,
            _ => up || down,
        }
    }

    pub fn handle_event(&mut self, rule: &Rule, ev: Event, count: Num, qk: String, matches: &mut Vec<Doc>) {
        let timeframe = tf(rule);
        let ev_ts = ev.ts;
        self.first_event.entry(qk.clone()).or_insert(ev_ts);
        self.ref_windows.entry(qk.clone()).or_insert_with(|| EventWindow::new(timeframe));
        let evicted = self.cur_windows.entry(qk.clone()).or_insert_with(|| EventWindow::new(timeframe)).append(ev, count);
        let ref_w = self.ref_windows.get_mut(&qk).expect("inserted above");
        for (e, c) in evicted {
            ref_w.append(e, c);
        }

        if ev_ts - self.first_event[&qk] < 2 * timeframe {
            if !self.ref_filled_once {
                return;
            }
            if !(rule.query_key.is_some() && opt_bool(rule, "alert_on_new_data")) {
                return;
            }
            if self.skip_checks.get(&qk).is_some_and(|until| ev_ts < *until) {
                return;
            }
        } else {
            self.ref_filled_once = true;
        }

        let (refv, cur) = self.values(&qk);
        if !self.find_matches(rule, refv.map(Num::f), cur.map(Num::f)) {
            return;
        }
        let w = &self.cur_windows[&qk];
        let pick = if self.field_value.is_some() { w.data.iter().find(|(e, _)| !e.is_placeholder()) } else { w.data.iter().find(|(_, c)| c.f() != 0.0) };
        let Some((src, _)) = pick.or(w.data.back()) else { return };
        let (m_ts, mut m) = (src.ts, into_match(rule, Event { ts: src.ts, doc: src.doc.clone() }));
        m.insert("spike_count".into(), cur.map_or(Value::Null, Num::json));
        m.insert("reference_count".into(), refv.map_or(Value::Null, Num::json));
        matches.push(m);
        self.ref_windows.get_mut(&qk).expect("exists").clear();
        self.first_event.remove(&qk);
        self.skip_checks.insert(qk, m_ts + 2 * timeframe);
    }

    /// `SpikeMetricAggregationRule.add_aggregation_data`: one tracker per (nested) term bucket.
    pub(super) fn add_aggregation(&mut self, rule: &Rule, ts: Ts, payload: &Value, matches: &mut Vec<Doc>) {
        let node = metric_key(rule);
        match payload.get("bucket_aggs") {
            Some(terms) => self.unwrap_terms(rule, ts, terms, &node, &mut Vec::new(), matches),
            None => {
                // No term split: the whole payload is the aggregation.
                let doc = Doc::from_iter([(rule.timestamp_field.clone(), json!(to_iso(ts)))]);
                if let Some(v) = self.agg_value(&payload[&node]) {
                    self.handle_event(rule, Event { ts, doc }, v, ALL.into(), matches);
                }
            }
        }
    }

    /// A null metric (no document in the bucket) is skipped; upstream fails on it.
    fn agg_value(&self, node: &Value) -> Option<Num> {
        metric_values(self.agg_type.as_deref().unwrap_or_default(), node).first().and_then(Num::from_json)
    }

    fn unwrap_terms(&mut self, rule: &Rule, ts: Ts, terms: &Value, node: &str, path: &mut Vec<String>, matches: &mut Vec<Doc>) {
        for term in terms["buckets"].as_array().into_iter().flatten() {
            path.push(py_str(&term["key"]));
            match term.get("bucket_aggs").filter(|b| truthy(Some(b))) {
                Some(inner) => self.unwrap_terms(rule, ts, inner, node, path, matches),
                None => {
                    if let Some(v) = self.agg_value(&term[node]) {
                        let qk = path.join(",");
                        let mut doc = Doc::from_iter([(rule.timestamp_field.clone(), json!(to_iso(ts)))]);
                        doc.extend(rule.query_key.clone().map(|k| (k, json!(qk))));
                        self.handle_event(rule, Event { ts, doc }, v, json!(qk).to_string(), matches);
                    }
                }
            }
            path.pop();
        }
    }

    pub(super) fn garbage_collect(&mut self, rule: &Rule, ts: Ts, matches: &mut Vec<Doc>) {
        let keys: Vec<String> = self.cur_windows.keys().cloned().collect();
        for qk in keys {
            if qk != ALL && self.ref_windows[&qk].count().f() == 0.0 && self.cur_windows[&qk].count().f() == 0.0 {
                self.cur_windows.remove(&qk);
                self.ref_windows.remove(&qk);
                continue;
            }
            let ph = Event::placeholder(rule, ts, (qk != ALL).then(|| key_value(&qk)));
            self.handle_event(rule, ph, Num::I(0), qk, matches);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spike_aggregation_sum_keeps_decimals() {
        let rule = rule_from("type: spike_aggregation\nmetric_agg_key: bytes\nmetric_agg_type: sum\nspike_height: 2\nspike_type: up\ntimeframe: {minutes: 1}\nuse_local_time: false\n");
        let mut rt = RuleType::new(&rule).unwrap();
        let mut out = Vec::new();
        for (secs, v) in [(0, 10.0), (60, 10.0), (120, 50.0)] {
            rt.add_aggregation(&rule, secs * 1_000_000, &json!({"metric_bytes_sum": {"value": v}}), &mut out);
        }
        assert_eq!(out.len(), 1);
        assert_eq!((&out[0]["spike_count"], &out[0]["reference_count"]), (&json!(50.0), &json!(10.0)));
        let text = rt.match_str(&rule, &out[0], Some("%H:%M"));
        assert_eq!(text, "An abnormal sum of bytes (50.0) occurred around 00:02.\nPreceding that time, there was a sum of bytes of (10.0) within 0:01:00\n\n");
    }
}
