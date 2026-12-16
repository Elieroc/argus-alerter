use super::*;

pub struct Flatline {
    occurrences: FxHashMap<String, EventWindow>,
    first_event: FxHashMap<String, Ts>,
    pub(super) threshold: Value,
}

impl Flatline {
    pub(super) fn new(rule: &Rule) -> Self {
        Flatline { occurrences: FxHashMap::default(), first_event: FxHashMap::default(), threshold: rule.raw.get("threshold").cloned().unwrap_or(json!(0)) }
    }

    pub(super) fn add_counted(&mut self, rule: &Rule, key: String, ev: Event, count: i64, matches: &mut Vec<Doc>) {
        self.occurrences.entry(key.clone()).or_insert_with(|| EventWindow::new(tf(rule))).append(ev, Num::I(count));
        self.check(rule, &key, matches);
    }

    pub(super) fn add_data(&mut self, rule: &Rule, events: Vec<Event>, matches: &mut Vec<Doc>) {
        let mut last_key = None;
        for ev in events {
            let key = group_key(rule, &ev.doc);
            self.occurrences.entry(key.clone()).or_insert_with(|| EventWindow::new(tf(rule))).append(ev, Num::I(1));
            last_key = Some(key);
        }
        // Like upstream, only the last event's key is checked after a batch; the rest wait for garbage_collect.
        if let Some(k) = last_key.filter(|k| self.occurrences.contains_key(k)) {
            self.check(rule, &k, matches);
        }
    }

    fn check(&mut self, rule: &Rule, key: &str, matches: &mut Vec<Doc>) {
        let Some(window) = self.occurrences.get(key) else { return };
        let Some((last_ev, _)) = window.data.back() else { return };
        let most_recent = last_ev.ts;
        let first = *self.first_event.entry(key.to_string()).or_insert(most_recent);
        if most_recent - first < tf(rule) {
            return;
        }
        let count = window.count().f();
        let threshold = self.threshold.as_f64().unwrap_or(0.0);
        if count < threshold {
            let mut m = into_match(rule, Event { ts: last_ev.ts, doc: last_ev.doc.clone() });
            m.insert("key".into(), key_value(key));
            m.insert("count".into(), json!(count as i64));
            m.insert("threshold".into(), self.threshold.clone());
            matches.push(m);
            if opt_bool(rule, "forget_keys") {
                self.first_event.remove(key);
                self.occurrences.remove(key);
            } else {
                let least_recent = window.data.front().map_or(most_recent, |(e, _)| e.ts);
                self.first_event.insert(key.to_string(), least_recent.min(most_recent - tf(rule)));
            }
        }
    }

    pub(super) fn garbage_collect(&mut self, rule: &Rule, ts: Ts, matches: &mut Vec<Doc>) {
        let mut keys: Vec<String> = self.occurrences.keys().cloned().collect();
        if keys.is_empty() && rule.query_key.is_none() {
            keys.push(ALL.into());
        }
        for key in keys {
            // A zero-count event slides the window so old events are evicted and absence is noticed.
            let ev = Event { ts, doc: Doc::from_iter([(rule.timestamp_field.clone(), json!(to_iso(ts)))]) };
            self.occurrences.entry(key.clone()).or_insert_with(|| EventWindow::new(tf(rule))).append(ev, Num::I(0));
            self.first_event.entry(key.clone()).or_insert(ts);
            self.check(rule, &key, matches);
        }
    }
}
