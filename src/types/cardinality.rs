use super::*;

pub struct Cardinality {
    pub(super) field: String,
    pub(super) max: Option<f64>,
    pub(super) min: Option<f64>,
    cache: FxHashMap<String, FxHashMap<String, Ts>>,
    first_event: FxHashMap<String, Ts>,
}

impl Cardinality {
    pub(super) fn new(rule: &Rule) -> Self {
        Cardinality {
            field: rule.raw.get("cardinality_field").map(py_str).unwrap_or_default(),
            max: opt_f64(rule, "max_cardinality"),
            min: opt_f64(rule, "min_cardinality"),
            cache: FxHashMap::default(),
            first_event: FxHashMap::default(),
        }
    }

    pub(super) fn add_data(&mut self, rule: &Rule, events: Vec<Event>, matches: &mut Vec<Doc>) {
        for ev in events {
            let key = group_key(rule, &ev.doc);
            self.cache.entry(key.clone()).or_default();
            self.first_event.entry(key.clone()).or_insert(ev.ts);
            let Some(v) = field::lookup(&ev.doc, &self.field).filter(|v| !v.is_null()) else { continue };
            self.cache.get_mut(&key).expect("inserted").insert(v.to_string(), ev.ts);
            self.check(rule, &key, ev.ts, Some(&ev.doc), true, matches);
        }
    }

    fn check(&mut self, rule: &Rule, key: &str, ts: Ts, doc: Option<&Doc>, gc: bool, matches: &mut Vec<Doc>) {
        let elapsed = ts - self.first_event.get(key).copied().unwrap_or(ts);
        let n = self.cache.get(key).map_or(0, |c| c.len()) as f64;
        let over = self.max.is_some_and(|m| n > m);
        let under = self.min.is_some_and(|m| n < m) && elapsed > tf(rule);
        if over || under {
            if gc {
                self.garbage_collect(rule, ts, matches);
                self.check(rule, key, ts, doc, false, matches);
            } else {
                self.first_event.remove(key);
                let mut d = doc.cloned().unwrap_or_default();
                d.entry(rule.timestamp_field.clone()).or_insert_with(|| json!(to_iso(ts)));
                matches.push(into_match(rule, Event { ts, doc: d }));
            }
        }
    }

    pub(super) fn garbage_collect(&mut self, rule: &Rule, ts: Ts, matches: &mut Vec<Doc>) {
        let keys: Vec<String> = self.cache.keys().cloned().collect();
        for qk in keys {
            if let Some(terms) = self.cache.get_mut(&qk) {
                terms.retain(|_, last| ts - *last <= tf(rule));
            }
            if self.min.is_some() {
                let mut ph = Doc::from_iter([(rule.timestamp_field.clone(), json!(to_iso(ts)))]);
                if let Some(q) = &rule.query_key {
                    ph.insert(q.clone(), key_value(&qk));
                }
                self.check(rule, &qk, ts, Some(&ph), false, matches);
            }
        }
    }
}
