use super::*;

#[derive(Default)]
pub struct Frequency {
    pub(super) occurrences: FxHashMap<String, EventWindow>,
}

impl Frequency {
    pub(super) fn add_data(&mut self, rule: &Rule, events: Vec<Event>, matches: &mut Vec<Doc>) {
        for ev in events {
            let key = group_key(rule, &ev.doc);
            self.add_one(rule, key, ev, 1, matches);
        }
    }

    pub(super) fn add_one(&mut self, rule: &Rule, key: String, ev: Event, count: i64, matches: &mut Vec<Doc>) {
        let window = self.occurrences.entry(key.clone()).or_insert_with(|| EventWindow::new(tf(rule)));
        window.append(ev, Num::I(count));
        if window.count().f() >= rule.num_events as f64 {
            let mut w = self.occurrences.remove(&key).expect("window just used");
            let (last, _) = w.data.pop_back().expect("non-empty window");
            let mut m = into_match(rule, last);
            if rule.attach_related {
                let related: Vec<Value> = w.data.into_iter().map(|(e, _)| Value::Object(into_match(rule, e))).collect();
                m.insert("related_events".into(), Value::Array(related));
            }
            matches.push(m);
        }
    }
}
