use super::*;

pub struct Compare {
    kind: Kind,
    key: String,
    keys: Vec<String>,
    list: FxHashSet<String>,
    ignore_null: bool,
    last_values: FxHashMap<String, Vec<Option<Value>>>,
    last_time: FxHashMap<String, Ts>,
    change_map: FxHashMap<String, (Vec<Option<Value>>, Vec<Option<Value>>)>,
}

impl Compare {
    pub(super) fn new(rule: &Rule) -> Result<Self> {
        let list_name = match rule.kind {
            Kind::Blacklist => "blacklist",
            Kind::Whitelist => "whitelist",
            _ => "",
        };
        let mut list = FxHashSet::default();
        if let Some(Value::Array(entries)) = rule.raw.get(list_name) {
            for e in entries {
                let e = py_str(e);
                match e.strip_prefix("!file") {
                    Some(path) => {
                        let path = path.trim();
                        let text = std::fs::read_to_string(path).map_err(|err| anyhow::anyhow!("{path}: {err}"))?;
                        list.extend(text.lines().map(|l| l.trim_end().to_string()));
                    }
                    None => {
                        list.insert(e);
                    }
                }
            }
        }
        Ok(Compare {
            kind: rule.kind,
            key: rule.compare_key.join(","),
            keys: rule.compare_key.clone(),
            list,
            ignore_null: opt_bool(rule, "ignore_null"),
            last_values: FxHashMap::default(),
            last_time: FxHashMap::default(),
            change_map: FxHashMap::default(),
        })
    }

    /// Terms appended to the query so ES only returns candidates (upstream `enhance_filter`).
    pub(super) fn extra_filter(&self, rule: &Rule) -> Option<Value> {
        if rule.raw.get("filter_by_list").and_then(Value::as_bool) == Some(false) || self.kind == Kind::Change {
            return None;
        }
        let mut terms: Vec<&String> = self.list.iter().collect();
        terms.sort();
        let parts: Vec<String> = terms.into_iter().map(|t| if t.starts_with('/') && t.ends_with('/') { format!("{}:{t}", self.key) } else { format!("{}:\"{t}\"", self.key) }).collect();
        let query = if self.kind == Kind::Whitelist { format!("NOT {}", parts.join(" AND NOT ")) } else { parts.join(" OR ") };
        Some(json!({"query_string": {"query": query}}))
    }

    pub(super) fn add_data(&mut self, rule: &Rule, events: Vec<Event>, matches: &mut Vec<Doc>) {
        for ev in events {
            let hit = match self.kind {
                Kind::Blacklist => field::lookup(&ev.doc, &self.key).and_then(Value::as_str).is_some_and(|t| self.list.contains(t)),
                Kind::Whitelist => match field::lookup(&ev.doc, &self.key) {
                    None | Some(Value::Null) => !self.ignore_null,
                    Some(Value::String(t)) => !self.list.contains(t.as_str()),
                    Some(_) => true,
                },
                _ => self.changed(rule, &ev),
            };
            if hit {
                let mut m = into_match(rule, Event { ts: ev.ts, doc: ev.doc });
                if self.kind == Kind::Change {
                    let qk = rule.query_key.as_ref().and_then(|q| field::lookup(&m, q)).map_or_else(|| "null".to_string(), Value::to_string);
                    if let Some((old, new)) = self.change_map.get(&qk) {
                        m.insert("old_value".into(), json!(old));
                        m.insert("new_value".into(), json!(new));
                    }
                }
                matches.push(m);
            }
        }
    }

    fn changed(&mut self, rule: &Rule, ev: &Event) -> bool {
        let key = rule.query_key.as_ref().and_then(|q| field::lookup(&ev.doc, q)).map_or_else(|| "null".to_string(), Value::to_string);
        let values: Vec<Option<Value>> = self.keys.iter().map(|k| field::lookup(&ev.doc, k).cloned()).collect();
        if self.ignore_null && values.iter().any(|v| !matches!(v, Some(Value::Bool(_))) && !truthy(v.as_ref())) {
            return false;
        }
        let mut changed = false;
        if let Some(prev) = self.last_values.get(&key) {
            changed = prev.iter().zip(&values).any(|(a, b)| a != b);
            if changed {
                self.change_map.insert(key.clone(), (prev.clone(), values.clone()));
                if let Some(t) = self.last_time.get(&key) {
                    changed = ev.ts - t <= tf(rule);
                }
            }
        }
        self.last_values.insert(key.clone(), values);
        if rule.timeframe.is_some() {
            self.last_time.insert(key, ev.ts);
        }
        changed
    }
}
