use super::*;

pub struct NewTerm {
    /// One entry per field (a composite field is a list of sub-fields).
    fields: Vec<Vec<String>>,
    /// Terms known and not worth an alert: seen more than `max_occurrences` times in the history, or already alerted.
    seen: Vec<FxHashSet<String>>,
    /// `max_occurrences`: a term seen at most this many times in the history still alerts (once). 0 is plain new_term.
    max: u64,
    ready: bool,
}

fn kw(field: &str, rule: &Rule) -> String {
    if rule.raw.get("use_keyword_postfix").and_then(Value::as_bool).unwrap_or(true) && !field.ends_with(".keyword") { format!("{field}.keyword") } else { field.to_string() }
}

impl NewTerm {
    pub(super) fn new(rule: &Rule) -> Result<Self> {
        let raw = rule.raw.get("fields").or(rule.raw.get("query_key")).cloned().unwrap_or(Value::Null);
        let list = match raw {
            Value::Array(a) => a,
            Value::String(s) => vec![Value::String(s)],
            _ => anyhow::bail!("fields or query_key must be specified"),
        };
        if list.is_empty() {
            anyhow::bail!("fields must not be an empty list");
        }
        let fields: Vec<Vec<String>> = list
            .iter()
            .map(|f| match f {
                Value::Array(sub) => sub.iter().map(py_str).collect(),
                other => vec![py_str(other)],
            })
            .collect();
        let max = rule.raw.get("max_occurrences").and_then(Value::as_u64).unwrap_or(0);
        Ok(NewTerm { seen: vec![FxHashSet::default(); fields.len()], fields, max, ready: false })
    }

    /// Loads every value seen in the last `terms_window_size` (30 days) with composite aggregations.
    pub(super) async fn init(&mut self, rule: &Rule, es: &Es, end: Option<Ts>) -> Result<()> {
        if self.ready {
            return Ok(());
        }
        let window = rule.raw.get("terms_window_size").map(crate::time::parse_duration_map).transpose()?.unwrap_or(30 * 24 * 60 * crate::time::MINUTE);
        let end = end.unwrap_or_else(crate::time::now);
        let start = end - window;
        let index = if rule.use_strftime_index { crate::index::format_index(&rule.index, start, end, rule.search_extra_index)? } else { rule.index.clone() };
        let mut must = vec![json!({"range": {&rule.timestamp_field: {"lt": ts_value(rule, end), "gte": ts_value(rule, start)}}})];
        must.extend(rule.filter.iter().map(|f| f.get("query").cloned().unwrap_or_else(|| f.clone())));
        for (i, fields) in self.fields.iter().enumerate() {
            let sources: Vec<Value> = fields.iter().enumerate().map(|(n, f)| json!({format!("f{n}"): {"terms": {"field": kw(f, rule)}}})).collect();
            let mut after: Option<Value> = None;
            loop {
                let mut comp = json!({"size": 1000, "sources": sources});
                if let Some(a) = &after {
                    comp["after"] = a.clone();
                }
                let body = json!({"size": 0, "query": {"bool": {"filter": must}}, "aggs": {"values": {"composite": comp}}});
                let resp = es.search(&index, &body).await.map_err(|e| anyhow::anyhow!("Error searching for existing terms: {e:#}"))?;
                let buckets = resp["aggregations"]["values"]["buckets"].as_array().cloned().unwrap_or_default();
                for b in buckets.iter().filter(|b| b["doc_count"].as_u64().unwrap_or(u64::MAX) > self.max) {
                    let vals: Vec<Value> = (0..fields.len()).map(|n| b["key"][format!("f{n}")].clone()).collect();
                    self.seen[i].insert(if fields.len() == 1 { vals[0].to_string() } else { Value::Array(vals).to_string() });
                }
                after = resp["aggregations"]["values"].get("after_key").cloned().filter(|_| !buckets.is_empty());
                if after.is_none() {
                    break;
                }
            }
            log::info!("Found {} unique values for {}", self.seen[i].len(), fields.join(","));
        }
        self.ready = true;
        Ok(())
    }

    /// `use_terms_query`: each bucket key not seen before is a new term.
    pub(super) fn add_term_bucket(&mut self, rule: &Rule, ts: Ts, qk: &str, key: &Value, matches: &mut Vec<Doc>) {
        let k = key.to_string();
        if !self.seen[0].contains(&k) {
            let mut m = Doc::from_iter([(qk.to_string(), key.clone()), (rule.timestamp_field.clone(), ts_value(rule, ts))]);
            m.insert("new_field".into(), json!(self.fields[0][0]));
            matches.push(m);
            self.seen[0].insert(k);
        }
    }

    pub(super) fn add_data(&mut self, rule: &Rule, events: Vec<Event>, matches: &mut Vec<Doc>) {
        let alert_missing = opt_bool(rule, "alert_on_missing_field");
        for ev in events {
            for (i, fields) in self.fields.iter().enumerate() {
                let vals: Vec<Option<&Value>> = fields.iter().map(|f| field::lookup(&ev.doc, f)).collect();
                let key = if fields.len() == 1 {
                    vals[0].filter(|v| truthy(Some(v))).map(Value::to_string)
                } else if vals.iter().all(|v| truthy(*v)) {
                    Some(Value::Array(vals.iter().map(|v| (*v).cloned().unwrap_or(Value::Null)).collect()).to_string())
                } else {
                    None
                };
                let name = if fields.len() == 1 { json!(fields[0]) } else { json!(fields) };
                match key {
                    None if alert_missing => {
                        let mut m = ev.doc.clone();
                        m.insert("missing_field".into(), name);
                        matches.push(into_match(rule, Event { ts: ev.ts, doc: m }));
                    }
                    Some(k) if !self.seen[i].contains(&k) => {
                        let mut m = ev.doc.clone();
                        m.insert("new_field".into(), name);
                        matches.push(into_match(rule, Event { ts: ev.ts, doc: m }));
                        self.seen[i].insert(k);
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_term_max_occurrences_options_and_alert_once() {
        let r = rule_from("type: new_term\nfields: [proc]\nmax_occurrences: 3\n");
        let mut nt = NewTerm::new(&r).unwrap();
        assert_eq!(nt.max, 3);
        // what `init` keeps from the history: "common" (seen > 3 times) is known, "rare" (seen <= 3 times) is not
        nt.seen[0].insert(json!("common").to_string());
        let doc = |v: &str| Event { ts: 0, doc: Doc::from_iter([("proc".to_string(), json!(v))]) };
        let mut out = Vec::new();
        nt.add_data(&r, vec![doc("common"), doc("rare"), doc("rare"), doc("unseen")], &mut out);
        let names: Vec<_> = out.iter().map(|m| m["proc"].clone()).collect();
        assert_eq!(names, vec![json!("rare"), json!("unseen")]);
        assert_eq!(NewTerm::new(&rule_from("type: new_term\nfields: [proc]\n")).unwrap().max, 0);
        for yaml in ["type: new_term\nfields: [p]\nmax_occurrences: -1\n", "type: new_term\nfields: [p]\nmax_occurrences: x\n", "type: any\nmax_occurrences: 2\n"] {
            assert!(std::panic::catch_unwind(|| rule_from(yaml)).is_err(), "{yaml}");
        }
    }
}
