use super::*;

/// One entry of the risk of an entity: `score` added by an alert of `rule` at `ts`.
pub(super) struct RiskHit {
    pub(super) ts: Ts,
    rule: String,
    score: f64,
}

/// `risk`: adds up the `risk_score` that the alerts of other rules put on an entity (`risk_objects` of the alert
/// docs) and matches when the sum within `timeframe` reaches `risk_threshold`, and at least `min_distinct_rules`
/// different rules contributed. Like frequency, the entries that made a match are spent.
pub struct Risk {
    threshold: f64,
    object_type: Option<String>,
    min_rules: usize,
    /// `risk_ratio` and `risk_history`: a match also needs `risk_ratio` times the usual risk per `timeframe`.
    ratio: Option<(f64, Dur)>,
    /// `risk_malus_hours`: an entry written inside these windows counts `score` more.
    malus_hours: Option<(crate::hours::ActiveHours, f64)>,
    /// `(entity type, entity name)` -> risk summed by fixed window of `timeframe` (`ts / timeframe`), oldest first.
    history: FxHashMap<(String, String), VecDeque<(Ts, f64)>>,
    /// `(entity type, entity name)` -> its entries within `timeframe`, oldest first.
    pub(super) hits: FxHashMap<(String, String), VecDeque<RiskHit>>,
    /// Matches at or before this time were alerted by a previous run; replaying them only rebuilds state.
    pub(super) suppress_until: Option<Ts>,
    /// ATT&CK of the contributing alerts, by entity.
    pub(super) mitre: FxHashMap<(String, String), (std::collections::BTreeSet<String>, std::collections::BTreeSet<String>)>,
}

impl Risk {
    pub(super) fn new(rule: &Rule) -> Self {
        Risk {
            threshold: opt_f64(rule, "risk_threshold").unwrap_or(f64::INFINITY),
            object_type: rule.raw.get("risk_object_type").and_then(Value::as_str).map(String::from),
            min_rules: rule.raw.get("min_distinct_rules").and_then(Value::as_u64).unwrap_or(1) as usize,
            ratio: opt_f64(rule, "risk_ratio").zip(rule.raw.get("risk_history").and_then(|h| crate::time::parse_duration_map(h).ok())),
            malus_hours: rule.raw.get("risk_malus_hours").and_then(|h| crate::hours::ActiveHours::parse_malus(h).ok()),
            history: FxHashMap::default(),
            hits: FxHashMap::default(),
            suppress_until: None,
            mitre: FxHashMap::default(),
        }
    }

    pub(super) fn add_data(&mut self, rule: &Rule, events: Vec<Event>, matches: &mut Vec<Doc>) {
        for ev in events {
            let malus = self.malus_hours.as_ref().filter(|(h, _)| h.contains(ev.ts)).map_or(0.0, |(_, m)| *m);
            let name = ev.doc.get("rule_name").map_or_else(String::new, py_str);
            for o in ev.doc.get("risk_objects").and_then(Value::as_array).into_iter().flatten() {
                let (Some(ty), Some(value), Some(score)) = (o["type"].as_str(), o.get("value").map(py_str), o["score"].as_f64()) else { continue };
                if self.object_type.as_deref().is_some_and(|t| t != ty) || !score.is_finite() || score <= 0.0 {
                    continue;
                }
                let score = score + malus;
                let key = (ty.to_string(), value);
                let q = self.hits.entry(key.clone()).or_default();
                let pos = q.partition_point(|h| h.ts <= ev.ts);
                q.insert(pos, RiskHit { ts: ev.ts, rule: name.clone(), score });
                while q.back().zip(q.front()).is_some_and(|(n, o)| n.ts - o.ts > tf(rule)) {
                    q.pop_front();
                }
                let (techniques, tactics) = self.mitre.entry(key.clone()).or_default();
                for (src, dst) in [("techniques", techniques), ("tactics", tactics)] {
                    dst.extend(ev.doc.get("mitre_attack").and_then(|m| m[src].as_array()).into_iter().flatten().filter_map(Value::as_str).map(String::from));
                }
                let mut expected = None;
                if let Some((_, span)) = self.ratio {
                    let (w, h) = (tf(rule), self.history.entry(key.clone()).or_default());
                    let win = ev.ts.div_euclid(w);
                    match h.iter_mut().find(|e| e.0 == win) {
                        Some(e) => e.1 += score,
                        None => {
                            let pos = h.partition_point(|e| e.0 < win);
                            h.insert(pos, (win, score));
                        }
                    }
                    while h.front().is_some_and(|e| e.0 < (ev.ts - span).div_euclid(w)) {
                        h.pop_front();
                    }
                    // The windows that end before the one that holds the start of the judged window: what the entity does usually.
                    let before = (q[0].ts).div_euclid(w);
                    expected = Some(h.iter().filter(|e| e.0 < before).map(|e| e.1).sum::<f64>() / (span / w) as f64);
                }
                let total: f64 = q.iter().map(|h| h.score).sum();
                let mut by_rule: std::collections::BTreeMap<&str, (f64, usize)> = std::collections::BTreeMap::new();
                for h in q.iter() {
                    let e = by_rule.entry(&h.rule).or_default();
                    e.0 += h.score;
                    e.1 += 1;
                }
                if total < self.threshold || by_rule.len() < self.min_rules || self.ratio.zip(expected).is_some_and(|((r, _), e)| total < r * e) {
                    continue;
                }
                let mut rules: Vec<(&str, (f64, usize))> = by_rule.into_iter().collect();
                rules.sort_by(|a, b| b.1.0.total_cmp(&a.1.0).then(a.0.cmp(b.0)));
                let risk_rules: Vec<Value> = rules.iter().map(|(r, (s, n))| json!({"rule_name": r, "risk_score": s, "alerts": n})).collect();
                let (first, last, count) = (q[0].ts, q[q.len() - 1].ts, q.len());
                let (techniques, tactics) = self.mitre.remove(&key).unwrap_or_default();
                let spent = self.hits.remove(&key).unwrap_or_default();
                // An incident is not "usual": it leaves the history so that it does not make the entity less sensitive.
                if let Some(h) = self.history.get_mut(&key) {
                    let w = tf(rule);
                    for r in &spent {
                        if let Some(e) = h.iter_mut().find(|e| e.0 == r.ts.div_euclid(w)) {
                            e.1 -= r.score;
                        }
                    }
                }
                if self.suppress_until.is_some_and(|t| last <= t) {
                    continue;
                }
                let mut m = into_match(rule, Event { ts: last, doc: Doc::new() });
                m.insert("risk_object".into(), json!({"type": key.0, "value": key.1}));
                m.insert("risk_score_total".into(), json!(total));
                m.insert("risk_threshold".into(), json!(self.threshold));
                m.insert("risk_alerts".into(), json!(count));
                if let Some(((r, _), e)) = self.ratio.zip(expected) {
                    m.insert("risk_expected".into(), json!((e * 100.0).round() / 100.0));
                    m.insert("risk_ratio".into(), json!(r));
                }
                m.insert("risk_rules".into(), Value::Array(risk_rules));
                m.insert("first_timestamp".into(), json!(to_iso(first)));
                if !techniques.is_empty() {
                    m.insert("mitre_attack".into(), json!({"techniques": techniques, "tactics": tactics}));
                }
                matches.push(m);
            }
        }
    }

    /// Web API: the entities that carry risk at `now` (entries within `timeframe`), highest score first, with what the
    /// rule needs to alert on them. Entries already spent by an alert are gone, as in the rule.
    pub(super) fn view(&self, rule: &Rule, now: Ts) -> Value {
        const TOP: usize = 300;
        let w = tf(rule);
        let mut all: Vec<(f64, &(String, String), Vec<&RiskHit>)> = self
            .hits
            .iter()
            .filter_map(|(k, q)| {
                let live: Vec<&RiskHit> = q.iter().filter(|h| h.ts > now - w && h.ts <= now).collect();
                let score: f64 = live.iter().map(|h| h.score).sum();
                (score > 0.0).then_some((score, k, live))
            })
            .collect();
        all.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        let total = all.len();
        let entities: Vec<Value> = all
            .into_iter()
            .take(TOP)
            .map(|(score, key, live)| {
                let mut by_rule: std::collections::BTreeMap<&str, (f64, usize)> = std::collections::BTreeMap::new();
                for h in &live {
                    let e = by_rule.entry(&h.rule).or_default();
                    e.0 += h.score;
                    e.1 += 1;
                }
                let mut rules: Vec<(&str, (f64, usize))> = by_rule.into_iter().collect();
                rules.sort_by(|a, b| b.1.0.total_cmp(&a.1.0).then(a.0.cmp(b.0)));
                // Same "usual" as in add_data: the windows before the one that holds the start of the judged window.
                let usual = self.ratio.and_then(|(_, span)| {
                    let before = live[0].ts.div_euclid(w);
                    self.history.get(key).map(|h| h.iter().filter(|e| e.0 < before).map(|e| e.1).sum::<f64>() / (span / w) as f64)
                });
                let tactics = self.mitre.get(key).map(|m| m.1.iter().cloned().collect::<Vec<_>>()).unwrap_or_default();
                json!({
                    "type": key.0,
                    "value": key.1,
                    "score": score,
                    "alerts": live.len(),
                    "rules": rules.iter().map(|(r, (s, n))| json!({"rule_name": r, "risk_score": s, "alerts": n})).collect::<Vec<_>>(),
                    "first": to_iso(live[0].ts),
                    "last": to_iso(live[live.len() - 1].ts),
                    "usual": usual.map(|u| (u * 100.0).round() / 100.0),
                    "tactics": tactics,
                })
            })
            .collect();
        json!({
            "kind": "risk",
            "time": to_iso(now),
            "threshold": self.threshold.is_finite().then_some(self.threshold),
            "min_distinct_rules": self.min_rules,
            "ratio": self.ratio.map(|r| r.0),
            "object_type": self.object_type,
            "timeframe_seconds": w / crate::time::SECOND,
            "entities_total": total,
            "entities": entities,
        })
    }

    pub(super) fn match_str(rule: &Rule, m: &Doc, ts_fmt: Option<&str>) -> String {
        let Some(o) = m.get("risk_object") else { return String::new() };
        // 120.0 reads as 120
        let score = |v: &Value| v.as_f64().map_or_else(|| py_str(v), |n| if n.fract() == 0.0 { format!("{}", n as i64) } else { format!("{n:.2}") });
        let first = m.get("first_timestamp").and_then(Value::as_str).and_then(crate::time::parse_iso).map(|t| pretty(t, rule.use_local_time, ts_fmt)).unwrap_or_default();
        let by_rule =
            m["risk_rules"].as_array().into_iter().flatten().map(|r| format!("  {}: {} ({} alert(s))\n", py_str(&r["rule_name"]), score(&r["risk_score"]), py_str(&r["alerts"]))).collect::<String>();
        let usual = m.get("risk_expected").map_or_else(String::new, |e| format!(", usual {} per timeframe, ratio {}", score(e), score(&m["risk_ratio"])));
        format!(
            "Risk of {} {}: score {} (threshold {}{usual}) from {} alerts since {first}\n{by_rule}\n",
            py_str(&o["type"]),
            py_str(&o["value"]),
            score(&m["risk_score_total"]),
            score(&m["risk_threshold"]),
            py_str(&m["risk_alerts"]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn risk_rule(extra: &str) -> (Rule, RuleType) {
        let rule = rule_from(&format!("type: risk\nrisk_threshold: 100\ntimeframe: {{hours: 1}}\n{extra}"));
        let rt = RuleType::new(&rule).unwrap();
        (rule, rt)
    }

    /// An alert doc of `rule` at `secs` seconds, with one `risk_objects` entry per `(type, value, score)`.
    fn risk_ev(rule: &str, secs: i64, objects: &[(&str, &str, f64)]) -> Event {
        let ts = 1_700_000_000_000_000 + secs * crate::time::SECOND;
        let objs: Vec<Value> = objects.iter().map(|(t, v, s)| json!({"type": t, "value": v, "score": s})).collect();
        Event { ts, doc: Doc::from_iter([("rule_name".into(), json!(rule)), ("risk_objects".into(), json!(objs)), ("@timestamp".into(), json!(to_iso(ts)))]) }
    }

    #[test]
    fn risk_adds_scores_per_entity_and_spends_them() {
        let (rule, mut rt) = risk_rule("");
        let mut m = vec![];
        rt.add_data(&rule, vec![risk_ev("a", 0, &[("host", "h1", 40.0), ("user", "u1", 40.0)]), risk_ev("b", 60, &[("host", "h1", 50.0)]), risk_ev("a", 90, &[("host", "h2", 90.0)])], &mut m);
        assert!(m.is_empty(), "90 for h1, 40 for u1, 90 for h2");
        rt.add_data(&rule, vec![risk_ev("c", 120, &[("host", "h1", 25.0), ("user", "u1", 25.0)])], &mut m);
        assert_eq!(m.len(), 1);
        assert_eq!((&m[0]["risk_object"]["type"], &m[0]["risk_object"]["value"], &m[0]["risk_score_total"], &m[0]["risk_alerts"]), (&json!("host"), &json!("h1"), &json!(115.0), &json!(3)));
        assert_eq!(
            m[0]["risk_rules"],
            json!([{"rule_name": "b", "risk_score": 50.0, "alerts": 1}, {"rule_name": "a", "risk_score": 40.0, "alerts": 1}, {"rule_name": "c", "risk_score": 25.0, "alerts": 1}])
        );
        assert_eq!(m[0]["@timestamp"], json!(to_iso(1_700_000_000_000_000 + 120 * crate::time::SECOND)));
        // spent: h1 starts again from zero, u1 (65) is untouched
        rt.add_data(&rule, vec![risk_ev("a", 130, &[("host", "h1", 60.0), ("user", "u1", 40.0)])], &mut m);
        assert_eq!(m.len(), 2);
        assert_eq!((&m[1]["risk_object"]["value"], &m[1]["risk_score_total"]), (&json!("u1"), &json!(105.0)));
    }

    #[test]
    fn risk_view_lists_live_entities_by_score() {
        let (rule, mut rt) = risk_rule("min_distinct_rules: 2");
        let mut m = vec![];
        rt.add_data(&rule, vec![risk_ev("a", 0, &[("host", "h1", 40.0)]), risk_ev("b", 60, &[("host", "h1", 30.0), ("user", "u1", 80.0)]), risk_ev("a", 4000, &[("host", "h2", 10.0)])], &mut m);
        let now = 1_700_000_000_000_000 + 4000 * crate::time::SECOND;
        let v = rt.view(&rule, now).unwrap();
        // h1 and u1 fell out of the hour before `now`: only h2 is left.
        assert_eq!((v["entities_total"].clone(), v["entities"][0]["value"].clone()), (json!(1), json!("h2")));
        let v = rt.view(&rule, 1_700_000_000_000_000 + 100 * crate::time::SECOND).unwrap();
        assert_eq!((v["threshold"].clone(), v["min_distinct_rules"].clone(), v["entities_total"].clone()), (json!(100.0), json!(2), json!(2)));
        assert_eq!((v["entities"][0]["value"].clone(), v["entities"][0]["score"].clone()), (json!("u1"), json!(80.0)));
        assert_eq!((v["entities"][1]["value"].clone(), v["entities"][1]["score"].clone(), v["entities"][1]["rules"].as_array().unwrap().len()), (json!("h1"), json!(70.0), 2));
        assert!(RuleType::Any.view(&rule, now).is_none());
    }

    #[test]
    fn risk_malus_hours() {
        // 1_700_000_000 is Tue 22:13 UTC: inside the 19:00-08:00 malus hours, so each alert gets +30.
        let evs = || vec![risk_ev("a", 0, &[("host", "h1", 40.0)]), risk_ev("b", 60, &[("host", "h1", 40.0)])];
        let (rule, mut rt) = risk_rule("");
        let mut m = vec![];
        rt.add_data(&rule, evs(), &mut m);
        assert!(m.is_empty(), "80 is under 100");
        let (rule, mut rt) = risk_rule("risk_malus_hours: {score: 30, windows: [{from: '19:00', to: '08:00'}]}\n");
        rt.add_data(&rule, evs(), &mut m);
        assert_eq!(m[0]["risk_score_total"], json!(140.0));
        let (rule, mut rt) = risk_rule("risk_malus_hours: {score: 30, windows: [{from: '08:00', to: '19:00'}]}\n");
        let mut m = vec![];
        rt.add_data(&rule, evs(), &mut m);
        assert!(m.is_empty(), "outside the malus hours: no malus");
    }

    #[test]
    fn risk_window_slides_and_collects() {
        let (rule, mut rt) = risk_rule("");
        let mut m = vec![];
        rt.add_data(&rule, vec![risk_ev("a", 0, &[("host", "h", 60.0)]), risk_ev("a", 3601, &[("host", "h", 60.0)])], &mut m);
        assert!(m.is_empty(), "the first entry is more than an hour old");
        rt.garbage_collect(&rule, 1_700_000_000_000_000 + 8000 * crate::time::SECOND, &mut m);
        assert!(matches!(&rt, RuleType::Risk(r) if r.hits.is_empty() && r.mitre.is_empty()));
    }

    #[test]
    fn risk_min_distinct_rules_and_object_type() {
        let (rule, mut rt) = risk_rule("min_distinct_rules: 2\nrisk_object_type: host\n");
        let mut m = vec![];
        rt.add_data(&rule, vec![risk_ev("a", 0, &[("host", "h", 60.0), ("user", "u", 200.0)]), risk_ev("a", 10, &[("host", "h", 60.0)])], &mut m);
        assert!(m.is_empty(), "one rule only, and users do not count");
        rt.add_data(&rule, vec![risk_ev("b", 20, &[("host", "h", 1.0)])], &mut m);
        assert_eq!((m.len(), &m[0]["risk_score_total"]), (1, &json!(121.0)));
    }

    #[test]
    fn risk_replay_is_silent_and_mitre_is_merged() {
        let (rule, mut rt) = risk_rule("");
        let mut m = vec![];
        rt.suppress_until(1_700_000_000_000_000 + 100 * crate::time::SECOND);
        rt.add_data(&rule, vec![risk_ev("a", 0, &[("host", "h", 150.0)])], &mut m);
        assert!(m.is_empty());
        let mut e = risk_ev("a", 200, &[("host", "h", 60.0)]);
        e.doc.insert("mitre_attack".into(), json!({"techniques": ["T1003"], "tactics": ["credential-access"]}));
        let mut e2 = risk_ev("b", 210, &[("host", "h", 60.0)]);
        e2.doc.insert("mitre_attack".into(), json!({"techniques": ["T1059", "T1003"], "tactics": ["execution"]}));
        rt.add_data(&rule, vec![e, e2], &mut m);
        assert_eq!(m[0]["mitre_attack"], json!({"techniques": ["T1003", "T1059"], "tactics": ["credential-access", "execution"]}));
        let s = RuleType::Risk(Risk::new(&rule)).match_str(&rule, &m[0], None);
        assert!(s.starts_with("Risk of host h: score 120 (threshold 100) from 2 alerts since "), "{s}");
        assert_eq!(rt.silence_key(&m[0]), Some("host:h".into()));
        assert_eq!(rt.extra_filter(&rule), Some(json!({"exists": {"field": "risk_objects.score"}})));
    }

    #[test]
    fn risk_ratio_raises_the_bar_of_noisy_entities() {
        let (rule, mut rt) = risk_rule("risk_ratio: 3\nrisk_history: {hours: 10}\n");
        let mut m = vec![];
        // noisy: 70 an hour for 8 hours, never 100 within one hour
        for i in 0..8 {
            rt.add_data(&rule, vec![risk_ev("a", i * 3700, &[("host", "noisy", 70.0)])], &mut m);
        }
        assert!(m.is_empty());
        // 110: over the floor of 100 but under 3 x the usual 49..56 per hour
        let t = 8 * 3700 + 100;
        rt.add_data(&rule, vec![risk_ev("a", t, &[("host", "noisy", 60.0)]), risk_ev("b", t + 10, &[("host", "noisy", 50.0)])], &mut m);
        assert!(m.is_empty(), "{m:?}");
        // 200: over both; a quiet host with no history only needs the floor
        rt.add_data(&rule, vec![risk_ev("c", t + 20, &[("host", "noisy", 90.0), ("host", "quiet", 110.0)])], &mut m);
        assert_eq!(m.len(), 2, "{m:?}");
        let by = |v: &str| m.iter().find(|x| x["risk_object"]["value"] == json!(v)).unwrap();
        let (noisy, quiet) = (by("noisy"), by("quiet"));
        assert_eq!((&noisy["risk_score_total"], &noisy["risk_alerts"], &noisy["risk_ratio"]), (&json!(200.0), &json!(3), &json!(3.0)));
        let e = noisy["risk_expected"].as_f64().unwrap();
        assert!((49.0..=56.0).contains(&e), "{e}");
        assert_eq!(quiet["risk_expected"], json!(0.0));
        let s = RuleType::Risk(Risk::new(&rule)).match_str(&rule, noisy, None);
        assert!(s.starts_with("Risk of host noisy: score 200 (threshold 100, usual "), "{s}");
        // the incident left the history: the usual of the noisy host is the same afterwards
        let RuleType::Risk(r) = &rt else { panic!() };
        let spent: f64 = r.history[&("host".to_string(), "noisy".to_string())].iter().map(|e| e.1).sum();
        assert!((spent - 7.0 * 70.0).abs() < 1e-9 || (spent - 8.0 * 70.0).abs() < 1e-9, "{spent}");
    }
}
