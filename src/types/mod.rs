//! Rule types: they receive query results and emit matches. State is per rule (never shared).

use crate::es::Es;
use crate::field::{self, py_str};
use crate::rule::{Kind, Rule, TsType};
use crate::time::{Dur, Ts, pretty, pretty_duration, to_iso};
use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::{Map, Value, json};
use std::collections::VecDeque;

mod agg;
mod baseline;
mod beacon;
mod cardinality;
mod compare;
pub mod correlation;
mod flatline;
mod frequency;
mod geo_velocity;
mod log_loss;
mod metric_agg;
mod new_term;
mod outlier;
mod percentage;
mod risk;
mod spike;

use agg::walk_buckets;
use baseline::Baseline;
use beacon::Beacon;
use cardinality::Cardinality;
use compare::Compare;
use correlation::Correlation;
use flatline::Flatline;
use frequency::Frequency;
use geo_velocity::GeoVelocity;
use log_loss::LogLoss;
use metric_agg::MetricAgg;
use new_term::NewTerm;
use outlier::Outlier;
use percentage::Percentage;
use risk::Risk;
use spike::Spike;

pub type Doc = Map<String, Value>;

/// One hit from Elasticsearch with its parsed timestamp.
#[derive(Clone)]
pub struct Event {
    pub ts: Ts,
    pub doc: Doc,
}

impl Event {
    fn placeholder(rule: &Rule, ts: Ts, qk: Option<Value>) -> Event {
        let mut doc = Doc::new();
        doc.insert(rule.timestamp_field.clone(), json!(to_iso(ts)));
        doc.insert("placeholder".into(), json!(true));
        if let (Some(k), Some(v)) = (&rule.query_key, qk) {
            doc.insert(k.clone(), v);
        }
        Event { ts, doc }
    }

    fn is_placeholder(&self) -> bool {
        self.doc.contains_key("placeholder")
    }
}

/// A Python number: counts and sums stay integers until a float is added (`0` vs `0.0` shows in alerts).
#[derive(Clone, Copy, Debug)]
pub enum Num {
    I(i64),
    F(f64),
}

impl Num {
    fn f(self) -> f64 {
        match self {
            Num::I(i) => i as f64,
            Num::F(f) => f,
        }
    }

    fn json(self) -> Value {
        match self {
            Num::I(i) => json!(i),
            Num::F(f) => json!(f),
        }
    }

    fn from_json(v: &Value) -> Option<Num> {
        v.as_i64().map(Num::I).or_else(|| v.as_f64().map(Num::F))
    }

    fn plus(self, o: Num, sign: i64) -> Num {
        match (self, o) {
            (Num::I(a), Num::I(b)) => Num::I(a + sign * b),
            (a, b) => Num::F(a.f() + sign as f64 * b.f()),
        }
    }
}

/// Time-ordered events covering less than `timeframe`. Oldest are evicted on append.
pub struct EventWindow {
    timeframe: Dur,
    data: VecDeque<(Event, Num)>,
    count: Num,
}

impl EventWindow {
    pub fn new(timeframe: Dur) -> Self {
        EventWindow { timeframe, data: VecDeque::new(), count: Num::I(0) }
    }

    /// Inserts in timestamp order (after equal timestamps) and evicts while the span >= timeframe.
    /// Returns what was evicted, oldest first.
    pub fn append(&mut self, ev: Event, count: Num) -> Vec<(Event, Num)> {
        let pos = self.data.partition_point(|(e, _)| e.ts <= ev.ts);
        self.data.insert(pos, (ev, count));
        if count.f() != 0.0 {
            self.count = self.count.plus(count, 1);
        }
        let mut evicted = Vec::new();
        while self.duration() >= self.timeframe {
            let Some(old) = self.data.pop_front() else { break };
            if old.1.f() != 0.0 {
                self.count = self.count.plus(old.1, -1);
            }
            evicted.push(old);
        }
        evicted
    }

    fn duration(&self) -> Dur {
        match (self.data.front(), self.data.back()) {
            (Some(a), Some(b)) => b.0.ts - a.0.ts,
            _ => 0,
        }
    }

    pub fn count(&self) -> Num {
        self.count
    }

    fn clear(&mut self) {
        self.data.clear();
        self.count = Num::I(0);
    }

    pub fn last_ts(&self) -> Option<Ts> {
        self.data.back().map(|(e, _)| e.ts)
    }

    /// Mean of the counts (the field values) of non-placeholder entries.
    fn mean(&self) -> Option<f64> {
        let vals: Vec<f64> = self.data.iter().filter(|(e, _)| !e.is_placeholder()).map(|(_, c)| c.f()).collect();
        (!vals.is_empty()).then(|| vals.iter().sum::<f64>() / vals.len() as f64)
    }

    /// Smallest / largest value (the first one on ties), placeholders (0) included like upstream.
    fn min(&self) -> Option<Num> {
        self.data.iter().map(|(_, c)| *c).reduce(|a, b| if b.f() < a.f() { b } else { a })
    }

    fn max(&self) -> Option<Num> {
        self.data.iter().map(|(_, c)| *c).reduce(|a, b| if b.f() > a.f() { b } else { a })
    }
}

/// Converts the parsed timestamp back to the rule's wire format (ElastAlert's `add_match`).
pub fn ts_value(rule: &Rule, ts: Ts) -> Value {
    match rule.timestamp_type {
        TsType::Iso => json!(to_iso(ts)),
        TsType::Unix => json!(ts.div_euclid(1_000_000)),
        TsType::UnixMs => json!(ts.div_euclid(1_000)),
        TsType::Custom => json!(rule.ts_custom.as_ref().map(|c| c.format(ts))),
    }
}

/// `match_time` of an alert document. Upstream's `add_match` turns the datetime back into ISO text whatever the
/// `timestamp_type`, and the writeback mapping is a `date`: the wire format of a `custom` / `unix` rule would be rejected.
/// The match itself keeps the wire format (`parse_ts` reads it back).
pub fn match_time(rule: &Rule, m: &Doc) -> Option<Value> {
    let v = field::lookup(m, &rule.timestamp_field)?;
    if rule.timestamp_type == TsType::Iso {
        return Some(v.clone());
    }
    Some(parse_ts(rule, v).map_or_else(|| v.clone(), |t| json!(to_iso(t))))
}

fn into_match(rule: &Rule, mut ev: Event) -> Doc {
    let v = ts_value(rule, ev.ts);
    if !field::set(&mut ev.doc, &rule.timestamp_field, v.clone()) {
        ev.doc.insert(rule.timestamp_field.clone(), v);
    }
    ev.doc
}

const ALL: &str = "\"all\"";

/// Group key: JSON text of the query_key value (so `1` and `"1"` stay apart, like Python dict keys).
fn group_key(rule: &Rule, doc: &Doc) -> String {
    match &rule.query_key {
        Some(qk) => field::lookup(doc, qk).map_or_else(|| "null".into(), Value::to_string),
        None => ALL.into(),
    }
}

fn key_value(key: &str) -> Value {
    serde_json::from_str(key).unwrap_or_else(|_| json!(key))
}

/// Python truthiness of a JSON value.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Bool(true)) => true,
    }
}

fn opt_f64(rule: &Rule, key: &str) -> Option<f64> {
    rule.raw.get(key).and_then(Value::as_f64)
}

fn opt_bool(rule: &Rule, key: &str) -> bool {
    rule.raw.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn tf(rule: &Rule) -> Dur {
    rule.timeframe.unwrap_or_default()
}

pub enum RuleType {
    Any,
    Frequency(Frequency),
    Spike(Spike),
    Flatline(Flatline),
    Compare(Compare),
    NewTerm(NewTerm),
    Cardinality(Cardinality),
    MetricAgg(MetricAgg),
    Percentage(Percentage),
    Correlation(Correlation),
    GeoVelocity(GeoVelocity),
    Beacon(Beacon),
    Baseline(Baseline),
    LogLoss(LogLoss),
    Outlier(Outlier),
    Risk(Risk),
}

impl RuleType {
    pub fn new(rule: &Rule) -> Result<Self> {
        Ok(match rule.kind {
            Kind::Any => RuleType::Any,
            Kind::Frequency => RuleType::Frequency(Frequency::default()),
            Kind::Spike => RuleType::Spike(Spike::new(rule)),
            Kind::Flatline => RuleType::Flatline(Flatline::new(rule)),
            Kind::Blacklist | Kind::Whitelist | Kind::Change => RuleType::Compare(Compare::new(rule)?),
            Kind::NewTerm => RuleType::NewTerm(NewTerm::new(rule)?),
            Kind::Cardinality => RuleType::Cardinality(Cardinality::new(rule)),
            Kind::MetricAggregation => RuleType::MetricAgg(MetricAgg::new(rule)),
            Kind::PercentageMatch => RuleType::Percentage(Percentage::new(rule)),
            Kind::SpikeAggregation => RuleType::Spike(Spike::new(rule)),
            Kind::Correlation => RuleType::Correlation(Correlation::new(rule)),
            Kind::GeoVelocity => RuleType::GeoVelocity(GeoVelocity::new(rule)),
            Kind::Beacon => RuleType::Beacon(Beacon::new(rule)),
            Kind::Baseline => RuleType::Baseline(Baseline::new(rule)),
            Kind::LogLoss => RuleType::LogLoss(LogLoss::new(rule)),
            Kind::Outlier => RuleType::Outlier(Outlier::new(rule)),
            Kind::Risk => RuleType::Risk(Risk::new(rule)),
        })
    }

    /// One-time async setup (new_term loads existing terms). Safe to call every run.
    pub async fn init(&mut self, rule: &Rule, es: &Es, end: Option<Ts>) -> Result<()> {
        match self {
            RuleType::NewTerm(n) => n.init(rule, es, end).await,
            _ => Ok(()),
        }
    }

    pub fn add_data(&mut self, rule: &Rule, events: Vec<Event>, matches: &mut Vec<Doc>) {
        match self {
            RuleType::Any => matches.extend(events.into_iter().map(|e| into_match(rule, e))),
            RuleType::Frequency(f) => f.add_data(rule, events, matches),
            RuleType::Spike(s) => s.add_data(rule, events, matches),
            RuleType::Flatline(f) => f.add_data(rule, events, matches),
            RuleType::Compare(c) => c.add_data(rule, events, matches),
            RuleType::NewTerm(n) => n.add_data(rule, events, matches),
            RuleType::Cardinality(c) => c.add_data(rule, events, matches),
            RuleType::GeoVelocity(g) => g.add_data(rule, events, matches),
            RuleType::Beacon(b) => b.add_data(rule, events, matches),
            RuleType::Risk(r) => r.add_data(rule, events, matches),
            // Correlation events arrive tagged with their leaves, through `add_correlation`.
            // Baseline buckets arrive through `add_baseline`.
            RuleType::MetricAgg(_) | RuleType::Percentage(_) | RuleType::Correlation(_) | RuleType::Baseline(_) | RuleType::LogLoss(_) | RuleType::Outlier(_) => {}
        }
    }

    /// Events of every leaf of a `correlation` rule for one query range, oldest first, each with the leaves it matched.
    pub fn add_correlation(&mut self, rule: &Rule, events: Vec<(Vec<usize>, Event)>, matches: &mut Vec<Doc>) {
        if let RuleType::Correlation(c) = self {
            c.add_events(rule, events, matches);
        }
    }

    /// `correlation`: matches completing at or before `ts` were alerted before a restart; replaying them only rebuilds state.
    pub fn suppress_until(&mut self, ts: Ts) {
        match self {
            RuleType::Correlation(c) => c.suppress_until = Some(ts),
            RuleType::GeoVelocity(g) => g.suppress_until = Some(ts),
            RuleType::Beacon(b) => b.suppress_until = Some(ts),
            RuleType::Risk(r) => r.suppress_until = Some(ts),
            RuleType::Baseline(b) => b.last_end = b.last_end.max(ts.div_euclid(b.bucket) * b.bucket),
            _ => {}
        }
    }

    /// Result of an aggregation query (`Kind::is_agg_query`): `payload` is the response's `aggregations`.
    pub fn add_aggregation(&mut self, rule: &Rule, ts: Ts, payload: &Value, matches: &mut Vec<Doc>) {
        match self {
            RuleType::MetricAgg(a) => walk_buckets(ts, payload, &mut |t, qk, b| a.check(rule, t, qk, b, matches)),
            RuleType::Percentage(p) => walk_buckets(ts, payload, &mut |t, qk, b| p.check(rule, t, qk, b, matches)),
            RuleType::Spike(s) => s.add_aggregation(rule, ts, payload, matches),
            RuleType::Outlier(o) => o.add_population(rule, ts, payload, matches),
            _ => {}
        }
    }

    /// `baseline`: the complete bucket `(start, end)` still to judge once `end` is reached, and where its query starts
    /// (the start of its history, or the end of the history already cached).
    pub fn baseline_due(&self, end: Ts) -> Option<(Ts, Ts, Ts)> {
        match self {
            RuleType::Baseline(b) => b.due(end),
            _ => None,
        }
    }

    /// `baseline`: `payload` is the `aggregations` of the query from `from` to the end of the bucket `(start, end)`.
    pub fn add_baseline(&mut self, rule: &Rule, bucket: (Ts, Ts), from: Ts, payload: &Value, matches: &mut Vec<Doc>) {
        if let RuleType::Baseline(b) = self {
            b.add_buckets(rule, bucket, from, payload, matches);
        }
    }

    /// `log_loss`: true when the thresholds must be learned again at `end`.
    pub fn log_loss_learn_due(&self, end: Ts) -> bool {
        matches!(self, RuleType::LogLoss(l) if l.learn_due(end))
    }

    /// `log_loss`: composite buckets of the history query (`key`, `series`): learns each source's active buckets.
    pub fn log_loss_learn(&mut self, rule: &Rule, end: Ts, buckets: &[Value]) {
        if let RuleType::LogLoss(l) = self {
            l.learn(rule, end, buckets);
        }
    }

    /// `log_loss`: composite buckets of the detection query (`key`, `last`): matches the sources silent too long at `end`.
    pub fn log_loss_check(&self, rule: &Rule, end: Ts, buckets: &[Value], matches: &mut Vec<Doc>) {
        if let RuleType::LogLoss(l) = self {
            l.check(rule, end, buckets, matches);
        }
    }

    /// Result of a count query: `count` documents up to `ts`.
    pub fn add_count(&mut self, rule: &Rule, ts: Ts, count: i64, matches: &mut Vec<Doc>) {
        let ev = || Event { ts, doc: Doc::from_iter([(rule.timestamp_field.clone(), json!(to_iso(ts)))]) };
        match self {
            RuleType::Frequency(f) => f.add_one(rule, ALL.into(), ev(), count, matches),
            RuleType::Spike(s) => s.handle_event(rule, ev(), Num::I(count), ALL.into(), matches),
            RuleType::Flatline(f) => f.add_counted(rule, ALL.into(), ev(), count, matches),
            _ => {}
        }
    }

    /// Result of a terms query: one bucket per `query_key` value.
    pub fn add_terms(&mut self, rule: &Rule, ts: Ts, buckets: &[(Value, i64)], matches: &mut Vec<Doc>) {
        let Some(qk) = rule.query_key.clone() else { return };
        for (key, count) in buckets {
            let ev = Event { ts, doc: Doc::from_iter([(rule.timestamp_field.clone(), json!(to_iso(ts))), (qk.clone(), key.clone())]) };
            let k = key.to_string();
            match self {
                RuleType::Frequency(f) => f.add_one(rule, k, ev, *count, matches),
                RuleType::Spike(s) => s.handle_event(rule, ev, Num::I(*count), k, matches),
                RuleType::Flatline(f) => f.add_counted(rule, k, ev, *count, matches),
                RuleType::NewTerm(n) => n.add_term_bucket(rule, ts, &qk, key, matches),
                _ => {}
            }
        }
    }

    /// Called with the end of each queried segment; drops stale state and may produce matches
    /// (flatline, spike placeholders, min_cardinality).
    pub fn garbage_collect(&mut self, rule: &Rule, ts: Ts, matches: &mut Vec<Doc>) {
        match self {
            RuleType::Frequency(f) => f.occurrences.retain(|_, w| w.last_ts().is_some_and(|t| ts - t <= tf(rule))),
            RuleType::Spike(s) => s.garbage_collect(rule, ts, matches),
            RuleType::Flatline(f) => f.garbage_collect(rule, ts, matches),
            RuleType::Cardinality(c) => c.garbage_collect(rule, ts, matches),
            RuleType::Correlation(c) => c.garbage_collect(rule, ts, matches),
            RuleType::GeoVelocity(g) => g.last.retain(|_, l| ts - l.ts <= tf(rule)),
            RuleType::Beacon(b) => b.beats.retain(|_, w| w.times.back().is_some_and(|t| ts - t <= tf(rule))),
            RuleType::Risk(r) => {
                r.hits.retain(|_, q| q.back().is_some_and(|h| ts - h.ts <= tf(rule)));
                r.mitre.retain(|k, _| r.hits.contains_key(k));
            }
            _ => {}
        }
    }

    /// Silence key part for rules whose matches don't carry the query_key (flatline, risk: the entity).
    pub fn silence_key(&self, m: &Doc) -> Option<String> {
        match self {
            RuleType::Flatline(_) => m.get("key").map(py_str),
            RuleType::Risk(_) => m.get("risk_object").map(|o| format!("{}:{}", py_str(&o["type"]), py_str(&o["value"]))),
            _ => None,
        }
    }

    /// Web API: the rule's state after a run ending at `now`, for the types that have one to show (`risk`).
    pub fn view(&self, rule: &Rule, now: Ts) -> Option<Value> {
        match self {
            RuleType::Risk(r) => Some(r.view(rule, now)),
            _ => None,
        }
    }

    /// Query filters this type adds (blacklist / whitelist terms, the docs that carry risk).
    pub fn extra_filter(&self, rule: &Rule) -> Option<Value> {
        match self {
            RuleType::Risk(_) => Some(json!({"exists": {"field": "risk_objects.score"}})),
            RuleType::Compare(c) => c.extra_filter(rule),
            _ => None,
        }
    }

    /// The type-specific sentence in the alert body.
    pub fn match_str(&self, rule: &Rule, m: &Doc, ts_fmt: Option<&str>) -> String {
        let ts = || field::lookup(m, &rule.timestamp_field).and_then(|v| parse_ts(rule, v));
        let lt = rule.use_local_time;
        match self {
            RuleType::Frequency(_) => {
                let Some(ts) = ts() else { return String::new() };
                let start = pretty(ts - tf(rule), lt, ts_fmt);
                let end = pretty(ts, lt, ts_fmt);
                format!("At least {} events occurred between {start} and {end}\n\n", rule.num_events)
            }
            RuleType::Spike(s) => {
                let Some(ts) = ts() else { return String::new() };
                let at = pretty(ts, lt, ts_fmt);
                if let Some(t) = &s.agg_type {
                    let key = rule.raw.get("metric_agg_key").map(py_str).unwrap_or_default();
                    let round = |k: &str| m.get(k).map_or_else(|| "None".into(), round2);
                    return format!(
                        "An abnormal {t} of {key} ({}) occurred around {at}.\nPreceding that time, there was a {t} of {key} of ({}) within {}\n\n",
                        round("spike_count"),
                        round("reference_count"),
                        pretty_duration(tf(rule))
                    );
                }
                let (cur, refc) = (m.get("spike_count").and_then(Value::as_f64).unwrap_or(0.0), m.get("reference_count").and_then(Value::as_f64).unwrap_or(0.0));
                match &s.field_value {
                    None => format!(
                        "An abnormal number ({}) of events occurred around {at}.\nPreceding that time, there were only {} events within {}\n\n",
                        cur as i64,
                        refc as i64,
                        pretty_duration(tf(rule))
                    ),
                    Some(f) => format!(
                        "An abnormal average value ({cur:.2}) of field '{f}' occurred around {at}.\nPreceding that time, the field had an average value of ({refc:.2}) within {}\n\n",
                        pretty_duration(tf(rule))
                    ),
                }
            }
            RuleType::Flatline(f) => {
                let Some(ts) = ts() else { return String::new() };
                format!(
                    "An abnormally low number of events occurred around {}.\nBetween {} and {}, there were less than {} events.\n\n",
                    pretty(ts, lt, ts_fmt),
                    pretty(ts - tf(rule), lt, ts_fmt),
                    pretty(ts, lt, ts_fmt),
                    py_str(&f.threshold)
                )
            }
            RuleType::Cardinality(c) => {
                let Some(ts) = ts() else { return String::new() };
                let (start, end) = (pretty(ts - tf(rule), lt, ts_fmt), pretty(ts, lt, ts_fmt));
                match c.max {
                    Some(max) => format!("A maximum of {} unique {}(s) occurred since last alert or between {start} and {end}\n\n", py_num(max), c.field),
                    None => format!("Less than {} unique {}(s) occurred since last alert or between {start} and {end}\n\n", py_num(c.min.unwrap_or(0.0)), c.field),
                }
            }
            RuleType::Correlation(c) => c.match_str(rule, m, ts_fmt),
            RuleType::GeoVelocity(g) => g.match_str(rule, m, ts_fmt),
            RuleType::Beacon(_) => Beacon::match_str(rule, m, ts_fmt),
            RuleType::Risk(_) => Risk::match_str(rule, m, ts_fmt),
            RuleType::Baseline(_) => Baseline::match_str(rule, m, ts_fmt),
            RuleType::LogLoss(_) => LogLoss::match_str(rule, m, ts_fmt),
            RuleType::Outlier(_) => Outlier::match_str(rule, m, ts_fmt),
            RuleType::MetricAgg(a) => {
                let shown = m.get(&a.key).map_or_else(|| "None".into(), |v| rule.raw.get("metric_format_string").and_then(Value::as_str).map_or_else(|| py_str(v), |f| format_number(f, v)));
                let opt = |k: &str| rule.raw.get(k).map_or_else(|| "None".into(), py_str);
                format!("Threshold violation, {}:{} {shown} (min: {} max : {}) \n\n", a.ty, rule.raw.get("metric_agg_key").map(py_str).unwrap_or_default(), opt("min_threshold"), opt("max_threshold"))
            }
            RuleType::Percentage(_) => {
                let pct = m.get("percentage");
                let shown = pct.map_or_else(|| "None".into(), |v| rule.raw.get("percentage_format_string").and_then(Value::as_str).map_or_else(|| py_str(v), |f| format_number(f, v)));
                let opt = |k: &str| rule.raw.get(k).map_or_else(|| "None".into(), py_str);
                format!(
                    "Percentage violation, value: {shown} (min: {} max : {}) of {} items\n\n",
                    opt("min_percentage"),
                    opt("max_percentage"),
                    m.get("denominator").map_or_else(|| "None".into(), py_str)
                )
            }
            _ => String::new(),
        }
    }
}

/// Python `round(x, 2)` printed with `str()`: integers stay integers.
fn round2(v: &Value) -> String {
    match v.as_f64() {
        Some(f) if !v.is_i64() && !v.is_u64() => py_str(&json!(format!("{f:.2}").parse::<f64>().unwrap_or(f))),
        _ => py_str(v),
    }
}

/// `'{:.2f}'.format(v)` and `'%.2f' % v` for the specs used on metrics (`f`, `%`, `d`, `.N` precision);
/// anything else prints like `str(v)`.
fn format_number(fmt: &str, v: &Value) -> String {
    let f = v.as_f64().unwrap_or(f64::NAN);
    let one = |spec: &str| {
        let (prec, ty) = match spec.rsplit_once('.') {
            Some((_, p)) => (p.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%').parse::<usize>().ok(), spec.chars().last()),
            None => (None, spec.chars().last()),
        };
        match ty {
            Some('f' | 'F') => format!("{f:.*}", prec.unwrap_or(6)),
            Some('%') => format!("{:.*}%", prec.unwrap_or(6), f * 100.0),
            Some('d' | 'i') => format!("{}", f as i64),
            _ => py_str(v),
        }
    };
    if let (true, Some(end)) = (fmt.starts_with('{'), fmt.find('}')) {
        let spec = fmt[1..end].split_once(':').map_or("", |(_, s)| s);
        return format!("{}{}", one(spec), &fmt[end + 1..]);
    }
    let (mut out, mut chars) = (String::new(), fmt.chars().peekable());
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
        } else if chars.peek() == Some(&'%') {
            chars.next();
            out.push('%');
        } else {
            let mut spec = String::new();
            for n in chars.by_ref() {
                spec.push(n);
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
            out.push_str(&one(&spec));
        }
    }
    out
}

fn py_num(f: f64) -> String {
    if f.fract() == 0.0 { format!("{}", f as i64) } else { f.to_string() }
}

/// Reads a timestamp value according to `timestamp_type`.
pub fn parse_ts(rule: &Rule, v: &Value) -> Option<Ts> {
    match (rule.timestamp_type, v) {
        (TsType::Iso, Value::String(s)) => crate::time::parse_iso(s),
        (TsType::Unix, v) => num(v).map(|n| (n * 1e6) as Ts),
        (TsType::UnixMs, v) => num(v).map(|n| (n * 1e3) as Ts),
        (TsType::Custom, Value::String(s)) => rule.ts_custom.as_ref()?.parse(s),
        _ => None,
    }
}

fn num(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str()?.parse().ok())
}

/// Median of a sorted slice.
fn median(xs: &[f64]) -> f64 {
    let n = xs.len();
    if n % 2 == 1 { xs[n / 2] } else { (xs[n / 2 - 1] + xs[n / 2]) / 2.0 }
}

#[cfg(test)]
const MIN: Ts = 60_000_000;

#[cfg(test)]
const HOUR: Dur = 60 * MIN;

#[cfg(test)]
fn ev(ts: Ts) -> Event {
    Event { ts, doc: Doc::new() }
}

#[cfg(test)]
fn rule_from(yaml: &str) -> Rule {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("ea-types-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("r.yaml");
    std::fs::write(&f, format!("name: t\nindex: x\nalert: debug\n{yaml}")).unwrap();
    let conf = crate::config::Config::load_with_defaults(&dir.join("none.yaml")).unwrap();
    let rule = crate::rule::load(&f, &conf).unwrap();
    std::fs::remove_dir_all(dir).ok();
    rule
}

#[cfg(test)]
fn matches_of(rule: &Rule, ts: Ts, payload: Value) -> Vec<Doc> {
    let mut rt = RuleType::new(rule).unwrap();
    let mut out = Vec::new();
    rt.add_aggregation(rule, ts, &payload, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_evicts_at_timeframe() {
        let mut w = EventWindow::new(10);
        w.append(ev(0), Num::I(1));
        w.append(ev(5), Num::I(1));
        assert_eq!(w.count().f(), 2.0);
        let gone = w.append(ev(10), Num::I(1)); // span 10 >= 10 -> evict ts 0
        assert_eq!(gone.len(), 1);
        assert_eq!(w.count().f(), 2.0);
        w.append(ev(7), Num::I(1)); // out of order insert
        assert_eq!(w.data.iter().map(|(e, _)| e.ts).collect::<Vec<_>>(), vec![5, 7, 10]);
    }

    #[test]
    fn custom_timestamp_rule_graylog_format() {
        // Graylog date format, ms cut with ts[:23].
        let r = rule_from("type: any\ntimestamp_field: timestamp\ntimestamp_type: custom\ntimestamp_format: '%Y-%m-%d %H:%M:%S.%f'\ntimestamp_format_expr: 'ts[:23]'\n");
        let t = crate::time::parse_iso("2026-09-16T23:58:06.271Z").unwrap();
        assert_eq!(ts_value(&r, t), json!("2026-09-16 23:58:06.271"));
        assert_eq!(parse_ts(&r, &json!("2026-09-16 23:58:06.271")), Some(t));
        assert_eq!(parse_ts(&r, &json!(1)), None);
    }

    #[test]
    fn match_time_is_iso_for_custom_and_unix_but_untouched_for_iso() {
        let r = rule_from("type: any\ntimestamp_field: timestamp\ntimestamp_type: custom\ntimestamp_format: '%Y-%m-%d %H:%M:%S.%f'\ntimestamp_format_expr: 'ts[:23]'\n");
        let m = Doc::from_iter([("timestamp".to_string(), json!("2026-09-16 23:58:06.271"))]);
        assert_eq!(match_time(&r, &m), Some(json!("2026-09-16T23:58:06.271Z")));
        // value that cannot be parsed: kept as is rather than dropped
        let bad = Doc::from_iter([("timestamp".to_string(), json!("garbage"))]);
        assert_eq!(match_time(&r, &bad), Some(json!("garbage")));
        assert_eq!(match_time(&r, &Doc::new()), None);
        let u = rule_from("type: any\ntimestamp_field: ts\ntimestamp_type: unix\n");
        assert_eq!(match_time(&u, &Doc::from_iter([("ts".to_string(), json!(1_800_000_000))])), Some(json!("2027-01-15T08:00:00Z")));
        let i = rule_from("type: any\n");
        let iso = Doc::from_iter([("@timestamp".to_string(), json!("2026-09-16T23:58:06+02:00"))]);
        assert_eq!(match_time(&i, &iso), Some(json!("2026-09-16T23:58:06+02:00")));
    }

    #[test]
    fn number_formats() {
        assert_eq!(format_number("{:.2%}", &json!(0.5)), "50.00%");
        assert_eq!(format_number("{:.2f} ms", &json!(3)), "3.00 ms");
        assert_eq!(format_number("%.1f%%", &json!(12.34)), "12.3%");
        assert_eq!(format_number("%d items", &json!(4.9)), "4 items");
        assert_eq!(round2(&json!(12.345)), "12.35");
        assert_eq!(round2(&json!(7)), "7");
    }

    #[test]
    fn python_truthiness() {
        assert!(!truthy(Some(&json!(0))));
        assert!(!truthy(Some(&json!(""))));
        assert!(truthy(Some(&json!("a"))));
        assert!(!truthy(None));
    }
}
