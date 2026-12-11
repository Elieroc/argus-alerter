//! Dates for the log tools: the rule's timestamp (field, type, timezone) on the way to Elasticsearch, and any date
//! the model copies from a log on the way back (`parse_any`).

use crate::rule::TsType;
use crate::time::{CustomTs, Ts, parse_iso, to_iso, to_iso_in};
use anyhow::Result;
use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime};
use serde_json::{Value, json};

/// How the rule's timestamp is stored: the same bounds the engine would send for the rule's own queries.
pub struct Stamp {
    pub field: String,
    kind: TsType,
    custom: Option<CustomTs>,
    tz: Option<chrono_tz::Tz>,
}

impl Stamp {
    pub fn from_rule(rule: &serde_json::Map<String, Value>) -> Result<Stamp> {
        let opt = |k: &str| rule.get(k).and_then(Value::as_str);
        let kind = match opt("timestamp_type").unwrap_or("iso").trim().to_lowercase().as_str() {
            "unix" => TsType::Unix,
            "unix_ms" => TsType::UnixMs,
            "custom" => TsType::Custom,
            _ => TsType::Iso,
        };
        let custom = if kind == TsType::Custom {
            Some(CustomTs::new(opt("timestamp_format").unwrap_or("%Y-%m-%dT%H:%M:%SZ"), opt("timestamp_format_expr"), opt("timestamp_to_datetime_format_expr"))?)
        } else {
            None
        };
        Ok(Stamp {
            field: opt("timestamp_field").unwrap_or("@timestamp").to_string(),
            kind,
            custom,
            tz: opt("query_timezone").filter(|t| !t.is_empty()).and_then(|t| t.parse().ok()),
        })
    }

    fn bound(&self, ts: Ts) -> Value {
        match (self.kind, &self.custom) {
            (TsType::Unix, _) => json!(ts.div_euclid(1_000_000)),
            (TsType::UnixMs, _) => json!(ts.div_euclid(1_000)),
            (TsType::Custom, Some(c)) => json!(c.format(ts)),
            _ => json!(match &self.tz {
                Some(tz) => to_iso_in(ts, tz),
                None => to_iso(ts),
            }),
        }
    }

    /// `[from, to]` on the timestamp field, one candidate per way of writing the bounds, best first.
    /// A date field may be mapped with any format (`uuuu-MM-dd HH:mm:ss.SSS`, ...) and the index the tool reads need not be
    /// the rule's: bounds that name their own format (`epoch_millis`, ISO) parse whatever the mapping says. Only a rule
    /// with a `custom` timestamp has a second candidate: its own text format, for a field stored as a keyword.
    pub fn ranges(&self, from: Ts, to: Ts) -> Vec<Value> {
        let (f, t) = (from.div_euclid(1_000), to.div_euclid(1_000));
        match self.kind {
            TsType::Iso => vec![json!({"gte": self.bound(from), "lte": self.bound(to), "format": "strict_date_optional_time||epoch_millis"})],
            TsType::Custom => vec![json!({"gte": f, "lte": t, "format": "epoch_millis"}), json!({"gte": self.bound(from), "lte": self.bound(to)})],
            _ => vec![json!({"gte": self.bound(from), "lte": self.bound(to)})],
        }
    }

    /// The aggregation that buckets the field by `secs` seconds. Epoch fields are numbers: `date_histogram` refuses them.
    pub fn histogram(&self, secs: i64) -> Value {
        match self.kind {
            TsType::Unix => json!({"histogram": {"field": self.field, "interval": secs}}),
            TsType::UnixMs => json!({"histogram": {"field": self.field, "interval": secs * 1000}}),
            _ => json!({"date_histogram": {"field": self.field, "fixed_interval": format!("{secs}s")}}),
        }
    }

    /// Start of a bucket of `histogram`, as ISO text.
    pub fn bucket_start(&self, b: &Value) -> Value {
        let unit = match self.kind {
            TsType::Unix => 1_000_000.0,
            TsType::UnixMs => 1_000.0,
            _ => return b["key_as_string"].clone(),
        };
        b["key"].as_f64().map_or(Value::Null, |k| json!(to_iso((k * unit) as Ts)))
    }

    /// A timestamp of a document, whatever its type.
    pub fn read(&self, v: &Value, at: Ts) -> Option<Ts> {
        match (self.kind, v) {
            (TsType::Custom, Value::String(s)) => self.custom.as_ref()?.parse(s).or_else(|| parse_any(s, at)),
            (TsType::Unix, Value::Number(n)) => n.as_f64().map(|n| (n * 1e6) as Ts),
            (TsType::UnixMs, Value::Number(n)) => n.as_f64().map(|n| (n * 1e3) as Ts),
            (_, Value::String(s)) => parse_any(s, at),
            (_, Value::Number(n)) => epoch(n.as_f64()?),
            _ => None,
        }
    }
}

/// Epoch seconds, milliseconds, microseconds or nanoseconds, told apart by magnitude (9+ digits: year 1973 and later).
fn epoch(n: f64) -> Option<Ts> {
    let a = n.abs();
    if a < 1e8 {
        return None;
    }
    Some(if a < 1e11 { n * 1e6 } else if a < 1e14 { n * 1e3 } else if a < 1e17 { n } else { n / 1e3 } as Ts)
}

const WITH_OFFSET: &[&str] = &[
    "%Y%m%dT%H%M%S%.f%z", "%Y-%m-%dT%H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%.f%#z", "%d/%b/%Y:%H:%M:%S%.f %z", "%d/%b/%Y:%H:%M:%S%.f%z",
    "%d %b %Y %H:%M:%S%.f %z", "%a %b %d %H:%M:%S%.f %z %Y", "%b %d %H:%M:%S%.f %z %Y", "%Y-%m-%d %H:%M:%S%.f %z", "%Y-%m-%dT%H:%M:%S%.f %z",
];

const NAIVE: &[&str] = &[
    "%Y%m%dT%H%M%S%.f", "%Y%m%d%H%M%S%.f", "%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d %I:%M:%S%.f %p",
    "%d/%b/%Y:%H:%M:%S%.f", "%d/%b/%Y %H:%M:%S%.f", "%d-%b-%Y %H:%M:%S%.f", "%d %b %Y %H:%M:%S%.f", "%b %d, %Y %H:%M:%S%.f", "%b %d, %Y %I:%M:%S %p",
    "%B %d, %Y %H:%M:%S%.f", "%a %b %d %H:%M:%S%.f %Y", "%a %b %d %Y %H:%M:%S%.f", "%a, %d %b %Y %H:%M:%S%.f",
    "%d/%m/%Y %H:%M:%S%.f", "%d/%m/%Y %H:%M", "%d.%m.%Y %H:%M:%S%.f", "%d-%m-%Y %H:%M:%S%.f", "%m/%d/%Y %H:%M:%S%.f", "%d/%m/%Y %I:%M:%S %p",
    "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M",
];

const DATE_ONLY: &[&str] = &["%Y%m%d", "%Y-%m-%d", "%d/%m/%Y", "%d.%m.%Y", "%d-%m-%Y", "%d %b %Y", "%b %d, %Y", "%B %d, %Y", "%d-%b-%Y", "%m/%d/%Y"];

/// A date as logs write it: ISO 8601 and its variants (space instead of `T`, comma fraction, `+0100`, `UTC`, `2026/12/10`),
/// epoch (s, ms, µs, ns), RFC 2822, Apache (`10/Dec/2026:08:15:03 +0000`), syslog (`Dec 10 08:15:03`, the year taken from
/// `at`), ctime, `dd/mm/yyyy` (then `mm/dd/yyyy` when the day does not fit) and 12-hour clocks. No offset means UTC.
pub fn parse_any(s: &str, at: Ts) -> Option<Ts> {
    let s = s.trim().trim_matches(|c| matches!(c, '[' | ']' | '"' | '\'' | '(' | ')')).trim();
    if s.is_empty() {
        return None;
    }
    if let Some(t) = parse_iso(s) {
        return Some(t);
    }
    if let Ok(n) = s.parse::<f64>() {
        if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()) {
            return NaiveDate::parse_from_str(s, "%Y%m%d").ok().map(|d| d.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp_micros());
        }
        return epoch(n);
    }
    let s = normalise(s);
    if let Ok(dt) = DateTime::parse_from_rfc2822(&s) {
        return Some(dt.timestamp_micros());
    }
    for f in WITH_OFFSET {
        if let Ok(dt) = DateTime::parse_from_str(&s, f) {
            return Some(dt.timestamp_micros());
        }
    }
    for f in NAIVE {
        if let Ok(dt) = NaiveDateTime::parse_from_str(&s, f) {
            return Some(dt.and_utc().timestamp_micros());
        }
    }
    for f in DATE_ONLY {
        if let Ok(d) = NaiveDate::parse_from_str(&s, f) {
            return Some(d.and_hms_opt(0, 0, 0)?.and_utc().timestamp_micros());
        }
    }
    // Syslog has no year: this year, or last year when that would be in the future.
    let year = DateTime::from_timestamp_micros(at)?.year();
    let syslog = |y: i32| NaiveDateTime::parse_from_str(&format!("{y} {s}"), "%Y %b %d %H:%M:%S%.f").ok().map(|d| d.and_utc().timestamp_micros());
    syslog(year).filter(|t| *t <= at + 86_400_000_000).or_else(|| syslog(year - 1))
}

/// One space between words, `UTC` / `GMT` / `Z` words dropped (no offset means UTC), `2026/12/10` as `2026-12-10`,
/// a comma before the fraction of seconds as a dot.
fn normalise(s: &str) -> String {
    let words: Vec<&str> = s.split_whitespace().filter(|w| !matches!(w.to_uppercase().as_str(), "UTC" | "GMT" | "Z")).collect();
    let mut s = words.join(" ");
    if s.len() > 10 && s.as_bytes()[4] == b'/' && s.as_bytes()[7] == b'/' {
        s = s.replacen('/', "-", 2);
    }
    let b = s.as_bytes();
    let comma = (1..b.len().saturating_sub(1)).find(|&i| b[i] == b',' && b[i - 1].is_ascii_digit() && b[i + 1].is_ascii_digit());
    if let Some(i) = comma {
        s.replace_range(i..=i, ".");
    }
    s.trim_end_matches('Z').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_as_logs_write_them() {
        let at = parse_iso("2026-12-11T12:00:00Z").unwrap();
        let want = parse_iso("2026-12-10T08:15:03Z").unwrap();
        for s in [
            "2026-12-10T08:15:03Z", "2026-12-10 08:15:03", "2026-12-10 08:15:03 UTC", "2026-12-10T08:15:03+00:00", "2026-12-10T10:15:03+0200",
            "2026-12-10T09:15:03+01", "2026/12/10 08:15:03", "20261210T081503Z", "1796890503", "1796890503000", "1796890503000000", "1796890503000000000",
            "1796890503.0", "Thu, 10 Dec 2026 08:15:03 +0000", "10/Dec/2026:08:15:03 +0000", "[10/Dec/2026:08:15:03 +0000]", "Dec 10 08:15:03",
            "Dec  10 08:15:03", "Thu Dec 10 08:15:03 2026", "10 Dec 2026 08:15:03", "Dec 10, 2026 08:15:03", "10/12/2026 08:15:03",
            "10.12.2026 08:15:03", "10/12/2026 08:15:03 AM", "\"2026-12-10 08:15:03\"",
        ] {
            assert_eq!(parse_any(s, at), Some(want), "{s}");
        }
        let ms = parse_iso("2026-12-10T08:15:03.123Z").unwrap();
        for s in ["2026-12-10 08:15:03,123", "2026-12-10T08:15:03.123", "1796890503123", "10/Dec/2026:08:15:03.123 +0000"] {
            assert_eq!(parse_any(s, at), Some(ms), "{s}");
        }
        assert_eq!(parse_any("2026-12-10", at), Some(parse_iso("2026-12-10T00:00:00Z").unwrap()));
        assert_eq!(parse_any("20261210", at), Some(parse_iso("2026-12-10T00:00:00Z").unwrap()));
        // dd/mm first, mm/dd when the day does not fit.
        assert_eq!(parse_any("12/10/2026", at), Some(parse_iso("2026-10-12T00:00:00Z").unwrap()));
        assert_eq!(parse_any("12/25/2026 08:15:03", at), Some(parse_iso("2026-12-25T08:15:03Z").unwrap()));
        // Syslog dates in the future are last year's.
        assert_eq!(parse_any("Dec 25 10:00:00", at), Some(parse_iso("2025-12-25T10:00:00Z").unwrap()));
        for s in ["", "yesterday", "soon", "2026", "13/13/2026"] {
            assert_eq!(parse_any(s, at), None, "{s}");
        }
    }

    #[test]
    fn stamps_follow_the_rule() {
        let rule = |v: Value| v.as_object().unwrap().clone();
        let t = parse_iso("2026-12-10T08:15:03Z").unwrap();
        let iso = Stamp::from_rule(&rule(json!({}))).unwrap();
        assert_eq!(iso.ranges(t, t + 1_000_000), vec![json!({"gte": "2026-12-10T08:15:03Z", "lte": "2026-12-10T08:15:04Z", "format": "strict_date_optional_time||epoch_millis"})]);
        assert_eq!(iso.histogram(300), json!({"date_histogram": {"field": "@timestamp", "fixed_interval": "300s"}}));
        let ms = Stamp::from_rule(&rule(json!({"timestamp_type": "unix_ms", "timestamp_field": "ts"}))).unwrap();
        assert_eq!(ms.ranges(t, t), vec![json!({"gte": 1796890503000i64, "lte": 1796890503000i64})]);
        assert_eq!(ms.histogram(60), json!({"histogram": {"field": "ts", "interval": 60000}}));
        assert_eq!(ms.bucket_start(&json!({"key": 1796890500000.0})), json!("2026-12-10T08:15:00Z"));
        assert_eq!(ms.read(&json!(1796890503000i64), t), Some(t));
        let custom = Stamp::from_rule(&rule(json!({"timestamp_type": "custom", "timestamp_format": "%Y-%m-%d %H:%M:%S"}))).unwrap();
        // The rule of the bug report: a `uuuu-MM-dd HH:mm:ss.SSS` field, written by `timestamp_format_expr`.
        let r = custom.ranges(t, t);
        assert_eq!(r[0], json!({"gte": 1796890503000i64, "lte": 1796890503000i64, "format": "epoch_millis"}));
        assert_eq!(r[1]["gte"], json!("2026-12-10 08:15:03"));
        let dotted = Stamp::from_rule(&rule(json!({"timestamp_type": "custom", "timestamp_format": "%Y-%m-%d %H:%M:%S.%f", "timestamp_format_expr": "ts[:23]"}))).unwrap();
        assert_eq!(dotted.ranges(t + 844_000, t)[1]["gte"], json!("2026-12-10 08:15:03.844"));
        assert_eq!(custom.read(&json!("2026-12-10 08:15:03"), t), Some(t));
        let paris = Stamp::from_rule(&rule(json!({"query_timezone": "Europe/Paris"}))).unwrap();
        assert_eq!(paris.ranges(t, t)[0]["gte"], json!("2026-12-10T09:15:03+01:00"));
        assert_eq!(paris.read(&json!("2026-12-10 08:15:03"), t), Some(t));
    }
}
