//! The tools the LLM can call. Internal ones read Elasticsearch / OpenSearch through the daemon's own client;
//! external ones query threat-intel services. All of them are read-only and return condensed JSON text.
//! A failing tool is an error *message* for the model, never a failed triage.

use super::cache::{Limiter, TtlCache};
use super::client::ToolDef;
use super::stamp::{Stamp, parse_any};
use crate::alerters::http::Http;
use crate::engine::Ctx;
use crate::time::{Ts, now, to_iso};
use crate::writeback::Kind;
use anyhow::{Context, Result, bail};
use reqwest::Method;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

pub const INTERNAL: [&str; 3] = ["search_logs", "aggregate_logs", "alert_history"];
const EXTERNAL: [&str; 5] = ["virustotal", "abuseipdb", "misp", "shodan", "rdap"];
const DAY: i64 = 86_400_000_000;

/// What a tool may touch for the match being triaged.
pub struct Scope<'a> {
    pub ctx: &'a Ctx,
    pub rule: &'a str,
    /// Indices `search_logs` may read when the configuration does not say: the rule's own.
    pub indices: &'a [String],
    pub stamp: &'a Stamp,
}

pub struct Toolbox {
    cfg: Map<String, Value>,
    http: Http,
    misp_http: Option<Http>,
    limiters: HashMap<&'static str, Limiter>,
    cache: TtlCache<String>,
    cache_ttl: Duration,
    pub max_result: usize,
    /// API keys, removed from every error text (Shodan's goes in the URL).
    secrets: Vec<String>,
    max_hits: u64,
    max_range: i64,
}

fn str_of<'a>(o: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    o.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

impl Toolbox {
    pub fn new(cfg: &Map<String, Value>, max_result: usize) -> Result<Toolbox> {
        let empty = Map::new();
        for (name, v) in cfg {
            if !INTERNAL.contains(&name.as_str()) && !EXTERNAL.contains(&name.as_str()) {
                bail!("unknown llm tool {name} (known: {})", [INTERNAL.as_slice(), EXTERNAL.as_slice()].concat().join(", "));
            }
            if !v.is_object() {
                bail!("llm.tools.{name} must be a map");
            }
        }
        let tool = |n: &str| cfg.get(n).and_then(Value::as_object).unwrap_or(&empty);
        let mut secrets = vec![];
        for n in ["virustotal", "abuseipdb", "misp", "shodan"] {
            if let Some(o) = cfg.get(n).and_then(Value::as_object) {
                let key = str_of(o, "api_key").with_context(|| format!("llm.tools.{n}.api_key is required"))?;
                if key.starts_with('$') {
                    bail!("llm.tools.{n}.api_key is {key}: that environment variable is not set");
                }
                secrets.push(key.to_string());
            }
        }
        if let Some(o) = cfg.get("misp").and_then(Value::as_object) {
            str_of(o, "url").context("llm.tools.misp.url is required")?;
        }
        let mut limiters = HashMap::new();
        for n in EXTERNAL {
            // VirusTotal's free API allows 4 requests a minute; a paid key raises it with `rate_per_minute`.
            let default = if n == "virustotal" { Some(4) } else { None };
            if let Some(r) = tool(n).get("rate_per_minute").and_then(Value::as_u64).map(|r| r as u32).or(default).filter(|r| *r > 0) {
                limiters.insert(n, Limiter::per_minute(r));
            }
        }
        let logs = tool("search_logs");
        let misp_verify = tool("misp").get("verify_ssl").and_then(Value::as_bool).unwrap_or(true);
        let cache_ttl = match cfg.get("cache_ttl_hours").and_then(Value::as_f64) {
            Some(h) => Duration::from_secs_f64(h.max(0.0) * 3600.0),
            None => Duration::from_secs(6 * 3600),
        };
        Ok(Toolbox {
            http: Http::raw(None, None, false, 20)?,
            misp_http: cfg.contains_key("misp").then(|| Http::raw(None, None, !misp_verify, 30)).transpose()?,
            cfg: cfg.clone(),
            limiters,
            cache: TtlCache::new(5000),
            cache_ttl,
            max_result,
            secrets,
            max_hits: logs.get("max_hits").and_then(Value::as_u64).unwrap_or(50).clamp(1, 200),
            max_range: logs.get("max_range_days").and_then(Value::as_f64).map_or(7 * DAY, |d| (d * DAY as f64) as i64),
        })
    }

    pub fn configured(&self, name: &str) -> bool {
        INTERNAL.contains(&name) || name == "rdap" || self.cfg.contains_key(name)
    }

    /// Every tool that can run with this configuration.
    pub fn all(&self) -> Vec<String> {
        INTERNAL.iter().chain(EXTERNAL.iter()).filter(|n| self.configured(n)).map(|n| n.to_string()).collect()
    }

    pub fn defs(&self, enabled: &[String]) -> Vec<ToolDef> {
        let d = |name: &str, description: &str, schema: Value| ToolDef { name: name.into(), description: description.into(), schema };
        let when = "UTC time as in the logs (ISO 8601 like 2026-12-10T08:15:03Z, '2026-12-10 08:15:03', epoch seconds or milliseconds, syslog, Apache), or relative like now-24h, now-7d, now-30m";
        let indicator = |kinds: &[&str], what: &str| {
            json!({"type": "object", "required": ["type", "value"], "properties": {
                "type": {"type": "string", "enum": kinds, "description": what},
                "value": {"type": "string"}}})
        };
        let all = vec![
            d("search_logs", "Search raw logs with a Lucene query string over a time range (UTC), newest first. Use it to read the events around the alert, the history of the same user/host/IP, or to check whether the activity is normal. Returns the total and up to `size` documents.",
              json!({"type": "object", "required": ["query"], "properties": {
                "query": {"type": "string", "description": "Lucene query, e.g. user.name:\"svc_backup\" AND event.code:4625"},
                "from": {"type": "string", "description": format!("start, default now-24h; {when}")},
                "to": {"type": "string", "description": "end, default now"},
                "size": {"type": "integer", "description": format!("documents to return, 1-{}, default 10", self.max_hits)},
                "fields": {"type": "array", "items": {"type": "string"}, "description": "only return these fields"},
                "index": {"type": "string", "description": "one of the allowed indices; default: the rule's index"}}})),
            d("aggregate_logs", "Count and aggregate logs for a Lucene query and time range: total, top values of a field, volume per interval, distinct count of a field. Cheaper and more telling than reading documents when judging what is normal or how widespread the activity is.",
              json!({"type": "object", "required": ["query"], "properties": {
                "query": {"type": "string"}, "from": {"type": "string", "description": when}, "to": {"type": "string"},
                "group_by": {"type": "string", "description": "keyword field whose top values to count"},
                "group_size": {"type": "integer", "description": "values to return, 1-20"},
                "interval": {"type": "string", "description": "histogram interval like 5m, 1h, 1d"},
                "distinct": {"type": "string", "description": "field whose distinct values to count"},
                "index": {"type": "string"}}})),
            d("alert_history", "Previous triage verdicts of this daemon for an entity or indicator (user, host, IP...), and how many alerts the rule raised, over the last days. Use it to see whether the same entity was already judged a false positive or a real threat.",
              json!({"type": "object", "properties": {
                "entity": {"type": "string", "description": "value of the rule's query key, or an indicator seen in earlier analyses"},
                "all_rules": {"type": "boolean", "description": "look at every rule instead of this one"},
                "days": {"type": "integer", "description": "1-90, default 30"}}})),
            d("virustotal", "VirusTotal reputation of a public IP, domain, URL or file hash (never uploads anything). Unknown to VirusTotal is not evidence that it is benign.",
              indicator(&["ip", "domain", "url", "hash"], "indicator kind")),
            d("abuseipdb", "AbuseIPDB abuse confidence score and report history of a public IP address.",
              json!({"type": "object", "required": ["ip"], "properties": {"ip": {"type": "string"}}})),
            d("misp", "Search the organisation's MISP for an indicator (IP, domain, URL, hash, e-mail, filename...): matching attributes, their events and tags.",
              json!({"type": "object", "required": ["value"], "properties": {"value": {"type": "string"}}})),
            d("shodan", "Shodan view of a public IP: open ports, services, hostnames, organisation, known vulnerabilities.",
              json!({"type": "object", "required": ["ip"], "properties": {"ip": {"type": "string"}}})),
            d("rdap", "WHOIS-style registration data (RDAP) of a public IP or a domain: owner, registrar, country, creation date, name servers.",
              indicator(&["ip", "domain"], "what to look up")),
        ];
        all.into_iter().filter(|t| enabled.contains(&t.name)).collect()
    }

    /// Runs a tool: its result, or the error text (secrets removed).
    pub async fn exec(&self, name: &str, args: &Value, scope: &Scope<'_>) -> Result<Value, String> {
        let res = match name {
            "search_logs" => self.search_logs(args, scope).await,
            "aggregate_logs" => self.aggregate_logs(args, scope).await,
            "alert_history" => self.alert_history(args, scope).await,
            _ => self.external(name, args).await,
        };
        res.map_err(|e| self.scrub(&format!("{e:#}")))
    }

    /// Runs a tool. The text is what the model reads, truncated to `max_result`; an error text starts with `error:`.
    pub async fn run(&self, name: &str, args: &Value, scope: &Scope<'_>) -> (String, bool) {
        let (text, ok) = match self.exec(name, args, scope).await {
            Ok(v) => (v.to_string(), true),
            Err(e) => (format!("error: {e}"), false),
        };
        (truncate(&text, self.max_result), ok)
    }

    /// Days of logs one query may cover.
    pub fn max_range_days(&self) -> i64 {
        self.max_range / DAY
    }

    fn scrub(&self, s: &str) -> String {
        self.secrets.iter().fold(s.to_string(), |s, k| s.replace(k.as_str(), "***"))
    }

    // ---- internal tools ----

    fn range(&self, args: &Value) -> Result<(Ts, Ts)> {
        let at = now();
        let to = args["to"].as_str().map(|s| parse_when(s, at)).transpose()?.unwrap_or(at);
        let from = args["from"].as_str().map(|s| parse_when(s, at)).transpose()?.unwrap_or(to - DAY);
        if from >= to {
            bail!("`from` must be before `to`");
        }
        if to - from > self.max_range {
            bail!("time range too long: at most {} days", self.max_range / DAY);
        }
        Ok((from, to))
    }

    fn index(&self, args: &Value, scope: &Scope<'_>) -> Result<String> {
        let cfg: Vec<String> = self.cfg.get("search_logs").and_then(|o| o["indices"].as_array()).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default();
        let allowed: &[String] = if cfg.is_empty() { scope.indices } else { &cfg };
        match args["index"].as_str() {
            Some(i) if allowed.iter().any(|a| a == i) => Ok(i.to_string()),
            Some(i) => bail!("index {i} is not allowed (allowed: {})", allowed.join(", ")),
            None => Ok(allowed.join(",")),
        }
    }

    /// Runs `body(query)` on the allowed indices over the time range of `args`, trying each way of writing the bounds
    /// (see `Stamp::ranges`) until the search is accepted. Returns the answer and the range.
    async fn search_range(&self, args: &Value, scope: &Scope<'_>, body: impl Fn(Value) -> Value) -> Result<(Value, Ts, Ts)> {
        let q = args["query"].as_str().filter(|q| !q.trim().is_empty()).context("`query` is required")?;
        if q.len() > 1000 {
            bail!("query too long");
        }
        let (from, to) = self.range(args)?;
        let index = self.index(args, scope)?;
        let mut last = None;
        for range in scope.stamp.ranges(from, to) {
            let query = json!({"bool": {"filter": [
                {"query_string": {"query": q, "allow_leading_wildcard": false, "default_operator": "AND"}},
                {"range": {scope.stamp.field.as_str(): range}}]}});
            match scope.ctx.es.search(&index, &body(query)).await {
                Ok(r) => return Ok((r, from, to)),
                Err(e) => last = Some(e),
            }
        }
        Err(last.expect("ranges() is never empty"))
    }

    async fn search_logs(&self, args: &Value, scope: &Scope<'_>) -> Result<Value> {
        let size = args["size"].as_u64().unwrap_or(10).clamp(1, self.max_hits);
        let (r, from, to) = self
            .search_range(args, scope, |query| {
                let mut body = json!({"size": size, "timeout": "20s", "track_total_hits": true, "query": query,
                    "sort": [{scope.stamp.field.as_str(): {"order": "desc", "unmapped_type": "date"}}]});
                if let Some(f) = args["fields"].as_array() {
                    body["_source"] = json!(f.iter().filter_map(Value::as_str).filter(|f| valid_field(f)).collect::<Vec<_>>());
                }
                body
            })
            .await?;
        let hits: Vec<Value> = r["hits"]["hits"].as_array().into_iter().flatten().map(|h| shrink(&h["_source"], 3)).collect();
        Ok(json!({"from": to_iso(from), "to": to_iso(to), "total": r["hits"]["total"], "returned": hits.len(), "hits": hits}))
    }

    async fn aggregate_logs(&self, args: &Value, scope: &Scope<'_>) -> Result<Value> {
        let (from, to) = self.range(args)?;
        let mut aggs = Map::new();
        if let Some(f) = args["group_by"].as_str() {
            check_field(f)?;
            aggs.insert("top".into(), json!({"terms": {"field": f, "size": args["group_size"].as_u64().unwrap_or(10).clamp(1, 20)}}));
        }
        if let Some(i) = args["interval"].as_str() {
            let secs = interval_secs(i)?;
            if (to - from) / 1_000_000 / secs > 200 {
                bail!("interval {i} gives more than 200 buckets over this range");
            }
            aggs.insert("per_interval".into(), scope.stamp.histogram(secs));
        }
        if let Some(f) = args["distinct"].as_str() {
            check_field(f)?;
            aggs.insert("distinct".into(), json!({"cardinality": {"field": f}}));
        }
        let (r, from, to) = self.search_range(args, scope, |query| json!({"size": 0, "timeout": "20s", "track_total_hits": true, "query": query, "aggs": aggs})).await?;
        let a = &r["aggregations"];
        let mut out = json!({"from": to_iso(from), "to": to_iso(to), "total": r["hits"]["total"]});
        if let Some(b) = a["top"]["buckets"].as_array() {
            out["top"] = b.iter().map(|x| json!({"value": x["key"], "count": x["doc_count"]})).collect();
        }
        if let Some(b) = a["per_interval"]["buckets"].as_array() {
            out["per_interval"] = b.iter().map(|x| json!({"start": scope.stamp.bucket_start(x), "count": x["doc_count"]})).collect();
        }
        if a["distinct"]["value"].is_number() {
            out["distinct"] = a["distinct"]["value"].clone();
        }
        Ok(out)
    }

    async fn alert_history(&self, args: &Value, scope: &Scope<'_>) -> Result<Value> {
        let days = args["days"].as_i64().unwrap_or(30).clamp(1, 90);
        let since = to_iso(now() - days * DAY);
        let all_rules = args["all_rules"].as_bool().unwrap_or(false);
        let mut filter = vec![json!({"range": {"@timestamp": {"gte": since}}})];
        if !all_rules {
            filter.push(json!({"term": {"rule_name": scope.rule}}));
        }
        if let Some(e) = args["entity"].as_str().filter(|e| !e.is_empty()) {
            filter.push(json!({"bool": {"should": [{"term": {"entity": e}}, {"term": {"iocs.value": e}}], "minimum_should_match": 1}}));
        }
        let body = json!({"size": 10, "sort": [{"@timestamp": "desc"}],
            // No summaries: the model took the story of an earlier verdict for a fact about the new alert.
            "_source": ["@timestamp", "rule_name", "entity", "verdict", "confidence", "severity", "action"],
            "query": {"bool": {"filter": filter}}, "aggs": {"verdicts": {"terms": {"field": "verdict", "size": 5}}}});
        let r = scope.ctx.es.search(&scope.ctx.writeback.index_for(Kind::Llm), &body).await?;
        let mut out = json!({"days": days, "previous_triages": r["hits"]["total"],
            "verdicts": r["aggregations"]["verdicts"]["buckets"].as_array().into_iter().flatten().map(|b| json!({"verdict": b["key"], "count": b["doc_count"]})).collect::<Vec<_>>(),
            "latest": r["hits"]["hits"].as_array().into_iter().flatten().map(|h| h["_source"].clone()).collect::<Vec<_>>()});
        if !all_rules {
            let count = json!({"query": {"bool": {"filter": [{"term": {"rule_name": scope.rule}}, {"range": {"alert_time": {"gte": since}}}]}}});
            if let Ok(n) = scope.ctx.es.count(&scope.ctx.writeback.index_for(Kind::Alert), &count).await {
                out["alerts_of_this_rule"] = json!(n);
            }
        }
        Ok(out)
    }

    // ---- external tools ----

    async fn external(&self, name: &str, args: &Value) -> Result<Value> {
        let name = EXTERNAL.iter().find(|n| **n == name).copied().with_context(|| format!("unknown tool {name}"))?;
        if !self.configured(name) {
            bail!("{name} is not configured");
        }
        let o = self.cfg.get(name).and_then(Value::as_object).cloned().unwrap_or_default();
        let (key, request): (String, _) = match name {
            "virustotal" => {
                let (kind, value) = (args["type"].as_str().unwrap_or(""), args["value"].as_str().unwrap_or("").trim());
                let path = match kind {
                    "ip" => format!("ip_addresses/{}", public_ip(value)?),
                    "domain" => format!("domains/{}", public_domain(value)?),
                    "url" => format!("urls/{}", base64url(check_url(value)?.as_bytes())),
                    "hash" => format!("files/{}", check_hash(value)?),
                    _ => bail!("type must be ip, domain, url or hash"),
                };
                (format!("{kind}|{}", value.to_lowercase()), (Method::GET, format!("{}/{path}", base(&o, "https://www.virustotal.com/api/v3")), vec![("x-apikey".to_string(), self.api_key(&o))], None))
            }
            "abuseipdb" => {
                let ip = public_ip(args["ip"].as_str().unwrap_or("").trim())?;
                let days = o.get("max_age_days").and_then(Value::as_u64).unwrap_or(90).clamp(1, 365);
                (ip.to_string(), (Method::GET, format!("{}/check?ipAddress={ip}&maxAgeInDays={days}", base(&o, "https://api.abuseipdb.com/api/v2")), vec![("Key".to_string(), self.api_key(&o)), ("Accept".into(), "application/json".into())], None))
            }
            "shodan" => {
                let ip = public_ip(args["ip"].as_str().unwrap_or("").trim())?;
                (ip.to_string(), (Method::GET, format!("{}/shodan/host/{ip}?key={}", base(&o, "https://api.shodan.io"), self.api_key(&o)), vec![], None))
            }
            "rdap" => {
                let (kind, value) = (args["type"].as_str().unwrap_or(""), args["value"].as_str().unwrap_or("").trim());
                let path = match kind {
                    "ip" => format!("ip/{}", public_ip(value)?),
                    "domain" => format!("domain/{}", public_domain(value)?),
                    _ => bail!("type must be ip or domain"),
                };
                (format!("{kind}|{}", value.to_lowercase()), (Method::GET, format!("{}/{path}", base(&o, "https://rdap.org")), vec![("Accept".to_string(), "application/rdap+json".into())], None))
            }
            _ => {
                let value = args["value"].as_str().unwrap_or("").trim();
                if value.is_empty() || value.len() > 500 {
                    bail!("`value` is required");
                }
                let url = format!("{}/attributes/restSearch", str_of(&o, "url").unwrap_or("").trim_end_matches('/'));
                let body = json!({"returnFormat": "json", "value": value, "limit": 10, "includeEventTags": true});
                (value.to_lowercase(), (Method::POST, url, vec![("Authorization".to_string(), self.api_key(&o)), ("Accept".into(), "application/json".into())], Some(body)))
            }
        };
        let cache_key = format!("{name}|{key}");
        if let Some(hit) = self.cache.get(&cache_key) {
            return serde_json::from_str(&hit).context("cached result");
        }
        if let Some(l) = self.limiters.get(name) {
            l.wait(Duration::from_secs(20)).await?;
        }
        let (method, url, mut headers, body) = request;
        // Several services (rdap.org) answer 403 to a client that does not say who it is.
        headers.push(("User-Agent".into(), concat!("elastalert3/", env!("CARGO_PKG_VERSION")).into()));
        let http = if name == "misp" { self.misp_http.as_ref().unwrap_or(&self.http) } else { &self.http };
        let resp = http.request(method, name, &url, &headers, body.as_ref()).await?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let out = match status {
            200..=299 => condense(name, &v),
            404 => json!({"found": false, "note": "not known to this service; that is not evidence that it is benign"}),
            401 | 403 if name == "rdap" => bail!("rdap returned HTTP {status}: the service refused the request"),
            401 | 403 => bail!("{name} refused the API key (HTTP {status})"),
            429 => bail!("{name} rate limit exceeded (HTTP 429)"),
            _ => bail!("{name} returned HTTP {status}: {}", truncate(&text, 200)),
        };
        self.cache.put(cache_key, out.to_string(), self.cache_ttl);
        Ok(out)
    }

    fn api_key(&self, o: &Map<String, Value>) -> String {
        str_of(o, "api_key").unwrap_or("").to_string()
    }
}

fn base(o: &Map<String, Value>, default: &str) -> String {
    str_of(o, "url").unwrap_or(default).trim_end_matches('/').to_string()
}

// ---- argument checks ----

pub(super) fn valid_field(f: &str) -> bool {
    !f.is_empty() && f.len() <= 120 && f.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
}

pub(super) fn check_field(f: &str) -> Result<()> {
    if valid_field(f) { Ok(()) } else { bail!("invalid field name {f}") }
}

/// Seconds of an Elasticsearch fixed interval (`30s`, `5m`, `1h`, `1d`).
fn interval_secs(i: &str) -> Result<i64> {
    let (n, unit) = i.split_at(i.len().saturating_sub(1));
    let n: i64 = n.parse().ok().filter(|n| *n > 0).with_context(|| format!("invalid interval {i}"))?;
    Ok(n * match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => bail!("invalid interval {i} (use s, m, h or d)"),
    })
}

/// `now`, `now-30m`, or a date as logs write it (`parse_any`: ISO 8601 and variants, epoch, RFC 2822, Apache, syslog, ...).
pub fn parse_when(s: &str, at: Ts) -> Result<Ts> {
    let s = s.trim();
    if s == "now" {
        return Ok(at);
    }
    if let Some(rel) = s.strip_prefix("now-") {
        let (n, unit) = rel.split_at(rel.len().saturating_sub(1));
        let n: i64 = n.parse().ok().filter(|n| *n >= 0).with_context(|| format!("invalid time {s}"))?;
        let unit = match unit {
            "s" => 1_000_000,
            "m" => 60_000_000,
            "h" => 3_600_000_000,
            "d" => DAY,
            "w" => 7 * DAY,
            _ => bail!("invalid time {s} (units: s, m, h, d, w)"),
        };
        return Ok(at - n * unit);
    }
    parse_any(s, at).with_context(|| format!("invalid time {s}: use ISO 8601 (2026-12-10T08:15:03Z) or now-30m"))
}

pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || a.is_documentation() || o[0] >= 224 || (o[0] == 100 && (o[1] & 0xc0) == 64) || o[0] == 0)
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => is_public(&IpAddr::V4(v4)),
            None => !(a.is_loopback() || a.is_unspecified() || a.is_unique_local() || a.is_unicast_link_local() || a.is_multicast()),
        },
    }
}

/// Internal addresses are never sent to an outside service.
fn public_ip(s: &str) -> Result<IpAddr> {
    let ip: IpAddr = s.parse().with_context(|| format!("{s} is not an IP address"))?;
    if !is_public(&ip) {
        bail!("{ip} is a private or reserved address: it is not looked up on external services");
    }
    Ok(ip)
}

fn public_domain(s: &str) -> Result<String> {
    let d = s.trim_end_matches('.').to_lowercase();
    if d.len() > 253 || !d.contains('.') || !d.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') || d.parse::<IpAddr>().is_ok() {
        bail!("{s} is not a domain name");
    }
    let tld = d.rsplit('.').next().unwrap_or("");
    if ["local", "internal", "lan", "localdomain", "corp", "intranet", "home", "arpa", "test", "invalid", "localhost"].contains(&tld) {
        bail!("{s} is an internal name: it is not looked up on external services");
    }
    Ok(d)
}

fn check_url(s: &str) -> Result<&str> {
    let u = url::Url::parse(s).with_context(|| format!("{s} is not a URL"))?;
    if !matches!(u.scheme(), "http" | "https") {
        bail!("only http and https URLs");
    }
    Ok(s)
}

fn check_hash(s: &str) -> Result<String> {
    let h = s.to_lowercase();
    if ![32, 40, 64].contains(&h.len()) || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("{s} is not an MD5, SHA-1 or SHA-256 hash");
    }
    Ok(h)
}

/// URL-safe base64 without padding (VirusTotal's URL identifier).
fn base64url(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in input.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

// ---- output shaping ----

/// Cuts at a char boundary.
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max).collect();
    format!("{cut}…[truncated]")
}

/// Fields of the log pipeline (Graylog, Beats agents) that say nothing about the event.
pub fn is_noise(key: &str) -> bool {
    key.starts_with("gl2_") || key.starts_with("agent_") || matches!(key, "streams" | "agent" | "ecs" | "ecs_version")
}

/// Long strings and lists cut, nesting limited: a log document is mostly noise for the model.
pub(super) fn shrink(v: &Value, depth: u8) -> Value {
    match v {
        Value::String(s) => Value::String(truncate(s, 200)),
        Value::Array(a) => Value::Array(a.iter().take(20).map(|x| shrink(x, depth)).collect()),
        Value::Object(m) if depth == 0 => Value::String(truncate(&Value::Object(m.clone()).to_string(), 200)),
        Value::Object(m) => Value::Object(m.iter().filter(|(k, _)| !is_noise(k)).map(|(k, x)| (k.clone(), shrink(x, depth - 1))).collect()),
        _ => v.clone(),
    }
}

fn pick(src: &Value, keys: &[&str]) -> Map<String, Value> {
    keys.iter().filter(|k| !src[**k].is_null()).map(|k| (k.to_string(), src[*k].clone())).collect()
}

fn unix_iso(v: &Value) -> Value {
    v.as_i64().map_or(v.clone(), |s| json!(to_iso(s * 1_000_000)))
}

fn condense(tool: &str, v: &Value) -> Value {
    match tool {
        "virustotal" => {
            let a = &v["data"]["attributes"];
            let mut o = pick(a, &["last_analysis_stats", "reputation", "total_votes", "as_owner", "asn", "country", "network", "tags", "meaningful_name", "type_description", "times_submitted", "registrar", "title", "last_http_response_code"]);
            for k in ["last_analysis_date", "creation_date", "first_submission_date"] {
                if !a[k].is_null() {
                    o.insert(k.into(), unix_iso(&a[k]));
                }
            }
            if let Some(c) = a["categories"].as_object() {
                let mut cats: Vec<&str> = c.values().filter_map(Value::as_str).collect();
                cats.sort_unstable();
                cats.dedup();
                o.insert("categories".into(), json!(cats));
            }
            if let Some(l) = a["popular_threat_classification"]["suggested_threat_label"].as_str() {
                o.insert("threat_label".into(), json!(l));
            }
            Value::Object(o)
        }
        "abuseipdb" => Value::Object(pick(&v["data"], &["abuseConfidenceScore", "totalReports", "numDistinctUsers", "lastReportedAt", "countryCode", "isp", "domain", "usageType", "isTor", "isWhitelisted"])),
        "shodan" => {
            let mut o = pick(v, &["org", "isp", "asn", "os", "country_code", "hostnames", "domains", "ports", "tags", "last_update"]);
            o.insert("vulns".into(), json!(v["vulns"].as_array().map(|a| a.iter().take(20).collect::<Vec<_>>())));
            o.insert("services".into(), v["data"].as_array().into_iter().flatten().take(15).map(|s| Value::Object(pick(s, &["port", "transport", "product", "version"]))).collect());
            Value::Object(o)
        }
        "rdap" => {
            let mut o = pick(v, &["name", "handle", "type", "country", "startAddress", "endAddress", "ldhName", "status", "cidr0_cidrs"]);
            o.insert("events".into(), v["events"].as_array().into_iter().flatten().map(|e| json!({"action": e["eventAction"], "date": e["eventDate"]})).collect());
            o.insert("nameservers".into(), v["nameservers"].as_array().into_iter().flatten().map(|n| n["ldhName"].clone()).collect());
            o.insert("entities".into(), v["entities"].as_array().into_iter().flatten().take(6).map(|e| json!({"roles": e["roles"], "name": vcard_name(e)})).collect());
            Value::Object(o)
        }
        _ => {
            let attrs: Vec<Value> = v["response"]["Attribute"].as_array().into_iter().flatten().take(10).map(|a| {
                let mut o = pick(a, &["type", "category", "value", "to_ids", "event_id", "comment"]);
                o.insert("event_info".into(), a["Event"]["info"].clone());
                o.insert("tags".into(), a["Tag"].as_array().into_iter().flatten().map(|t| t["name"].clone()).collect());
                o.insert("timestamp".into(), unix_iso(&json!(a["timestamp"].as_str().and_then(|s| s.parse::<i64>().ok()))));
                Value::Object(o)
            }).collect();
            json!({"matches": attrs.len(), "attributes": attrs})
        }
    }
}

fn vcard_name(entity: &Value) -> Value {
    entity["vcardArray"][1].as_array().into_iter().flatten().find(|p| p[0] == "fn").map_or(Value::Null, |p| p[3].clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let at = crate::time::parse_iso("2026-01-10T12:00:00Z").unwrap();
        assert_eq!(parse_when("now", at).unwrap(), at);
        assert_eq!(parse_when("now-2h", at).unwrap(), at - 2 * 3_600_000_000);
        assert_eq!(parse_when("now-1w", at).unwrap(), at - 7 * DAY);
        assert_eq!(parse_when("2026-01-09T00:00:00Z", at).unwrap(), at - 36 * 3_600_000_000);
        assert!(parse_when("yesterday", at).is_err() && parse_when("now-5x", at).is_err());
        assert_eq!(interval_secs("5m").unwrap(), 300);
        assert!(interval_secs("0m").is_err() && interval_secs("1w").is_err());
    }

    #[test]
    fn only_public_indicators_leave() {
        for ip in ["10.1.2.3", "192.168.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "0.0.0.0"] {
            assert!(public_ip(ip).is_err(), "{ip}");
        }
        assert!(public_ip("8.8.8.8").is_ok() && public_ip("2606:4700::1111").is_ok());
        assert!(public_ip("example.com").is_err());
        assert!(public_domain("example.com").is_ok() && public_domain("EXAMPLE.org.").unwrap() == "example.org");
        for d in ["localhost", "dc01.corp.local", "printer.lan", "8.8.8.8", "a b.com", "nodot"] {
            assert!(public_domain(d).is_err(), "{d}");
        }
        assert!(check_hash("d41d8cd98f00b204e9800998ecf8427e").is_ok() && check_hash("xyz").is_err());
        assert!(check_url("https://a.example/x").is_ok() && check_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn base64url_matches_the_virustotal_scheme() {
        assert_eq!(base64url(b"http://www.example.com/"), "aHR0cDovL3d3dy5leGFtcGxlLmNvbS8");
        assert_eq!(base64url(b"a"), "YQ");
        assert_eq!(base64url(b"ab?>"), "YWI_Pg");
    }

    #[test]
    fn shaping() {
        assert_eq!(truncate("héllo", 3), "hél…[truncated]");
        assert_eq!(truncate("abc", 3), "abc");
        let v = shrink(&json!({"a": "x".repeat(400), "b": {"c": {"d": {"e": 1}}}, "l": (0..50).collect::<Vec<_>>()}), 2);
        assert!(v["a"].as_str().unwrap().ends_with("[truncated]"));
        assert!(v["b"]["c"].is_string()); // depth cut
        assert_eq!(v["l"].as_array().unwrap().len(), 20);
        assert!(valid_field("user.name") && !valid_field("a b") && !valid_field("x\"y"));
    }

    #[test]
    fn config_checks() {
        let cfg = |v: Value| Toolbox::new(v.as_object().unwrap(), 1000).err().map(|e| format!("{e:#}"));
        assert!(cfg(json!({"virustotal": {}})).unwrap().contains("api_key is required"));
        assert!(cfg(json!({"virustotal": {"api_key": "$VT_KEY"}})).unwrap().contains("not set"));
        assert!(cfg(json!({"misp": {"api_key": "k"}})).unwrap().contains("misp.url"));
        assert!(cfg(json!({"nope": {}})).unwrap().contains("unknown llm tool"));
        let tb = Toolbox::new(json!({"abuseipdb": {"api_key": "key-123456"}}).as_object().unwrap(), 1000).unwrap();
        assert_eq!(tb.all(), ["search_logs", "aggregate_logs", "alert_history", "abuseipdb", "rdap"]);
        assert_eq!(tb.scrub("GET https://x/?key=key-123456 failed"), "GET https://x/?key=*** failed");
        assert_eq!(tb.defs(&["rdap".into()]).len(), 1);
    }

    #[test]
    fn condensing() {
        let vt = condense("virustotal", &json!({"data": {"attributes": {"last_analysis_stats": {"malicious": 3}, "last_analysis_date": 1_700_000_000,
            "categories": {"a": "phishing", "b": "phishing", "c": "malware"}, "popular_threat_classification": {"suggested_threat_label": "trojan.x"}, "junk": 1}}}));
        assert_eq!(vt["last_analysis_stats"]["malicious"], 3);
        assert_eq!(vt["last_analysis_date"], "2023-11-14T22:13:20Z");
        assert_eq!(vt["categories"], json!(["malware", "phishing"]));
        assert_eq!(vt["threat_label"], "trojan.x");
        assert!(vt.get("junk").is_none());
        let rd = condense("rdap", &json!({"ldhName": "x.com", "events": [{"eventAction": "registration", "eventDate": "2000-01-01"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "ACME Registrar"]]]}]}));
        assert_eq!(rd["entities"][0]["name"], "ACME Registrar");
        assert_eq!(rd["events"][0]["action"], "registration");
        let m = condense("misp", &json!({"response": {"Attribute": [{"type": "ip-dst", "value": "1.2.3.4", "to_ids": true, "timestamp": "1700000000", "Event": {"info": "APT campaign"}, "Tag": [{"name": "tlp:red"}]}]}}));
        assert_eq!((m["matches"].clone(), m["attributes"][0]["event_info"].clone(), m["attributes"][0]["tags"][0].clone()), (json!(1), json!("APT campaign"), json!("tlp:red")));
    }
}
