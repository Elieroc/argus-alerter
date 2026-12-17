//! Web API: writes a rule from a description in plain words. An agent with read-only tools over Elasticsearch (indices,
//! fields, a search) and the rule catalogue, which ends by submitting the YAML; the rule is loaded like a saved one and
//! a refusal goes back to the model, which fixes it. Nothing is written: the web UI puts the rule in its editor.

use super::client::{Call, Msg, ToolDef};
use super::{Runtime, tools};
use crate::es::Es;
use anyhow::Result;
use serde_json::{Map, Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SUBMIT: &str = "submit_rule";
const SUBMIT_EXCEPTION: &str = "submit_exception";
#[cfg(test)]
pub const SUBMIT_NAME: &str = SUBMIT;
#[cfg(test)]
pub const SUBMIT_EXCEPTION_NAME: &str = SUBMIT_EXCEPTION;
/// Rounds of tool calls before the model is told to submit what it has.
const MAX_ROUNDS: usize = 10;
/// Refused submissions before giving up.
const MAX_FIXES: usize = 4;

/// Loads a rule text as the daemon would: its summary, or why it is refused.
pub type Validate = Arc<dyn Fn(&str) -> std::result::Result<Value, String> + Send + Sync>;

/// What the generator may see of the daemon.
pub struct Env {
    pub es: Es,
    /// `timestamp_field` of config.yaml, the default of the rules.
    pub timestamp_field: String,
    /// Existing rules: (path, name).
    pub rules: Vec<(String, String)>,
    pub validate: Validate,
}

pub struct Request {
    pub description: String,
    /// A threat hunt (a silent rule file with an `omega:` guide) rather than a detection rule.
    pub hunt: bool,
    /// The rule in the editor, to change rather than start over.
    pub current: Option<String>,
    /// Language of the user (`fr`, `en`): of the name, the description and the alert text.
    pub lang: String,
    /// An `exceptions` entry for a rule that alerts on something harmless, instead of a rule.
    pub exception: Option<ExceptionCtx>,
}

/// The alert an exception is written for. `Request::current` then holds the entry proposed so far.
pub struct ExceptionCtx {
    pub rule_path: String,
    /// The rule file as it is now.
    pub rule: String,
    /// The index pattern the rule reads.
    pub index: String,
    /// The `match_body` of the alert: the document that matched.
    pub alert: Value,
}

/// What a running generation shows: the steps so far, then the rule or the error.
#[derive(Default, Clone, serde::Serialize)]
pub struct Progress {
    pub steps: Vec<String>,
    pub done: bool,
    pub content: Option<String>,
    pub explanation: Option<String>,
    pub error: Option<String>,
    pub tokens_in: u64,
    pub tokens_out: u64,
}

const SYSTEM: &str = "You write alert rules for Argus Alerter, an alerting daemon compatible with ElastAlert 2: one YAML \
file per rule, run every minute over Elasticsearch / OpenSearch indices.

Method:
1. Find the index: list_indices, or the index patterns the existing rules use (list_rules, read_rule show the house style).
2. Read the real field names with list_fields and check values with search: never guess a field name or a value. \
Mind the field types: `term` on keyword fields, `match` / `query_string` on text, `range` on numbers and dates.
3. Pick the rule type that fits (the list is below; rule_type gives the options of one) and check that the filter \
returns what you expect with search over the last hours or days.
4. Call submit_rule with the YAML. If it is refused, fix it and submit again.

Rule file:
- required: name (unique, short), type, index, alert (a list, use `- debug` unless the user names an alerter).
- filter: a list of Elasticsearch Query DSL clauses (term, terms, range, exists, wildcard, prefix, \
`query: {query_string: {query: ...}}`, `bool`), combined with AND.
- timeframe, realert and the like are maps: `{minutes: 5}`, `{hours: 1}`.
- query_key: the field to count or alert per entity (user, host, IP) when that makes sense.
- realert (default 1 minute): set it so one problem does not alert every minute, often {minutes: 30} or {hours: 1}.
- alert_subject with alert_subject_args, and alert_text with alert_text_args and `alert_text_type: alert_text_only`: \
a clear subject naming the entity, in the user's language. Placeholders are `{0}`, `{1}` or `{}`.
- description: one or two sentences on what the rule detects and why.
- Add mitre_attack (technique ids) and priority (1 high to 4 low) for security detections.
- Do not set is_enabled, es_host or other connection settings: they come from the configuration.
- No `import:`, no external files.

Rule types:
";

const SYSTEM_HUNT: &str = "You write threat hunts for Argus Alerter, an alerting daemon compatible with ElastAlert 2. A hunt is a rule file that \
the daemon never runs: an analyst runs it on demand over a long range (days to weeks) and reads what it returns to look for an attacker \
behaviour. It is a wide net tuned for reading, not for alerting.

Method:
1. Find the index: list_indices, or the index patterns the existing hunts use (list_rules, read_rule show the house style).
2. Read the real field names with list_fields and check values with search: never guess a field name or a value. \
Mind the field types: `term` on keyword fields, `match` / `query_string` on text, `range` on numbers and dates.
3. Pick the rule type that answers the hunt's question (the list is below; rule_type gives the options of one): stack counting and low \
prevalence (`new_term` with `max_occurrences`, `outlier`), sequences (`correlation`), periodicity (`beacon`), volumes and ratios \
(`cardinality`, `metric_aggregation`, `percentage_match`, `spike`, `baseline`), travel (`geo_velocity`), lists (`blacklist`, `whitelist`), or \
`any` for a plain filter. Check with search over the last days or weeks that the filter returns documents, and that it does not return \
everything: a hunt that matches the whole index helps nobody.
4. Call submit_rule with the YAML. If it is refused, fix it and submit again.

Hunt file:
- required: name (`omega-hunt-<pack>-<what>-<how>`, pack is `lnx`, `win`, `web` or `fw`), type, index, `alert: []`, and the `omega:` block below.
- filter: a list of Elasticsearch Query DSL clauses (term, terms, range, exists, wildcard, prefix, `query: {query_string: {query: ...}}`, `bool`), \
combined with AND. Exclude the known benign producers with `must_not` when you saw them in the data.
- timeframe, realert and the like are maps: `{minutes: 5}`, `{hours: 1}`. `realert: {minutes: 0}` for a hunt that lists every result.
- priority (1 high to 4 low), mitre_attack (technique ids), query_key or fields for the entity the hunt stacks on.
- a hunt never notifies and adds no risk: `alert: []`, no risk_score, no risk_objects, no `import:`, no external files, no is_enabled or connection settings.
- the `omega:` block, in the language of the user:
    omega:
      tier: H
      method: hypothesis          # hypothesis | cti | data
      hypothesis: what the attacker does, and where it shows in the logs
      description: what the hunt lists and how (the rule type, the window, the threshold)
      source: [process]           # process | file | network | dns | auth | web | proxy | firewall ...
      lookback: {days: 30}        # range the hunt is meant to run over
      entities: {host: host.name, user: user.name}   # fields an analyst pivots on
      investigation: [first step on a result, second step]      # what to do with each result, in order
      false_positives: legitimate activity that looks the same, and what to exclude once confirmed
      related: []
      references: []

Rule types:
";

const SYSTEM_EXCEPTION: &str = "You write exceptions for Argus Alerter rules. A rule keeps alerting on something harmless; an exception is an entry of the \
rule's `exceptions` list that removes such documents from what the rule sees, so no rule type counts them. You get the rule file and the document of one \
alert, and you write the entry that stops this alert and the same kind of activity, and nothing else.

An entry is a map:
- name: required, short, snake_case, unique in the rule (the existing ones are in the rule file).
- reason: one sentence for the next analyst: what the activity is and why it is harmless. In the language of the user.
- expires: optional, `2026-12-31` or `2026-12-31T10:00:00Z`, for something temporary (a scan, a migration, a test). Leave it out for a permanent one.
- match: a Sigma selection. Keys are `field` or `field|modifier` (startswith, endswith, contains, re, cidr, gt, lt...). Several keys are an AND, a list \
of values is an OR, a list of maps is an OR of selections. Field names exactly as in the alert document. Values are compared as Sigma does \
(case-insensitive for text).
- query: instead of match, a raw Query DSL query. Only when match cannot say it.

Method:
1. Read the alert document: which fields say who or what did this (account, host, process and its parent, command line, source address, URL...). \
Pick the fields that identify the harmless activity, and the values that are stable, from the document. Never invent a field name or a value.
2. Be narrow: combine two or three fields (for example user + process path, or host + command) rather than one, and prefer an exact value or a \
specific prefix over a wide wildcard or a whole network. A broad exception hides real attacks. Do not exclude on a single common field such as \
the rule's own key (a user, a host) unless the user asks for it.
3. Check it with try_exception: it must exclude this alert (`excludes_this_alert: true` when it can tell) and match a plausible number of documents over \
the last days; look at the samples it returns. If it matches far more than the activity you mean, narrow it.
4. Call submit_exception with the entry as YAML. It is loaded in the rule as the daemon would; a refusal comes back as the result, fix it and submit again.

If the user gives instructions, change the exception as asked and keep what they did not mention. Explain to the user, in their language, in 2 to 4 short \
sentences: what the entry excludes, which fields you used and why, and what it could hide.
";

fn defs(exception: bool) -> Vec<ToolDef> {
    let text = |d: &str| json!({"type": "string", "description": d});
    let def = |name: &str, description: &str, schema: Value| ToolDef { name: name.into(), description: description.into(), schema };
    let mut tools = vec![
        def("list_indices", "Indices matching a pattern, with their document counts (hidden ones left out).", json!({"type": "object",
            "properties": {"pattern": text("index pattern, e.g. logs-* or *; default *")}})),
        def("list_fields", "Field names and types of an index pattern.", json!({"type": "object", "required": ["index"],
            "properties": {"index": text("index pattern"), "contains": text("only the fields whose name contains this text")}})),
        def("search", "Counts the documents of an index pattern that a filter matches over the last hours and shows the newest 3.",
            json!({"type": "object", "required": ["index"], "properties": {
                "index": text("index pattern"),
                "filter": {"type": "array", "items": {"type": "object"}, "description": "the rule's filter: a list of Query DSL clauses, ANDed; empty for all documents"},
                "hours": {"type": "number", "description": "how far back, default 24, at most 720"},
                "timestamp_field": text("the time field of these indices if not the default")}})),
        def("rule_type", "Required and optional options of one rule type.", json!({"type": "object", "required": ["type"],
            "properties": {"type": text("rule type name")}})),
        def("list_rules", "Names and files of the existing rules.", json!({"type": "object",
            "properties": {"contains": text("only the rules whose name or file contains this text")}})),
        def("read_rule", "The YAML of an existing rule.", json!({"type": "object", "required": ["path"], "properties": {"path": text("file from list_rules")}})),
        def(SUBMIT, "Submit the finished rule. It is loaded as the daemon would; a refusal comes back as the result.", json!({"type": "object",
            "required": ["yaml", "explanation"], "properties": {
                "yaml": text("the complete rule file"),
                "explanation": text("for the user, in their language, 2 to 4 short sentences: what the rule detects, the index and fields it uses, and what to check before enabling it")}})),
    ];
    if exception {
        tools.retain(|t| matches!(t.name.as_str(), "list_indices" | "list_fields" | "search"));
        tools.push(def("try_exception", "Counts the documents of the rule's index that an exception would remove over the last hours, tells whether it removes the alert's own document, and shows the newest 3.",
            json!({"type": "object", "required": ["yaml"], "properties": {
                "yaml": text("the exception entry (name, match or query), as it would be submitted"),
                "hours": {"type": "number", "description": "how far back, default 168, at most 720"}}})));
        tools.push(def(SUBMIT_EXCEPTION, "Submit the finished exception. It is added to the rule and loaded as the daemon would; a refusal comes back as the result.", json!({"type": "object",
            "required": ["yaml", "explanation"], "properties": {
                "yaml": text("the exception entry only (name, reason, expires?, match or query), not the whole rule"),
                "explanation": text("for the user, in their language, 2 to 4 short sentences: what it excludes, the fields used and why, what it could hide")}})));
    }
    tools
}

/// The model writes a document as plain YAML or wrapped in a ``` fence.
fn unfence(s: &str) -> String {
    let t = s.trim();
    let Some(rest) = t.strip_prefix("```") else { return format!("{t}\n") };
    let body = rest.split_once('\n').map(|(_, b)| b).unwrap_or("");
    format!("{}\n", body.trim_end().trim_end_matches("```").trim_end())
}

/// An index pattern as the Elasticsearch URL takes it.
pub(super) fn pattern(p: &str) -> std::result::Result<&str, String> {
    let ok = !p.is_empty() && p.len() <= 256 && !p.starts_with('_') && p.chars().all(|c| c.is_ascii_alphanumeric() || ".-_*,:".contains(c));
    if ok { Ok(p) } else { Err(format!("invalid index pattern {p:?}")) }
}

fn has_script(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.iter().any(|(k, v)| k.contains("script") || has_script(v)),
        Value::Array(a) => a.iter().any(has_script),
        _ => false,
    }
}

/// The search body of the `search` tool: the filter clauses (an ElastAlert `query:` wrapper unwrapped) and the time range.
fn search_body(args: &Value, default_ts: &str) -> std::result::Result<Value, String> {
    let ts = args["timestamp_field"].as_str().filter(|t| !t.is_empty()).unwrap_or(default_ts);
    let hours = args["hours"].as_f64().unwrap_or(24.0).clamp(0.1, 720.0);
    let mut filter = vec![json!({"range": {ts: {"gte": format!("now-{}m", (hours * 60.0).round() as u64)}}})];
    match &args["filter"] {
        Value::Null => {}
        Value::Array(a) => filter.extend(a.iter().map(|c| match c.as_object() {
            Some(m) if m.len() == 1 && m.contains_key("query") => m["query"].clone(),
            _ => c.clone(),
        })),
        Value::Object(_) => filter.push(args["filter"].clone()),
        _ => return Err("filter must be a list of Query DSL clauses".into()),
    }
    if filter.iter().any(has_script) {
        return Err("scripts are not allowed".into());
    }
    Ok(json!({"size": 3, "track_total_hits": true, "timeout": "10s", "query": {"bool": {"filter": filter}}, "sort": [{ts: {"order": "desc", "unmapped_type": "date"}}]}))
}

/// A document without the pipeline fields, each string cut.
fn sample(doc: &Value) -> Value {
    let Some(m) = doc.as_object() else { return doc.clone() };
    let out: Map<String, Value> = m
        .iter()
        .filter(|(k, _)| !tools::is_noise(k))
        .map(|(k, v)| (k.clone(), match v {
            Value::String(s) => Value::String(tools::truncate(s, 300)),
            _ => v.clone(),
        }))
        .collect();
    Value::Object(out)
}

async fn run_tool(env: &Env, ctx: Option<&ExceptionCtx>, c: &Call) -> String {
    let a = &c.args;
    let arg = |k: &str| a[k].as_str().unwrap_or("").trim().to_string();
    let r: std::result::Result<String, String> = async {
        match c.name.as_str() {
            "list_indices" => {
                let p = arg("pattern");
                let p = if p.is_empty() { "*".to_string() } else { p };
                let v = env.es.get(&format!("_cat/indices/{}?format=json&h=index,docs.count&s=index", pattern(&p)?)).await.map_err(|e| format!("{e:#}"))?;
                let rows: Vec<String> = v.as_array().into_iter().flatten().filter_map(|i| Some(format!("{} ({} docs)", i["index"].as_str()?, i["docs.count"].as_str().unwrap_or("?")))).filter(|l| !l.starts_with('.')).collect();
                Ok(if rows.is_empty() { "no index".into() } else { rows.join("\n") })
            }
            "list_fields" => {
                let path = format!("{}/_field_caps?fields=*&ignore_unavailable=true&allow_no_indices=false", pattern(&arg("index"))?);
                let v = env.es.get(&path).await.map_err(|e| format!("{e:#}"))?;
                let needle = arg("contains").to_lowercase();
                let mut rows: Vec<String> = v["fields"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter(|(n, _)| !n.starts_with('_') && n.to_lowercase().contains(&needle))
                    .map(|(n, t)| format!("{n}: {}", t.as_object().map(|t| t.keys().cloned().collect::<Vec<_>>().join("|")).unwrap_or_default()))
                    .collect();
                rows.sort();
                let n = rows.len();
                rows.truncate(400);
                Ok(if n == 0 { "no field".into() } else if n > 400 { format!("{}\n… {} more, narrow with `contains`", rows.join("\n"), n - 400) } else { rows.join("\n") })
            }
            "search" => {
                let body = search_body(a, &env.timestamp_field)?;
                let v = env.es.post(&format!("{}/_search?ignore_unavailable=true&allow_no_indices=false", pattern(&arg("index"))?), &body).await.map_err(|e| format!("{e:#}"))?;
                let total = v["hits"]["total"]["value"].as_u64().or_else(|| v["hits"]["total"].as_u64()).unwrap_or(0);
                let docs: Vec<Value> = v["hits"]["hits"].as_array().into_iter().flatten().map(|h| sample(&h["_source"])).collect();
                Ok(tools::truncate(&json!({"total": total, "newest": docs}).to_string(), 6000))
            }
            "try_exception" => {
                let ctx = ctx.ok_or("no alert to except")?;
                let entry: Value = serde_yaml_ng::from_str(&unfence(&arg("yaml"))).map_err(|e| format!("not YAML: {e}"))?;
                let q = match (entry.get("match"), entry.get("query")) {
                    (Some(m), None) => crate::sigma::selection(m).map_err(|e| format!("{e:#}"))?,
                    (None, Some(q)) if q.is_object() => q.clone(),
                    _ => return Err("give either match (a Sigma selection) or query (a Query DSL map)".into()),
                };
                if has_script(&q) {
                    return Err("scripts are not allowed".into());
                }
                let mut body = search_body(&json!({"hours": a["hours"].as_f64().unwrap_or(168.0)}), &env.timestamp_field)?;
                body["query"]["bool"]["filter"].as_array_mut().map(|f| f.push(q.clone()));
                let url = |i: &str| -> std::result::Result<String, String> { Ok(format!("{}/_search?ignore_unavailable=true&allow_no_indices=false", pattern(i)?)) };
                let v = env.es.post(&url(&ctx.index)?, &body).await.map_err(|e| format!("{e:#}"))?;
                let total = v["hits"]["total"]["value"].as_u64().or_else(|| v["hits"]["total"].as_u64()).unwrap_or(0);
                let docs: Vec<Value> = v["hits"]["hits"].as_array().into_iter().flatten().map(|h| sample(&h["_source"])).collect();
                // Whether it removes the very document of the alert, when the alert says which one it is.
                let mut out = json!({"query": q, "excluded_documents": total, "newest": docs});
                if let Some(id) = ctx.alert["_id"].as_str() {
                    let index = ctx.alert["_index"].as_str().unwrap_or(&ctx.index);
                    let own = json!({"size": 0, "track_total_hits": true, "query": {"bool": {"filter": [{"ids": {"values": [id]}}, q]}}});
                    if let Ok(v) = env.es.post(&url(index)?, &own).await {
                        out["excludes_this_alert"] = json!(v["hits"]["total"]["value"].as_u64().or_else(|| v["hits"]["total"].as_u64()).unwrap_or(0) > 0);
                    }
                }
                Ok(tools::truncate(&out.to_string(), 6000))
            }
            "rule_type" => crate::rule_types::get(&arg("type")).map(|v| v.to_string()).map_err(|e| e.to_string()),
            "list_rules" => {
                let needle = arg("contains").to_lowercase();
                let rows: Vec<String> = env.rules.iter().filter(|(p, n)| p.to_lowercase().contains(&needle) || n.to_lowercase().contains(&needle)).map(|(p, n)| format!("{n} — {p}")).collect();
                let n = rows.len();
                Ok(if n == 0 { "no rule".into() } else { format!("{n} rules\n{}", rows.into_iter().take(80).collect::<Vec<_>>().join("\n")) })
            }
            "read_rule" => {
                let p = arg("path");
                if !env.rules.iter().any(|(r, _)| *r == p) {
                    return Err("unknown rule file: use a path from list_rules".into());
                }
                std::fs::read_to_string(&p).map(|t| tools::truncate(&t, 4000)).map_err(|e| e.to_string())
            }
            n => Err(format!("unknown tool {n}")),
        }
    }
    .await;
    r.unwrap_or_else(|e| format!("error: {e}"))
}

fn step(c: &Call) -> String {
    let a = &c.args;
    let g = |k: &str| a[k].as_str().unwrap_or("").to_string();
    match c.name.as_str() {
        "list_indices" => format!("list_indices {}", g("pattern")),
        "list_fields" => format!("list_fields {} {}", g("index"), g("contains")),
        "search" => format!("search {} {}", g("index"), a.get("filter").map(|f| tools::truncate(&f.to_string(), 160)).unwrap_or_default()),
        "rule_type" => format!("rule_type {}", g("type")),
        "read_rule" => format!("read_rule {}", g("path")),
        "try_exception" => format!("try_exception {}", tools::truncate(&g("yaml").replace('\n', " "), 160)),
        n => n.to_string(),
    }
    .trim()
    .to_string()
}

/// What the hunts of `omega/hunting` have in common, as a refusal for the model to fix.
fn hunt_conventions(yaml: &str) -> std::result::Result<(), String> {
    let v: Value = serde_yaml_ng::from_str(yaml).map_err(|e| format!("not YAML: {e}"))?;
    let text = |k: &str| v["omega"][k].as_str().map(str::trim).is_some_and(|s| !s.is_empty());
    if !v["omega"].is_object() {
        return Err("a hunt needs an `omega:` block (hypothesis, description, method, lookback, investigation, false_positives)".into());
    }
    for k in ["hypothesis", "description", "false_positives"] {
        if !text(k) {
            return Err(format!("omega.{k} is required: a sentence for the analyst"));
        }
    }
    if v["omega"]["tier"] != "H" {
        return Err("omega.tier must be H".into());
    }
    if !["hypothesis", "cti", "data"].iter().any(|m| v["omega"]["method"] == *m) {
        return Err("omega.method must be hypothesis, cti or data".into());
    }
    if !v["omega"]["lookback"].is_object() {
        return Err("omega.lookback is required, as a map like {days: 30}".into());
    }
    if !v["omega"]["investigation"].as_array().is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_string)) {
        return Err("omega.investigation is required: a list of steps, each a sentence".into());
    }
    if v["alert"].as_array().is_none_or(|a| !a.is_empty()) {
        return Err("a hunt never notifies: set `alert: []`".into());
    }
    if v.get("risk_score").is_some() || v.get("risk_objects").is_some() {
        return Err("a hunt adds no risk: remove risk_score and risk_objects".into());
    }
    Ok(())
}

fn prompt(req: &Request, default_ts: &str) -> String {
    let lang = match req.lang.as_str() {
        "fr" => "French",
        _ => "English",
    };
    let mut p = format!("Language of the user: {lang} (for name, description, alert subject and text, explanation).\nDefault timestamp_field of the configuration: {default_ts}\n\n");
    if let Some(x) = &req.exception {
        p.push_str(&format!("The rule, {}:\n```yaml\n{}\n```\n\nIndex pattern it reads: {}\n\nThe document of the alert (pipeline fields left out):\n```json\n{}\n```\n\n", x.rule_path, tools::truncate(&x.rule, 6000), x.index, tools::truncate(&serde_json::to_string_pretty(&sample(&x.alert)).unwrap_or_default(), 5000)));
        if let Some(cur) = req.current.as_deref().filter(|c| !c.trim().is_empty()) {
            p.push_str(&format!("The exception proposed so far, to change as asked (keep the rest):\n```yaml\n{}\n```\n\n", tools::truncate(cur, 4000)));
        }
        p.push_str(&match req.description.trim() {
            "" => "Propose the exception for this alert.".to_string(),
            d => format!("What the user wants:\n{}", tools::truncate(d, 4000)),
        });
        return p;
    }
    if let Some(cur) = req.current.as_deref().filter(|c| !c.trim().is_empty()) {
        p.push_str(&format!("The rule in the editor, to change as asked (keep the rest):\n```yaml\n{}\n```\n\n", tools::truncate(cur, 8000)));
    }
    p.push_str(&format!("What the user wants:\n{}", tools::truncate(req.description.trim(), 4000)));
    p
}

/// Runs the agent; `progress` is updated as it goes, and holds the rule or the error at the end.
pub async fn generate(llm: &Value, env: Env, req: Request, progress: Arc<Mutex<Progress>>) {
    let r = agent(llm, &env, &req, &progress).await;
    let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = r {
        p.error = Some(format!("{e:#}"));
    }
    p.done = true;
}

async fn agent(llm: &Value, env: &Env, req: &Request, progress: &Mutex<Progress>) -> Result<()> {
    let rt = Runtime::new(llm)?;
    let types: Vec<String> = crate::rule_types::list().as_array().into_iter().flatten().map(|t| format!("- {}: {}", t["type"].as_str().unwrap_or(""), t["summary"].as_str().unwrap_or(""))).collect();
    let system = if req.exception.is_some() { SYSTEM_EXCEPTION.to_string() } else { format!("{}{}", if req.hunt { SYSTEM_HUNT } else { SYSTEM }, types.join("\n")) };
    let defs = defs(req.exception.is_some());
    let submit = if req.exception.is_some() { SUBMIT_EXCEPTION } else { SUBMIT };
    let mut msgs = vec![Msg::User(prompt(req, &env.timestamp_field))];
    let (mut rounds, mut fixes, mut nudged, mut sent) = (0usize, 0usize, false, 0u64);
    let set = |f: &dyn Fn(&mut Progress)| f(&mut progress.lock().unwrap_or_else(|e| e.into_inner()));
    for _ in 0..MAX_ROUNDS + MAX_FIXES + 3 {
        let reply = tokio::time::timeout(Duration::from_secs(120), rt.client.chat(&rt.model, &system, &msgs, &defs, &mut sent)).await.map_err(|_| anyhow::anyhow!("the model did not answer within 120 s"))??;
        set(&|p| {
            p.tokens_in += reply.tokens_in;
            p.tokens_out += reply.tokens_out;
        });
        if reply.calls.is_empty() {
            if nudged {
                anyhow::bail!("the model answered without submitting a rule: {}", tools::truncate(reply.text.trim(), 400));
            }
            nudged = true;
            msgs.push(Msg::Assistant { text: reply.text, calls: vec![] });
            msgs.push(Msg::User(format!("Call {submit} now.")));
            continue;
        }
        let run_tools = rounds < MAX_ROUNDS;
        let mut results = vec![];
        let mut pending = vec![];
        for c in &reply.calls {
            if c.name == submit {
                let yaml = unfence(c.args["yaml"].as_str().unwrap_or(""));
                set(&|p| p.steps.push(submit.into()));
                let checked = match &req.exception {
                    // The entry goes into the rule file, which is loaded as the daemon would.
                    Some(x) => crate::exceptions::add_to_text(&x.rule, &yaml).map_err(|e| format!("{e:#}")).and_then(|merged| (env.validate)(&merged)),
                    None => (env.validate)(&yaml).and_then(|v| if req.hunt { hunt_conventions(&yaml).map(|()| v) } else { Ok(v) }),
                };
                match checked {
                    Ok(_) => {
                        let explanation = c.args["explanation"].as_str().map(|e| e.trim().to_string()).filter(|e| !e.is_empty());
                        set(&|p| {
                            p.content = Some(yaml.clone());
                            p.explanation = explanation.clone();
                        });
                        return Ok(());
                    }
                    Err(e) => {
                        fixes += 1;
                        set(&|p| p.steps.push(format!("refused: {}", tools::truncate(&e, 200))));
                        if fixes >= MAX_FIXES {
                            set(&|p| p.content = Some(yaml.clone()));
                            anyhow::bail!("the rule is still refused after {MAX_FIXES} attempts: {e}");
                        }
                        results.push((c.id.clone(), format!("refused, fix it and call {submit} again: {e}")));
                    }
                }
            } else if run_tools {
                pending.push(c);
            } else {
                results.push((c.id.clone(), format!("error: tool budget exhausted, call {submit} now")));
            }
        }
        if !pending.is_empty() {
            rounds += 1;
            set(&|p| p.steps.extend(pending.iter().map(|c| step(c))));
            let outs = futures_util::future::join_all(pending.iter().map(|c| run_tool(env, req.exception.as_ref(), c))).await;
            results.extend(pending.iter().zip(outs).map(|(c, out)| (c.id.clone(), out)));
        }
        results.sort_by_key(|(id, _)| reply.calls.iter().position(|c| &c.id == id));
        msgs.push(Msg::Assistant { text: reply.text, calls: reply.calls });
        msgs.push(Msg::Results(results));
    }
    anyhow::bail!("no rule within the turn limit")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfences() {
        assert_eq!(unfence("```yaml\nname: a\ntype: any\n```"), "name: a\ntype: any\n");
        assert_eq!(unfence("name: a\n"), "name: a\n");
        assert_eq!(unfence("```\nname: a\n```\n"), "name: a\n");
    }

    #[test]
    fn search_bodies() {
        let b = search_body(&json!({"filter": [{"term": {"a": 1}}, {"query": {"query_string": {"query": "x"}}}], "hours": 2}), "@timestamp").unwrap();
        let f = &b["query"]["bool"]["filter"];
        assert_eq!(f[0]["range"]["@timestamp"]["gte"], "now-120m");
        assert_eq!(f[1]["term"]["a"], 1);
        assert_eq!(f[2]["query_string"]["query"], "x");
        assert_eq!(b["sort"][0]["@timestamp"]["order"], "desc");
        let b = search_body(&json!({"timestamp_field": "timestamp"}), "@timestamp").unwrap();
        assert!(b["query"]["bool"]["filter"][0]["range"]["timestamp"].is_object());
        assert!(search_body(&json!({"filter": [{"script": {"script": "1"}}]}), "@timestamp").is_err());
        assert!(search_body(&json!({"filter": "x"}), "@timestamp").is_err());
    }

    const HUNT: &str = "name: omega-hunt-lnx-x\ntype: any\nindex: logs-*\nalert: []\nomega:\n  tier: H\n  method: data\n  hypothesis: h\n  description: d\n  lookback: {days: 30}\n  investigation: [step]\n  false_positives: fp\n";

    #[test]
    fn hunt_conventions_are_checked() {
        assert_eq!(hunt_conventions(HUNT), Ok(()));
        assert!(hunt_conventions("name: x\ntype: any\nalert: []\n").unwrap_err().contains("omega"));
        assert!(hunt_conventions(&HUNT.replace("alert: []", "alert: [debug]")).unwrap_err().contains("alert: []"));
        assert!(hunt_conventions(&HUNT.replace("method: data", "method: guess")).unwrap_err().contains("omega.method"));
        assert!(hunt_conventions(&HUNT.replace("investigation: [step]", "investigation: []")).unwrap_err().contains("investigation"));
        assert!(hunt_conventions(&format!("{HUNT}risk_score: 5\n")).unwrap_err().contains("risk"));
    }

    #[test]
    fn patterns() {
        assert!(pattern("logs-*").is_ok());
        assert!(pattern("_all").is_err());
        assert!(pattern("a/b").is_err());
    }
}
