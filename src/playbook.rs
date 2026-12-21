//! Playbooks of the Omega packs (`playbooks_folder`): reading them, and running their read-only steps.
//!
//! A playbook is what an analyst does when a rule fires (omega/playbooks/README.md). `rust.playbook` is a match enhancement
//! that runs, without any model, the steps that name a read-only tool (`tool:` with `args:`): the `{{fields}}` of the
//! arguments take the values of the match, `alert-2h` is two hours before it. The results are attached to the match as
//! `playbook` (text, so the mapping of the alert index never depends on what the logs hold) and shown next to the steps.
//! It never changes or drops a match, and it never runs a response action: those stay with the analyst.

use crate::engine::Ctx;
use crate::enhancements::{Enhancement, Outcome};
use crate::field::lookup;
use crate::llm::{Scope, Stamp, Toolbox};
use crate::time::{SECOND, Ts, now, to_iso};
use anyhow::{Context, Result, bail};
use futures_util::future::{BoxFuture, join_all};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

type Doc = Map<String, Value>;

const ACTIONS: &str = "actions.yaml";

// ---- reading ----

fn yaml(path: &Path) -> Option<Value> {
    serde_yaml_ng::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// Every playbook file with its pack (the folder under the root), sorted.
fn files(folders: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let mut out = vec![];
    for root in folders {
        let Ok(packs) = std::fs::read_dir(root) else { continue };
        for pack in packs.flatten().filter(|p| p.path().is_dir()) {
            let name = pack.file_name().to_string_lossy().to_string();
            for f in std::fs::read_dir(pack.path()).into_iter().flatten().flatten() {
                let p = f.path();
                if p.extension().is_some_and(|e| e == "yaml") && p.file_name().is_some_and(|n| n != ACTIONS) {
                    out.push((name.clone(), p));
                }
            }
        }
    }
    out.sort();
    out
}

/// The catalogue of actions, from the first root that has one.
fn catalogue(folders: &[PathBuf]) -> Value {
    folders.iter().find_map(|d| yaml(&d.join(ACTIONS))).unwrap_or(Value::Null)
}

/// The playbooks as a list: what the pickers and the rule pages need, without the steps.
pub fn list_in(folders: &[PathBuf]) -> Vec<Value> {
    files(folders)
        .into_iter()
        .filter_map(|(pack, p)| {
            let v = yaml(&p)?;
            Some(json!({
                "id": v["id"],
                "pack": pack,
                "title": v["title"],
                "summary": v["summary"],
                "mitre_attack": v["mitre_attack"],
                "steps": v["steps"].as_array().map_or(0, Vec::len),
            }))
        })
        .collect()
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// One playbook file as JSON and its pack. `Err("bad")`: not an id or not readable; `Err("missing")`: no such playbook.
pub fn find_in(folders: &[PathBuf], id: &str) -> Result<(String, Value), &'static str> {
    if !valid_id(id) {
        return Err("bad");
    }
    let (pack, path) = files(folders).into_iter().find(|(_, p)| p.file_stem().is_some_and(|n| n == id)).ok_or("missing")?;
    Ok((pack, yaml(&path).ok_or("bad")?))
}

/// The file of the playbook `id`.
pub fn path_in(folders: &[PathBuf], id: &str) -> Option<PathBuf> {
    files(folders).into_iter().map(|(_, p)| p).find(|p| p.file_stem().is_some_and(|n| n == id))
}

/// One playbook, with the actions it uses taken from the catalogue (what each one risks and who must approve it).
pub fn read_in(folders: &[PathBuf], id: &str) -> Result<Value, &'static str> {
    let (pack, pb) = find_in(folders, id)?;
    Ok(view_of(folders, pack, pb))
}

fn view_of(folders: &[PathBuf], pack: String, pb: Value) -> Value {
    let cat = catalogue(folders);
    let mut used = Map::new();
    for s in pb["steps"].as_array().into_iter().flatten() {
        if let Some(a) = s["action"].as_str().filter(|a| !used.contains_key(*a))
            && let Some(def) = cat["actions"].get(a)
        {
            let mut m = Map::new();
            for k in ["description", "risk", "approval", "rollback", "protected"] {
                if let Some(x) = def.get(k).filter(|x| !x.is_null()) {
                    m.insert(k.into(), x.clone());
                }
            }
            used.insert(a.into(), Value::Object(m));
        }
    }
    json!({"pack": pack, "playbook": pb, "actions": used})
}

// ---- checking a playbook written through the API ----

const PHASES: [&str; 6] = ["qualify", "scope", "contain", "eradicate", "recover", "close"];

/// Checks the text of the playbook file `id` of `pack` (the structure the daemon and the web interface rely on; the
/// writing conventions of the Omega packs are left to their lint) and returns it as `read_in` would.
pub fn check(folders: &[PathBuf], pack: &str, id: &str, text: &str) -> Result<Value> {
    let pb: Value = serde_yaml_ng::from_str(text)?;
    if !pb.is_object() {
        bail!("a playbook is a YAML map");
    }
    let filled = |v: &Value| v.as_str().is_some_and(|x| !x.trim().is_empty());
    if pb["id"] != id {
        bail!("id must be {id}, the file name");
    }
    for k in ["title", "summary"] {
        if !filled(&pb[k]) {
            bail!("{k} is required");
        }
    }
    if !pb["inputs"].is_null() && !pb["inputs"].as_object().is_some_and(|o| o.values().all(Value::is_object)) {
        bail!("inputs must map field names to {{description, required}}");
    }
    for k in ["mitre_attack", "escalate_if"] {
        if !pb[k].is_null() && !pb[k].as_array().is_some_and(|a| a.iter().all(Value::is_string)) {
            bail!("{k} must be a list of texts");
        }
    }
    if !pb["close_if"].is_null() && !pb["close_if"].as_array().is_some_and(|a| a.iter().all(|c| filled(&c["when"]) && filled(&c["verdict"]))) {
        bail!("close_if must be a list of {{when, verdict}}");
    }
    let cat = catalogue(folders);
    let steps = pb["steps"].as_array().filter(|a| !a.is_empty()).context("steps must be a list of steps")?;
    let mut ids = std::collections::HashSet::new();
    for (i, s) in steps.iter().enumerate() {
        let sid = s["id"].as_str().filter(|x| valid_id(x)).with_context(|| format!("steps[{i}]: id is required (lowercase letters, digits, dashes)"))?;
        if !ids.insert(sid) {
            bail!("step {sid}: duplicate id");
        }
        if !s["phase"].as_str().is_some_and(|p| PHASES.contains(&p)) {
            bail!("step {sid}: phase must be one of {}", PHASES.join(", "));
        }
        for k in ["title", "manual"] {
            if !filled(&s[k]) {
                bail!("step {sid}: {k} is required");
            }
        }
        if !s["args"].is_null() && !s["args"].is_object() {
            bail!("step {sid}: args must be a map");
        }
        let args: Vec<&String> = s["args"].as_object().map(|o| o.keys().collect()).unwrap_or_default();
        let names = |v: &Value| v.as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>();
        match (s["tool"].as_str(), s["action"].as_str()) {
            (Some(_), Some(_)) => bail!("step {sid}: tool and action are exclusive"),
            (Some(tool), None) => {
                let def = cat["tools"].get(tool).with_context(|| format!("step {sid}: unknown tool {tool} (see actions.yaml)"))?;
                if let Some(k) = names(&def["required"]).iter().find(|k| !args.contains(k)) {
                    bail!("step {sid}: tool {tool} needs the argument {k}");
                }
                let allowed = names(&def["allowed"]);
                if let Some(k) = args.iter().find(|k| !allowed.contains(k)) {
                    bail!("step {sid}: tool {tool} has no argument {k} (allowed: {})", allowed.join(", "));
                }
            }
            (None, Some(action)) => {
                let def = cat["actions"].get(action).with_context(|| format!("step {sid}: unknown action {action} (see actions.yaml)"))?;
                if let Some(k) = args.iter().find(|k| def["params"].get(k.as_str()).is_none()) {
                    bail!("step {sid}: action {action} has no parameter {k}");
                }
            }
            (None, None) if !args.is_empty() => bail!("step {sid}: args without tool or action"),
            (None, None) => {}
        }
    }
    Ok(view_of(folders, pack.into(), pb))
}

/// `playbooks_folder` of the running configuration, for the enhancement (set at startup and when the config is saved).
static FOLDERS: RwLock<Vec<PathBuf>> = RwLock::new(Vec::new());

/// Tests that set the folders run one at a time.
#[cfg(test)]
pub static TEST_FOLDERS: Mutex<()> = Mutex::new(());

pub fn set_folders(f: Vec<PathBuf>) {
    *FOLDERS.write().unwrap_or_else(|e| e.into_inner()) = f;
}

pub fn folders() -> Vec<PathBuf> {
    FOLDERS.read().unwrap_or_else(|e| e.into_inner()).clone()
}

// ---- filling the arguments from the alert ----

/// A field of the match as text: dotted (`source.ip`) or flattened (`source_ip`, how some Graylog indices store it).
fn field_value(m: &Doc, key: &str) -> Option<String> {
    let v = lookup(m, key).or_else(|| lookup(m, &key.replace('.', "_")))?;
    let one = match v {
        Value::Array(a) => a.iter().find(|x| !x.is_null() && !x.is_array() && !x.is_object() && x.as_str() != Some(""))?,
        x => x,
    };
    match one {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// `text` with its `{{field}}` placeholders replaced by the match's values; `Err(field)` for the first one it has no value for.
/// `quoted`: the text is a Lucene query where the values sit inside quotes, so `\` and `"` are escaped (a value is data
/// from a log, possibly written by an attacker: it must not be able to leave its quotes).
fn fill(text: &str, m: &Doc, quoted: bool) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(a) = rest.find("{{") {
        let Some(b) = rest[a..].find("}}") else { break };
        out.push_str(&rest[..a]);
        let key = rest[a + 2..a + b].trim();
        let v = field_value(m, key).ok_or_else(|| key.to_string())?;
        if quoted {
            out.push_str(&v.replace('\\', "\\\\").replace('"', "\\\""));
        } else {
            out.push_str(&v);
        }
        rest = &rest[a + b + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// `alert`, `alert-2h`, `alert+30m` as an ISO date relative to the alert's time; anything else (`now-7d`, an ISO date)
/// goes through, the tool reads it.
fn when(spec: &str, alert: Ts) -> String {
    let spec = spec.trim();
    let Some(rest) = spec.strip_prefix("alert") else { return spec.to_string() };
    if rest.is_empty() {
        return to_iso(alert);
    }
    let (sign, num) = match rest.split_at(1) {
        ("+", n) => (1, n),
        ("-", n) => (-1, n),
        _ => return spec.to_string(),
    };
    let unit = match num.chars().last() {
        Some('s') => SECOND,
        Some('m') => 60 * SECOND,
        Some('h') => 3600 * SECOND,
        Some('d') => 86_400 * SECOND,
        _ => return spec.to_string(),
    };
    match num[..num.len() - 1].parse::<i64>() {
        Ok(n) => to_iso(alert + sign * n * unit),
        Err(_) => spec.to_string(),
    }
}

/// The arguments of a step for this match, or the field the match lacks.
fn resolve_args(args: &Value, m: &Doc, alert: Ts) -> Result<Value, String> {
    let Some(o) = args.as_object() else { return Ok(json!({})) };
    let mut out = Map::new();
    for (k, v) in o {
        out.insert(
            k.clone(),
            match (k.as_str(), v) {
                ("from" | "to", Value::String(s)) => json!(when(&fill(s, m, false)?, alert)),
                ("query", Value::String(s)) => json!(fill(s, m, true)?),
                (_, Value::String(s)) => json!(fill(s, m, false)?),
                (_, x) => x.clone(),
            },
        );
    }
    Ok(Value::Object(out))
}

fn args_text(args: &Value) -> String {
    args.as_object().map(|o| o.iter().map(|(k, v)| format!("{k}: {}", v.as_str().map(String::from).unwrap_or_else(|| v.to_string()))).collect::<Vec<_>>().join("\n")).unwrap_or_default()
}

fn clip(text: String, max: usize) -> String {
    if text.chars().count() <= max {
        return text;
    }
    let mut s: String = text.chars().take(max).collect();
    s.push_str(" …(cut)");
    s
}

// ---- running ----

/// What a run reads: the tools, and where and when it may search.
pub struct Exec<'a> {
    pub ctx: &'a Ctx,
    pub rule: &'a str,
    pub indices: &'a [String],
    pub stamp: &'a Stamp,
    pub tools: &'a Toolbox,
    pub timeout: Duration,
    pub max_result: usize,
}

/// The time of the alert: the match's timestamp field, else now.
fn alert_time(stamp: &Stamp, m: &Doc) -> Ts {
    lookup(m, &stamp.field).or_else(|| m.get("@timestamp")).and_then(|v| stamp.read(v, now())).unwrap_or_else(now)
}

/// Runs the `tool` steps of a playbook for a match and returns the `playbook` object to attach. Steps run side by side; a
/// step whose arguments need a field the match lacks, or whose tool is not configured, is skipped and says why.
pub async fn execute(x: &Exec<'_>, pb: &Value, m: &Doc) -> Value {
    let t0 = Instant::now();
    let alert = alert_time(x.stamp, m);
    let steps: Vec<&Value> = pb["steps"].as_array().into_iter().flatten().filter(|s| s["tool"].is_string()).collect();
    let results = join_all(steps.iter().map(|s| async move {
        let tool = s["tool"].as_str().unwrap_or_default();
        let mut r = json!({"id": s["id"], "tool": tool});
        let args = match resolve_args(&s["args"], m, alert) {
            Ok(a) => a,
            Err(field) => {
                r["status"] = json!("skipped");
                r["reason"] = json!(format!("the alert has no value for {field}"));
                return r;
            }
        };
        let mut args = args;
        // A search without an end stops an hour after the alert (at most now), so an alert of last week is read around its own time.
        if matches!(tool, "search_logs" | "aggregate_logs") && args.get("to").is_none() {
            args["to"] = json!(to_iso((alert + 3600 * SECOND).min(now())));
        }
        r["args"] = json!(args_text(&args));
        if !x.tools.configured(tool) {
            r["status"] = json!("skipped");
            r["reason"] = json!(format!("tool {tool} is not configured (llm.tools in config.yaml)"));
            return r;
        }
        let scope = Scope { ctx: x.ctx, rule: x.rule, indices: x.indices, stamp: x.stamp };
        let t = Instant::now();
        let out = tokio::time::timeout(x.timeout, x.tools.exec(tool, &args, &scope)).await;
        r["ms"] = json!(t.elapsed().as_millis() as u64);
        match out {
            Ok(Ok(v)) => {
                r["status"] = json!("ok");
                r["result"] = json!(clip(v.to_string(), x.max_result));
            }
            Ok(Err(e)) => {
                r["status"] = json!("error");
                r["error"] = json!(clip(e, 500));
            }
            Err(_) => {
                r["status"] = json!("error");
                r["error"] = json!(format!("no answer within {} s", x.timeout.as_secs()));
            }
        }
        r
    }))
    .await;
    let ok = results.iter().filter(|r| r["status"] == "ok").count();
    let status = match (ok, results.len()) {
        (_, 0) => "empty",
        (n, t) if n == t => "ok",
        (0, _) => "error",
        _ => "partial",
    };
    json!({"id": pb["id"], "status": status, "ran_at": to_iso(now()), "duration_ms": t0.elapsed().as_millis() as u64, "steps": results})
}

/// The tools of a rule: the internal ones always, the external ones when `llm.tools` configures them. Shared by every rule
/// with the same configuration (one HTTP client, one set of rate limits). A broken tool configuration leaves the internal tools.
pub fn toolbox(rule: &Doc, max_result: usize) -> Arc<Toolbox> {
    static ALL: Mutex<Option<HashMap<String, Arc<Toolbox>>>> = Mutex::new(None);
    let mut cfg = rule.get("llm").and_then(|l| l.get("tools")).and_then(Value::as_object).cloned().unwrap_or_default();
    // Playbooks look back further than a triage does (the logins of an account over 30 or 90 days).
    let logs = cfg.entry("search_logs").or_insert_with(|| json!({}));
    if let Some(o) = logs.as_object_mut() {
        o.entry("max_range_days").or_insert(json!(90));
    }
    let key = format!("{max_result}|{}", Value::Object(cfg.clone()));
    let mut all = ALL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(t) = all.get_or_insert_with(HashMap::new).get(&key) {
        return t.clone();
    }
    let tb = Toolbox::new(&cfg, max_result).unwrap_or_else(|e| {
        log::warn!("playbook: llm.tools is not usable ({e:#}), only the log tools run");
        Toolbox::new(&Map::new(), max_result).expect("the log tools need no configuration")
    });
    let tb = Arc::new(tb);
    all.get_or_insert_with(HashMap::new).insert(key, tb.clone());
    tb
}

// ---- the model going through the playbook (rust.llm_triage) ----

/// The playbook as the model reads it: what the rule's owner wrote, with the `{{fields}}` left as placeholders, so nothing
/// from the alert gets into the trusted part of the prompt.
pub fn for_model(pb: &Value) -> Value {
    let steps: Vec<Value> = pb["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let mut o = Map::new();
            for k in ["id", "phase", "title", "manual", "decide", "tool", "args", "action"] {
                if let Some(v) = s.get(k).filter(|v| !v.is_null()) {
                    o.insert(k.into(), v.clone());
                }
            }
            Value::Object(o)
        })
        .collect();
    json!({"title": pb["title"], "steps": steps, "escalate_if": pb["escalate_if"], "close_if": pb["close_if"]})
}

fn step_of<'a>(pb: &'a Value, id: &Value) -> Option<&'a Value> {
    pb["steps"].as_array()?.iter().find(|s| s["id"] == *id)
}

/// What is kept of the model's walk through the playbook. Only steps the playbook has; only actions its steps name, and
/// never their arguments from the model (see [`fill_actions`]). A step the model says nothing of is left to a person.
pub fn walked(pb: &Value, said: &Value) -> Value {
    let text = |v: &Value| v.as_str().map(|s| clip(s.trim().to_string(), 300)).filter(|s| !s.is_empty());
    let list = |k: &str| said[k].as_array().cloned().unwrap_or_default();
    let findings = list("steps");
    let steps: Vec<Value> = pb["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let f = findings.iter().find(|f| f["id"] == s["id"]);
            let finding = f.and_then(|f| text(&f["finding"]));
            let done = finding.is_some() && f.is_some_and(|f| f["status"] == "done");
            json!({"id": s["id"], "status": if done { "done" } else { "human" }, "finding": finding.unwrap_or_default()})
        })
        .collect();
    let mut seen = std::collections::HashSet::new();
    let actions: Vec<Value> = list("actions")
        .iter()
        .filter_map(|a| {
            let step = step_of(pb, &a["step"])?;
            let action = step["action"].as_str()?;
            seen.insert(step["id"].to_string()).then(|| json!({"step": step["id"], "action": action, "why": text(&a["why"]).unwrap_or_default()}))
        })
        .collect();
    json!({"id": pb["id"], "steps": steps, "escalate": said["escalate"] == true, "reason": text(&said["reason"]).unwrap_or_default(), "actions": actions})
}

/// The arguments of the recommended actions, from the playbook and this match (a verdict reused from the cache must not
/// carry the addresses of another alert).
pub fn fill_actions(pb: &Value, walk: &mut Value, stamp: &Stamp, m: &Doc) {
    let alert = alert_time(stamp, m);
    for a in walk["actions"].as_array_mut().into_iter().flatten() {
        let Some(step) = step_of(pb, &a["step"]) else { continue };
        a["args"] = json!(match resolve_args(&step["args"], m, alert) {
            // `resolve_args` escapes `query` arguments; actions have none.
            Ok(v) => args_text(&v),
            Err(field) => format!("the alert has no value for {field}"),
        });
    }
}

// ---- rust.playbook ----

/// Playbooks running at the same time, all rules together: a noisy rule must not turn into a burst of searches.
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

struct PlaybookRun {
    rule: String,
    playbook: Option<String>,
    tier: Option<String>,
    tiers: Vec<String>,
    tools: Arc<Toolbox>,
    indices: Vec<String>,
    stamp: Stamp,
    entity: Vec<String>,
    timeout: Duration,
    max_result: usize,
    cache_ttl: Duration,
    max_per_hour: u32,
    cache: Mutex<HashMap<String, (Instant, Value)>>,
    window: Mutex<(Instant, u32)>,
}

pub fn build(opts: &Value, rule: &Doc) -> Result<Arc<dyn Enhancement>> {
    let o = opts.as_object().cloned().unwrap_or_default();
    if let Some(k) = o.keys().find(|k| !["timeout", "max_result_chars", "tiers", "cache_ttl", "max_runs_per_hour"].contains(&k.as_str())) {
        bail!("rust.playbook: unknown option {k} (allowed: timeout, max_result_chars, tiers, cache_ttl, max_runs_per_hour)");
    }
    let dur = |k: &str, default: u64| -> Result<Duration> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(Duration::from_secs(default)),
            Some(v) => Ok(Duration::from_micros(crate::time::parse_duration_map(v).with_context(|| format!("option {k}"))?.max(0) as u64)),
        }
    };
    let tiers = match o.get("tiers") {
        None => vec!["T0".to_string(), "T2".to_string()],
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        Some(_) => bail!("rust.playbook: tiers is a list, e.g. [T0, T1, T2]"),
    };
    let max_result = o.get("max_result_chars").map_or(Ok(4000), |v| v.as_u64().filter(|n| (200..=50_000).contains(n)).map(|n| n as usize).context("max_result_chars must be between 200 and 50000"))?;
    let max_per_hour = o.get("max_runs_per_hour").map_or(Ok(600), |v| v.as_u64().map(|n| n as u32).context("max_runs_per_hour must be a number"))?;
    let omega = rule.get("omega");
    let entity: Vec<String> = match rule.get("compound_query_key") {
        Some(Value::Array(a)) if !a.is_empty() => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => rule.get("query_key").and_then(Value::as_str).map(|k| vec![k.to_string()]).unwrap_or_default(),
    };
    let indices: Vec<String> = match rule.get("index") {
        Some(Value::String(s)) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => vec![],
    };
    Ok(Arc::new(PlaybookRun {
        rule: rule.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
        playbook: omega.and_then(|x| x.get("playbook")).and_then(Value::as_str).map(String::from),
        tier: omega.and_then(|x| x.get("tier")).and_then(Value::as_str).map(String::from),
        tiers,
        tools: toolbox(rule, max_result),
        indices,
        stamp: Stamp::from_rule(rule).context("timestamp options")?,
        entity,
        timeout: dur("timeout", 20)?,
        max_result,
        cache_ttl: dur("cache_ttl", 600)?,
        max_per_hour,
        cache: Mutex::new(HashMap::new()),
        window: Mutex::new((Instant::now(), 0)),
    }))
}

impl PlaybookRun {
    /// Counts a run in the current hour; false when the hour's budget is spent.
    fn take(&self) -> bool {
        let mut w = self.window.lock().unwrap_or_else(|e| e.into_inner());
        if w.0.elapsed() >= Duration::from_secs(3600) {
            *w = (Instant::now(), 0);
        }
        w.1 += 1;
        w.1 <= self.max_per_hour
    }

    async fn run(&self, ctx: &Ctx, m: &mut Doc) {
        let Some(id) = &self.playbook else { return };
        if ctx.replay || self.tier.as_ref().is_some_and(|t| !self.tiers.contains(t)) {
            return;
        }
        let folders = folders();
        let Ok((_, pb)) = find_in(&folders, id) else {
            log::debug!("playbook {id} of {} not found in playbooks_folder", self.rule);
            return;
        };
        // The same entity alerting again within `cache_ttl` shares the first run: same searches, same answers.
        let key = (!self.entity.is_empty() && !self.cache_ttl.is_zero()).then(|| {
            let vals: Vec<String> = self.entity.iter().map(|k| field_value(m, k).unwrap_or_default()).collect();
            format!("{id}|{}", vals.join("\u{1f}"))
        });
        if let Some(k) = &key {
            let c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, v)) = c.get(k).filter(|(at, _)| at.elapsed() < self.cache_ttl) {
                let mut v = v.clone();
                v["cached"] = json!(true);
                v["cache_age_s"] = json!(at.elapsed().as_secs());
                m.insert("playbook".into(), v);
                return;
            }
        }
        if !self.take() {
            m.insert("playbook".into(), json!({"id": id, "status": "skipped", "reason": "max_runs_per_hour reached", "steps": []}));
            return;
        }
        let Ok(_slot) = SLOTS.acquire().await else { return };
        let x = Exec { ctx, rule: &self.rule, indices: &self.indices, stamp: &self.stamp, tools: &self.tools, timeout: self.timeout, max_result: self.max_result };
        let r = execute(&x, &pb, m).await;
        if let Some(k) = key {
            let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            c.retain(|_, (at, _)| at.elapsed() < self.cache_ttl);
            c.insert(k, (Instant::now(), r.clone()));
        }
        ctx.metrics.llm("elastalert_playbook_runs_total", &format!("rule_name=\"{}\",status=\"{}\"", crate::metrics::label(&self.rule), r["status"].as_str().unwrap_or("")), 1.0);
        m.insert("playbook".into(), r);
    }
}

impl Enhancement for PlaybookRun {
    fn process(&self, _m: &mut Doc) -> Result<Outcome> {
        Ok(Outcome::Keep)
    }

    fn process_async<'a>(&'a self, ctx: &'a Ctx, m: &'a mut Doc) -> BoxFuture<'a, Result<Outcome>> {
        Box::pin(async move {
            self.run(ctx, m).await;
            Ok(Outcome::Keep)
        })
    }
}

#[cfg(test)]
mod tests;
