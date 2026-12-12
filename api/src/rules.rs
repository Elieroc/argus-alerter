//! Rule files: list, read, validate, write, enable/disable, import, dry run, version history and trash.

use super::{ApiResult, Shared, bad, conflict, not_found};
use elastalert::engine::RuleState;
use elastalert::rule::{self, Rule};
use elastalert::time::{SECOND, Ts, now, parse_iso, to_iso};
use axum::Json;
use axum::extract::{Query, State};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};

type S = State<Arc<Shared>>;

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PathQuery {
    path: String,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct VersionQuery {
    path: String,
    id: String,
}

#[derive(Deserialize, ToSchema)]
pub struct Content {
    path: Option<String>,
    content: String,
}

#[derive(Deserialize, ToSchema)]
pub struct Paths {
    paths: Vec<String>,
    #[serde(default)]
    enabled: bool,
}

// ---- paths ----

fn files(s: &Shared) -> anyhow::Result<Vec<PathBuf>> {
    rule::discover(&s.conf, s.only.as_deref())
}

/// A rule file the daemon loads (as `discover` lists it).
fn existing(s: &Shared, path: &str) -> ApiResult<PathBuf> {
    let p = PathBuf::from(path);
    if files(s)?.contains(&p) { Ok(p) } else { Err(not_found(format!("no rule file {path}"))) }
}

/// A path the API may write a rule to: a YAML file inside a rules folder (or a Sigma folder), without `..`.
fn writable(s: &Shared, path: &str) -> ApiResult<PathBuf> {
    let p = PathBuf::from(path);
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(bad("the path must not contain .."));
    }
    if !rule::is_yaml(&p) {
        return Err(bad("a rule file name must end in .yaml or .yml"));
    }
    if p.file_name().and_then(|n| n.to_str()).is_none_or(|n| n.starts_with('.')) {
        return Err(bad("a rule file name must not start with a dot"));
    }
    let inside = s.conf.rules_folders.iter().chain(&s.conf.sigma_folders).any(|d| p.starts_with(d) && p != *d);
    if !inside {
        return Err(bad(format!("{path} is not inside a rules folder ({})", folders(s).join(", "))));
    }
    Ok(p)
}

fn folders(s: &Shared) -> Vec<String> {
    s.conf.rules_folders.iter().map(|d| d.display().to_string()).collect()
}

fn no_pin(s: &Shared) -> ApiResult<()> {
    if s.pinned { Err(conflict("rules are pinned (--pin_rules): the daemon does not reload rule files")) } else { Ok(()) }
}

// ---- summaries ----

fn secs(d: i64) -> Value {
    json!(d as f64 / SECOND as f64)
}

/// What the rules table shows about a file, cached until the file (or what it imports) changes.
pub(crate) fn summary(s: &Shared, path: &Path) -> Value {
    let hash = rule::file_hash(path, &s.conf);
    if let Some((h, v)) = s.summaries.lock().unwrap().get(path)
        && *h == hash
    {
        return v.clone();
    }
    // `RuleState::new` checks what the daemon checks before running the rule (alerter options).
    let v = match rule::load(path, &s.conf).and_then(|r| RuleState::new(r.clone()).map(|_| r)) {
        Ok(r) => describe(&r),
        Err(e) => {
            let raw = rule::load_yaml(path).map(|(r, _)| r).unwrap_or_default();
            json!({
                "name": raw.get("name").and_then(Value::as_str).map(String::from).unwrap_or_else(|| path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()),
                "type": raw.get("type"),
                "enabled": raw.get("is_enabled").and_then(Value::as_bool) != Some(false),
                "load_error": format!("{e:#}"),
            })
        }
    };
    s.summaries.lock().unwrap().insert(path.to_path_buf(), (hash, v.clone()));
    v
}

fn describe(r: &Rule) -> Value {
    let raw = &r.raw;
    json!({
        "name": r.name,
        "type": raw.get("type").and_then(Value::as_str).unwrap_or("any"),
        "index": r.index,
        "description": raw.get("description"),
        "alerts": r.alerts,
        "mitre": r.mitre_attack.iter().map(|t| json!({"id": t.id, "name": t.name, "tactics": t.tactics})).collect::<Vec<_>>(),
        "tags": raw.get("tags"),
        "priority": raw.get("priority"),
        "owner": raw.get("owner"),
        "category": raw.get("category"),
        "run_every": secs(r.run_every),
        "realert": secs(r.realert),
        "timeframe": r.timeframe.map(secs),
        "query_key": r.query_key,
        "enabled": raw.get("is_enabled").and_then(Value::as_bool) != Some(false),
        "sigma": raw.contains_key("sigma"),
        "omega": raw.get("omega"),
    })
}

#[utoipa::path(get, path = "/rules", tag = "rules", description = "Every rule file with its summary, state, error and counters", responses((status = 200, body = serde_json::Value)))]
pub async fn list(State(s): S) -> ApiResult {
    s.changed();
    let daemon = crate::daemon::scrape(&s).await;
    let reachable = daemon["reachable"] == json!(true);
    let rules: Vec<Value> = files(&s)?
        .iter()
        .map(|f| {
            let mut v = summary(&s, f);
            let counters = v["name"].as_str().and_then(|n| daemon["rules"].get(n));
            let state = match v.get("load_error") {
                _ if counters.is_some_and(|c| c["parked"] == json!(1.0)) => "parked",
                Some(_) => "invalid",
                None if v["enabled"] == json!(false) => "disabled",
                // A rule the daemon has not run yet has no metrics.
                None if reachable && counters.is_none() => "pending",
                None => "running",
            };
            let error = v.get("load_error").cloned();
            let o = v.as_object_mut().expect("summary is an object");
            o.insert("path".into(), json!(f.display().to_string()));
            o.insert("state".into(), json!(state));
            if let Some(e) = error {
                o.insert("error".into(), e);
            }
            if let Some(c) = counters {
                o.insert("counters".into(), c.clone());
                if let Some(lag) = c.get("lag") {
                    o.insert("lag".into(), lag.clone());
                }
            }
            v
        })
        .collect();
    Ok(Json(json!({"rules": rules, "folders": folders(&s), "sigma_folders": s.conf.sigma_folders, "pinned": s.pinned})))
}

#[utoipa::path(get, path = "/rule", tag = "rules", description = "The YAML of one rule, its summary and imports", params(PathQuery), responses((status = 200, body = serde_json::Value)))]
pub async fn read(State(s): S, Query(q): Query<PathQuery>) -> ApiResult {
    let p = existing(&s, &q.path)?;
    let content = std::fs::read_to_string(&p).map_err(|e| not_found(format!("{}: {e}", p.display())))?;
    let imports: Vec<String> = rule::load_yaml(&p).map(|(_, f)| f.iter().skip(1).map(|f| f.display().to_string()).collect()).unwrap_or_default();
    Ok(Json(json!({"path": q.path, "content": content, "summary": summary(&s, &p), "imports": imports, "writable": writable(&s, &q.path).is_ok()})))
}

// ---- validation and writing ----

/// Loads `content` as the rule file `path` would be loaded (imports and Sigma files resolved next to it), without
/// writing `path`; checks that the name is not used by another rule.
fn check(s: &Shared, path: &Path, content: &str) -> anyhow::Result<Rule> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("rule");
    let tmp = dir.join(format!(".{stem}.{}.ea3tmp", uuid::Uuid::now_v7().simple()));
    std::fs::write(&tmp, content)?;
    let loaded = rule::load(&tmp, &s.conf).and_then(|mut r| {
        RuleState::new(r.clone())?;
        r.file = path.to_path_buf();
        Ok(r)
    });
    let _ = std::fs::remove_file(&tmp);
    // Errors name the file being written, not the temporary copy.
    let r = loaded.map_err(|e| anyhow::anyhow!("{}", format!("{e:#}").replace(&tmp.display().to_string(), &path.display().to_string())))?;
    let taken = files(s)?.iter().any(|p| p != path && summary(s, p)["name"] == json!(r.name));
    if taken {
        anyhow::bail!("A rule with the name {} already exists", r.name);
    }
    Ok(r)
}

#[utoipa::path(post, path = "/rule/validate", tag = "rules", description = "Would this YAML load? With the line of a YAML error", request_body = Content, responses((status = 200, body = serde_json::Value)))]
pub async fn validate(State(s): S, Json(b): Json<Content>) -> ApiResult {
    let path = match &b.path {
        Some(p) => PathBuf::from(p),
        None => s.conf.rules_folders.first().cloned().unwrap_or_default().join("new-rule.yaml"),
    };
    Ok(Json(match check(&s, &path, &b.content) {
        Ok(r) => json!({"ok": true, "summary": describe(&r)}),
        Err(e) => json!({"ok": false, "error": format!("{e:#}"), "line": error_line(&format!("{e:#}"))}),
    }))
}

/// `at line N column M` of a YAML parse error.
fn error_line(msg: &str) -> Option<u64> {
    let i = msg.find("line ")?;
    msg[i + 5..].split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// Writes through a temporary file so the reload loop never reads half a file.
fn write_atomic(path: &Path, content: &str) -> anyhow::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_file_name(format!(".{}.ea3tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("rule")));
    std::fs::write(&tmp, content)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn save(s: &Shared, path: &Path, content: &str, action: &str) -> anyhow::Result<()> {
    // The file as it was before the first change made here is kept too.
    if let Ok(old) = std::fs::read_to_string(path)
        && versions(s, path).is_empty()
    {
        store_version(s, path, &old, "original")?;
    }
    write_atomic(path, content)?;
    store_version(s, path, content, action)?;
    s.changed();
    Ok(())
}

#[utoipa::path(post, path = "/rule", tag = "rules", description = "Create a rule file", request_body = Content, responses((status = 200, body = serde_json::Value)))]
pub async fn create(State(s): S, Json(b): Json<Content>) -> ApiResult {
    no_pin(&s)?;
    let path_s = b.path.ok_or_else(|| bad("path is required"))?;
    let p = writable(&s, &path_s)?;
    if p.exists() {
        return Err(conflict(format!("{path_s} already exists")));
    }
    check(&s, &p, &b.content)?;
    save(&s, &p, &b.content, "created")?;
    Ok(Json(json!({"ok": true, "path": path_s})))
}

#[utoipa::path(put, path = "/rule", tag = "rules", description = "Replace a rule file", request_body = Content, responses((status = 200, body = serde_json::Value)))]
pub async fn update(State(s): S, Json(b): Json<Content>) -> ApiResult {
    no_pin(&s)?;
    let path_s = b.path.ok_or_else(|| bad("path is required"))?;
    let p = writable(&s, &path_s)?;
    existing(&s, &path_s)?;
    check(&s, &p, &b.content)?;
    save(&s, &p, &b.content, "edited")?;
    Ok(Json(json!({"ok": true, "path": path_s})))
}

fn remove(s: &Shared, path_s: &str) -> ApiResult<()> {
    let p = writable(s, path_s)?;
    existing(s, path_s)?;
    let old = std::fs::read_to_string(&p).map_err(|e| bad(e.to_string()))?;
    store_version(s, &p, &old, "deleted")?;
    std::fs::remove_file(&p).map_err(|e| bad(e.to_string()))?;
    Ok(())
}

#[utoipa::path(delete, path = "/rule", tag = "rules", description = "Move a rule file to the trash", params(PathQuery), responses((status = 200, body = serde_json::Value)))]
pub async fn delete(State(s): S, Query(q): Query<PathQuery>) -> ApiResult {
    no_pin(&s)?;
    remove(&s, &q.path)?;
    s.changed();
    Ok(Json(json!({"ok": true})))
}

#[utoipa::path(post, path = "/rules/delete", tag = "rules", description = "Move rule files to the trash", request_body = Paths, responses((status = 200, body = serde_json::Value)))]
pub async fn delete_many(State(s): S, Json(b): Json<Paths>) -> ApiResult {
    no_pin(&s)?;
    let results: Vec<Value> = b.paths.iter().map(|p| result(p, remove(&s, p))).collect();
    s.changed();
    Ok(Json(json!({"results": results})))
}

fn result(path: &str, r: ApiResult<()>) -> Value {
    match r {
        Ok(()) => json!({"path": path, "ok": true}),
        Err(e) => json!({"path": path, "ok": false, "error": e.1}),
    }
}

/// Sets the top-level `is_enabled` of a rule file, keeping the rest of the text as it is.
pub fn set_enabled(text: &str, enabled: bool) -> String {
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    if let Some(l) = lines.iter_mut().find(|l| l.starts_with("is_enabled:") || l.starts_with("is_enabled :")) {
        *l = format!("is_enabled: {enabled}");
    } else if enabled {
        return text.to_string();
    } else {
        let at = lines.iter().position(|l| l.starts_with("name:")).map_or_else(|| lines.iter().take_while(|l| l.starts_with('#') || l.trim() == "---").count(), |i| i + 1);
        lines.insert(at, "is_enabled: false".into());
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') || text.is_empty() {
        out.push('\n');
    }
    out
}

#[utoipa::path(post, path = "/rules/enable", tag = "rules", description = "Enable or disable rule files", request_body = Paths, responses((status = 200, body = serde_json::Value)))]
pub async fn enable(State(s): S, Json(b): Json<Paths>) -> ApiResult {
    no_pin(&s)?;
    let results: Vec<Value> = b
        .paths
        .iter()
        .map(|path_s| {
            let r = (|| {
                let p = writable(&s, path_s)?;
                existing(&s, path_s)?;
                let text = std::fs::read_to_string(&p).map_err(|e| bad(e.to_string()))?;
                let new = set_enabled(&text, b.enabled);
                if new != text {
                    save(&s, &p, &new, if b.enabled { "enabled" } else { "disabled" })?;
                }
                Ok(())
            })();
            result(path_s, r)
        })
        .collect();
    Ok(Json(json!({"results": results})))
}

#[utoipa::path(post, path = "/reload", tag = "rules", description = "The daemon reloads changed files at its next run_every; this only answers ok", responses((status = 200, body = serde_json::Value)))]
pub async fn reload(State(s): S) -> ApiResult {
    no_pin(&s)?;
    s.changed();
    Ok(Json(json!({"ok": true})))
}

// ---- import ----

#[derive(Deserialize, ToSchema)]
pub struct ImportFile {
    name: String,
    content: String,
}

#[derive(Deserialize, ToSchema)]
pub struct Import {
    files: Vec<ImportFile>,
    folder: Option<String>,
    #[serde(default)]
    overwrite: bool,
    /// Alerter of the wrapper rule written for a Sigma file when there are no `sigma_folders`.
    alert: Option<String>,
    /// Index of that wrapper rule, for Sigma rules that do not name one through a pipeline.
    index: Option<String>,
}

fn is_sigma(content: &str) -> bool {
    match serde_yaml_ng::Deserializer::from_str(content).next().map(<Value as serde::Deserialize>::deserialize) {
        Some(Ok(Value::Object(m))) => (m.contains_key("detection") || m.contains_key("correlation")) && !m.contains_key("alert"),
        _ => false,
    }
}

fn import_one(s: &Shared, b: &Import, f: &ImportFile) -> ApiResult<Vec<String>> {
    let name = Path::new(&f.name).file_name().and_then(|n| n.to_str()).ok_or_else(|| bad("bad file name"))?.to_string();
    let folder = match &b.folder {
        Some(d) => PathBuf::from(d),
        None => s.conf.rules_folders.first().cloned().ok_or_else(|| bad("no rules folder"))?,
    };
    if !is_sigma(&f.content) {
        let p = writable(s, &folder.join(&name).to_string_lossy())?;
        if p.exists() && !b.overwrite {
            return Err(conflict(format!("{} already exists", p.display())));
        }
        check(s, &p, &f.content)?;
        save(s, &p, &f.content, "imported")?;
        return Ok(vec![p.display().to_string()]);
    }
    if let Some(sigma_dir) = s.conf.sigma_folders.first() {
        // A plain Sigma file: the `sigma_folders` run it with `sigma_defaults`.
        let p = writable(s, &sigma_dir.join(&name).to_string_lossy())?;
        if p.exists() && !b.overwrite {
            return Err(conflict(format!("{} already exists", p.display())));
        }
        check(s, &p, &f.content)?;
        save(s, &p, &f.content, "imported")?;
        return Ok(vec![p.display().to_string()]);
    }
    // No Sigma folder: the Sigma file is kept next to a rule that points at it (`.sigma` is not read as a rule).
    let stem = Path::new(&name).file_stem().and_then(|n| n.to_str()).unwrap_or("sigma").to_string();
    let sigma_file = folder.join(format!("{stem}.sigma"));
    let wrapper = writable(s, &folder.join(format!("{stem}.yaml")).to_string_lossy())?;
    if (wrapper.exists() || sigma_file.exists()) && !b.overwrite {
        return Err(conflict(format!("{} already exists", wrapper.display())));
    }
    let title = serde_yaml_ng::from_str::<Value>(&f.content).ok().and_then(|v| v.get("title").and_then(Value::as_str).map(String::from)).unwrap_or_else(|| stem.clone());
    let alert = b.alert.clone().unwrap_or_else(|| "debug".into());
    let index = b.index.as_deref().filter(|i| !i.trim().is_empty()).map(|i| format!("index: {}\n", serde_json::to_string(i.trim()).unwrap_or_default())).unwrap_or_default();
    let text = format!("name: {}\nsigma: {stem}.sigma\n{index}alert:\n  - {alert}\n", serde_json::to_string(&title).unwrap_or_default());
    write_atomic(&sigma_file, &f.content)?;
    if let Err(e) = check(s, &wrapper, &text) {
        let _ = std::fs::remove_file(&sigma_file);
        return Err(e.into());
    }
    save(s, &wrapper, &text, "imported")?;
    Ok(vec![wrapper.display().to_string(), sigma_file.display().to_string()])
}

#[utoipa::path(post, path = "/rules/import", tag = "rules", description = "Import ElastAlert or Sigma files", request_body = Import, responses((status = 200, body = serde_json::Value)))]
pub async fn import(State(s): S, Json(b): Json<Import>) -> ApiResult {
    no_pin(&s)?;
    let results: Vec<Value> = b
        .files
        .iter()
        .map(|f| match import_one(&s, &b, f) {
            Ok(paths) => json!({"name": f.name, "ok": true, "paths": paths}),
            Err(e) => json!({"name": f.name, "ok": false, "error": e.1}),
        })
        .collect();
    s.changed();
    Ok(Json(json!({"results": results})))
}

// ---- dry run and test alert ----

#[derive(Deserialize, ToSchema)]
pub struct TestReq {
    path: Option<String>,
    content: Option<String>,
    start: Option<String>,
    end: Option<String>,
    hours: Option<f64>,
}

fn ts(s: &Option<String>, what: &str) -> ApiResult<Option<Ts>> {
    s.as_deref().map(|v| parse_iso(v).ok_or_else(|| bad(format!("{what} is not an ISO8601 timestamp: {v}")))).transpose()
}

impl TestReq {
    pub(crate) fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }
}

/// The rule and the period of a dry run.
pub(crate) fn prepare(s: &Shared, b: TestReq) -> ApiResult<(Rule, Ts, Ts)> {
    let rule = match (&b.content, &b.path) {
        (Some(c), p) => {
            let path = p.as_ref().map(PathBuf::from).unwrap_or_else(|| s.conf.rules_folders.first().cloned().unwrap_or_default().join("new-rule.yaml"));
            check(s, &path, c)?
        }
        (None, Some(p)) => rule::load(&existing(s, p)?, &s.conf)?,
        (None, None) => return Err(bad("path or content is required")),
    };
    let end = ts(&b.end, "end")?.unwrap_or_else(now);
    let start = match (ts(&b.start, "start")?, b.hours, rule.timeframe) {
        (Some(t), ..) => t,
        (None, Some(h), _) => end - (h * 3600.0 * SECOND as f64) as i64,
        (None, None, Some(tf)) => end - (tf as f64 * 1.01) as i64,
        _ => end - 86_400 * SECOND,
    };
    if start >= end {
        return Err(bad("start must be before end"));
    }
    Ok((rule, start, end))
}

#[utoipa::path(post, path = "/rule/test", tag = "rules", description = "Dry run over past data: nothing is sent or written", request_body = TestReq, responses((status = 200, body = serde_json::Value)))]
pub async fn test(State(s): S, Json(b): Json<TestReq>) -> ApiResult {
    let (rule, start, end) = prepare(&s, b)?;
    Ok(Json(elastalert::testrule::dry_run(&s.conf, &s.es, rule, start, end).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct TestAlert {
    path: String,
    doc: Option<Map<String, Value>>,
}

#[utoipa::path(post, path = "/rule/test-alert", tag = "rules", description = "Send one sample alert through the alerters of the rule, from the API process", request_body = TestAlert, responses((status = 200, body = serde_json::Value)))]
pub async fn test_alert(State(s): S, Json(b): Json<TestAlert>) -> ApiResult {
    let r = rule::load(&existing(&s, &b.path)?, &s.conf)?;
    let mut doc = b.doc.unwrap_or_default();
    doc.entry(r.timestamp_field.clone()).or_insert_with(|| json!(to_iso(now())));
    doc.entry("message").or_insert_with(|| json!("elastalert3 test alert, sent from the API"));
    let st = RuleState::new(r)?;
    let results = st.test_alerters(s.conf.custom_pretty_ts_format.as_deref(), doc).await;
    Ok(Json(json!({"results": results.into_iter().map(|(a, e)| json!({"alerter": a, "ok": e.is_none(), "error": e})).collect::<Vec<_>>()})))
}

// ---- history ----

fn encode(path: &Path) -> String {
    path.to_string_lossy().replace('%', "%25").replace('/', "%2F").replace('\\', "%5C")
}

fn decode(s: &str) -> String {
    s.replace("%2F", "/").replace("%5C", "\\").replace("%25", "%")
}

fn hist_dir(s: &Shared, path: &Path) -> PathBuf {
    s.history.join("rules").join(encode(path))
}

fn store_version(s: &Shared, path: &Path, content: &str, action: &str) -> anyhow::Result<()> {
    let dir = hist_dir(s, path);
    std::fs::create_dir_all(&dir)?;
    // `<time>-<action>[~<user>].yaml`: the web UI account that made the change, when there is one.
    // The original text was not written by the current user.
    let by = super::user().filter(|_| action != "original").map(|u| format!("~{u}")).unwrap_or_default();
    std::fs::write(dir.join(format!("{}-{action}{by}.yaml", now())), content)?;
    Ok(())
}

/// `(id, time, action, user)` newest first.
fn versions(s: &Shared, path: &Path) -> Vec<(String, Ts, String, Option<String>)> {
    let mut out: Vec<(String, Ts, String, Option<String>)> = std::fs::read_dir(hist_dir(s, path))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let id = name.strip_suffix(".yaml")?.to_string();
            let (t, rest) = id.split_once('-')?;
            let (action, user) = match rest.split_once('~') {
                Some((a, u)) => (a.to_string(), Some(u.to_string())),
                None => (rest.to_string(), None),
            };
            Some((id.clone(), t.parse().ok()?, action, user))
        })
        .collect();
    out.sort_by_key(|v| std::cmp::Reverse(v.1));
    out
}

#[utoipa::path(get, path = "/rule/history", tag = "rules", description = "Versions of a rule file", params(PathQuery), responses((status = 200, body = serde_json::Value)))]
pub async fn history(State(s): S, Query(q): Query<PathQuery>) -> ApiResult {
    let v: Vec<Value> = versions(&s, Path::new(&q.path)).into_iter().map(|(id, t, action, user)| json!({"id": id, "time": to_iso(t), "action": action, "user": user})).collect();
    Ok(Json(json!({"path": q.path, "versions": v})))
}

fn version_text(s: &Shared, path: &str, id: &str) -> ApiResult<String> {
    if id.contains(['/', '\\']) || id.contains("..") {
        return Err(bad("bad version id"));
    }
    std::fs::read_to_string(hist_dir(s, Path::new(path)).join(format!("{id}.yaml"))).map_err(|_| not_found(format!("no version {id} of {path}")))
}

#[utoipa::path(get, path = "/rule/version", tag = "rules", description = "One version of a rule file", params(VersionQuery), responses((status = 200, body = serde_json::Value)))]
pub async fn version(State(s): S, Query(q): Query<VersionQuery>) -> ApiResult {
    Ok(Json(json!({"path": q.path, "id": q.id, "content": version_text(&s, &q.path, &q.id)?})))
}

#[derive(Deserialize, ToSchema)]
pub struct Restore {
    path: String,
    id: String,
}

#[utoipa::path(post, path = "/rule/restore", tag = "rules", description = "Put a version back", request_body = Restore, responses((status = 200, body = serde_json::Value)))]
pub async fn restore(State(s): S, Json(b): Json<Restore>) -> ApiResult {
    no_pin(&s)?;
    let p = writable(&s, &b.path)?;
    let text = version_text(&s, &b.path, &b.id)?;
    check(&s, &p, &text)?;
    save(&s, &p, &text, "restored")?;
    Ok(Json(json!({"ok": true})))
}

#[utoipa::path(get, path = "/trash", tag = "rules", description = "Deleted rule files", responses((status = 200, body = serde_json::Value)))]
pub async fn trash(State(s): S) -> ApiResult {
    let mut out = Vec::new();
    for e in std::fs::read_dir(s.history.join("rules")).into_iter().flatten().flatten() {
        let path = decode(&e.file_name().to_string_lossy());
        if Path::new(&path).exists() {
            continue;
        }
        if let Some((id, t, action, user)) = versions(&s, Path::new(&path)).into_iter().next()
            && action == "deleted"
        {
            out.push(json!({"path": path, "id": id, "time": to_iso(t), "user": user}));
        }
    }
    Ok(Json(json!({"deleted": out})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabled_flag_is_rewritten_in_place() {
        let t = "# c\nname: r\ntype: any\n";
        assert_eq!(set_enabled(t, false), "# c\nname: r\nis_enabled: false\ntype: any\n");
        assert_eq!(set_enabled(&set_enabled(t, false), true), "# c\nname: r\nis_enabled: true\ntype: any\n");
        assert_eq!(set_enabled(t, true), t);
        assert_eq!(set_enabled("type: any", false), "is_enabled: false\ntype: any");
        assert_eq!(set_enabled("---\ntype: any\n", false), "---\nis_enabled: false\ntype: any\n");
        // Only the top-level key, not a nested one.
        assert_eq!(set_enabled("name: r\nx:\n  is_enabled: true\n", false), "name: r\nis_enabled: false\nx:\n  is_enabled: true\n");
    }

    #[test]
    fn history_names_round_trip() {
        for p in ["rules/a.yaml", "rules/sub dir/b%c.yml", "/abs/x.yaml"] {
            assert_eq!(decode(&encode(Path::new(p))), p);
        }
    }

    #[test]
    fn yaml_error_line() {
        assert_eq!(error_line("parsing x: did not find expected key at line 12 column 3"), Some(12));
        assert_eq!(error_line("no line here"), None);
    }

    #[test]
    fn sigma_detection() {
        assert!(is_sigma("title: t\nlogsource: {}\ndetection:\n  sel: {a: 1}\n  condition: sel\n"));
        assert!(!is_sigma("name: r\ntype: any\nalert: [debug]\n"));
        assert!(!is_sigma("sigma: x.yml\nalert: [debug]\n"));
    }
}
