//! Daemon health, metrics, `config.yaml`, ATT&CK coverage and the Sigma converter.

use super::{ApiResult, ReadOnly, Shared, conflict};
use elastalert::config::Config;
use elastalert::rule;
use elastalert::time::{SECOND, now, to_iso};
use axum::extract::{Query, State};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};

type S = State<Arc<Shared>>;

#[utoipa::path(get, path = "/health", tag = "daemon", description = "Versions, cluster, writeback index, daemon reachability, rules by state", responses((status = 200, body = serde_json::Value)))]
pub async fn health(State(s): S) -> ApiResult {
    let (info, wb, daemon) = tokio::join!(s.es.get(""), s.es.exists(&s.conf.writeback_index), crate::daemon::scrape(&s));
    let cluster = match info {
        Ok(v) => json!({"ok": true, "name": v["cluster_name"], "version": v["version"]["number"], "distribution": v["version"]["distribution"].as_str().unwrap_or("elasticsearch")}),
        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
    };
    let (mut running, mut disabled, mut invalid) = (0, 0, 0);
    let parked = daemon["rules"].as_object().map_or(0, |o| o.values().filter(|c| c["parked"] == json!(1.0)).count());
    for f in rule::discover(&s.conf, s.only.as_deref())? {
        let v = crate::rules::summary(&s, &f);
        if v.get("load_error").is_some() {
            invalid += 1;
        } else if v["enabled"] == json!(false) {
            disabled += 1;
        } else if v["name"].as_str().is_none_or(|n| daemon["rules"][n]["parked"] != json!(1.0)) {
            running += 1;
        }
    }
    let started = daemon["start"].as_f64().map(|t| (t * SECOND as f64) as i64);
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "daemon": daemon["reachable"],
        "started": started.map(to_iso),
        "uptime": started.map(|t| (now() - t) as f64 / SECOND as f64),
        "api_started": to_iso(s.started),
        "pinned": s.pinned,
        "config": s.conf_path.display().to_string(),
        "writeback_index": s.conf.writeback_index,
        "writeback_ok": wb.unwrap_or(false),
        "rules_folders": s.conf.rules_folders,
        "sigma_folders": s.conf.sigma_folders,
        "run_every": s.conf.run_every as f64 / SECOND as f64,
        "es": cluster,
        "rules": {"running": running, "disabled": disabled, "invalid": invalid, "parked": parked},
    })))
}

#[utoipa::path(get, path = "/metrics", tag = "daemon", description = "Per rule counters and Elasticsearch latencies, from the Prometheus metrics of the daemon", responses((status = 200, body = serde_json::Value)))]
pub async fn metrics(State(s): S) -> ApiResult {
    Ok(Json(crate::daemon::scrape(&s).await))
}

// ---- config.yaml ----

/// Keys whose value is not shown to the read token.
const SECRET_KEYS: [&str; 11] = ["password", "passwd", "secret", "token", "api_key", "apikey", "private_key", "bearer", "webhook", "credential", "authorization"];

fn mask(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (k, v) in m.iter_mut() {
                let k = k.to_lowercase();
                if SECRET_KEYS.iter().any(|s| k.contains(s)) {
                    *v = json!("***");
                } else {
                    mask(v);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(mask),
        _ => {}
    }
}

#[utoipa::path(get, path = "/config", tag = "config", description = "config.yaml. With the read token, only the loaded values, secrets masked", responses((status = 200, body = serde_json::Value)))]
pub async fn config(State(s): S, Extension(ReadOnly(read_only)): Extension<ReadOnly>) -> ApiResult {
    if read_only {
        // No raw text: comments and values would carry the secrets.
        let mut loaded = Value::Object(s.conf.raw.clone());
        mask(&mut loaded);
        return Ok(Json(json!({"path": s.conf_path.display().to_string(), "loaded": loaded})));
    }
    let content = std::fs::read_to_string(&s.conf_path).map_err(|e| super::not_found(format!("{}: {e}", s.conf_path.display())))?;
    Ok(Json(json!({"path": s.conf_path.display().to_string(), "content": content, "loaded": s.conf.raw})))
}

#[derive(Deserialize, ToSchema)]
pub struct ConfigText {
    content: String,
}

/// Loads `content` as the config file would be loaded, from a file next to it.
fn check(s: &Shared, content: &str) -> anyhow::Result<Config> {
    let name = s.conf_path.file_name().and_then(|n| n.to_str()).unwrap_or("config.yaml");
    let tmp = s.conf_path.with_file_name(format!(".{name}.{}.ea3tmp", uuid::Uuid::now_v7().simple()));
    std::fs::write(&tmp, content)?;
    let c = Config::load(&tmp);
    let _ = std::fs::remove_file(&tmp);
    let c = c?;
    for d in &c.rules_folders {
        if !d.exists() && c.sigma_folders.is_empty() {
            anyhow::bail!("rules folder does not exist: {}", d.display());
        }
    }
    Ok(c)
}

#[utoipa::path(post, path = "/config/validate", tag = "config", description = "Would this config.yaml load?", request_body = ConfigText, responses((status = 200, body = serde_json::Value)))]
pub async fn validate_config(State(s): S, Json(b): Json<ConfigText>) -> ApiResult {
    Ok(Json(match check(&s, &b.content) {
        Ok(c) => json!({"ok": true, "changed": changed(&s.conf.raw, &c.raw)}),
        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
    }))
}

/// Keys whose value differs from the running config.
fn changed(old: &Map<String, Value>, new: &Map<String, Value>) -> Vec<String> {
    let mut keys: Vec<String> = old.keys().chain(new.keys()).filter(|k| old.get(*k) != new.get(*k)).cloned().collect();
    keys.sort();
    keys.dedup();
    keys
}

#[utoipa::path(put, path = "/config", tag = "config", description = "Write config.yaml; the daemon and the API apply it at their next restart", request_body = ConfigText, responses((status = 200, body = serde_json::Value)))]
pub async fn save_config(State(s): S, Json(b): Json<ConfigText>) -> ApiResult {
    let c = check(&s, &b.content)?;
    let old = std::fs::read_to_string(&s.conf_path).unwrap_or_default();
    if old == b.content {
        return Err(conflict("no change"));
    }
    let dir = s.history.join("config");
    std::fs::create_dir_all(&dir).map_err(anyhow::Error::from)?;
    let by = super::user().map(|u| format!("~{u}")).unwrap_or_default();
    std::fs::write(dir.join(format!("{}-before{by}.yaml", now())), &old).map_err(anyhow::Error::from)?;
    let name = s.conf_path.file_name().and_then(|n| n.to_str()).unwrap_or("config.yaml");
    let tmp = s.conf_path.with_file_name(format!(".{name}.ea3tmp"));
    std::fs::write(&tmp, &b.content).and_then(|_| std::fs::rename(&tmp, &s.conf_path)).map_err(anyhow::Error::from)?;
    // Rules inherit config keys, but the daemon reads config.yaml once: the change applies after a restart.
    Ok(Json(json!({"ok": true, "restart_required": true, "changed": changed(&s.conf.raw, &c.raw)})))
}

// ---- ATT&CK ----

/// Enterprise tactics in matrix order, with their display names.
const TACTICS: [(&str, &str); 14] = [
    ("reconnaissance", "Reconnaissance"),
    ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
];

/// Per tactic: every active top-level technique of the ATT&CK release, with the rules that cover it or one of its
/// sub-techniques.
#[utoipa::path(get, path = "/mitre", tag = "detection", description = "ATT&CK techniques covered by the rules", responses((status = 200, body = serde_json::Value)))]
pub async fn mitre(State(s): S) -> ApiResult {
    let mut cover: BTreeMap<(String, String), Vec<Value>> = BTreeMap::new();
    let mut rules = 0;
    for f in rule::discover(&s.conf, s.only.as_deref())? {
        let Ok(r) = rule::load(&f, &s.conf) else { continue };
        if r.mitre_attack.is_empty() {
            continue;
        }
        rules += 1;
        let enabled = r.raw.get("is_enabled").and_then(Value::as_bool) != Some(false);
        for t in &r.mitre_attack {
            let top = t.id.split('.').next().unwrap_or(&t.id).to_string();
            for tactic in &t.tactics {
                let list = cover.entry((tactic.clone(), top.clone())).or_default();
                if !list.iter().any(|x| x["path"] == json!(f.display().to_string()) && x["id"] == json!(t.id)) {
                    list.push(json!({"name": r.name, "path": f.display().to_string(), "id": t.id, "enabled": enabled}));
                }
            }
        }
    }
    let attack = &s.conf.attack;
    let mut by_tactic: BTreeMap<&str, Vec<(String, String)>> = BTreeMap::new();
    for (id, e) in attack.active() {
        if id.contains('.') {
            continue;
        }
        for t in &e.tactics {
            by_tactic.entry(t.as_str()).or_default().push((id.to_string(), e.name.clone()));
        }
    }
    let tactics: Vec<Value> = TACTICS
        .iter()
        .map(|(key, label)| {
            let mut techs = by_tactic.get(key).cloned().unwrap_or_default();
            techs.sort();
            let list: Vec<Value> = techs
                .iter()
                .map(|(id, name)| {
                    let rules = cover.get(&(key.to_string(), id.clone())).cloned().unwrap_or_default();
                    json!({"id": id, "name": name, "rules": rules})
                })
                .collect();
            let covered = list.iter().filter(|t| t["rules"].as_array().is_some_and(|r| !r.is_empty())).count();
            json!({"id": key, "name": label, "techniques": list, "covered": covered, "total": techs.len()})
        })
        .collect();
    Ok(Json(json!({"version": attack.version, "rules_with_mitre": rules, "tactics": tactics})))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LayerQuery {
    name: Option<String>,
    /// Count the rules with `is_enabled: false` too.
    include_disabled: Option<bool>,
}

#[utoipa::path(get, path = "/mitre/layer", tag = "detection", description = "ATT&CK Navigator layer of the techniques the rules cover", params(LayerQuery), responses((status = 200, body = serde_json::Value)))]
pub async fn mitre_layer(State(s): S, Query(q): Query<LayerQuery>) -> ApiResult {
    let mut rules = vec![];
    for f in rule::discover(&s.conf, s.only.as_deref())? {
        let Ok(r) = rule::load(&f, &s.conf) else { continue };
        if q.include_disabled == Some(true) || r.raw.get("is_enabled").and_then(Value::as_bool) != Some(false) {
            rules.push(r);
        }
    }
    Ok(Json(elastalert::mitre::layer(&rules, q.name.as_deref().unwrap_or("elastalert3"), &s.conf.attack)))
}

// ---- Sigma ----

#[derive(Deserialize, ToSchema)]
pub struct SigmaText {
    content: String,
    #[serde(default)]
    pipelines: Vec<String>,
}

#[utoipa::path(post, path = "/sigma/convert", tag = "detection", description = "Options and Query DSL of a Sigma rule", request_body = SigmaText, responses((status = 200, body = serde_json::Value)))]
pub async fn sigma_convert(State(s): S, Json(b): Json<SigmaText>) -> ApiResult {
    let corpus = if s.conf.sigma_folders.is_empty() { Arc::new(elastalert::sigma::Corpus::default()) } else { rule::sigma_corpus(&s.conf) };
    Ok(Json(match elastalert::sigma::convert_text(&b.content, &b.pipelines, &s.conf.attack, &corpus) {
        Ok(m) => {
            let mut plain = m.clone();
            plain.remove("dsl");
            json!({"ok": true, "options": m, "yaml": serde_yaml_ng::to_string(&plain).unwrap_or_default()})
        }
        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_secrets_only() {
        let mut v = json!({"es_host": "h", "es_password": "p", "llm": {"api_key": "k", "tools": [{"token": "t"}], "model": "m"}});
        mask(&mut v);
        assert_eq!(v, json!({"es_host": "h", "es_password": "***", "llm": {"api_key": "***", "tools": [{"token": "***"}], "model": "m"}}));
    }
}
