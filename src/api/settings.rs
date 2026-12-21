//! Daemon health, metrics, `config.yaml`, ATT&CK coverage and the Sigma converter.

use super::{ApiResult, ReadOnly, Shared, conflict};
use crate::config::Config;
use crate::rule;
use crate::time::{SECOND, now, to_iso};
use axum::extract::State;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

type S = State<Arc<Shared>>;

pub async fn health(State(s): S) -> ApiResult {
    let es = &s.ctx.es;
    let (info, wb) = tokio::join!(es.get(""), es.exists(&s.conf.writeback_index));
    let cluster = match info {
        Ok(v) => json!({"ok": true, "name": v["cluster_name"], "version": v["version"]["number"], "distribution": v["version"]["distribution"].as_str().unwrap_or("elasticsearch")}),
        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
    };
    let status = s.status.lock().unwrap().clone();
    let count = |st: &str| status.values().filter(|r| r.state == st).count();
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "started": to_iso(s.started),
        "uptime": (now() - s.started) as f64 / SECOND as f64,
        "debug": s.ctx.debug,
        "pinned": s.pinned,
        "detection": crate::engine::detection(),
        "config": s.conf_path.display().to_string(),
        "writeback_index": s.conf.writeback_index,
        "writeback_ok": wb.unwrap_or(false),
        "rules_folders": s.conf.rules_folders,
        "sigma_folders": s.conf.sigma_folders,
        "run_every": s.conf.run_every as f64 / SECOND as f64,
        "es": cluster,
        "rules": {"running": count("running"), "disabled": count("disabled"), "invalid": count("invalid"), "parked": s.ctx.disabled.lock().unwrap().len()},
    })))
}

pub async fn metrics(State(s): S) -> ApiResult {
    let mut v = s.ctx.metrics.snapshot();
    v["rules"] = json!(s.ctx.metrics.rules_snapshot());
    for (rule, bytes) in s.ctx.metrics.memory_snapshot() {
        if v["rules"][&rule].is_object() {
            v["rules"][&rule]["memory_bytes"] = json!(bytes);
        }
    }
    Ok(Json(v))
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

#[derive(Deserialize)]
pub struct ConfigText {
    content: String,
}

/// Loads `content` as the config file would be loaded, from a file next to it.
fn check(s: &Shared, content: &str) -> anyhow::Result<Config> {
    let name = s.conf_path.file_name().and_then(|n| n.to_str()).unwrap_or("config.yaml");
    let tmp = s.conf_path.with_file_name(format!(".{name}.{}.argustmp", uuid::Uuid::now_v7().simple()));
    std::fs::write(&tmp, content)?;
    let c = Config::load(&tmp);
    let _ = std::fs::remove_file(&tmp);
    let c = c?;
    super::Options::from_conf(&c, &s.conf_path)?;
    for d in &c.rules_folders {
        if !d.exists() && c.sigma_folders.is_empty() {
            anyhow::bail!("rules folder does not exist: {}", d.display());
        }
    }
    Ok(c)
}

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
    let tmp = s.conf_path.with_file_name(format!(".{name}.argustmp"));
    std::fs::write(&tmp, &b.content).and_then(|_| std::fs::rename(&tmp, &s.conf_path)).map_err(anyhow::Error::from)?;
    // llm.enabled and detection_enabled apply at once; the rest after a restart (rules inherit config keys, read once).
    crate::llm::set_enabled(crate::llm::enabled_in(&c.raw));
    crate::engine::set_detection(c.detection_enabled);
    crate::playbook::set_folders(c.playbooks_folders.clone());
    let mut changed = changed(&s.conf.raw, &c.raw);
    let only_switch = |o: &Map<String, Value>| o.get("llm").and_then(Value::as_object).map(|l| {
        let mut l = l.clone();
        l.remove("enabled");
        l
    });
    if changed == ["llm"] && only_switch(&s.conf.raw) == only_switch(&c.raw) {
        changed.clear();
    }
    changed.retain(|k| k != "detection_enabled");
    Ok(Json(json!({"ok": true, "restart_required": !changed.is_empty(), "changed": changed, "llm_enabled": crate::llm::enabled(), "detection": crate::engine::detection()})))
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

// ---- Sigma ----

#[derive(Deserialize)]
pub struct SigmaText {
    content: String,
    #[serde(default)]
    pipelines: Vec<String>,
}

pub async fn sigma_convert(State(s): S, Json(b): Json<SigmaText>) -> ApiResult {
    let corpus = if s.conf.sigma_folders.is_empty() { Arc::new(crate::sigma::Corpus::default()) } else { rule::sigma_corpus(&s.conf) };
    Ok(Json(match crate::sigma::convert_text(&b.content, &b.pipelines, &s.conf.attack, &corpus) {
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
