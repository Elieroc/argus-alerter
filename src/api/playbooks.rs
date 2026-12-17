//! Playbooks (`playbooks_folder`): what an analyst does when a rule fires, one file per family of rules, a folder per pack,
//! and `actions.yaml` at the root (the response actions with their risk, approval and rollback). The files are read as they
//! are on disk; the rules point to them with `omega.playbook`. Read only: playbooks are written in the repository.

use super::{ApiResult, Shared, bad, not_found};
use axum::Json;
use axum::extract::{Query, State};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

type S = State<Arc<Shared>>;

const ACTIONS: &str = "actions.yaml";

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
pub(super) fn list_in(folders: &[PathBuf]) -> Vec<Value> {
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

/// One playbook, with the actions it uses taken from the catalogue (what each one risks and who must approve it).
pub(super) fn read_in(folders: &[PathBuf], id: &str) -> Result<Value, String> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err("bad".into());
    }
    let (pack, path) = files(folders).into_iter().find(|(_, p)| p.file_stem().is_some_and(|n| n == id)).ok_or("missing")?;
    let pb = yaml(&path).ok_or("bad")?;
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
    Ok(json!({"pack": pack, "playbook": pb, "actions": used}))
}

pub async fn list(State(s): S) -> ApiResult {
    Ok(Json(json!({"folders": s.conf.playbooks_folders.iter().map(|d| d.display().to_string()).collect::<Vec<_>>(), "playbooks": list_in(&s.conf.playbooks_folders)})))
}

#[derive(Deserialize)]
pub struct Id {
    id: String,
}

pub async fn read(State(s): S, Query(q): Query<Id>) -> ApiResult {
    if s.conf.playbooks_folders.is_empty() {
        return Err(not_found("no playbooks_folder in config.yaml"));
    }
    match read_in(&s.conf.playbooks_folders, &q.id) {
        Ok(v) => Ok(Json(v)),
        Err(e) if e == "missing" => Err(not_found(format!("no playbook {}", q.id))),
        Err(_) => Err(bad("playbook id: lowercase letters, digits and dashes; the file must be readable YAML")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> PathBuf {
        let d = std::env::temp_dir().join(format!("argus-pb-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(d.join("linux")).unwrap();
        std::fs::write(d.join(ACTIONS), "actions:\n  isolate_host: {description: Cut the host off, risk: write, approval: analyst, rollback: release_host, protected: true}\n  block_ip: {description: Block, risk: write, approval: analyst, rollback: unblock_ip}\n").unwrap();
        std::fs::write(
            d.join("linux/omega-playbook-lnx-demo.yaml"),
            "id: omega-playbook-lnx-demo\ntitle: Demo\nsummary: A demo.\nmitre_attack: [T1059]\nsteps:\n- {id: a, phase: qualify, title: A, manual: x}\n- {id: b, phase: contain, title: B, manual: y, action: isolate_host}\n- {id: c, phase: close, title: C, manual: z}\n",
        )
        .unwrap();
        d
    }

    #[test]
    fn lists_and_reads_with_the_actions_used() {
        let d = tree();
        let f = [d.clone()];
        let l = list_in(&f);
        assert_eq!(l.len(), 1, "actions.yaml is not a playbook");
        assert_eq!((l[0]["id"].as_str(), l[0]["pack"].as_str(), l[0]["steps"].as_u64()), (Some("omega-playbook-lnx-demo"), Some("linux"), Some(3)));
        let r = read_in(&f, "omega-playbook-lnx-demo").unwrap();
        assert_eq!(r["playbook"]["steps"][1]["action"], "isolate_host");
        assert_eq!(r["actions"]["isolate_host"]["approval"], "analyst");
        assert_eq!(r["actions"]["isolate_host"]["protected"], true);
        assert!(r["actions"].get("block_ip").is_none(), "only the actions the playbook uses");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn refuses_paths_and_unknown_ids() {
        let d = tree();
        let f = [d.clone()];
        for bad in ["", "../actions", "a/b", "Omega", "omega_playbook"] {
            assert_eq!(read_in(&f, bad).unwrap_err(), "bad", "{bad}");
        }
        assert_eq!(read_in(&f, "omega-playbook-lnx-none").unwrap_err(), "missing");
        assert_eq!(read_in(&[], "omega-playbook-lnx-demo").unwrap_err(), "missing");
        let _ = std::fs::remove_dir_all(d);
    }
}
