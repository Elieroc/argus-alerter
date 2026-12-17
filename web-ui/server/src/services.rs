//! Service accounts: a permanent API key for a script or another system, read-only (what a `viewer` does: everything
//! but the configuration file). Only a SHA-256 of the key is kept (the key is 256 random bits, so a slow hash adds
//! nothing); the key itself is shown once, at creation or rotation. Kept in `services.json` (mode 0600).

use anyhow::{Context, Result, bail};
use base64::Engine;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// A key starts with this, so it is recognised (and never mistaken for a session) in a header or a secret scanner.
pub const PREFIX: &str = "argus_";

#[derive(Clone, Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    /// SHA-256 of the key, hex.
    hash: String,
    /// The first characters of the key, to tell keys apart in a list.
    pub prefix: String,
    /// Unix seconds.
    pub created: u64,
    pub created_by: String,
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    services: Vec<Service>,
}

pub struct Store {
    path: PathBuf,
    items: Mutex<Vec<Service>>,
    /// Name -> unix seconds of the last call with its key (since this server started).
    last_used: Mutex<HashMap<String, u64>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn digest(key: &str) -> String {
    Sha256::digest(key.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn new_key() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    format!("{PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
}

/// Equality that does not stop at the first different byte.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let items = match std::fs::read_to_string(path) {
            Ok(t) => serde_json::from_str::<File>(&t).with_context(|| format!("reading {}", path.display()))?.services,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok(Store { path: path.to_path_buf(), items: Mutex::new(items), last_used: Mutex::default() })
    }

    fn write(&self, items: &[Service]) -> Result<()> {
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(&File { services: items.to_vec() })?;
        {
            use std::io::Write;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let mut f = o.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path).with_context(|| format!("writing {}", self.path.display()))?;
        Ok(())
    }

    /// Applies `change` to a copy and writes it; memory changes only if that worked.
    fn update(&self, change: impl FnOnce(&mut Vec<Service>) -> Result<()>) -> Result<()> {
        let mut items = lock(&self.items);
        let mut next = items.clone();
        change(&mut next)?;
        self.write(&next)?;
        *items = next;
        Ok(())
    }

    /// The accounts with when their key was last used.
    pub fn list(&self) -> Vec<(Service, Option<u64>)> {
        let used = lock(&self.last_used);
        lock(&self.items).iter().map(|s| (s.clone(), used.get(&s.name).copied())).collect()
    }

    /// A new account: its key, to show once.
    pub fn add(&self, name: &str, by: &str) -> Result<String> {
        crate::users::check_name(name)?;
        let key = new_key();
        let s = Service { name: name.into(), hash: digest(&key), prefix: key[..PREFIX.len() + 4].into(), created: now(), created_by: by.into() };
        self.update(|v| {
            if v.iter().any(|x| x.name == name) {
                bail!("the service account {name} already exists");
            }
            v.push(s);
            Ok(())
        })?;
        Ok(key)
    }

    /// A new key for the account; the old one stops working at once.
    pub fn rotate(&self, name: &str) -> Result<String> {
        let key = new_key();
        self.update(|v| {
            let s = v.iter_mut().find(|x| x.name == name).ok_or_else(|| anyhow::anyhow!("no service account {name}"))?;
            s.hash = digest(&key);
            s.prefix = key[..PREFIX.len() + 4].into();
            Ok(())
        })?;
        lock(&self.last_used).remove(name);
        Ok(key)
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        self.update(|v| {
            let before = v.len();
            v.retain(|x| x.name != name);
            if v.len() == before {
                bail!("no service account {name}");
            }
            Ok(())
        })?;
        lock(&self.last_used).remove(name);
        Ok(())
    }

    /// The name of the account that owns `key`, and the call is noted as its last use.
    pub fn verify(&self, key: &str) -> Option<String> {
        if !key.starts_with(PREFIX) {
            return None;
        }
        let h = digest(key);
        let name = lock(&self.items).iter().fold(None, |found, s| if same(&s.hash, &h) { Some(s.name.clone()) } else { found })?;
        lock(&self.last_used).insert(name.clone(), now());
        Some(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_checked_rotated_revoked_and_stored_hashed() {
        let dir = std::env::temp_dir().join(format!("argus-svc-{}", uuid::Uuid::new_v4().simple()));
        let path = dir.join("services.json");
        let s = Store::open(&path).unwrap();
        let key = s.add("grafana", "admin").unwrap();
        assert!(key.starts_with("argus_") && key.len() > 40);
        assert!(s.add("grafana", "admin").is_err() && s.add("bad name", "admin").is_err());
        assert_eq!(s.verify(&key).as_deref(), Some("grafana"));
        assert_eq!(s.verify("argus_nope"), None);
        assert_eq!(s.verify(&key[4..]), None);
        assert!(s.list()[0].1.is_some());
        // Only the hash and the first characters reach the disk, and the file is private.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&key) && text.contains(&digest(&key)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // A rotated key replaces the old one; a restart keeps the accounts.
        let key2 = s.rotate("grafana").unwrap();
        assert_ne!(key, key2);
        assert_eq!(s.verify(&key), None);
        let again = Store::open(&path).unwrap();
        assert_eq!(again.verify(&key2).as_deref(), Some("grafana"));
        again.delete("grafana").unwrap();
        assert_eq!(again.verify(&key2), None);
        assert!(again.delete("grafana").is_err() && again.rotate("grafana").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
