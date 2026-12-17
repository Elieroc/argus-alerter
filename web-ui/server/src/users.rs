//! Accounts of the web UI: name, role and an Argon2id password hash, kept in one JSON file (mode 0600).

use anyhow::{Context, Result, bail};
use rand_core::{OsRng, RngCore};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Everything: rules, silences, configuration, accounts.
    Admin,
    /// Reads everything but the configuration file; may validate, test and convert, never change.
    Viewer,
}

impl Role {
    pub fn parse(s: &str) -> Result<Role> {
        match s {
            "admin" => Ok(Role::Admin),
            "viewer" => Ok(Role::Viewer),
            _ => bail!("role must be admin or viewer"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub role: Role,
    /// PHC string (`$argon2id$...`).
    hash: String,
    /// Set for a generated or reset password: the user must choose a new one before anything else.
    #[serde(default)]
    pub must_change: bool,
    /// Unix seconds.
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub password_changed: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    users: Vec<User>,
}

pub struct Store {
    path: PathBuf,
    users: Mutex<Vec<User>>,
    /// Hash checked when the name is unknown, so a wrong name takes as long as a wrong password.
    dummy: String,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')) {
        bail!("a user name is 1 to 64 letters, digits, '.', '_', '-' or '@'");
    }
    Ok(())
}

pub fn check_password(pw: &str) -> Result<()> {
    if pw.chars().count() < 10 {
        bail!("the password must be at least 10 characters long");
    }
    if pw.len() > 256 {
        bail!("the password must be at most 256 bytes long");
    }
    Ok(())
}

pub fn hash(pw: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(pw.as_bytes(), &salt).map(|h| h.to_string()).map_err(|e| anyhow::anyhow!("hashing failed: {e}"))
}

fn verify_hash(pw: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

/// A random password of `n` letters and digits (no look-alikes).
pub fn random_password(n: usize) -> String {
    const SET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut out = String::with_capacity(n);
    while out.len() < n {
        let b = (OsRng.next_u32() & 0xff) as usize;
        // Rejection sampling: no bias towards the first letters.
        if b < SET.len() * (256 / SET.len()) {
            out.push(SET[b % SET.len()] as char);
        }
    }
    out
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let users = match std::fs::read_to_string(path) {
            Ok(t) => serde_json::from_str::<File>(&t).with_context(|| format!("reading {}", path.display()))?.users,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok(Store { path: path.to_path_buf(), users: Mutex::new(users), dummy: hash(&random_password(16))? })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<User>> {
        self.users.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self, users: &[User]) -> Result<()> {
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(&File { users: users.to_vec() })?;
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

    /// Applies `change` to a copy of the accounts and writes it; the accounts in memory change only if that worked.
    fn update(&self, change: impl FnOnce(&mut Vec<User>) -> Result<()>) -> Result<()> {
        let mut users = self.lock();
        let mut next = users.clone();
        change(&mut next)?;
        if !next.iter().any(|u| u.role == Role::Admin) {
            bail!("there must be at least one admin");
        }
        self.write(&next)?;
        *users = next;
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    pub fn get(&self, name: &str) -> Option<User> {
        self.lock().iter().find(|u| u.name == name).cloned()
    }

    pub fn list(&self) -> Vec<User> {
        self.lock().clone()
    }

    /// The user if the password is right. Slow on purpose (Argon2id), also for an unknown name.
    pub fn verify(&self, name: &str, pw: &str) -> Option<User> {
        match self.get(name) {
            Some(u) if verify_hash(pw, &u.hash) => Some(u),
            Some(_) => None,
            None => {
                let _ = verify_hash(pw, &self.dummy);
                None
            }
        }
    }

    pub fn add(&self, name: &str, role: Role, pw: &str, must_change: bool) -> Result<()> {
        check_name(name)?;
        check_password(pw)?;
        let h = hash(pw)?;
        self.update(|users| {
            if users.iter().any(|u| u.name == name) {
                bail!("the user {name} already exists");
            }
            let t = now();
            users.push(User { name: name.into(), role, hash: h, must_change, created: t, password_changed: t });
            Ok(())
        })
    }

    pub fn set_password(&self, name: &str, pw: &str, must_change: bool) -> Result<()> {
        check_password(pw)?;
        let h = hash(pw)?;
        self.update(|users| {
            let u = users.iter_mut().find(|u| u.name == name).ok_or_else(|| anyhow::anyhow!("no user {name}"))?;
            u.hash = h;
            u.must_change = must_change;
            u.password_changed = now();
            Ok(())
        })
    }

    pub fn set_role(&self, name: &str, role: Role) -> Result<()> {
        self.update(|users| {
            users.iter_mut().find(|u| u.name == name).ok_or_else(|| anyhow::anyhow!("no user {name}"))?.role = role;
            Ok(())
        })
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        self.update(|users| {
            let before = users.len();
            users.retain(|u| u.name != name);
            if users.len() == before {
                bail!("no user {name}");
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (Store, PathBuf) {
        let dir = std::env::temp_dir().join(format!("argus-users-{}", uuid::Uuid::new_v4().simple()));
        let path = dir.join("users.json");
        (Store::open(&path).unwrap(), dir)
    }

    #[test]
    fn accounts_round_trip_and_keep_an_admin() {
        let (s, dir) = store();
        s.add("alice", Role::Admin, "correct horse battery", false).unwrap();
        s.add("bob", Role::Viewer, "another long secret", true).unwrap();
        assert!(s.verify("alice", "correct horse battery").is_some());
        assert!(s.verify("alice", "wrong password!!").is_none());
        assert!(s.verify("nobody", "correct horse battery").is_none());
        assert!(s.add("bob", Role::Viewer, "another long secret", false).is_err());
        assert!(s.add("bad name", Role::Viewer, "another long secret", false).is_err());
        assert!(s.add("carol", Role::Viewer, "short", false).is_err());
        // The last admin can be neither demoted nor deleted.
        assert!(s.set_role("alice", Role::Viewer).is_err());
        assert!(s.delete("alice").is_err());
        s.set_role("bob", Role::Admin).unwrap();
        s.delete("alice").unwrap();
        // Written to disk, hashes only.
        let text = std::fs::read_to_string(dir.join("users.json")).unwrap();
        assert!(text.contains("$argon2id$") && !text.contains("another long secret"));
        let again = Store::open(&dir.join("users.json")).unwrap();
        assert_eq!(again.get("bob").unwrap().role, Role::Admin);
        assert!(again.get("bob").unwrap().must_change);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("users.json")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn random_passwords_are_long_and_varied() {
        let a = random_password(20);
        assert_eq!(a.len(), 20);
        assert_ne!(a, random_password(20));
        assert!(check_password(&a).is_ok());
    }
}
