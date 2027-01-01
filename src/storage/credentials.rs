use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::storage::state::data_dir;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedCredentials {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct CredentialStore {
    fallback_path: PathBuf,
    use_secret_service: bool,
}

impl Default for CredentialStore {
    fn default() -> Self {
        Self::new(data_dir().join("vault.dat"), has_secret_tool())
    }
}

impl CredentialStore {
    pub fn new(fallback_path: PathBuf, use_secret_service: bool) -> Self {
        Self {
            fallback_path,
            use_secret_service,
        }
    }

    pub fn save(&self, profile_id: &str, creds: &SavedCredentials) -> Result<(), String> {
        let payload = serde_json::to_string(creds).map_err(|e| e.to_string())?;
        if self.use_secret_service && secret_tool_store(profile_id, &payload) {
            return Ok(());
        }
        self.save_fallback(profile_id, creds)
    }

    pub fn load(&self, profile_id: &str) -> Option<SavedCredentials> {
        if self.use_secret_service {
            if let Some(raw) = secret_tool_lookup(profile_id) {
                if let Ok(parsed) = serde_json::from_str::<SavedCredentials>(&raw) {
                    return Some(parsed);
                }
            }
        }
        self.load_fallback(profile_id)
    }

    pub fn delete(&self, profile_id: &str) {
        if self.use_secret_service {
            secret_tool_clear(profile_id);
        }
        let _ = self.delete_fallback(profile_id);
    }

    /// Stores an arbitrary sensitive JSON blob (e.g., ProtonVPN OAuth tokens & WireGuard private key)
    /// inside the same Linux Secret Service keyring / `0600` machine-bound vault.
    pub fn save_secret_blob(&self, key: &str, secret_json: &str) -> Result<(), String> {
        let wrapped = SavedCredentials {
            username: "__blob__".to_string(),
            password: secret_json.to_string(),
        };
        self.save(key, &wrapped)
    }

    /// Loads an arbitrary sensitive JSON blob stored via `save_secret_blob`.
    pub fn load_secret_blob(&self, key: &str) -> Option<String> {
        self.load(key).map(|c| c.password)
    }

    fn read_fallback_map(&self) -> HashMap<String, SavedCredentials> {
        let Ok(bytes) = fs::read(&self.fallback_path) else {
            return HashMap::new();
        };
        let decoded = xor_obfuscate(&bytes);
        serde_json::from_slice(&decoded).unwrap_or_default()
    }

    fn write_fallback_map(&self, map: &HashMap<String, SavedCredentials>) -> Result<(), String> {
        if let Some(parent) = self.fallback_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let json = serde_json::to_vec(map).map_err(|e| e.to_string())?;
        let encoded = xor_obfuscate(&json);
        let tmp = self.fallback_path.with_extension("dat.tmp");
        let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
        f.write_all(&encoded).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        fs::rename(&tmp, &self.fallback_path).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn save_fallback(&self, profile_id: &str, creds: &SavedCredentials) -> Result<(), String> {
        let mut map = self.read_fallback_map();
        map.insert(profile_id.to_string(), creds.clone());
        self.write_fallback_map(&map)
    }

    fn load_fallback(&self, profile_id: &str) -> Option<SavedCredentials> {
        self.read_fallback_map().remove(profile_id)
    }

    fn delete_fallback(&self, profile_id: &str) -> Result<(), String> {
        let mut map = self.read_fallback_map();
        if map.remove(profile_id).is_some() {
            self.write_fallback_map(&map)?;
        }
        Ok(())
    }
}

/// Machine-bound key derivation for user-private 0600 fallback vault when no
/// org.freedesktop.secrets daemon is active (e.g. minimal Hyprland/Sway setups).
fn xor_obfuscate(input: &[u8]) -> Vec<u8> {
    let seed = machine_key();
    let mut out = Vec::with_capacity(input.len());
    for (i, b) in input.iter().enumerate() {
        let k = seed[i % seed.len()].wrapping_add((i as u8).wrapping_mul(31));
        out.push(b ^ k);
    }
    out
}

fn machine_key() -> Vec<u8> {
    let mut key = Vec::from(b"velox-vpn-linux-vault-v1:".as_slice());
    if let Ok(mid) = fs::read_to_string(Path::new("/etc/machine-id")) {
        key.extend_from_slice(mid.trim().as_bytes());
    }
    if let Ok(user) = std::env::var("USER") {
        key.extend_from_slice(user.as_bytes());
    }
    key
}

fn has_secret_tool() -> bool {
    Command::new("which")
        .arg("secret-tool")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn secret_tool_store(profile_id: &str, payload: &str) -> bool {
    let Ok(mut child) = Command::new("secret-tool")
        .args([
            "store",
            "--label",
            &format!("VeloxVPN ({profile_id})"),
            "app",
            "velox-vpn",
            "profile_id",
            profile_id,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(payload.as_bytes()).is_err() {
            return false;
        }
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

fn secret_tool_lookup(profile_id: &str) -> Option<String> {
    let out = Command::new("secret-tool")
        .args(["lookup", "app", "velox-vpn", "profile_id", profile_id])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        let s = String::from_utf8(out.stdout).ok()?;
        if !s.trim().is_empty() {
            return Some(s);
        }
    }
    None
}

fn secret_tool_clear(profile_id: &str) {
    let _ = Command::new("secret-tool")
        .args(["clear", "app", "velox-vpn", "profile_id", profile_id])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_vault_roundtrip_and_delete() {
        let tmp = std::env::temp_dir().join(format!("velox_vault_{}.dat", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let store = CredentialStore::new(tmp.clone(), false);
        let creds = SavedCredentials {
            username: "test_user".into(),
            password: "s3cr3t!password".into(),
        };

        store.save("prof-1", &creds).unwrap();
        assert_eq!(store.load("prof-1"), Some(creds));

        // Verify file permissions are strictly 0600
        let mode = fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        store.delete("prof-1");
        assert_eq!(store.load("prof-1"), None);

        let _ = fs::remove_file(&tmp);
    }
}
