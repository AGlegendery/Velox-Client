use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::i18n::Lang;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnProfile {
    pub id: String,
    pub name: String,
    pub original_filename: String,
    /// Stored managed copy of the .ovpn config so deleting Downloads doesn't break it.
    pub config_path: PathBuf,
    pub server_host: String,
    pub server_port: u16,
    pub proto: String,
    pub cipher: String,
    pub requires_auth: bool,
    pub has_saved_credentials: bool,
    pub saved_username_hint: Option<String>,
    pub compat_notes: Vec<String>,
    /// True for Simulation Lab virtual profiles (never calls pkexec/openvpn).
    #[serde(default)]
    pub is_simulated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppState {
    pub profiles: Vec<VpnProfile>,
    pub selected_profile_id: Option<String>,
    pub theme_id: String,
    pub lang: Lang,
    pub dns_guard: bool,
    pub auto_reconnect: bool,
    /// Exact user requirement:
    /// - Starts `true` (checked by default) on first run.
    /// - If the user unchecks it, persists as `false` so next prompt stays unchecked.
    /// - If the user checks it again, persists as `true`.
    pub save_credentials_default: bool,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            profiles: Vec::new(),
            selected_profile_id: None,
            theme_id: "adwaita-obsidian".to_string(),
            lang: Lang::En,
            dns_guard: true,
            auto_reconnect: true,
            save_credentials_default: true,
        }
    }
}

pub fn config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("velox-vpn")
}

pub fn data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("velox-vpn")
}

pub fn profiles_dir() -> PathBuf {
    data_dir().join("profiles")
}

pub fn state_file_path() -> PathBuf {
    config_dir().join("state.json")
}

impl AppState {
    pub fn load() -> Self {
        Self::load_from(&state_file_path())
    }

    pub fn load_from(path: &Path) -> Self {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(mut parsed) = serde_json::from_str::<AppState>(&raw) {
                if parsed.theme_id.is_empty() {
                    parsed.theme_id = "adwaita-obsidian".to_string();
                }
                return parsed;
            }
        }
        Self::default()
    }

    pub fn save(&self) {
        let _ = self.save_to(&state_file_path());
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn ensure_lab_profiles(&mut self) {
        let has_lab = self.profiles.iter().any(|p| p.is_simulated);
        if has_lab {
            return;
        }
        let samples = vec![
            VpnProfile {
                id: "lab-de-fra".into(),
                name: "Germany — Frankfurt".into(),
                original_filename: "de-fra-01.ovpn".into(),
                config_path: PathBuf::from("lab://de-fra-01.ovpn"),
                server_host: "fra01.velox-edge.net".into(),
                server_port: 1194,
                proto: "UDP".into(),
                cipher: "AES-256-GCM".into(),
                requires_auth: true,
                has_saved_credentials: true,
                saved_username_hint: Some("ali_dev".into()),
                compat_notes: vec![
                    "data-ciphers negotiated (AES-256-GCM)".into(),
                    "systemd-resolved DNS hook ready".into(),
                ],
                is_simulated: true,
            },
            VpnProfile {
                id: "lab-nl-ams".into(),
                name: "Netherlands — Amsterdam".into(),
                original_filename: "nl-ams-pro.ovpn".into(),
                config_path: PathBuf::from("lab://nl-ams-pro.ovpn"),
                server_host: "ams04.velox-edge.net".into(),
                server_port: 443,
                proto: "TCP".into(),
                cipher: "CHACHA20-POLY1305".into(),
                requires_auth: true,
                has_saved_credentials: false,
                saved_username_hint: None,
                compat_notes: vec![
                    "Stripped Windows-only block-outside-dns".into(),
                    "auth-nocache handled via management socket".into(),
                ],
                is_simulated: true,
            },
            VpnProfile {
                id: "lab-fi-hel".into(),
                name: "Finland — Helsinki (Cert)".into(),
                original_filename: "fi-hel-cert.ovpn".into(),
                config_path: PathBuf::from("lab://fi-hel-cert.ovpn"),
                server_host: "hel02.nordic-gw.io".into(),
                server_port: 1194,
                proto: "UDP".into(),
                cipher: "AES-256-GCM".into(),
                requires_auth: false,
                has_saved_credentials: false,
                saved_username_hint: None,
                compat_notes: vec!["TLS 1.3 certificate-only profile".into()],
                is_simulated: true,
            },
            VpnProfile {
                id: "lab-corp-uk".into(),
                name: "Work — London Legacy".into(),
                original_filename: "corp-ldn-tcp443.ovpn".into(),
                config_path: PathBuf::from("lab://corp-ldn-tcp443.ovpn"),
                server_host: "vpn.acme-corp.internal".into(),
                server_port: 443,
                proto: "TCP".into(),
                cipher: "AES-256-CBC → GCM".into(),
                requires_auth: true,
                has_saved_credentials: false,
                saved_username_hint: None,
                compat_notes: vec![
                    "Mapped legacy cipher AES-256-CBC → data-ciphers".into(),
                    "OpenSSL legacy provider enabled".into(),
                    "Split-DNS push enabled".into(),
                ],
                is_simulated: true,
            },
        ];
        self.profiles.extend(samples);
        if self.selected_profile_id.is_none() {
            self.selected_profile_id = Some("lab-de-fra".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_credentials_default_starts_true_and_remembers_opt_out() {
        let tmp = std::env::temp_dir().join(format!("velox_state_test_{}.json", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let mut st = AppState::load_from(&tmp);
        assert!(st.save_credentials_default, "First run must default to checked");

        // User unchecks it
        st.save_credentials_default = false;
        st.save_to(&tmp).unwrap();

        let reloaded = AppState::load_from(&tmp);
        assert!(
            !reloaded.save_credentials_default,
            "Opt-out must persist so next prompt stays unchecked"
        );

        let _ = fs::remove_file(&tmp);
    }
}
