use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::i18n::Lang;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VpnProtocol {
    OpenVpn,
    WireGuard,
}

impl Default for VpnProtocol {
    fn default() -> Self {
        VpnProtocol::OpenVpn
    }
}

impl VpnProtocol {
    pub fn short_badge(self) -> &'static str {
        match self {
            VpnProtocol::OpenVpn => "OVPN",
            VpnProtocol::WireGuard => "WG",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub protocol: VpnProtocol,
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
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default = "default_true")]
    pub close_to_tray: bool,
    #[serde(default)]
    pub autostart_enabled: bool,
    #[serde(default)]
    pub auto_connect_on_startup: bool,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub bypass_apps: Vec<String>,
    /// Exact user requirement:
    /// - Starts `true` (checked by default) on first run.
    /// - If the user unchecks it, persists as `false` so next prompt stays unchecked.
    /// - If the user checks it again, persists as `true`.
    pub save_credentials_default: bool,
}

fn default_true() -> bool {
    true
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
            kill_switch: false,
            close_to_tray: true,
            autostart_enabled: false,
            auto_connect_on_startup: false,
            auto_check_updates: true,
            bypass_apps: Vec::new(),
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
                // Never load temporary Simulation Lab placeholder profiles during normal startup.
                parsed.profiles.retain(|p| !p.is_simulated);
                if let Some(ref sel) = parsed.selected_profile_id {
                    if !parsed.profiles.iter().any(|p| &p.id == sel) {
                        parsed.selected_profile_id =
                            parsed.profiles.first().map(|p| p.id.clone());
                    }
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
        // Strip temporary Simulation Lab profiles before persisting so running `--lab`
        // NEVER pollutes the user's real profile list!
        let mut to_save = self.clone();
        to_save.profiles.retain(|p| !p.is_simulated);
        if let Some(ref sel) = to_save.selected_profile_id {
            if !to_save.profiles.iter().any(|p| &p.id == sel) {
                to_save.selected_profile_id = to_save.profiles.first().map(|p| p.id.clone());
            }
        }
        let json = serde_json::to_string_pretty(&to_save)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn remove_lab_profiles(&mut self) {
        self.profiles.retain(|p| !p.is_simulated);
        if let Some(ref sel) = self.selected_profile_id {
            if !self.profiles.iter().any(|p| &p.id == sel) {
                self.selected_profile_id = self.profiles.first().map(|p| p.id.clone());
            }
        }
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
                protocol: VpnProtocol::OpenVpn,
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
                id: "lab-wg-se".into(),
                name: "Sweden — Stockholm (WireGuard)".into(),
                protocol: VpnProtocol::WireGuard,
                original_filename: "se-sto-wg01.conf".into(),
                config_path: PathBuf::from("lab://se-sto-wg01.conf"),
                server_host: "sto01.velox-wg.net".into(),
                server_port: 51820,
                proto: "WireGuard".into(),
                cipher: "Curve25519 · ChaCha20".into(),
                requires_auth: false,
                has_saved_credentials: false,
                saved_username_hint: None,
                compat_notes: vec![
                    "Kernel WireGuard tunnel · 10.2.0.2/32".into(),
                    "Managed DNS Guard (no resolvconf needed) · 10.2.0.1".into(),
                    "PresharedKey + Full-tunnel routing (0.0.0.0/0)".into(),
                ],
                is_simulated: true,
            },
            VpnProfile {
                id: "lab-nl-ams".into(),
                name: "Netherlands — Amsterdam".into(),
                protocol: VpnProtocol::OpenVpn,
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
                protocol: VpnProtocol::OpenVpn,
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
                protocol: VpnProtocol::OpenVpn,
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

    #[test]
    fn simulated_lab_profiles_are_never_persisted_to_disk() {
        let tmp = std::env::temp_dir().join(format!("velox_lab_test_{}.json", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let mut st = AppState::default();
        st.ensure_lab_profiles();
        assert!(!st.profiles.is_empty(), "Lab mode should populate in-memory samples");
        st.save_to(&tmp).unwrap();

        let reloaded = AppState::load_from(&tmp);
        assert!(
            reloaded.profiles.is_empty(),
            "Simulated lab profiles must NEVER leak into normal state.json"
        );

        let _ = fs::remove_file(&tmp);
    }
}
