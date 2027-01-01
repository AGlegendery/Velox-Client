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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileSource {
    Default,
    Proton,
}

impl Default for ProfileSource {
    fn default() -> Self {
        ProfileSource::Default
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtonProtocolPref {
    WireGuard,
    OpenVpnUdp,
    OpenVpnTcp,
}

impl Default for ProtonProtocolPref {
    fn default() -> Self {
        ProtonProtocolPref::WireGuard
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtonAccountMeta {
    pub username: String,
    pub plan_name: String,
    pub plan_title: String,
    /// 0 = Free, 2 = Plus/Pro, 3 = Visionary/Unlimited
    pub max_tier: u8,
    #[serde(default)]
    pub protocol_pref: ProtonProtocolPref,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub last_synced_unix: Option<u64>,
    #[serde(default)]
    pub last_detected_country: Option<String>,
    #[serde(default)]
    pub last_ipv6_filtered_count: usize,
    #[serde(default)]
    pub is_lab_demo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub protocol: VpnProtocol,
    #[serde(default)]
    pub source: ProfileSource,
    #[serde(default)]
    pub pinned: bool,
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
    /// Optional country ISO code (e.g. "NL", "DE", "US") for Proton/scanned servers.
    #[serde(default)]
    pub country_code: Option<String>,
    /// Last measured RTT latency in milliseconds from the server scanner.
    #[serde(default)]
    pub last_ping_ms: Option<u32>,
    /// Last reported server load percentage (0..=100).
    #[serde(default)]
    pub load_pct: Option<u8>,
    /// Proton logical server ID / name key so rescans preserve pinned servers.
    #[serde(default)]
    pub proton_server_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppState {
    pub profiles: Vec<VpnProfile>,
    pub selected_profile_id: Option<String>,
    #[serde(default)]
    pub active_workspace: ProfileSource,
    #[serde(default)]
    pub selected_default_profile_id: Option<String>,
    #[serde(default)]
    pub selected_proton_profile_id: Option<String>,
    #[serde(default)]
    pub proton_account: Option<ProtonAccountMeta>,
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
            active_workspace: ProfileSource::Default,
            selected_default_profile_id: None,
            selected_proton_profile_id: None,
            proton_account: None,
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
                if parsed
                    .proton_account
                    .as_ref()
                    .map(|a| a.is_lab_demo)
                    .unwrap_or(false)
                {
                    parsed.proton_account = None;
                }
                parsed.normalize_workspace_order();
                parsed.reconcile_selection();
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
        if to_save
            .proton_account
            .as_ref()
            .map(|a| a.is_lab_demo)
            .unwrap_or(false)
        {
            to_save.proton_account = None;
        }
        to_save.reconcile_selection();
        let json = serde_json::to_string_pretty(&to_save)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    /// Ensures pinned profiles always appear ahead of unpinned profiles within each workspace
    /// while preserving the user's manual ordering inside each band.
    pub fn normalize_workspace_order(&mut self) {
        let mut out = Vec::with_capacity(self.profiles.len());
        for src in [ProfileSource::Default, ProfileSource::Proton] {
            let mut pinned: Vec<VpnProfile> = Vec::new();
            let mut unpinned: Vec<VpnProfile> = Vec::new();
            for p in &self.profiles {
                if p.source == src {
                    if p.pinned {
                        pinned.push(p.clone());
                    } else {
                        unpinned.push(p.clone());
                    }
                }
            }
            out.extend(pinned);
            out.extend(unpinned);
        }
        self.profiles = out;
    }

    pub fn workspace_profiles(&self, source: ProfileSource) -> Vec<&VpnProfile> {
        self.profiles.iter().filter(|p| p.source == source).collect()
    }

    pub fn visible_profiles(&self) -> Vec<&VpnProfile> {
        self.workspace_profiles(self.active_workspace)
    }

    pub fn workspace_count(&self, source: ProfileSource) -> usize {
        self.profiles.iter().filter(|p| p.source == source).count()
    }

    pub fn selected_profile_in_active_workspace(&self) -> Option<&VpnProfile> {
        let visible = self.visible_profiles();
        if let Some(ref id) = self.selected_profile_id {
            if let Some(found) = visible.iter().copied().find(|p| &p.id == id) {
                return Some(found);
            }
        }
        visible.first().copied()
    }

    pub fn set_selected_profile(&mut self, id: Option<String>) {
        self.selected_profile_id = id.clone();
        match self.active_workspace {
            ProfileSource::Default => self.selected_default_profile_id = id,
            ProfileSource::Proton => self.selected_proton_profile_id = id,
        }
    }

    pub fn switch_workspace(&mut self, target: ProfileSource) {
        if self.active_workspace == target {
            return;
        }
        match self.active_workspace {
            ProfileSource::Default => {
                self.selected_default_profile_id = self.selected_profile_id.clone()
            }
            ProfileSource::Proton => {
                self.selected_proton_profile_id = self.selected_profile_id.clone()
            }
        }
        self.active_workspace = target;
        let remembered = match target {
            ProfileSource::Default => self.selected_default_profile_id.clone(),
            ProfileSource::Proton => self.selected_proton_profile_id.clone(),
        };
        let visible = self.workspace_profiles(target);
        self.selected_profile_id = remembered
            .filter(|rid| visible.iter().any(|p| &p.id == rid))
            .or_else(|| visible.first().map(|p| p.id.clone()));
    }

    pub fn reconcile_selection(&mut self) {
        let vis_default = self.workspace_profiles(ProfileSource::Default);
        if self
            .selected_default_profile_id
            .as_ref()
            .map(|id| !vis_default.iter().any(|p| &p.id == id))
            .unwrap_or(true)
        {
            self.selected_default_profile_id = vis_default.first().map(|p| p.id.clone());
        }
        let vis_proton = self.workspace_profiles(ProfileSource::Proton);
        if self
            .selected_proton_profile_id
            .as_ref()
            .map(|id| !vis_proton.iter().any(|p| &p.id == id))
            .unwrap_or(true)
        {
            self.selected_proton_profile_id = vis_proton.first().map(|p| p.id.clone());
        }
        let vis_active = self.visible_profiles();
        if self
            .selected_profile_id
            .as_ref()
            .map(|id| !vis_active.iter().any(|p| &p.id == id))
            .unwrap_or(true)
        {
            let fallback = match self.active_workspace {
                ProfileSource::Default => self.selected_default_profile_id.clone(),
                ProfileSource::Proton => self.selected_proton_profile_id.clone(),
            };
            self.selected_profile_id = fallback.or_else(|| vis_active.first().map(|p| p.id.clone()));
        }
    }

    /// Toggles pin status for a profile and re-normalizes so pinned items stay at the top
    /// of their workspace without disturbing the other workspace.
    pub fn toggle_pin(&mut self, profile_id: &str) -> Option<bool> {
        let new_state = {
            let prof = self.profiles.iter_mut().find(|p| p.id == profile_id)?;
            prof.pinned = !prof.pinned;
            prof.pinned
        };
        self.normalize_workspace_order();
        Some(new_state)
    }

    /// Reorders a profile within the currently active workspace by drag-and-drop visible index.
    /// Respects the pinned/unpinned section boundary: dragging a pinned profile reorders among
    /// pinned items, and dragging an unpinned profile reorders among unpinned items (clamping
    /// cleanly to the section boundary if dropped across it).
    pub fn reorder_visible_profile(&mut self, from_vis: usize, to_vis: usize) -> bool {
        let active_ws = self.active_workspace;
        let mut ws_items: Vec<VpnProfile> = Vec::new();
        let mut other_items: Vec<VpnProfile> = Vec::new();
        for p in self.profiles.drain(..) {
            if p.source == active_ws {
                ws_items.push(p);
            } else {
                other_items.push(p);
            }
        }

        if from_vis >= ws_items.len() || to_vis >= ws_items.len() || from_vis == to_vis {
            self.profiles = other_items;
            self.profiles.extend(ws_items);
            self.normalize_workspace_order();
            return false;
        }

        let pinned_count = ws_items.iter().filter(|p| p.pinned).count();
        let is_pinned = ws_items[from_vis].pinned;

        let clamped_to = if is_pinned {
            if pinned_count <= 1 {
                from_vis
            } else {
                to_vis.min(pinned_count - 1)
            }
        } else {
            to_vis.max(pinned_count).min(ws_items.len() - 1)
        };

        let changed = clamped_to != from_vis;
        if changed {
            let item = ws_items.remove(from_vis);
            ws_items.insert(clamped_to, item);
        }

        self.profiles = other_items;
        self.profiles.extend(ws_items);
        self.normalize_workspace_order();
        changed
    }

    /// Replaces ProtonVPN profiles after a fresh scan while keeping `Default` profiles 100%
    /// untouched AND preserving `pinned` status for any previously pinned Proton server!
    pub fn replace_proton_profiles(&mut self, mut fresh_proton: Vec<VpnProfile>) {
        // Remember previously pinned Proton server keys (and preserve their manual pinned order)
        let prev_pinned_keys: Vec<String> = self
            .profiles
            .iter()
            .filter(|p| p.source == ProfileSource::Proton && p.pinned)
            .map(|p| {
                p.proton_server_key
                    .clone()
                    .unwrap_or_else(|| p.server_host.clone())
            })
            .collect();

        // Remove old managed Proton config dirs from disk for replaced profiles
        for old in self
            .profiles
            .iter()
            .filter(|p| p.source == ProfileSource::Proton && !p.is_simulated)
        {
            if let Some(parent) = old.config_path.parent() {
                let _ = fs::remove_dir_all(parent);
            }
        }

        self.profiles.retain(|p| p.source != ProfileSource::Proton);

        for p in &mut fresh_proton {
            p.source = ProfileSource::Proton;
            let key = p
                .proton_server_key
                .clone()
                .unwrap_or_else(|| p.server_host.clone());
            if prev_pinned_keys.iter().any(|k| k == &key) {
                p.pinned = true;
            }
        }

        // Preserve relative order of previously pinned servers ahead of newly scanned fastest ones
        let mut pinned_ordered: Vec<VpnProfile> = Vec::new();
        let mut unpinned_ordered: Vec<VpnProfile> = Vec::new();
        for p in fresh_proton {
            if p.pinned {
                pinned_ordered.push(p);
            } else {
                unpinned_ordered.push(p);
            }
        }
        pinned_ordered.sort_by_key(|p| {
            let key = p
                .proton_server_key
                .clone()
                .unwrap_or_else(|| p.server_host.clone());
            prev_pinned_keys
                .iter()
                .position(|k| k == &key)
                .unwrap_or(usize::MAX)
        });

        self.profiles.extend(pinned_ordered);
        self.profiles.extend(unpinned_ordered);
        self.normalize_workspace_order();
        self.reconcile_selection();
    }

    pub fn clear_proton_workspace(&mut self) {
        for old in self
            .profiles
            .iter()
            .filter(|p| p.source == ProfileSource::Proton && !p.is_simulated)
        {
            if let Some(parent) = old.config_path.parent() {
                let _ = fs::remove_dir_all(parent);
            }
        }
        self.profiles.retain(|p| p.source != ProfileSource::Proton);
        self.proton_account = None;
        self.selected_proton_profile_id = None;
        if self.active_workspace == ProfileSource::Proton {
            self.active_workspace = ProfileSource::Default;
        }
        self.reconcile_selection();
    }

    pub fn remove_lab_profiles(&mut self) {
        self.profiles.retain(|p| !p.is_simulated);
        if self
            .proton_account
            .as_ref()
            .map(|a| a.is_lab_demo)
            .unwrap_or(false)
        {
            self.proton_account = None;
        }
        self.reconcile_selection();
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
                source: ProfileSource::Default,
                pinned: true,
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
                country_code: Some("DE".into()),
                last_ping_ms: Some(54),
                load_pct: None,
                proton_server_key: None,
            },
            VpnProfile {
                id: "lab-wg-se".into(),
                name: "Sweden — Stockholm (WireGuard)".into(),
                protocol: VpnProtocol::WireGuard,
                source: ProfileSource::Default,
                pinned: false,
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
                country_code: Some("SE".into()),
                last_ping_ms: Some(68),
                load_pct: None,
                proton_server_key: None,
            },
            VpnProfile {
                id: "lab-nl-ams".into(),
                name: "Netherlands — Amsterdam".into(),
                protocol: VpnProtocol::OpenVpn,
                source: ProfileSource::Default,
                pinned: false,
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
                country_code: Some("NL".into()),
                last_ping_ms: Some(72),
                load_pct: None,
                proton_server_key: None,
            },
            VpnProfile {
                id: "lab-fi-hel".into(),
                name: "Finland — Helsinki (Cert)".into(),
                protocol: VpnProtocol::OpenVpn,
                source: ProfileSource::Default,
                pinned: false,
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
                country_code: Some("FI".into()),
                last_ping_ms: None,
                load_pct: None,
                proton_server_key: None,
            },
            VpnProfile {
                id: "lab-corp-uk".into(),
                name: "Work — London Legacy".into(),
                protocol: VpnProtocol::OpenVpn,
                source: ProfileSource::Default,
                pinned: false,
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
                country_code: Some("GB".into()),
                last_ping_ms: None,
                load_pct: None,
                proton_server_key: None,
            },
        ];
        self.profiles.extend(samples);
        self.normalize_workspace_order();
        if self.selected_profile_id.is_none() {
            self.selected_profile_id = Some("lab-de-fra".into());
            self.selected_default_profile_id = Some("lab-de-fra".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_profile(id: &str, source: ProfileSource, pinned: bool) -> VpnProfile {
        VpnProfile {
            id: id.into(),
            name: id.into(),
            protocol: VpnProtocol::WireGuard,
            source,
            pinned,
            original_filename: format!("{id}.conf"),
            config_path: PathBuf::from(format!("lab://{id}.conf")),
            server_host: format!("{id}.example.net"),
            server_port: 51820,
            proto: "WireGuard".into(),
            cipher: "Curve25519 · ChaCha20".into(),
            requires_auth: false,
            has_saved_credentials: false,
            saved_username_hint: None,
            compat_notes: vec![],
            is_simulated: true,
            country_code: Some("NL".into()),
            last_ping_ms: Some(50),
            load_pct: Some(25),
            proton_server_key: if source == ProfileSource::Proton {
                Some(id.into())
            } else {
                None
            },
        }
    }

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

    #[test]
    fn workspaces_are_strictly_isolated_and_pin_reorder_respects_boundaries() {
        let mut st = AppState::default();
        st.profiles = vec![
            mk_profile("d1", ProfileSource::Default, false),
            mk_profile("d2", ProfileSource::Default, false),
            mk_profile("d3", ProfileSource::Default, false),
            mk_profile("p1", ProfileSource::Proton, false),
            mk_profile("p2", ProfileSource::Proton, false),
        ];
        st.normalize_workspace_order();
        st.reconcile_selection();

        assert_eq!(st.visible_profiles().len(), 3);
        // Pin d3 -> moves to index 0 of Default workspace, Proton unaffected
        assert_eq!(st.toggle_pin("d3"), Some(true));
        let vis_ids: Vec<&str> = st.visible_profiles().iter().map(|p| p.id.as_str()).collect();
        assert_eq!(vis_ids, vec!["d3", "d1", "d2"]);

        // Drag d2 (index 2) to index 1 -> moves ahead of d1, never above pinned d3!
        assert!(st.reorder_visible_profile(2, 1));
        let vis_ids: Vec<&str> = st.visible_profiles().iter().map(|p| p.id.as_str()).collect();
        assert_eq!(vis_ids, vec!["d3", "d2", "d1"]);

        // Drag unpinned d1 (index 2) onto pinned d3 (index 0) -> clamps to index 1 (top of unpinned band)
        assert!(st.reorder_visible_profile(2, 0));
        let vis_ids: Vec<&str> = st.visible_profiles().iter().map(|p| p.id.as_str()).collect();
        assert_eq!(vis_ids, vec!["d3", "d1", "d2"]);

        // Switch to Proton workspace -> isolated, remembers Default selection
        st.set_selected_profile(Some("d2".into()));
        st.switch_workspace(ProfileSource::Proton);
        let p_ids: Vec<&str> = st.visible_profiles().iter().map(|p| p.id.as_str()).collect();
        assert_eq!(p_ids, vec!["p1", "p2"]);

        // Pin p2 and rescan Proton -> Default untouched, p2 stays pinned at top!
        st.toggle_pin("p2");
        st.replace_proton_profiles(vec![
            mk_profile("p3", ProfileSource::Proton, false),
            mk_profile("p2", ProfileSource::Proton, false),
            mk_profile("p4", ProfileSource::Proton, false),
        ]);
        let p_ids: Vec<&str> = st.visible_profiles().iter().map(|p| p.id.as_str()).collect();
        assert_eq!(p_ids, vec!["p2", "p3", "p4"]);
        assert!(st.visible_profiles()[0].pinned);

        // Switch back to Default -> still intact and remembers d2!
        st.switch_workspace(ProfileSource::Default);
        assert_eq!(st.selected_profile_id.as_deref(), Some("d2"));
        assert_eq!(st.visible_profiles().len(), 3);
    }
}
