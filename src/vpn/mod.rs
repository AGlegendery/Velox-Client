pub mod config;
pub mod dns;
pub mod engine;
pub mod killswitch;
pub mod lab;
pub mod wireguard;

use std::sync::mpsc::Sender;

use crate::storage::credentials::SavedCredentials;
use crate::storage::state::{VpnProfile, VpnProtocol};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    LowSpeed,
    Reconnecting,
    AuthFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Tls,
    Auth,
    Route,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
pub enum VpnEvent {
    StateChanged {
        profile_id: String,
        state: ConnectionState,
        /// True when disconnecting so particles fire the radial scatter burst.
        just_disconnected: bool,
    },
    /// Fired strictly after OpenVPN confirms authentication & tunnel establishment,
    /// signaling the UI to persist credentials ONLY if the user opted in.
    AuthSucceeded {
        profile_id: String,
    },
    AuthFailed {
        profile_id: String,
        reason: String,
    },
    /// Fired when pkexec/OpenVPN fails before even attempting VPN authentication
    /// (e.g. wrong sudo password, polkit faillock, missing polkit agent, or bad config).
    StartupError {
        profile_id: String,
        message: String,
        is_admin_auth_error: bool,
    },
    Telemetry {
        profile_id: String,
        down_bps: u64,
        up_bps: u64,
        tunnel_ip: Option<String>,
        latency_ms: Option<u32>,
        /// Normalized 0.0..=1.0 health/speed factor driving particle velocity
        speed_factor: f64,
    },
    Log {
        level: LogLevel,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabNetworkPreset {
    Normal,
    LowSpeed,
    InternetCut,
    RestoreOnline,
}

pub struct VpnController {
    real_engine: engine::RealOpenVpnEngine,
    wg_engine: wireguard::RealWireGuardEngine,
    lab_engine: lab::LabVpnEngine,
}

impl VpnController {
    pub fn new(tx: Sender<VpnEvent>) -> Self {
        Self {
            real_engine: engine::RealOpenVpnEngine::new(tx.clone()),
            wg_engine: wireguard::RealWireGuardEngine::new(tx.clone()),
            lab_engine: lab::LabVpnEngine::new(tx),
        }
    }

    pub fn connect(
        &mut self,
        profile: &VpnProfile,
        creds: Option<SavedCredentials>,
        dns_guard: bool,
        kill_switch: bool,
        auto_reconnect: bool,
    ) {
        self.disconnect(false);
        if profile.is_simulated {
            self.lab_engine
                .connect(profile.clone(), creds, auto_reconnect);
        } else {
            match profile.protocol {
                VpnProtocol::OpenVpn => self.real_engine.connect(
                    profile.clone(),
                    creds,
                    dns_guard,
                    kill_switch,
                    auto_reconnect,
                ),
                VpnProtocol::WireGuard => {
                    self.wg_engine
                        .connect(profile.clone(), dns_guard, kill_switch);
                }
            }
        }
    }

    pub fn disconnect(&mut self, emit_scatter: bool) {
        self.lab_engine.disconnect(emit_scatter);
        self.real_engine.disconnect(emit_scatter);
        self.wg_engine.disconnect(emit_scatter);
    }

    pub fn disconnect_blocking(&mut self) {
        self.lab_engine.disconnect(false);
        self.real_engine.disconnect_blocking();
        self.wg_engine.disconnect_blocking();
    }

    pub fn trigger_lab_preset(&mut self, preset: LabNetworkPreset) {
        self.lab_engine.apply_preset(preset);
    }
}
