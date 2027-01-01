pub mod bypass;
pub mod config;
pub mod dns;
pub mod engine;
pub mod killswitch;
pub mod lab;
pub mod scanner;
pub mod wireguard;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant};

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

/// Polls `/sys/class/net/{tun0,velox0}` until previous tunnel interfaces have been removed
/// by the kernel (or `max_wait` / `stop` expires), guaranteeing clean instant config switches.
pub fn wait_for_tunnel_interfaces_cleared(stop: &AtomicBool, max_wait: Duration) {
    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline && !stop.load(Ordering::SeqCst) {
        let tun_up = Path::new("/sys/class/net/tun0").exists();
        let wg_up = Path::new("/sys/class/net/velox0").exists();
        if !tun_up && !wg_up {
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
}

pub struct VpnController {
    real_engine: engine::RealOpenVpnEngine,
    wg_engine: wireguard::RealWireGuardEngine,
    lab_engine: lab::LabVpnEngine,
    pending_teardowns: Vec<thread::JoinHandle<()>>,
}

impl VpnController {
    pub fn new(tx: Sender<VpnEvent>) -> Self {
        Self {
            real_engine: engine::RealOpenVpnEngine::new(tx.clone()),
            wg_engine: wireguard::RealWireGuardEngine::new(tx.clone()),
            lab_engine: lab::LabVpnEngine::new(tx),
            pending_teardowns: Vec::new(),
        }
    }

    pub fn connect(
        &mut self,
        profile: &VpnProfile,
        creds: Option<SavedCredentials>,
        dns_guard: bool,
        kill_switch: bool,
        auto_reconnect: bool,
        bypass_apps: Vec<String>,
    ) {
        self.disconnect(false);
        let barrier = std::mem::take(&mut self.pending_teardowns);
        if profile.is_simulated {
            drop(barrier);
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
                    bypass_apps,
                    barrier,
                ),
                VpnProtocol::WireGuard => {
                    self.wg_engine.connect(
                        profile.clone(),
                        dns_guard,
                        kill_switch,
                        bypass_apps,
                        barrier,
                    );
                }
            }
        }
    }

    pub fn disconnect(&mut self, emit_scatter: bool) {
        self.lab_engine.disconnect(emit_scatter);
        self.real_engine.disconnect(emit_scatter);
        if let Some(h) = self.real_engine.take_teardown_handle() {
            self.pending_teardowns.push(h);
        }
        self.wg_engine.disconnect(emit_scatter);
        if let Some(h) = self.wg_engine.take_teardown_handle() {
            self.pending_teardowns.push(h);
        }
    }

    pub fn disconnect_blocking(&mut self) {
        self.lab_engine.disconnect(false);
        self.real_engine.disconnect_blocking();
        self.wg_engine.disconnect_blocking();
        for h in self.pending_teardowns.drain(..) {
            let _ = h.join();
        }
    }

    pub fn trigger_lab_preset(&mut self, preset: LabNetworkPreset) {
        self.lab_engine.apply_preset(preset);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnect_collects_cross_engine_teardown_barrier_without_blocking() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut ctrl = VpnController::new(tx);
        let handle = thread::spawn(|| {
            thread::sleep(Duration::from_millis(250));
        });
        ctrl.pending_teardowns.push(handle);

        let start = Instant::now();
        ctrl.disconnect(false);
        assert!(start.elapsed() < Duration::from_millis(50));
        assert_eq!(ctrl.pending_teardowns.len(), 1);
        ctrl.disconnect_blocking();
        assert!(ctrl.pending_teardowns.is_empty());
    }
}
