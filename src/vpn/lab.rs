use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::storage::credentials::SavedCredentials;
use crate::storage::state::{VpnProfile, VpnProtocol};
use crate::vpn::{ConnectionState, LabNetworkPreset, LogLevel, VpnEvent};

const MODE_NORMAL: u8 = 0;
const MODE_LOW_SPEED: u8 = 1;
const MODE_INTERNET_CUT: u8 = 2;

/// Drives simulated profiles through the EXACT same VpnEvent pipeline as RealOpenVpnEngine,
/// allowing instant verification of:
/// - 1-click connect & realistic handshake logs
/// - Wrong password rejection (enter "wrong" or "1234") without saving credentials
/// - Particle physics across Idle, Connecting, Connected Surge, Connected Flow, Low Speed Warning,
///   Zero-Speed / Internet Cut Reconnecting, Reconnected Surge, and Disconnect Radial Scatter!
pub struct LabVpnEngine {
    tx: Sender<VpnEvent>,
    stop_flag: Arc<AtomicBool>,
    net_mode: Arc<AtomicU8>,
    active_profile_id: Option<String>,
}

impl LabVpnEngine {
    pub fn new(tx: Sender<VpnEvent>) -> Self {
        Self {
            tx,
            stop_flag: Arc::new(AtomicBool::new(false)),
            net_mode: Arc::new(AtomicU8::new(MODE_NORMAL)),
            active_profile_id: None,
        }
    }

    pub fn connect(
        &mut self,
        profile: VpnProfile,
        creds: Option<SavedCredentials>,
        auto_reconnect: bool,
    ) {
        self.disconnect(false);
        let stop = Arc::new(AtomicBool::new(false));
        let net_mode = Arc::new(AtomicU8::new(MODE_NORMAL));
        self.stop_flag = stop.clone();
        self.net_mode = net_mode.clone();
        self.active_profile_id = Some(profile.id.clone());

        let tx = self.tx.clone();
        thread::spawn(move || {
            let pid = profile.id.clone();

            let _ = tx.send(VpnEvent::StateChanged {
                profile_id: pid.clone(),
                state: ConnectionState::Connecting,
                just_disconnected: false,
            });
            let _ = tx.send(VpnEvent::Log {
                level: LogLevel::Info,
                message: format!(
                    "[Lab] Loading {} ({} {}:{})",
                    profile.original_filename, profile.proto, profile.server_host, profile.server_port
                ),
            });

            let is_wg = profile.protocol == VpnProtocol::WireGuard;
            if is_wg {
                if sleep_check(&stop, 180) {
                    return;
                }
                let _ = tx.send(VpnEvent::Log {
                    level: LogLevel::Tls,
                    message: format!(
                        "[Lab] Kernel WireGuard Noise_IK handshake · {}",
                        profile.cipher
                    ),
                });
                if sleep_check(&stop, 160) {
                    return;
                }
                let _ = tx.send(VpnEvent::Log {
                    level: LogLevel::Route,
                    message: "[Lab] Created velox0 · Managed DNS Guard & policy routing active"
                        .into(),
                });
            } else {
                if sleep_check(&stop, 500) {
                    return;
                }
                let _ = tx.send(VpnEvent::Log {
                    level: LogLevel::Tls,
                    message: format!("[Lab] TLS 1.3 handshake verified · {}", profile.cipher),
                });

                if sleep_check(&stop, 500) {
                    return;
                }

                if profile.requires_auth {
                    if let Some(ref c) = creds {
                        let _ = tx.send(VpnEvent::Log {
                            level: LogLevel::Auth,
                            message: format!("[Lab] Authenticating user \"{}\"...", c.username),
                        });
                        if sleep_check(&stop, 450) {
                            return;
                        }
                        let pwd = c.password.trim();
                        if pwd.eq_ignore_ascii_case("wrong") || pwd == "1234" || pwd.is_empty() {
                            let _ = tx.send(VpnEvent::Log {
                                level: LogLevel::Error,
                                message: "[Lab] AUTH_FAILED: Server rejected credentials (NOT saved; loop aborted).".into(),
                            });
                            let _ = tx.send(VpnEvent::AuthFailed {
                                profile_id: pid,
                                reason: "AUTH_FAILED".into(),
                            });
                            return;
                        }
                    }
                }

                let _ = tx.send(VpnEvent::AuthSucceeded {
                    profile_id: pid.clone(),
                });
                let _ = tx.send(VpnEvent::Log {
                    level: LogLevel::Route,
                    message: "[Lab] Opened tun0 · Pushed routes & DNS guard active".into(),
                });

                if sleep_check(&stop, 350) {
                    return;
                }
            }

            let ip = if is_wg {
                format!("10.2.0.{}", 2 + (rand::random::<u8>() % 200))
            } else {
                format!("10.8.0.{}", 14 + (rand::random::<u8>() % 200))
            };
            let _ = tx.send(VpnEvent::StateChanged {
                profile_id: pid.clone(),
                state: ConnectionState::Connected,
                just_disconnected: false,
            });
            let _ = tx.send(VpnEvent::Log {
                level: LogLevel::Info,
                message: format!("[Lab] Initialization Sequence Completed · IP {ip}"),
            });

            let mut tick: u64 = 0;
            let mut last_mode = MODE_NORMAL;

            while !stop.load(Ordering::SeqCst) {
                if sleep_check(&stop, 850) {
                    return;
                }
                tick += 1;
                let mode = net_mode.load(Ordering::SeqCst);

                if mode != last_mode {
                    match mode {
                        MODE_NORMAL => {
                            let _ = tx.send(VpnEvent::Log {
                                level: LogLevel::Info,
                                message: "[Lab] Connection restored · Full speed active".into(),
                            });
                            let _ = tx.send(VpnEvent::StateChanged {
                                profile_id: pid.clone(),
                                state: ConnectionState::Connected,
                                just_disconnected: false,
                            });
                        }
                        MODE_LOW_SPEED => {
                            let _ = tx.send(VpnEvent::Log {
                                level: LogLevel::Warn,
                                message: "[Lab] High latency (740ms) — Low connection speed warning".into(),
                            });
                            let _ = tx.send(VpnEvent::StateChanged {
                                profile_id: pid.clone(),
                                state: ConnectionState::LowSpeed,
                                just_disconnected: false,
                            });
                        }
                        MODE_INTERNET_CUT => {
                            let _ = tx.send(VpnEvent::Log {
                                level: LogLevel::Error,
                                message: if auto_reconnect {
                                    "[Lab] 0 B/s throughput & probe timeout — Connection lost, attempting to reconnect...".into()
                                } else {
                                    "[Lab] 0 B/s throughput — Internet unreachable".into()
                                },
                            });
                            let _ = tx.send(VpnEvent::StateChanged {
                                profile_id: pid.clone(),
                                state: ConnectionState::Reconnecting,
                                just_disconnected: false,
                            });
                        }
                        _ => {}
                    }
                    last_mode = mode;
                }

                let (down_bps, up_bps, latency_ms, speed_factor) = match mode {
                    MODE_NORMAL => {
                        let wave = ((tick as f64 * 0.55).sin() * 1_600_000.0) as i64;
                        let down = (4_800_000_i64 + wave + (rand::random::<u32>() % 900_000) as i64)
                            .max(800_000) as u64;
                        let up = (1_100_000 + (rand::random::<u32>() % 450_000)) as u64;
                        (down, up, Some(38 + (rand::random::<u32>() % 14)), 0.82)
                    }
                    MODE_LOW_SPEED => {
                        let down = (14_000 + (rand::random::<u32>() % 22_000)) as u64;
                        let up = (4_000 + (rand::random::<u32>() % 8_000)) as u64;
                        (down, up, Some(680 + (rand::random::<u32>() % 240)), 0.16)
                    }
                    _ => (0, 0, None, 0.0),
                };

                let _ = tx.send(VpnEvent::Telemetry {
                    profile_id: pid.clone(),
                    down_bps,
                    up_bps,
                    tunnel_ip: Some(ip.clone()),
                    latency_ms,
                    speed_factor,
                });
            }
        });
    }

    pub fn disconnect(&mut self, emit_scatter: bool) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(pid) = self.active_profile_id.take() {
            if emit_scatter {
                let _ = self.tx.send(VpnEvent::Log {
                    level: LogLevel::Info,
                    message: "[Lab] Disconnected cleanly · DNS restored".into(),
                });
                let _ = self.tx.send(VpnEvent::StateChanged {
                    profile_id: pid,
                    state: ConnectionState::Disconnected,
                    just_disconnected: true,
                });
            }
        }
    }

    pub fn apply_preset(&mut self, preset: LabNetworkPreset) {
        match preset {
            LabNetworkPreset::Normal | LabNetworkPreset::RestoreOnline => {
                self.net_mode.store(MODE_NORMAL, Ordering::SeqCst);
            }
            LabNetworkPreset::LowSpeed => {
                self.net_mode.store(MODE_LOW_SPEED, Ordering::SeqCst);
            }
            LabNetworkPreset::InternetCut => {
                self.net_mode.store(MODE_INTERNET_CUT, Ordering::SeqCst);
            }
        }
    }
}

fn sleep_check(stop: &AtomicBool, ms: u64) -> bool {
    let steps = (ms / 50).max(1);
    for _ in 0..steps {
        if stop.load(Ordering::SeqCst) {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    stop.load(Ordering::SeqCst)
}
