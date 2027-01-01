use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::storage::state::VpnProfile;
use crate::system::polkit;
use crate::vpn::bypass::{
    current_uid, render_bypass_bash_helpers, sanitize_bypass_list, BYPASS_FWMARK,
};
use crate::vpn::{wait_for_tunnel_interfaces_cleared, ConnectionState, LogLevel, VpnEvent};

const WG_IFACE: &str = "velox0";

pub struct RealWireGuardEngine {
    tx: Sender<VpnEvent>,
    stop_flag: Arc<AtomicBool>,
    active_stdin: Arc<Mutex<Option<ChildStdin>>>,
    active_child: Arc<Mutex<Option<Child>>>,
    pending_teardown: Option<thread::JoinHandle<()>>,
    active_profile_id: Option<String>,
}

impl RealWireGuardEngine {
    pub fn new(tx: Sender<VpnEvent>) -> Self {
        Self {
            tx,
            stop_flag: Arc::new(AtomicBool::new(false)),
            active_stdin: Arc::new(Mutex::new(None)),
            active_child: Arc::new(Mutex::new(None)),
            pending_teardown: None,
            active_profile_id: None,
        }
    }

    pub fn connect(
        &mut self,
        profile: VpnProfile,
        dns_guard: bool,
        kill_switch: bool,
        bypass_apps: Vec<String>,
        prev_teardowns: Vec<thread::JoinHandle<()>>,
    ) {
        self.disconnect(false);
        let prev_own = self.pending_teardown.take();
        let has_barrier = prev_own.is_some() || !prev_teardowns.is_empty();

        let stop = Arc::new(AtomicBool::new(false));
        self.stop_flag = stop.clone();
        self.active_profile_id = Some(profile.id.clone());

        let tx = self.tx.clone();
        let stdin_slot = self.active_stdin.clone();
        let child_slot = self.active_child.clone();

        thread::spawn(move || {
            for h in prev_teardowns {
                let _ = h.join();
            }
            if let Some(h) = prev_own {
                let _ = h.join();
            }
            if has_barrier {
                wait_for_tunnel_interfaces_cleared(&stop, Duration::from_millis(1800));
                for _ in 0..5 {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(40));
                }
            }
            if stop.load(Ordering::SeqCst) {
                return;
            }
            run_wireguard_session(
                profile,
                dns_guard,
                kill_switch,
                bypass_apps,
                stop,
                tx,
                stdin_slot,
                child_slot,
            );
        });
    }

    pub fn take_teardown_handle(&mut self) -> Option<thread::JoinHandle<()>> {
        self.pending_teardown.take()
    }

    /// Non-blocking disconnect (<0.2ms on GTK main thread!).
    /// Sends `"DISCONNECT\n"` + closes stdin of the elevated WireGuard runner on a worker thread,
    /// triggering instant kernel teardown, DNS restoration, and Kill Switch disarm with ZERO
    /// extra `pkexec` prompts and ZERO UI freeze!
    pub fn disconnect(&mut self, emit_scatter: bool) {
        self.stop_flag.store(true, Ordering::SeqCst);

        let stdin = self.active_stdin.lock().ok().and_then(|mut g| g.take());
        let child = self.active_child.lock().ok().and_then(|mut g| g.take());
        let prev = self.pending_teardown.take();

        if stdin.is_some() || child.is_some() || prev.is_some() {
            self.pending_teardown = Some(thread::spawn(move || {
                if let Some(h) = prev {
                    let _ = h.join();
                }
                teardown_wg_gracefully(stdin, child);
            }));
        }

        if let Some(pid) = self.active_profile_id.take() {
            if emit_scatter {
                let _ = self.tx.send(VpnEvent::StateChanged {
                    profile_id: pid,
                    state: ConnectionState::Disconnected,
                    just_disconnected: true,
                });
            }
        }
    }

    /// Blocking teardown used strictly on final app exit (`win.quit`).
    pub fn disconnect_blocking(&mut self) {
        self.disconnect(false);
        if let Some(h) = self.pending_teardown.take() {
            let _ = h.join();
        }
    }
}

fn teardown_wg_gracefully(stdin: Option<ChildStdin>, child: Option<Child>) {
    if let Some(mut s) = stdin {
        let _ = s.write_all(b"DISCONNECT\n");
        let _ = s.flush();
        drop(s); // Closing stdin also sends EOF, waking `read -t 1` immediately
    }
    if let Some(mut ch) = child {
        for _ in 0..80 {
            if ch.try_wait().ok().flatten().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(40));
        }
        let _ = ch.kill();
        let _ = ch.wait();
    }
}

#[derive(Debug, Clone)]
pub struct WgRuntimeMeta {
    /// Clean WireGuard `.conf` with `DNS = ...` removed so `wg-quick` never fails on missing `resolvconf`.
    pub stripped_conf: String,
    pub dns_servers: Vec<String>,
    pub dns_domains: Vec<String>,
    pub local_ip: Option<String>,
}

/// Separates `DNS = ...` directives from a WireGuard `.conf` so VeloxVPN manages DNS via
/// `resolvectl` / `resolvconf` / `/etc/resolv.conf` cleanly across Arch, Fedora, Debian & Ubuntu.
pub fn extract_wg_runtime_meta(raw: &str) -> WgRuntimeMeta {
    let mut out = Vec::new();
    let mut dns_servers = Vec::new();
    let mut dns_domains = Vec::new();
    let mut local_ip = None;
    let mut in_interface = false;

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();

        if trimmed.eq_ignore_ascii_case("[Interface]") {
            in_interface = true;
            out.push(line.to_string());
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_interface = false;
            out.push(line.to_string());
            continue;
        }

        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_lowercase();
            let val = v.trim();
            if in_interface && key == "dns" {
                for item in val.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if item.parse::<std::net::IpAddr>().is_ok() {
                        dns_servers.push(item.to_string());
                    } else {
                        dns_domains.push(item.to_string());
                    }
                }
                // Strip DNS from wg-quick input so it never invokes missing `resolvconf`!
                out.push(format!("# [VeloxVPN DNS Guard]: {trimmed}"));
                continue;
            }
            if in_interface && key == "address" && local_ip.is_none() {
                if let Some(first) = val.split(',').next() {
                    let ip_only = first.trim().split('/').next().unwrap_or("").trim();
                    if !ip_only.is_empty() {
                        local_ip = Some(ip_only.to_string());
                    }
                }
            }
        }
        out.push(line.to_string());
    }

    WgRuntimeMeta {
        stripped_conf: out.join("\n") + "\n",
        dns_servers,
        dns_domains,
        local_ip,
    }
}

fn run_wireguard_session(
    profile: VpnProfile,
    dns_guard: bool,
    kill_switch: bool,
    bypass_apps: Vec<String>,
    stop: Arc<AtomicBool>,
    tx: Sender<VpnEvent>,
    stdin_slot: Arc<Mutex<Option<ChildStdin>>>,
    child_slot: Arc<Mutex<Option<Child>>>,
) {
    let profile_id = profile.id.clone();

    let emit_log = |level: LogLevel, msg: String| {
        let _ = tx.send(VpnEvent::Log {
            level,
            message: msg,
        });
    };

    let _ = tx.send(VpnEvent::StateChanged {
        profile_id: profile_id.clone(),
        state: ConnectionState::Connecting,
        just_disconnected: false,
    });

    let raw_conf = match fs::read_to_string(&profile.config_path) {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("WireGuard config missing or unreadable: {e}");
            emit_log(LogLevel::Error, msg.clone());
            let _ = tx.send(VpnEvent::StartupError {
                profile_id,
                message: msg,
                is_admin_auth_error: false,
            });
            return;
        }
    };

    let meta = extract_wg_runtime_meta(&raw_conf);
    let rt_dir = runtime_dir();
    if let Err(e) = fs::create_dir_all(&rt_dir) {
        let msg = format!("Runtime dir error: {e}");
        let _ = tx.send(VpnEvent::StartupError {
            profile_id,
            message: msg,
            is_admin_auth_error: false,
        });
        return;
    }

    let wg_conf_path = rt_dir.join(format!("{WG_IFACE}.conf"));
    if let Err(e) = fs::write(&wg_conf_path, &meta.stripped_conf) {
        let msg = format!("Failed writing runtime WireGuard config: {e}");
        let _ = tx.send(VpnEvent::StartupError {
            profile_id,
            message: msg,
            is_admin_auth_error: false,
        });
        return;
    }
    let _ = fs::set_permissions(&wg_conf_path, fs::Permissions::from_mode(0o600));

    let clean_bypass = sanitize_bypass_list(&bypass_apps);
    if !clean_bypass.is_empty() {
        emit_log(
            LogLevel::Info,
            format!("Bypass Apps enabled for: {}", clean_bypass.join(", ")),
        );
    }

    let runner_script = match write_wg_session_script(
        &rt_dir,
        &wg_conf_path,
        &meta,
        dns_guard,
        kill_switch,
        &clean_bypass,
        current_uid(),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = tx.send(VpnEvent::StartupError {
                profile_id,
                message: e,
                is_admin_auth_error: false,
            });
            return;
        }
    };

    let use_helper = !is_root() && polkit::is_helper_installed();
    emit_log(
        LogLevel::Info,
        format!(
            "Starting WireGuard tunnel ({WG_IFACE}) for {} via {}",
            profile.original_filename,
            if is_root() {
                "wg-quick"
            } else if use_helper {
                "velox-vpn-helper (passwordless)"
            } else {
                "pkexec"
            }
        ),
    );
    if kill_switch {
        emit_log(
            LogLevel::Info,
            "Firewall Kill Switch (nftables) will arm automatically on tunnel UP.".into(),
        );
    }

    let script_str = runner_script.to_string_lossy().into_owned();
    let spawn_res = if is_root() {
        Command::new("/usr/bin/env")
            .args(["bash", &script_str])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    } else if use_helper {
        Command::new("pkexec")
            .args([polkit::HELPER_PATH, "wireguard", &script_str])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    } else {
        Command::new("pkexec")
            .args(["/usr/bin/env", "bash", &script_str])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    };

    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("Could not launch WireGuard/pkexec: {e}");
            emit_log(LogLevel::Error, msg.clone());
            let _ = tx.send(VpnEvent::StartupError {
                profile_id,
                message: msg,
                is_admin_auth_error: true,
            });
            return;
        }
    };

    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    if let Ok(mut g) = stdin_slot.lock() {
        *g = stdin_pipe;
    }

    // Drain stderr in background & capture last error line for StartupError banner
    let last_err_line: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    if let Some(stderr) = stderr_pipe {
        let tx_err = tx.clone();
        let err_slot = last_err_line.clone();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let t = line.trim();
                if !t.is_empty() {
                    // wg-quick logs informational `[#] ip ...` lines to stderr; only flag real errors
                    let is_info_trace = t.starts_with("[#]");
                    if !is_info_trace {
                        if let Ok(mut g) = err_slot.lock() {
                            *g = Some(t.to_string());
                        }
                    }
                    let _ = tx_err.send(VpnEvent::Log {
                        level: if is_info_trace {
                            LogLevel::Route
                        } else {
                            LogLevel::Error
                        },
                        message: t.to_string(),
                    });
                }
            }
        });
    }

    if let Ok(mut g) = child_slot.lock() {
        *g = Some(child);
    }

    let mut is_connected = false;
    let mut current_ip = meta.local_ip.clone();
    let mut prev_rx: u64 = 0;
    let mut prev_tx: u64 = 0;
    let mut has_first_sample = false;
    let mut last_probe = Instant::now();
    let mut consecutive_probe_failures: u32 = 0;
    let mut current_state = ConnectionState::Connecting;

    if let Some(stdout) = stdout_pipe {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let l = line.trim();
            if l.is_empty() {
                continue;
            }

            if let Some(rest) = l.strip_prefix("VELOX_WG:UP:") {
                let parts: Vec<&str> = rest.splitn(2, ':').collect();
                if let Some(ip_str) = parts.first() {
                    if !ip_str.is_empty() {
                        current_ip = Some(ip_str.to_string());
                    }
                }
                is_connected = true;
                current_state = ConnectionState::Connected;
                consecutive_probe_failures = 0;
                let _ = tx.send(VpnEvent::StateChanged {
                    profile_id: profile_id.clone(),
                    state: ConnectionState::Connected,
                    just_disconnected: false,
                });
                emit_log(
                    LogLevel::Route,
                    format!(
                        "WireGuard tunnel established ({WG_IFACE}) · IP {}",
                        current_ip.as_deref().unwrap_or("assigned")
                    ),
                );
            } else if let Some((_hs, rx_bytes, tx_bytes)) = parse_wg_stats_line(l) {
                let (down_bps, up_bps) = if has_first_sample {
                    (
                        rx_bytes.saturating_sub(prev_rx),
                        tx_bytes.saturating_sub(prev_tx),
                    )
                } else {
                    has_first_sample = true;
                    (0, 0)
                };
                prev_rx = rx_bytes;
                prev_tx = tx_bytes;

                if is_connected {
                    let mut latency_ms = None;
                    let mut speed_factor = compute_speed_factor(down_bps, up_bps, None);

                    if last_probe.elapsed() >= Duration::from_secs(4) {
                        last_probe = Instant::now();
                        match probe_internet_latency() {
                            Some(ms) => {
                                latency_ms = Some(ms);
                                consecutive_probe_failures = 0;
                                speed_factor = compute_speed_factor(down_bps, up_bps, Some(ms));
                                let target_state = if ms > 480 {
                                    ConnectionState::LowSpeed
                                } else {
                                    ConnectionState::Connected
                                };
                                if target_state != current_state {
                                    current_state = target_state;
                                    let _ = tx.send(VpnEvent::StateChanged {
                                        profile_id: profile_id.clone(),
                                        state: target_state,
                                        just_disconnected: false,
                                    });
                                }
                            }
                            None => {
                                consecutive_probe_failures += 1;
                                if consecutive_probe_failures >= 2
                                    && down_bps == 0
                                    && up_bps < 256
                                {
                                    speed_factor = 0.0;
                                    if current_state != ConnectionState::Reconnecting {
                                        current_state = ConnectionState::Reconnecting;
                                        emit_log(
                                            LogLevel::Warn,
                                            "No internet throughput detected over WireGuard tunnel — waiting for connectivity...".into(),
                                        );
                                        let _ = tx.send(VpnEvent::StateChanged {
                                            profile_id: profile_id.clone(),
                                            state: ConnectionState::Reconnecting,
                                            just_disconnected: false,
                                        });
                                    }
                                }
                            }
                        }
                    }

                    let _ = tx.send(VpnEvent::Telemetry {
                        profile_id: profile_id.clone(),
                        down_bps,
                        up_bps,
                        tunnel_ip: current_ip.clone(),
                        latency_ms,
                        speed_factor,
                    });
                }
            } else if let Some(msg) = l.strip_prefix("VELOX_WG:LOG:") {
                emit_log(LogLevel::Info, msg.to_string());
            } else if let Some(msg) = l.strip_prefix("VELOX_WG:ERR:") {
                if let Ok(mut g) = last_err_line.lock() {
                    *g = Some(msg.to_string());
                }
                emit_log(LogLevel::Error, msg.to_string());
            } else {
                emit_log(LogLevel::Info, l.to_string());
            }
        }
    }

    // Check child exit status if process exited unexpectedly (not stopped by user)
    let exit_code = child_slot
        .lock()
        .ok()
        .and_then(|mut g| g.as_mut().and_then(|ch| ch.wait().ok()))
        .and_then(|st| st.code());

    if !stop.load(Ordering::SeqCst) {
        if !is_connected {
            thread::sleep(Duration::from_millis(60));
            let detail = last_err_line.lock().ok().and_then(|g| g.clone());
            let (msg, is_admin) = match exit_code {
                Some(126) => ("Administrator permission cancelled.".into(), true),
                Some(127) => (
                    format!(
                        "Administrator authentication failed (pkexec 127){}.",
                        detail
                            .as_deref()
                            .map(|d| format!(": {d}"))
                            .unwrap_or_default()
                    ),
                    true,
                ),
                Some(code) => (
                    format!(
                        "WireGuard failed to start (exit {code}){}.",
                        detail
                            .as_deref()
                            .map(|d| format!(": {d}"))
                            .unwrap_or_default()
                    ),
                    false,
                ),
                None => (
                    detail.unwrap_or_else(|| "WireGuard tunnel exited unexpectedly.".into()),
                    false,
                ),
            };
            let _ = tx.send(VpnEvent::StartupError {
                profile_id,
                message: msg,
                is_admin_auth_error: is_admin,
            });
        } else {
            let _ = tx.send(VpnEvent::StateChanged {
                profile_id,
                state: ConnectionState::Disconnected,
                just_disconnected: true,
            });
        }
    }
}

pub fn parse_wg_stats_line(line: &str) -> Option<(u64, u64, u64)> {
    let rest = line.strip_prefix("VELOX_WG:STATS:")?;
    let mut parts = rest.split(':');
    let hs = parts.next()?.parse::<u64>().ok()?;
    let rx = parts.next()?.parse::<u64>().ok()?;
    let tx = parts.next()?.parse::<u64>().ok()?;
    Some((hs, rx, tx))
}

fn write_wg_session_script(
    rt_dir: &Path,
    wg_conf_path: &Path,
    meta: &WgRuntimeMeta,
    dns_guard: bool,
    kill_switch: bool,
    bypass_apps: &[String],
    caller_uid: u32,
) -> Result<PathBuf, String> {
    let script_path = rt_dir.join("velox-wg-session.sh");

    let dns_servers_sh = meta
        .dns_servers
        .iter()
        .map(|s| shell_quote(s))
        .collect::<Vec<_>>()
        .join(" ");
    let dns_domains_sh = meta
        .dns_domains
        .iter()
        .map(|s| shell_quote(s))
        .collect::<Vec<_>>()
        .join(" ");
    let local_ip = meta.local_ip.as_deref().unwrap_or("");
    let dns_flag = if dns_guard { "1" } else { "0" };
    let ks_flag = if kill_switch { "1" } else { "0" };
    let bypass_flag = if bypass_apps.is_empty() { "0" } else { "1" };
    let bypass_helpers = render_bypass_bash_helpers(bypass_apps, caller_uid);
    let conf_quoted = shell_quote(&wg_conf_path.to_string_lossy());

    let script = format!(
        r##"#!/usr/bin/env bash
set -euo pipefail

IFACE="{WG_IFACE}"
WG_CONF={conf_quoted}
BACKUP="/tmp/velox-vpn-resolv-${{IFACE}}.bak"
NFT_TABLE="velox_killswitch"
VELOX_DNS_GUARD="{dns_flag}"
VELOX_KILL_SWITCH="{ks_flag}"
VELOX_BYPASS_ENABLED="{bypass_flag}"
LOCAL_IP={local_ip_q}
DNS_SERVERS=({dns_servers_sh})
DNS_DOMAINS=({dns_domains_sh})
TUNNEL_UP="0"
{bypass_helpers}

apply_dns() {{
    if (( ${{#DNS_SERVERS[@]}} == 0 )); then
        return 0
    fi
    if command -v resolvectl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        resolvectl dns "$IFACE" "${{DNS_SERVERS[@]}}" || true
        if (( ${{#DNS_DOMAINS[@]}} > 0 )); then
            resolvectl domain "$IFACE" "${{DNS_DOMAINS[@]}}" "~." || true
        else
            resolvectl domain "$IFACE" "~." || true
        fi
        resolvectl default-route "$IFACE" true || true
    elif command -v resolvconf >/dev/null 2>&1; then
        {{
            for d in "${{DNS_DOMAINS[@]}}"; do echo "search $d"; done
            for s in "${{DNS_SERVERS[@]}}"; do echo "nameserver $s"; done
        }} | resolvconf -a "${{IFACE}}.velox" || true
    else
        [[ -f /etc/resolv.conf && ! -f "$BACKUP" ]] && cp /etc/resolv.conf "$BACKUP" || true
        {{
            echo "# Managed by VeloxVPN ($IFACE)"
            for d in "${{DNS_DOMAINS[@]}}"; do echo "search $d"; done
            for s in "${{DNS_SERVERS[@]}}"; do echo "nameserver $s"; done
        }} > /etc/resolv.conf
    fi
}}

revert_dns() {{
    if command -v resolvectl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        resolvectl revert "$IFACE" 2>/dev/null || true
    elif command -v resolvconf >/dev/null 2>&1; then
        resolvconf -d "${{IFACE}}.velox" 2>/dev/null || true
    elif [[ -f "$BACKUP" ]]; then
        mv "$BACKUP" /etc/resolv.conf 2>/dev/null || true
    fi
}}

arm_killswitch() {{
    local EP_LINE=""
    EP_LINE="$(wg show "$IFACE" endpoints 2>/dev/null | awk 'NR==1 {{print $2}}' || true)"
    local REMOTE_IP=""
    local REMOTE_PORT=""
    if [[ "$EP_LINE" =~ ^\[([^\]]+)\]:([0-9]+)$ ]]; then
        REMOTE_IP="${{BASH_REMATCH[1]}}"
        REMOTE_PORT="${{BASH_REMATCH[2]}}"
    elif [[ "$EP_LINE" =~ ^([^:]+):([0-9]+)$ ]]; then
        REMOTE_IP="${{BASH_REMATCH[1]}}"
        REMOTE_PORT="${{BASH_REMATCH[2]}}"
    fi

    if command -v nft >/dev/null 2>&1; then
        nft delete table inet "$NFT_TABLE" 2>/dev/null || true
        local EP_RULE=""
        if [[ -n "$REMOTE_IP" && -n "$REMOTE_PORT" ]]; then
            if [[ "$REMOTE_IP" == *:* ]]; then
                EP_RULE="ip6 daddr $REMOTE_IP udp dport $REMOTE_PORT accept"
            else
                EP_RULE="ip daddr $REMOTE_IP udp dport $REMOTE_PORT accept"
            fi
        fi
        nft -f - <<EOF || true
table inet $NFT_TABLE {{
    chain output {{
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        oifname "$IFACE" accept
        oifname "wg*" accept
        oifname "tun*" accept
        ct state established,related accept
        meta mark {BYPASS_FWMARK} accept
        $EP_RULE
        ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} accept
        ip6 daddr {{ fe80::/10, fc00::/7 }} accept
        udp dport {{ 67, 68 }} accept
    }}
}}
EOF
    elif command -v iptables >/dev/null 2>&1; then
        iptables -N VELOX_KS 2>/dev/null || iptables -F VELOX_KS
        iptables -A VELOX_KS -o lo -j ACCEPT
        iptables -A VELOX_KS -o "$IFACE" -j ACCEPT
        iptables -A VELOX_KS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -A VELOX_KS -m mark --mark {BYPASS_FWMARK} -j ACCEPT
        if [[ -n "$REMOTE_IP" && "$REMOTE_IP" != *:* && -n "$REMOTE_PORT" ]]; then
            iptables -A VELOX_KS -d "$REMOTE_IP" -p udp --dport "$REMOTE_PORT" -j ACCEPT
        fi
        iptables -A VELOX_KS -d 10.0.0.0/8 -j ACCEPT
        iptables -A VELOX_KS -d 172.16.0.0/12 -j ACCEPT
        iptables -A VELOX_KS -d 192.168.0.0/16 -j ACCEPT
        iptables -A VELOX_KS -j DROP
        iptables -C OUTPUT -j VELOX_KS 2>/dev/null || iptables -I OUTPUT 1 -j VELOX_KS
    fi
}}

disarm_killswitch() {{
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet "$NFT_TABLE" 2>/dev/null || true
    fi
    if command -v iptables >/dev/null 2>&1; then
        iptables -D OUTPUT -j VELOX_KS 2>/dev/null || true
        iptables -F VELOX_KS 2>/dev/null || true
        iptables -X VELOX_KS 2>/dev/null || true
    fi
}}

cleanup() {{
    set +e
    if [[ "$VELOX_BYPASS_ENABLED" == "1" ]]; then
        teardown_bypass || true
    fi
    if [[ "$VELOX_KILL_SWITCH" == "1" ]]; then
        disarm_killswitch
    fi
    if [[ "$VELOX_DNS_GUARD" == "1" ]]; then
        revert_dns
    fi
    if [[ "$TUNNEL_UP" == "1" ]]; then
        wg-quick down "$WG_CONF" >/dev/null 2>&1 || ip link del dev "$IFACE" >/dev/null 2>&1 || true
    fi
    rm -f "$WG_CONF" 2>/dev/null || true
}}
trap cleanup EXIT INT TERM

# Tear down any stale velox0 interface left by a prior crash
if ip link show "$IFACE" >/dev/null 2>&1; then
    wg-quick down "$WG_CONF" >/dev/null 2>&1 || ip link del dev "$IFACE" >/dev/null 2>&1 || true
fi

if ! wg-quick up "$WG_CONF"; then
    echo "VELOX_WG:ERR:wg-quick failed to initialize interface $IFACE"
    exit 1
fi
TUNNEL_UP="1"

if [[ "$VELOX_DNS_GUARD" == "1" ]]; then
    apply_dns
    echo "VELOX_WG:LOG:DNS Guard applied for $IFACE"
fi

if [[ "$VELOX_KILL_SWITCH" == "1" ]]; then
    arm_killswitch
    echo "VELOX_WG:LOG:Firewall Kill Switch armed for $IFACE"
fi

if [[ "$VELOX_BYPASS_ENABLED" == "1" ]]; then
    setup_bypass || true
    echo "VELOX_WG:LOG:Bypass Apps split-tunneling active for $IFACE"
fi

if [[ -z "$LOCAL_IP" ]]; then
    LOCAL_IP="$(ip -o -4 addr show dev "$IFACE" 2>/dev/null | awk 'NR==1 {{split($4,a,"/"); print a[1]}}' || true)"
fi

EP_SHOWN="$(wg show "$IFACE" endpoints 2>/dev/null | awk 'NR==1 {{print $2}}' || true)"
echo "VELOX_WG:UP:${{LOCAL_IP}}:${{EP_SHOWN}}"

# Stream kernel WireGuard telemetry every 1s; wake up immediately on DISCONNECT or stdin EOF
LOOP_TICK=0
while true; do
    if read -r -t 1 CMD; then
        if [[ "$CMD" == "DISCONNECT" ]]; then
            break
        fi
    else
        RC=$?
        # read returns >128 on timeout (normal 1s tick) and 1 on EOF (GUI exited/disconnected)
        if (( RC <= 128 )); then
            break
        fi
    fi

    LOOP_TICK=$((LOOP_TICK + 1))
    if [[ "$VELOX_BYPASS_ENABLED" == "1" ]] && (( LOOP_TICK % 2 == 0 )); then
        sync_bypass_pids || true
    fi

    STATS="$(wg show "$IFACE" dump 2>/dev/null | awk 'NR>1 {{ if ($5+0 > hs) hs=$5+0; rx+=$6+0; tx+=$7+0 }} END {{ printf "%d:%d:%d", hs+0, rx+0, tx+0 }}' || true)"
    if [[ -n "$STATS" ]]; then
        echo "VELOX_WG:STATS:${{STATS}}"
    fi
done
"##,
        local_ip_q = shell_quote(local_ip),
    );

    fs::write(&script_path, script)
        .map_err(|e| format!("Failed writing WireGuard runner script: {e}"))?;
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("Failed setting WireGuard runner permissions: {e}"))?;
    Ok(script_path)
}

fn compute_speed_factor(down_bps: u64, up_bps: u64, latency_ms: Option<u32>) -> f64 {
    if let Some(ms) = latency_ms {
        if ms > 700 {
            return 0.16;
        }
        if ms > 480 {
            return 0.25;
        }
    }
    let total = down_bps + up_bps;
    let boost = ((total as f64 / 64_000.0).ln_1p() * 0.15).clamp(0.0, 0.42);
    (0.55 + boost).clamp(0.18, 1.0)
}

fn probe_internet_latency() -> Option<u32> {
    let targets = [
        SocketAddr::from(([1, 1, 1, 1], 443)),
        SocketAddr::from(([8, 8, 8, 8], 53)),
    ];
    for target in targets {
        let start = Instant::now();
        if TcpStream::connect_timeout(&target, Duration::from_millis(1800)).is_ok() {
            return Some(start.elapsed().as_millis() as u32);
        }
    }
    None
}

fn runtime_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        PathBuf::from(xdg).join("velox-vpn")
    } else {
        let uid = std::env::var("UID").unwrap_or_else(|_| "1000".into());
        std::env::temp_dir().join(format!("velox-vpn-{uid}"))
    }
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_dns_and_strips_it_from_runtime_wg_conf() {
        let raw = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.2.0.2/32, fc00::2/128
DNS = 10.2.0.1, 1.1.1.1, corp.internal

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 185.159.157.1:51820
"#;
        let meta = extract_wg_runtime_meta(raw);
        assert_eq!(meta.local_ip.as_deref(), Some("10.2.0.2"));
        assert_eq!(meta.dns_servers, vec!["10.2.0.1", "1.1.1.1"]);
        assert_eq!(meta.dns_domains, vec!["corp.internal"]);
        assert!(!meta.stripped_conf.contains("\nDNS ="));
        assert!(meta.stripped_conf.contains("# [VeloxVPN DNS Guard]: DNS ="));
    }

    #[test]
    fn parses_kernel_wg_stats_stream() {
        assert_eq!(
            parse_wg_stats_line("VELOX_WG:STATS:1798334650:1048576:262144"),
            Some((1798334650, 1048576, 262144))
        );
        assert_eq!(parse_wg_stats_line("VELOX_WG:UP:10.2.0.2:1.2.3.4:51820"), None);
    }

    #[test]
    fn wg_disconnect_returns_immediately_without_blocking() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut eng = RealWireGuardEngine::new(tx);
        let sleeper = Command::new("sleep").arg("0.4").spawn().unwrap();
        *eng.active_child.lock().unwrap() = Some(sleeper);

        let start = Instant::now();
        eng.disconnect(false);
        assert!(start.elapsed() < Duration::from_millis(50));
        eng.disconnect_blocking();
    }
}
