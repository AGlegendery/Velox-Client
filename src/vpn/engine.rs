use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::storage::credentials::SavedCredentials;
use crate::storage::state::VpnProfile;
use crate::system::polkit;
use crate::vpn::bypass::{current_uid, sanitize_bypass_list};
use crate::vpn::dns::ensure_net_helper_script;
use crate::vpn::{wait_for_tunnel_interfaces_cleared, ConnectionState, LogLevel, VpnEvent};

static SUPPORTS_DISABLE_DCO: OnceLock<bool> = OnceLock::new();

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub struct RealOpenVpnEngine {
    tx: Sender<VpnEvent>,
    stop_flag: Arc<AtomicBool>,
    active_child: Arc<Mutex<Option<Child>>>,
    active_mgmt_stream: Arc<Mutex<Option<TcpStream>>>,
    pending_teardown: Option<thread::JoinHandle<()>>,
    active_profile_id: Option<String>,
}

impl RealOpenVpnEngine {
    pub fn new(tx: Sender<VpnEvent>) -> Self {
        Self {
            tx,
            stop_flag: Arc::new(AtomicBool::new(false)),
            active_child: Arc::new(Mutex::new(None)),
            active_mgmt_stream: Arc::new(Mutex::new(None)),
            pending_teardown: None,
            active_profile_id: None,
        }
    }

    pub fn connect(
        &mut self,
        profile: VpnProfile,
        creds: Option<SavedCredentials>,
        dns_guard: bool,
        kill_switch: bool,
        auto_reconnect: bool,
        bypass_apps: Vec<String>,
        prev_teardowns: Vec<thread::JoinHandle<()>>,
    ) {
        // Trigger non-blocking teardown of any previous session; wait for BOTH own and
        // cross-engine teardowns + kernel interface disappearance INSIDE the new background
        // connect thread so instant switching works reliably without freezing the GTK UI!
        self.disconnect(false);
        let prev_own = self.pending_teardown.take();
        let has_barrier = prev_own.is_some() || !prev_teardowns.is_empty();

        let stop = Arc::new(AtomicBool::new(false));
        self.stop_flag = stop.clone();
        self.active_profile_id = Some(profile.id.clone());

        let tx = self.tx.clone();
        let child_slot = self.active_child.clone();
        let mgmt_slot = self.active_mgmt_stream.clone();

        thread::spawn(move || {
            for handle in prev_teardowns {
                let _ = handle.join();
            }
            if let Some(handle) = prev_own {
                let _ = handle.join();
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
            run_openvpn_session(
                profile,
                creds,
                dns_guard,
                kill_switch,
                auto_reconnect,
                bypass_apps,
                stop,
                tx,
                child_slot,
                mgmt_slot,
            );
        });
    }

    pub fn take_teardown_handle(&mut self) -> Option<thread::JoinHandle<()>> {
        self.pending_teardown.take()
    }

    /// Non-blocking disconnect for interactive UI clicks (<0.2ms on the GTK main thread!).
    /// Signals OpenVPN cleanly and waits for `--down` DNS/Kill Switch cleanup on a worker thread
    /// so the 60fps radial particle scatter animation never freezes for even a single frame.
    pub fn disconnect(&mut self, emit_scatter: bool) {
        self.stop_flag.store(true, Ordering::SeqCst);

        let stream = self
            .active_mgmt_stream
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let child = self.active_child.lock().ok().and_then(|mut g| g.take());
        let prev_handle = self.pending_teardown.take();

        if stream.is_some() || child.is_some() || prev_handle.is_some() {
            self.pending_teardown = Some(thread::spawn(move || {
                if let Some(h) = prev_handle {
                    let _ = h.join();
                }
                teardown_process_gracefully(stream, child);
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

    /// Blocking disconnect used strictly on final process exit (`win.quit`) so DNS and
    /// Kill Switch firewall tables are always restored before VeloxVPN exits.
    pub fn disconnect_blocking(&mut self) {
        self.disconnect(false);
        if let Some(h) = self.pending_teardown.take() {
            let _ = h.join();
        }
    }
}

fn teardown_process_gracefully(stream: Option<TcpStream>, child: Option<Child>) {
    // 1. Ask OpenVPN nicely via management socket so `--down` restores DNS & disarms Kill Switch
    if let Some(mut s) = stream {
        let _ = s.set_write_timeout(Some(Duration::from_millis(400)));
        let _ = s.write_all(b"signal SIGTERM\n");
        let _ = s.flush();
        let _ = s.shutdown(Shutdown::Both);
    }

    // 2. Give OpenVPN up to ~2.4s to finish tearing down tun0 & running `--down`
    if let Some(mut ch) = child {
        for _ in 0..60 {
            if ch.try_wait().ok().flatten().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(40));
        }
        // Fallback force-kill if still stuck (note: returns EPERM on setuid pkexec, which is harmless)
        let _ = ch.kill();
        let _ = ch.wait();
    }
}

fn pick_ephemeral_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);
    Ok(port)
}

fn runtime_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        PathBuf::from(xdg).join("velox-vpn")
    } else {
        std::env::temp_dir().join(format!("velox-vpn-{}", libc_uid()))
    }
}

fn libc_uid() -> u32 {
    std::env::var("UID")
        .ok()
        .and_then(|u| u.parse().ok())
        .unwrap_or(1000)
}

/// Deterministic byte-level handshake for OpenVPN's management interface (`--management-hold`).
/// Handles cold-start delays after `pkexec` password entry, partial reads of `ENTER PASSWORD:`
/// (which has no trailing newline), and preserves any extra lines that arrive in the same packet
/// as `SUCCESS: password is correct` (such as `>INFO:` and `>HOLD:Waiting for hold release:0`).
fn perform_mgmt_handshake(
    stream: &mut TcpStream,
    mgmt_secret: &str,
    stop: &AtomicBool,
) -> Result<Vec<String>, String> {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    // Step 1: Wait up to 12s for `ENTER PASSWORD:` (or `>INFO:` / `>HOLD:` if passwordless)
    let mut raw_buf: Vec<u8> = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    let banner_deadline = Instant::now() + Duration::from_secs(12);
    let mut needs_password = false;

    while Instant::now() < banner_deadline && !stop.load(Ordering::SeqCst) {
        match stream.read(&mut tmp) {
            Ok(0) => return Err("Management socket closed before banner".into()),
            Ok(n) => {
                raw_buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&raw_buf);
                if text.contains("ENTER PASSWORD:") {
                    needs_password = true;
                    break;
                }
                if text.contains(">HOLD:") || text.contains(">INFO:") {
                    break;
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(format!("Management banner read error: {e}")),
        }
    }

    if stop.load(Ordering::SeqCst) {
        return Err("Cancelled".into());
    }

    let mut leftover_lines: Vec<String> = Vec::new();

    // Step 2: Send management secret and wait deterministically for `SUCCESS: password is correct`
    if needs_password {
        writeln!(stream, "{mgmt_secret}")
            .and_then(|_| stream.flush())
            .map_err(|e| format!("Failed sending management secret: {e}"))?;

        let mut auth_buf: Vec<u8> = Vec::with_capacity(512);
        let auth_deadline = Instant::now() + Duration::from_secs(10);
        let mut authed = false;

        while Instant::now() < auth_deadline && !stop.load(Ordering::SeqCst) {
            match stream.read(&mut tmp) {
                Ok(0) => return Err("Management socket closed during auth".into()),
                Ok(n) => {
                    auth_buf.extend_from_slice(&tmp[..n]);
                    let text = String::from_utf8_lossy(&auth_buf);
                    if text.contains("ERROR: password is incorrect") {
                        return Err("Management password rejected by OpenVPN".into());
                    }
                    if text.contains("SUCCESS: password is correct") {
                        authed = true;
                        // Preserve any lines that arrived in the same packet AFTER `SUCCESS:`
                        for l in text.lines() {
                            let tr = l.trim();
                            if !tr.is_empty() && !tr.contains("SUCCESS: password is correct") {
                                leftover_lines.push(tr.to_string());
                            }
                        }
                        break;
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(e) => return Err(format!("Management auth read error: {e}")),
            }
        }

        if !authed {
            return Err("Timed out waiting for OpenVPN management auth confirmation".into());
        }
    } else {
        let text = String::from_utf8_lossy(&raw_buf);
        for l in text.lines() {
            let tr = l.trim();
            if !tr.is_empty() {
                leftover_lines.push(tr.to_string());
            }
        }
    }

    // Step 3: Turn OFF persistent hold (critical so SIGUSR1 / multi-remote retries NEVER stall
    // waiting for hold release!), enable state/log/bytecount streams, and release initial hold!
    stream
        .write_all(b"hold off\nstate on\nlog on\nbytecount 1\nhold release\n")
        .and_then(|_| stream.flush())
        .map_err(|e| format!("Failed sending management init commands: {e}"))?;

    let _ = stream.set_read_timeout(Some(Duration::from_millis(350)));
    Ok(leftover_lines)
}

fn run_openvpn_session(
    profile: VpnProfile,
    creds: Option<SavedCredentials>,
    dns_guard: bool,
    kill_switch: bool,
    auto_reconnect: bool,
    bypass_apps: Vec<String>,
    stop: Arc<AtomicBool>,
    tx: Sender<VpnEvent>,
    child_slot: Arc<Mutex<Option<Child>>>,
    mgmt_slot: Arc<Mutex<Option<TcpStream>>>,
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

    if !profile.config_path.exists() {
        emit_log(
            LogLevel::Error,
            format!("Config file missing: {}", profile.config_path.display()),
        );
        let _ = tx.send(VpnEvent::StateChanged {
            profile_id,
            state: ConnectionState::Disconnected,
            just_disconnected: false,
        });
        return;
    }

    // Auto-heal any already-imported config referencing missing distro scripts like /etc/openvpn/update-resolv-conf
    strip_missing_up_down_scripts(&profile.config_path);

    let rt_dir = runtime_dir();
    if let Err(e) = fs::create_dir_all(&rt_dir) {
        emit_log(LogLevel::Error, format!("Runtime dir error: {e}"));
        return;
    }

    let port = match pick_ephemeral_port() {
        Ok(p) => p,
        Err(e) => {
            emit_log(LogLevel::Error, format!("Failed picking mgmt port: {e}"));
            return;
        }
    };

    // Random one-time management socket password (kept alive until handshake completes, auto-unlinked on drop)
    let mgmt_secret = format!(
        "vx-{:016x}{:016x}",
        rand::random::<u64>(),
        rand::random::<u64>()
    );
    let pass_file = rt_dir.join(format!("mgmt-{port}.pass"));
    if let Ok(mut f) = fs::File::create(&pass_file) {
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        let _ = writeln!(f, "{mgmt_secret}");
    }
    let _pass_guard = TempFileGuard(pass_file.clone());

    let clean_bypass = sanitize_bypass_list(&bypass_apps);
    let net_script = if dns_guard || kill_switch || !clean_bypass.is_empty() {
        if !clean_bypass.is_empty() {
            emit_log(
                LogLevel::Info,
                format!("Bypass Apps enabled for: {}", clean_bypass.join(", ")),
            );
        }
        ensure_net_helper_script(
            &rt_dir,
            dns_guard,
            kill_switch,
            &clean_bypass,
            current_uid(),
        )
        .ok()
    } else {
        None
    };

    let openvpn_bin = find_openvpn_binary();

    // Build OpenVPN command args (cross-distro compatible: OpenVPN 2.5, 2.6, 2.7)
    let mut ovpn_args: Vec<String> = vec![
        "--config".into(),
        profile.config_path.to_string_lossy().into_owned(),
        "--management".into(),
        "127.0.0.1".into(),
        port.to_string(),
        pass_file.to_string_lossy().into_owned(),
        "--management-query-passwords".into(),
        "--management-hold".into(),
        "--auth-retry".into(),
        "interact".into(),
        "--verb".into(),
        "3".into(),
    ];

    if supports_disable_dco(&openvpn_bin) {
        ovpn_args.push("--disable-dco".into());
    }

    if let Some(ref script) = net_script {
        let sp = script.to_string_lossy().into_owned();
        ovpn_args.extend([
            "--script-security".into(),
            "2".into(),
            "--up".into(),
            sp.clone(),
            "--down".into(),
            sp,
        ]);
        if kill_switch {
            emit_log(
                LogLevel::Info,
                "Firewall Kill Switch (nftables) will arm automatically on tunnel UP.".into(),
            );
        }
    }

    let use_helper = !is_root() && polkit::is_helper_installed();
    emit_log(
        LogLevel::Info,
        format!(
            "Starting {} via {} (mgmt 127.0.0.1:{})",
            profile.original_filename,
            if is_root() {
                "openvpn"
            } else if use_helper {
                "velox-vpn-helper (passwordless)"
            } else {
                "pkexec"
            },
            port
        ),
    );

    let spawn_res = if is_root() {
        Command::new(&openvpn_bin)
            .args(&ovpn_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    } else if use_helper {
        Command::new("pkexec")
            .arg(polkit::HELPER_PATH)
            .arg("openvpn")
            .args(&ovpn_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    } else {
        Command::new("pkexec")
            .arg(&openvpn_bin)
            .args(&ovpn_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    };

    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            emit_log(
                LogLevel::Error,
                format!("Could not launch openvpn/pkexec: {e}"),
            );
            let _ = tx.send(VpnEvent::StateChanged {
                profile_id,
                state: ConnectionState::Disconnected,
                just_disconnected: false,
            });
            return;
        }
    };

    // Drain stdout & stderr in lightweight background threads and capture last error line
    // so startup/pkexec errors surface immediately in the UI banner!
    let last_err_line: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    if let Some(stdout) = child.stdout.take() {
        let tx_out = tx.clone();
        let err_slot = last_err_line.clone();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let is_err = trimmed.contains("error")
                        || trimmed.contains("ERROR")
                        || trimmed.contains("Exiting")
                        || trimmed.contains("Not authorized");
                    if is_err {
                        if let Ok(mut g) = err_slot.lock() {
                            *g = Some(trimmed.to_string());
                        }
                    }
                    let _ = tx_out.send(VpnEvent::Log {
                        level: if is_err {
                            LogLevel::Error
                        } else {
                            LogLevel::Info
                        },
                        message: trimmed.to_string(),
                    });
                }
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let tx_err = tx.clone();
        let err_slot = last_err_line.clone();
        thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    if let Ok(mut g) = err_slot.lock() {
                        *g = Some(trimmed.to_string());
                    }
                    let _ = tx_err.send(VpnEvent::Log {
                        level: LogLevel::Error,
                        message: trimmed.to_string(),
                    });
                }
            }
        });
    }

    if let Ok(mut guard) = child_slot.lock() {
        *guard = Some(child);
    }

    // Wait up to 120 seconds for first-run pkexec approval + OpenVPN management socket readiness,
    // and perform the deterministic management handshake (retrying cleanly if OpenVPN momentarily
    // drops an early connection while finishing cold OpenSSL init).
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut connected_session: Option<(TcpStream, Vec<String>)> = None;
    let mut early_exit_code: Option<i32> = None;
    let mut last_handshake_err: Option<String> = None;

    while Instant::now() < deadline && !stop.load(Ordering::SeqCst) {
        if let Ok(mut guard) = child_slot.lock() {
            if let Some(ref mut ch) = *guard {
                if let Ok(Some(status)) = ch.try_wait() {
                    early_exit_code = status.code();
                    thread::sleep(Duration::from_millis(80));
                    emit_log(
                        LogLevel::Warn,
                        format!("OpenVPN/pkexec exited before connecting ({status})."),
                    );
                    break;
                }
            }
        }

        if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) {
            match perform_mgmt_handshake(&mut s, &mgmt_secret, &stop) {
                Ok(initial_lines) => {
                    connected_session = Some((s, initial_lines));
                    break;
                }
                Err(e) => {
                    last_handshake_err = Some(e.clone());
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    emit_log(
                        LogLevel::Warn,
                        format!("Retrying OpenVPN management handshake ({e})..."),
                    );
                    thread::sleep(Duration::from_millis(200));
                    continue;
                }
            }
        }
        thread::sleep(Duration::from_millis(120));
    }

    // Safe to remove one-time secret file now that handshake completed (or failed)
    drop(_pass_guard);

    let Some((mut stream, initial_lines)) = connected_session else {
        if !stop.load(Ordering::SeqCst) {
            let detail = last_err_line
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .or(last_handshake_err);
            let (msg, is_admin_err) = match early_exit_code {
                Some(126) => ("Administrator permission cancelled.".to_string(), true),
                Some(127) => (
                    format!(
                        "Administrator authentication failed (pkexec 127){}. Check your keyboard layout (EN) or wait if temporarily locked by pam_faillock.",
                        detail
                            .as_deref()
                            .map(|d| format!(": {d}"))
                            .unwrap_or_default()
                    ),
                    true,
                ),
                Some(code) => (
                    format!(
                        "OpenVPN exited before connecting (code {code}){}.",
                        detail
                            .as_deref()
                            .map(|d| format!(": {d}"))
                            .unwrap_or_default()
                    ),
                    false,
                ),
                None => (
                    detail.unwrap_or_else(|| {
                        "Timed out waiting for admin permission or OpenVPN startup.".into()
                    }),
                    true,
                ),
            };
            let _ = tx.send(VpnEvent::StartupError {
                profile_id,
                message: msg,
                is_admin_auth_error: is_admin_err,
            });
        }
        return;
    };

    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    if let Ok(mut guard) = mgmt_slot.lock() {
        *guard = stream.try_clone().ok();
    }

    let mut reader = BufReader::new(read_clone);
    let mut line_buf = String::new();
    let mut queued_lines = std::collections::VecDeque::from(initial_lines);

    let mut is_connected = false;
    let mut current_ip: Option<String> = None;
    let mut prev_in: u64 = 0;
    let mut prev_out: u64 = 0;
    let mut auth_sent = false;
    let mut auth_attempts: u32 = 0;
    let mut auth_failed = false;
    let mut last_probe = Instant::now();
    let mut consecutive_probe_failures: u32 = 0;
    let mut current_state = ConnectionState::Connecting;

    while !stop.load(Ordering::SeqCst) {
        let next_line = if let Some(queued) = queued_lines.pop_front() {
            Some(queued)
        } else {
            line_buf.clear();
            match reader.read_line(&mut line_buf) {
                Ok(0) => break, // EOF — openvpn exited
                Ok(_) => Some(line_buf.trim().to_string()),
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    None
                }
                Err(_) => break,
            }
        };

        let Some(l) = next_line else {
            continue;
        };
        if l.is_empty() {
            continue;
        }

        // Critical fix: NEVER allow OpenVPN to stall in `>HOLD:Waiting for hold release:N`
        // either on cold first-run startup OR after any SIGUSR1 / multi-remote soft restart!
        if l.starts_with(">HOLD:") {
            let _ = stream.write_all(b"hold off\nhold release\n");
            let _ = stream.flush();
            continue;
        }

        if l.starts_with(">PASSWORD:Need 'Auth'") {
            if let Some(ref c) = creds {
                if !auth_sent && auth_attempts < 4 {
                    auth_sent = true;
                    auth_attempts += 1;
                    emit_log(
                        LogLevel::Auth,
                        format!(
                            "Supplying credentials for \"{}\" over management socket",
                            c.username
                        ),
                    );
                    let u_esc = escape_mgmt_arg(&c.username);
                    let p_esc = escape_mgmt_arg(&c.password);
                    let _ = writeln!(stream, "username \"Auth\" \"{u_esc}\"");
                    let _ = writeln!(stream, "password \"Auth\" \"{p_esc}\"");
                    let _ = stream.flush();
                } else {
                    // OpenVPN asked again right away -> auth failed, break loop!
                    auth_failed = true;
                    emit_log(
                        LogLevel::Error,
                        "AUTH_FAILED: Credentials rejected. Stopping cleanly (not saved).".into(),
                    );
                    let _ = writeln!(stream, "signal SIGTERM");
                    let _ = stream.flush();
                    break;
                }
            } else {
                auth_failed = true;
                let _ = writeln!(stream, "signal SIGTERM");
                let _ = stream.flush();
                break;
            }
        } else if l.starts_with(">PASSWORD:Verification Failed") || l.contains("AUTH_FAILED") {
            auth_failed = true;
            emit_log(
                LogLevel::Error,
                "AUTH_FAILED: Server rejected username or password. Credentials NOT saved.".into(),
            );
            let _ = writeln!(stream, "signal SIGTERM");
            let _ = stream.flush();
            break;
        } else if let Some(rest) = l.strip_prefix(">STATE:") {
            // Format: timestamp,STATE_NAME,desc,local_ip,remote_ip,...
            let parts: Vec<&str> = rest.split(',').collect();
            if parts.len() >= 2 {
                let st = parts[1];
                if parts.len() >= 4 && !parts[3].is_empty() {
                    current_ip = Some(parts[3].to_string());
                }
                match st {
                    "CONNECTED" => {
                        let was_connected = is_connected;
                        is_connected = true;
                        consecutive_probe_failures = 0;
                        current_state = ConnectionState::Connected;
                        if !was_connected {
                            let _ = tx.send(VpnEvent::AuthSucceeded {
                                profile_id: profile_id.clone(),
                            });
                        }
                        let _ = tx.send(VpnEvent::StateChanged {
                            profile_id: profile_id.clone(),
                            state: ConnectionState::Connected,
                            just_disconnected: false,
                        });
                        emit_log(
                            LogLevel::Route,
                            format!(
                                "Tunnel established · IP {}",
                                current_ip.as_deref().unwrap_or("assigned")
                            ),
                        );
                    }
                    "RECONNECTING" => {
                        // Allow re-supplying credentials if a multi-remote profile with `auth-nocache`
                        // fails over to the next `<remote>` server due to a UDP/TLS timeout.
                        if !auth_failed {
                            auth_sent = false;
                        }
                        if is_connected {
                            current_state = ConnectionState::Reconnecting;
                            let _ = tx.send(VpnEvent::StateChanged {
                                profile_id: profile_id.clone(),
                                state: ConnectionState::Reconnecting,
                                just_disconnected: false,
                            });
                            emit_log(
                                LogLevel::Warn,
                                "Connection interrupted — attempting to reconnect...".into(),
                            );
                            if !auto_reconnect {
                                let _ = writeln!(stream, "signal SIGTERM");
                                let _ = stream.flush();
                                break;
                            }
                        } else {
                            // Still during initial connect (e.g. trying next server in multi-remote .ovpn)
                            emit_log(
                                LogLevel::Info,
                                "Retrying handshake / trying next remote endpoint...".into(),
                            );
                        }
                    }
                    "AUTH" | "GET_CONFIG" | "ASSIGN_IP" | "ADD_ROUTES" => {
                        emit_log(LogLevel::Tls, format!("OpenVPN stage: {st}"));
                    }
                    "EXITING" => break,
                    _ => {}
                }
            }
        } else if let Some(rest) = l.strip_prefix(">BYTECOUNT:") {
            let parts: Vec<&str> = rest.split(',').collect();
            if parts.len() == 2 {
                let bin: u64 = parts[0].parse().unwrap_or(0);
                let bout: u64 = parts[1].parse().unwrap_or(0);
                let down_bps = bin.saturating_sub(prev_in);
                let up_bps = bout.saturating_sub(prev_out);
                prev_in = bin;
                prev_out = bout;

                if is_connected {
                    // Periodic real reachability & latency health check every 4 seconds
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
                                if consecutive_probe_failures >= 2 && down_bps == 0 && up_bps < 256
                                {
                                    speed_factor = 0.0;
                                    if current_state != ConnectionState::Reconnecting {
                                        current_state = ConnectionState::Reconnecting;
                                        emit_log(
                                            LogLevel::Warn,
                                            "No internet throughput detected — attempting to reconnect...".into(),
                                        );
                                        let _ = tx.send(VpnEvent::StateChanged {
                                            profile_id: profile_id.clone(),
                                            state: ConnectionState::Reconnecting,
                                            just_disconnected: false,
                                        });
                                        if auto_reconnect {
                                            let _ = writeln!(stream, "signal SIGUSR1");
                                            let _ = stream.flush();
                                        }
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
            }
        } else if let Some(rest) = l.strip_prefix(">LOG:") {
            // Format: timestamp,flags,message
            let mut split = rest.splitn(3, ',');
            let _ts = split.next();
            let flags = split.next().unwrap_or("");
            let msg = split.next().unwrap_or(rest);
            let lvl = if flags.contains('F') || flags.contains('N') {
                LogLevel::Error
            } else if flags.contains('W') {
                LogLevel::Warn
            } else if msg.contains("TLS") || msg.contains("cipher") {
                LogLevel::Tls
            } else {
                LogLevel::Info
            };
            emit_log(lvl, msg.to_string());
        }
    }

    if auth_failed {
        let _ = tx.send(VpnEvent::AuthFailed {
            profile_id: profile_id.clone(),
            reason: "AUTH_FAILED".into(),
        });
    } else if !stop.load(Ordering::SeqCst) {
        let _ = tx.send(VpnEvent::StateChanged {
            profile_id,
            state: ConnectionState::Disconnected,
            just_disconnected: true,
        });
    }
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

fn escape_mgmt_arg(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

fn strip_missing_up_down_scripts(config_path: &std::path::Path) {
    let Ok(raw) = fs::read_to_string(config_path) else {
        return;
    };
    let mut changed = false;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        if let (Some(dir), Some(arg)) = (parts.next(), parts.next()) {
            let d = dir.to_lowercase();
            if d == "up" || d == "down" {
                let script = arg.trim_matches('"').trim_matches('\'');
                if !std::path::Path::new(script).exists() {
                    out.push(format!("# [VeloxVPN stripped missing script]: {trimmed}"));
                    changed = true;
                    continue;
                }
            }
        }
        out.push(line.to_string());
    }
    if changed {
        let _ = fs::write(config_path, out.join("\n") + "\n");
    }
}

fn supports_disable_dco(openvpn_bin: &str) -> bool {
    *SUPPORTS_DISABLE_DCO.get_or_init(|| {
        Command::new(openvpn_bin)
            .arg("--help")
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout).contains("--disable-dco")
                    || String::from_utf8_lossy(&o.stderr).contains("--disable-dco")
            })
            .unwrap_or(false)
    })
}

fn find_openvpn_binary() -> String {
    for candidate in ["/usr/bin/openvpn", "/usr/sbin/openvpn", "/sbin/openvpn"] {
        if std::path::Path::new(candidate).exists() {
            return candidate.to_string();
        }
    }
    "openvpn".to_string()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mgmt_handshake_handles_delayed_cold_start_and_preserves_hold_line() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            // Simulate cold-start delay (500ms) before OpenVPN sends ENTER PASSWORD:
            thread::sleep(Duration::from_millis(500));
            sock.write_all(b"ENTER PASSWORD:").unwrap();
            sock.flush().unwrap();

            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut pw = String::new();
            reader.read_line(&mut pw).unwrap();
            assert_eq!(pw.trim(), "vx-secret-42");

            // Send SUCCESS + >INFO + >HOLD in one combined TCP segment
            sock.write_all(
                b"SUCCESS: password is correct\r\n>INFO:OpenVPN Mgmt\r\n>HOLD:Waiting for hold release:0\r\n",
            )
            .unwrap();
            sock.flush().unwrap();

            // Verify client sends `hold off` AND `hold release`
            let mut cmds = Vec::new();
            for _ in 0..5 {
                let mut l = String::new();
                reader.read_line(&mut l).unwrap();
                cmds.push(l.trim().to_string());
            }
            assert!(cmds.iter().any(|c| c == "hold off"));
            assert!(cmds.iter().any(|c| c == "hold release"));
            assert!(cmds.iter().any(|c| c == "state on"));
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let stop = AtomicBool::new(false);
        let leftover = perform_mgmt_handshake(&mut client, "vx-secret-42", &stop).unwrap();
        assert!(leftover.iter().any(|l| l.starts_with(">HOLD:")));

        server.join().unwrap();
    }

    #[test]
    fn disconnect_returns_immediately_without_blocking_main_thread() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut eng = RealOpenVpnEngine::new(tx);
        // Spawn a child that ignores quick exit for 400ms
        let sleeper = Command::new("sleep").arg("0.4").spawn().unwrap();
        *eng.active_child.lock().unwrap() = Some(sleeper);

        let start = Instant::now();
        eng.disconnect(false);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(50),
            "disconnect() blocked main thread for {:?}",
            elapsed
        );
        eng.disconnect_blocking();
    }
}
