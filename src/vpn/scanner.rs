//! Geo-IP Iran IPv6 filter & hardware-scaled multi-worker (4..=24) ProtonVPN server scanner.
//! Tests server reachability directly through the user's real network filter (never via proxy),
//! discards blocked/dead gateways, and sorts reachable servers strictly fastest -> slowest.

use std::collections::VecDeque;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::proton::api::{
    fetch_logical_servers, filter_servers_for_plan_and_network, lab_demo_logical_servers,
    ProtonServerCandidate, ProtonSessionSecrets,
};
use crate::storage::state::ProtonAccountMeta;

pub const MIN_SCAN_WORKERS: usize = 4;
pub const MAX_SCAN_WORKERS: usize = 24;

/// Official ProtonVPN TCP gateway ports probed for reachability & RTT measurement.
const PROBE_TCP_PORTS: &[u16] = &[443, 8443, 7770];
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(1400);
const PROBE_RST_CHECK_WINDOW: Duration = Duration::from_millis(55);

#[derive(Debug, Clone)]
pub struct ScannedServer {
    pub candidate: ProtonServerCandidate,
    pub latency_ms: u32,
    pub reachable_tcp_port: u16,
}

#[derive(Debug, Clone)]
pub enum ScanStage {
    DetectingLocation,
    FetchingServers,
    Scanning {
        total: usize,
        workers: usize,
        ipv6_removed: usize,
        iran_filter_active: bool,
    },
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    Stage(ScanStage),
    Progress {
        tested: usize,
        total: usize,
        reachable: usize,
        best_ms: Option<u32>,
    },
    Finished {
        results: Vec<ScannedServer>,
        detected_country: Option<String>,
        ipv6_removed: usize,
        iran_filter_active: bool,
        updated_tier: Option<u8>,
        updated_plan_title: Option<String>,
        updated_secrets: Option<ProtonSessionSecrets>,
    },
    Error(String),
}

/// Scales scanner worker count smoothly from 4 to 24 based on CPU logical cores.
pub fn compute_worker_count(logical_cores: usize) -> usize {
    logical_cores
        .saturating_mul(2)
        .clamp(MIN_SCAN_WORKERS, MAX_SCAN_WORKERS)
}

pub fn recommended_worker_count() -> usize {
    let cores = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    compute_worker_count(cores)
}

pub fn is_iran_country(country: Option<&str>) -> bool {
    country
        .map(|c| c.trim().eq_ignore_ascii_case("IR"))
        .unwrap_or(false)
}

/// Detects the user's current public IP ISO-2 country code directly over their real internet
/// (explicitly bypassing proxies so Iran ISPs are detected accurately even when an API proxy is set).
pub fn detect_public_country_direct() -> Option<String> {
    // 1. https://api.country.is/ -> {"ip":"...","country":"IR"}
    if let Some(body) = curl_direct_text("https://api.country.is/", 4) {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
            if let Some(cc) = json.get("country").and_then(|v| v.as_str()) {
                let clean = cc.trim().to_ascii_uppercase();
                if clean.len() == 2 && clean.bytes().all(|b| b.is_ascii_uppercase()) {
                    return Some(clean);
                }
            }
        }
    }

    // 2. https://ipinfo.io/country -> "IR\n"
    for url in ["https://ipinfo.io/country", "https://ifconfig.co/country-iso"] {
        if let Some(body) = curl_direct_text(url, 4) {
            let clean = body.trim().to_ascii_uppercase();
            if clean.len() == 2 && clean.bytes().all(|b| b.is_ascii_uppercase()) {
                return Some(clean);
            }
        }
    }
    None
}

fn curl_direct_text(url: &str, max_secs: u64) -> Option<String> {
    let out = Command::new("curl")
        .args([
            "-sS",
            "--noproxy",
            "*",
            "--connect-timeout",
            "3",
            "--max-time",
            &max_secs.to_string(),
            url,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Probes real reachability & handshake RTT against a Proton server gateway IP.
/// Returns `Some((rtt_ms, reachable_port))` if reachable and not immediately DPI-reset.
pub fn probe_gateway_reachability(entry_ip: &str) -> Option<(u32, u16)> {
    let ip: IpAddr = entry_ip.trim().parse().ok()?;
    for &port in PROBE_TCP_PORTS {
        let addr = SocketAddr::new(ip, port);
        if let Some(rtt1) = single_tcp_probe(addr) {
            // Take a quick second sample so transient jitter doesn't distort fastest->slowest ranking
            let rtt2 = single_tcp_probe(addr).unwrap_or(rtt1);
            let best = rtt1.min(rtt2).max(1);
            return Some((best, port));
        }
    }
    None
}

fn single_tcp_probe(addr: SocketAddr) -> Option<u32> {
    let started = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, PROBE_CONNECT_TIMEOUT).ok()?;
    let elapsed_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    let _ = stream.set_nodelay(true);

    // Quick DPI-RST check: healthy Proton OpenVPN TCP ports wait silently for client tls-crypt
    // handshake; forged DPI reset boxes immediately emit RST or EOF.
    let _ = stream.set_read_timeout(Some(PROBE_RST_CHECK_WINDOW));
    let mut peek_buf = [0u8; 1];
    match stream.read(&mut peek_buf) {
        // Immediate EOF (FIN) or ConnectionReset indicates DPI/firewall interception
        Ok(0) => return None,
        Err(ref e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            return None;
        }
        // TimedOut / WouldBlock (server waiting for our handshake) or valid server banner => ALIVE!
        _ => {}
    }

    Some(elapsed_ms.max(1))
}

/// Sorts reachable scanned servers strictly from fastest to slowest (lowest RTT first,
/// then lowest server load %, then deterministic logical server name).
pub fn sort_scanned_servers_fastest_first(servers: &mut [ScannedServer]) {
    servers.sort_by(|a, b| {
        a.latency_ms
            .cmp(&b.latency_ms)
            .then_with(|| a.candidate.load_pct.cmp(&b.candidate.load_pct))
            .then_with(|| a.candidate.logical_name.cmp(&b.candidate.logical_name))
    });
}

/// Spawns a non-blocking background scan pipeline:
/// 1. Detects public IP country (if `IR` or forced -> strips ALL IPv6 servers!)
/// 2. Fetches live Proton logical servers (filtered strictly by Free vs Plus/Pro `max_tier`)
/// 3. Spawns `4..=24` hardware-scaled parallel workers testing reachability & RTT
/// 4. Sorts reachable servers fastest -> slowest and emits live progress + final results.
pub fn start_proton_server_scan(
    account: ProtonAccountMeta,
    mut secrets: ProtonSessionSecrets,
    force_iran_ipv6_filter: bool,
    cancel_flag: Arc<AtomicBool>,
    tx: mpsc::Sender<ScanEvent>,
) {
    thread::spawn(move || {
        let workers = recommended_worker_count();

        // Step 1: Detect real physical IP location (direct, non-proxied)
        let _ = tx.send(ScanEvent::Stage(ScanStage::DetectingLocation));
        let detected_country = if account.is_lab_demo {
            Some("IR".to_string())
        } else {
            detect_public_country_direct()
        };
        let iran_filter_active =
            force_iran_ipv6_filter || is_iran_country(detected_country.as_deref());

        if cancel_flag.load(Ordering::Relaxed) {
            let _ = tx.send(ScanEvent::Finished {
                results: Vec::new(),
                detected_country,
                ipv6_removed: 0,
                iran_filter_active,
                updated_tier: None,
                updated_plan_title: None,
                updated_secrets: None,
            });
            return;
        }

        // Step 2: Fetch logical servers from Proton API (or lab demo dataset)
        let _ = tx.send(ScanEvent::Stage(ScanStage::FetchingServers));
        let (logicals, updated_tier, updated_plan_title, updated_secrets) = if account.is_lab_demo {
            (lab_demo_logical_servers(), None, None, None)
        } else {
            match fetch_logical_servers(&mut secrets, account.proxy_url.as_deref()) {
                Ok((list, tier, title)) => (list, tier, title, Some(secrets.clone())),
                Err(e) => {
                    let _ = tx.send(ScanEvent::Error(e));
                    return;
                }
            }
        };

        let effective_tier = updated_tier.unwrap_or(account.max_tier);
        let (candidates, ipv6_removed) =
            filter_servers_for_plan_and_network(&logicals, effective_tier, iran_filter_active);

        let total = candidates.len();
        let actual_workers = workers.min(total.max(1));

        let _ = tx.send(ScanEvent::Stage(ScanStage::Scanning {
            total,
            workers: actual_workers,
            ipv6_removed,
            iran_filter_active,
        }));

        if total == 0 {
            let _ = tx.send(ScanEvent::Finished {
                results: Vec::new(),
                detected_country,
                ipv6_removed,
                iran_filter_active,
                updated_tier,
                updated_plan_title,
                updated_secrets,
            });
            return;
        }

        // Step 3: Fan out across hardware-scaled worker pool (4..=24 workers)
        let queue = Arc::new(Mutex::new(VecDeque::from(candidates)));
        let found = Arc::new(Mutex::new(Vec::<ScannedServer>::new()));
        let tested_count = Arc::new(AtomicUsize::new(0));
        let reachable_count = Arc::new(AtomicUsize::new(0));
        let best_ms_atomic = Arc::new(AtomicUsize::new(usize::MAX));
        let is_lab = account.is_lab_demo;

        let mut handles = Vec::with_capacity(actual_workers);
        for _ in 0..actual_workers {
            let q = Arc::clone(&queue);
            let f = Arc::clone(&found);
            let tested = Arc::clone(&tested_count);
            let reach = Arc::clone(&reachable_count);
            let best_a = Arc::clone(&best_ms_atomic);
            let cancel = Arc::clone(&cancel_flag);
            let ev_tx = tx.clone();

            handles.push(thread::spawn(move || {
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let next_cand = {
                        let mut guard = q.lock().unwrap();
                        guard.pop_front()
                    };
                    let Some(cand) = next_cand else {
                        break;
                    };

                    let probe_res = if is_lab {
                        simulate_lab_probe(&cand)
                    } else {
                        probe_gateway_reachability(&cand.entry_ip)
                    };

                    if let Some((rtt_ms, port)) = probe_res {
                        {
                            let mut guard = f.lock().unwrap();
                            guard.push(ScannedServer {
                                candidate: cand,
                                latency_ms: rtt_ms,
                                reachable_tcp_port: port,
                            });
                        }
                        reach.fetch_add(1, Ordering::Relaxed);
                        let ms_u = rtt_ms as usize;
                        let mut cur = best_a.load(Ordering::Relaxed);
                        while ms_u < cur {
                            match best_a.compare_exchange_weak(
                                cur,
                                ms_u,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            ) {
                                Ok(_) => break,
                                Err(actual) => cur = actual,
                            }
                        }
                    }

                    let t_now = tested.fetch_add(1, Ordering::Relaxed) + 1;
                    let r_now = reach.load(Ordering::Relaxed);
                    let b_raw = best_a.load(Ordering::Relaxed);
                    let best_ms = if b_raw == usize::MAX {
                        None
                    } else {
                        Some(b_raw as u32)
                    };
                    let _ = ev_tx.send(ScanEvent::Progress {
                        tested: t_now,
                        total,
                        reachable: r_now,
                        best_ms,
                    });
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }

        let mut results = found.lock().unwrap().clone();
        sort_scanned_servers_fastest_first(&mut results);

        let _ = tx.send(ScanEvent::Finished {
            results,
            detected_country,
            ipv6_removed,
            iran_filter_active,
            updated_tier,
            updated_plan_title,
            updated_secrets,
        });
    });
}

fn simulate_lab_probe(cand: &ProtonServerCandidate) -> Option<(u32, u16)> {
    thread::sleep(Duration::from_millis(110));
    // Simulate a couple of ISP-blocked gateways and realistic RTT spread across regions
    if cand.logical_name.contains("US-FREE") {
        return None;
    }
    let ms = match cand.country_code.as_str() {
        "TR" => 36,
        "RO" => 48,
        "DE" => 54,
        "CH" => 61,
        "NL" => 67,
        "SE" => 78,
        "JP" => 184,
        _ => 95,
    };
    Some((ms, 443))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn worker_count_scales_with_hardware_clamped_4_to_24() {
        assert_eq!(compute_worker_count(1), 4);
        assert_eq!(compute_worker_count(2), 4);
        assert_eq!(compute_worker_count(4), 8);
        assert_eq!(compute_worker_count(6), 12);
        assert_eq!(compute_worker_count(8), 16);
        assert_eq!(compute_worker_count(12), 24);
        assert_eq!(compute_worker_count(64), 24);
    }

    #[test]
    fn iran_country_detection_is_case_insensitive() {
        assert!(is_iran_country(Some("IR")));
        assert!(is_iran_country(Some(" ir ")));
        assert!(!is_iran_country(Some("DE")));
        assert!(!is_iran_country(None));
    }

    #[test]
    fn sorts_scanned_servers_fastest_to_slowest_with_load_tiebreaker() {
        let mk = |name: &str, ms: u32, load: u8| ScannedServer {
            candidate: ProtonServerCandidate {
                logical_name: name.into(),
                country_code: "DE".into(),
                city: "Frankfurt".into(),
                tier: 0,
                features: 0,
                load_pct: load,
                entry_ip: "1.2.3.4".into(),
                x25519_public_key: "key".into(),
            },
            latency_ms: ms,
            reachable_tcp_port: 443,
        };

        let mut list = vec![
            mk("SLOW#1", 190, 10),
            mk("MED-HEAVY#2", 62, 85),
            mk("FAST#3", 38, 40),
            mk("MED-LIGHT#4", 62, 15),
        ];
        sort_scanned_servers_fastest_first(&mut list);

        let names: Vec<&str> = list
            .iter()
            .map(|s| s.candidate.logical_name.as_str())
            .collect();
        assert_eq!(names, vec!["FAST#3", "MED-LIGHT#4", "MED-HEAVY#2", "SLOW#1"]);
    }

    #[test]
    fn tcp_probe_detects_live_listener_and_rejects_immediate_eof() {
        // Live silent listener (simulates healthy OpenVPN TCP server awaiting client handshake)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            if let Ok((_sock, _)) = listener.accept() {
                thread::sleep(Duration::from_millis(200));
            }
        });
        let rtt = single_tcp_probe(addr);
        let _ = handle.join();
        assert!(rtt.is_some(), "Healthy waiting TCP server must pass probe");

        // Immediate-close listener (simulates DPI FIN/reset interceptor)
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let handle2 = thread::spawn(move || {
            if let Ok((sock, _)) = listener2.accept() {
                drop(sock);
            }
        });
        let rtt2 = single_tcp_probe(addr2);
        let _ = handle2.join();
        assert!(rtt2.is_none(), "Immediate FIN/EOF must be rejected as filtered");
    }
}
