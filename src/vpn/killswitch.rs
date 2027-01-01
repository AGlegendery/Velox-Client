use std::process::{Command, Stdio};

use crate::system::polkit;

pub const NFT_TABLE_NAME: &str = "velox_killswitch";

/// Generates a clean, fail-safe nftables ruleset blocking all non-VPN IPv4 & IPv6 traffic
/// while preserving loopback (for OpenVPN management socket), tunnel interfaces, local LAN/DHCP,
/// and the VPN remote endpoint itself so keepalives & reconnects succeed cleanly.
pub fn render_nft_ruleset(
    iface: &str,
    trusted_ip: Option<&str>,
    trusted_port: Option<u16>,
    proto: &str,
) -> String {
    let clean_iface = if iface.is_empty() { "tun0" } else { iface };
    let clean_proto = if proto.to_lowercase().starts_with("tcp") {
        "tcp"
    } else {
        "udp"
    };

    let endpoint_rule = match (trusted_ip, trusted_port) {
        (Some(ip), Some(port)) if !ip.is_empty() && port > 0 => {
            if ip.contains(':') {
                format!("        ip6 daddr {ip} {clean_proto} dport {port} accept\n")
            } else {
                format!("        ip daddr {ip} {clean_proto} dport {port} accept\n")
            }
        }
        (Some(ip), None) if !ip.is_empty() => {
            if ip.contains(':') {
                format!("        ip6 daddr {ip} accept\n")
            } else {
                format!("        ip daddr {ip} accept\n")
            }
        }
        _ => String::new(),
    };

    format!(
        "table inet {NFT_TABLE_NAME} {{\n\
         \x20   chain output {{\n\
         \x20       type filter hook output priority 0; policy drop;\n\
         \x20       oifname \"lo\" accept\n\
         \x20       oifname \"{clean_iface}\" accept\n\
         \x20       oifname \"tun*\" accept\n\
         \x20       oifname \"tap*\" accept\n\
         \x20       ct state established,related accept\n\
         \x20       meta mark 0x51830 accept\n\
         {endpoint_rule}\
         \x20       ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} accept\n\
         \x20       ip6 daddr {{ fe80::/10, fc00::/7 }} accept\n\
         \x20       udp dport {{ 67, 68 }} accept\n\
         \x20   }}\n\
         }}\n"
    )
}

/// Emergency kill-switch reset callable via CLI (`velox-vpn --disable-killswitch`) or App Menu
/// in case an unexpected crash left the firewall table armed.
pub fn emergency_disable_killswitch() -> Result<(), String> {
    let nft_bin = find_nft_binary();
    let is_root = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false);

    let script = format!(
        "if command -v {nft_bin} >/dev/null 2>&1; then \
            {nft_bin} delete table inet {NFT_TABLE_NAME} 2>/dev/null || true; \
            {nft_bin} delete table inet velox_bypass 2>/dev/null || true; \
         fi; \
         if command -v ip >/dev/null 2>&1; then \
            ip -4 rule del fwmark 0x51830 lookup 51830 2>/dev/null || true; \
            ip -4 route flush table 51830 2>/dev/null || true; \
            ip -6 rule del fwmark 0x51830 lookup 51830 2>/dev/null || true; \
            ip -6 route flush table 51830 2>/dev/null || true; \
         fi; \
         if command -v iptables >/dev/null 2>&1; then \
            iptables -D OUTPUT -j VELOX_KS 2>/dev/null || true; \
            iptables -F VELOX_KS 2>/dev/null || true; \
            iptables -X VELOX_KS 2>/dev/null || true; \
         fi"
    );

    let status = if is_root {
        Command::new("sh")
            .args(["-c", &script])
            .stdin(Stdio::null())
            .status()
    } else if polkit::is_helper_installed() {
        Command::new("pkexec")
            .args([polkit::HELPER_PATH, "reset-killswitch"])
            .stdin(Stdio::null())
            .status()
    } else {
        Command::new("pkexec")
            .args(["/bin/sh", "-c", &script])
            .stdin(Stdio::null())
            .status()
    }
    .map_err(|e| format!("Failed invoking firewall cleanup: {e}"))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("Kill switch cleanup exited with {status}"))
    }
}

fn find_nft_binary() -> &'static str {
    for p in ["/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft"] {
        if std::path::Path::new(p).exists() {
            return p;
        }
    }
    "nft"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_ipv4_and_ipv6_nft_rulesets() {
        let v4 = render_nft_ruleset("tun0", Some("134.82.69.10"), Some(4569), "udp");
        assert!(v4.contains("table inet velox_killswitch"));
        assert!(v4.contains("policy drop;"));
        assert!(v4.contains("oifname \"lo\" accept"));
        assert!(v4.contains("oifname \"tun0\" accept"));
        assert!(v4.contains("ip daddr 134.82.69.10 udp dport 4569 accept"));

        let v6 = render_nft_ruleset("tun0", Some("2001:db8::1"), Some(443), "tcp-client");
        assert!(v6.contains("ip6 daddr 2001:db8::1 tcp dport 443 accept"));
    }
}
