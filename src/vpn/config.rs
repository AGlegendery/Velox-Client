use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::storage::state::{profiles_dir, ProfileSource, VpnProfile, VpnProtocol};

#[derive(Debug, Clone)]
pub struct ParsedConfig {
    pub protocol: VpnProtocol,
    pub suggested_name: String,
    pub original_filename: String,
    pub server_host: String,
    pub server_port: u16,
    pub proto: String,
    pub cipher: String,
    pub requires_auth: bool,
    pub needs_legacy_provider: bool,
    pub uses_compression: bool,
    pub compat_notes: Vec<String>,
    pub sanitized_body: String,
    pub external_files: Vec<(String, PathBuf)>,
}

const WINDOWS_ONLY_DIRECTIVES: &[&str] = &[
    "block-outside-dns",
    "register-dns",
    "route-method",
    "win-sys",
    "windows-driver",
    "tap-sleep",
    "show-net-up",
    "dhcp-renew",
    "dhcp-release",
    "pause-exit",
];

const EXTERNAL_FILE_DIRECTIVES: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "pkcs12",
    "secret",
];

const LEGACY_OPENSSL_CIPHERS: &[&str] = &["BF-CBC", "DES-CBC", "DES-EDE3-CBC", "CAST5-CBC", "RC2"];

/// Auto-detects whether raw config text is a WireGuard INI config (`[Interface]` + `[Peer]`).
pub fn is_wireguard_text(raw: &str) -> bool {
    let mut has_iface = false;
    let mut has_peer = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.eq_ignore_ascii_case("[Interface]") {
            has_iface = true;
        } else if t.eq_ignore_ascii_case("[Peer]") {
            has_peer = true;
        }
    }
    has_iface && has_peer
}

/// Unified entry point: parses either an OpenVPN (`.ovpn`) or WireGuard (`.conf`) file!
pub fn parse_config_file(source_path: &Path) -> Result<ParsedConfig, String> {
    let raw = fs::read_to_string(source_path)
        .map_err(|e| format!("Failed to read VPN config file: {e}"))?;
    let file_name = source_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("profile.conf")
        .to_string();
    parse_config_str(&file_name, &raw, source_path.parent())
}

/// Auto-detects and parses either OpenVPN or WireGuard config text (also used for Clipboard Paste!).
pub fn parse_config_str(
    original_filename: &str,
    raw: &str,
    source_dir: Option<&Path>,
) -> Result<ParsedConfig, String> {
    if is_wireguard_text(raw) {
        parse_wireguard_str(original_filename, raw)
    } else {
        parse_ovpn_str(original_filename, raw, source_dir)
    }
}

/// Parses and validates any WireGuard `.conf` config (ProtonVPN, Mullvad, WARP, self-hosted).
pub fn parse_wireguard_str(original_filename: &str, raw: &str) -> Result<ParsedConfig, String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    let mut sec = Section::None;
    let mut has_private_key = false;
    let mut has_public_key = false;
    let mut has_preshared_key = false;
    let mut addresses: Vec<String> = Vec::new();
    let mut dns_servers: Vec<String> = Vec::new();
    let mut mtu: Option<String> = None;
    let mut endpoint_host = String::new();
    let mut endpoint_port: u16 = 51820;
    let mut allowed_ips: Vec<String> = Vec::new();
    let mut has_keepalive = false;
    let mut peer_count: usize = 0;

    let mut out_lines: Vec<String> = Vec::new();

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            out_lines.push(line.to_string());
            continue;
        }

        if trimmed.eq_ignore_ascii_case("[Interface]") {
            sec = Section::Interface;
            out_lines.push("[Interface]".into());
            continue;
        }
        if trimmed.eq_ignore_ascii_case("[Peer]") {
            sec = Section::Peer;
            peer_count += 1;
            out_lines.push("[Peer]".into());
            continue;
        }

        if let Some((k_raw, v_raw)) = trimmed.split_once('=') {
            let key = k_raw.trim();
            let val = v_raw.trim();
            let key_low = key.to_lowercase();

            match sec {
                Section::Interface => match key_low.as_str() {
                    "privatekey" => {
                        if !val.is_empty() {
                            has_private_key = true;
                        }
                        out_lines.push(format!("PrivateKey = {val}"));
                    }
                    "address" => {
                        for part in val.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                            addresses.push(part.to_string());
                        }
                        out_lines.push(format!("Address = {val}"));
                    }
                    "dns" => {
                        for part in val.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                            dns_servers.push(part.to_string());
                        }
                        out_lines.push(format!("DNS = {val}"));
                    }
                    "mtu" => {
                        mtu = Some(val.to_string());
                        out_lines.push(format!("MTU = {val}"));
                    }
                    _ => {
                        out_lines.push(line.to_string());
                    }
                },
                Section::Peer => match key_low.as_str() {
                    "publickey" => {
                        if !val.is_empty() {
                            has_public_key = true;
                        }
                        out_lines.push(format!("PublicKey = {val}"));
                    }
                    "presharedkey" => {
                        if !val.is_empty() {
                            has_preshared_key = true;
                        }
                        out_lines.push(format!("PresharedKey = {val}"));
                    }
                    "endpoint" => {
                        if endpoint_host.is_empty() {
                            if let Some((h, p)) = parse_wg_endpoint(val) {
                                endpoint_host = h;
                                endpoint_port = p;
                            }
                        }
                        out_lines.push(format!("Endpoint = {val}"));
                    }
                    "allowedips" => {
                        for part in val.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                            allowed_ips.push(part.to_string());
                        }
                        out_lines.push(format!("AllowedIPs = {val}"));
                    }
                    "persistentkeepalive" => {
                        has_keepalive = true;
                        out_lines.push(format!("PersistentKeepalive = {val}"));
                    }
                    _ => {
                        out_lines.push(line.to_string());
                    }
                },
                Section::None => {
                    out_lines.push(line.to_string());
                }
            }
        } else {
            out_lines.push(line.to_string());
        }
    }

    if !has_private_key {
        return Err("Invalid WireGuard config: missing `PrivateKey` in [Interface]".into());
    }
    if !has_public_key {
        return Err("Invalid WireGuard config: missing `PublicKey` in [Peer]".into());
    }
    if endpoint_host.is_empty() {
        return Err("Invalid WireGuard config: missing `Endpoint = host:port` in [Peer]".into());
    }

    // Add PersistentKeepalive = 25 for desktop NAT traversal if single-peer config omitted it
    if !has_keepalive && peer_count == 1 {
        out_lines.push("PersistentKeepalive = 25".into());
    }

    let mut compat_notes = Vec::new();
    let addr_preview = addresses
        .first()
        .cloned()
        .unwrap_or_else(|| "auto".into());
    compat_notes.push(format!("Kernel WireGuard tunnel · IP {addr_preview}"));

    if !dns_servers.is_empty() {
        compat_notes.push(format!(
            "Managed DNS Guard (no resolvconf needed) · {}",
            dns_servers.join(", ")
        ));
    }
    if has_preshared_key {
        compat_notes.push("Post-quantum PresharedKey layer enabled".into());
    }
    let is_full_tunnel = allowed_ips
        .iter()
        .any(|a| a == "0.0.0.0/0" || a == "::/0");
    if is_full_tunnel {
        compat_notes.push("Full-tunnel policy routing (0.0.0.0/0)".into());
    } else if !allowed_ips.is_empty() {
        compat_notes.push(format!("Split-tunnel routes: {}", allowed_ips.join(", ")));
    }
    if let Some(m) = mtu {
        compat_notes.push(format!("Custom MTU {m} preserved"));
    }
    if !has_keepalive && peer_count == 1 {
        compat_notes.push("Added PersistentKeepalive = 25 for NAT stability".into());
    }

    let suggested_name = make_friendly_name(original_filename, &endpoint_host);

    Ok(ParsedConfig {
        protocol: VpnProtocol::WireGuard,
        suggested_name,
        original_filename: original_filename.to_string(),
        server_host: endpoint_host,
        server_port: endpoint_port,
        proto: "WireGuard".into(),
        cipher: if has_preshared_key {
            "Curve25519 · PSK · ChaCha20".into()
        } else {
            "Curve25519 · ChaCha20".into()
        },
        requires_auth: false,
        needs_legacy_provider: false,
        uses_compression: false,
        compat_notes,
        sanitized_body: out_lines.join("\n") + "\n",
        external_files: Vec::new(),
    })
}

/// Parses WireGuard `Endpoint` values including IPv4 (`1.2.3.4:51820`), hostnames
/// (`nl.example.com:51820`), and bracketed IPv6 (`[2001:db8::1]:51820`).
pub fn parse_wg_endpoint(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let port = port_part.trim().parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    let port = port_str.trim().parse::<u16>().ok()?;
    let h = host.trim();
    if h.is_empty() {
        return None;
    }
    Some((h.to_string(), port))
}

/// Parses and sanitizes any .ovpn config (especially Windows-exported ones)
/// so it connects smoothly on modern Linux OpenVPN 2.6 / 2.7 + OpenSSL 3/4.
pub fn parse_ovpn_str(
    original_filename: &str,
    raw: &str,
    source_dir: Option<&Path>,
) -> Result<ParsedConfig, String> {
    let mut server_host = String::new();
    let mut server_port: u16 = 1194;
    let mut proto = "UDP".to_string();
    let mut legacy_cipher: Option<String> = None;
    let mut has_data_ciphers = false;
    let mut has_data_ciphers_fallback = false;
    let mut requires_auth = false;
    let mut uses_compression = false;
    let mut needs_legacy_provider = false;
    let mut compat_notes: Vec<String> = Vec::new();
    let mut external_files: Vec<(String, PathBuf)> = Vec::new();
    let mut out_lines: Vec<String> = Vec::new();

    let mut in_inline_block = false;
    let mut stripped_windows = Vec::new();

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();

        if trimmed.starts_with('<') && !trimmed.starts_with("</") && trimmed.ends_with('>') {
            in_inline_block = true;
            out_lines.push(line.to_string());
            continue;
        }
        if trimmed.starts_with("</") && trimmed.ends_with('>') {
            in_inline_block = false;
            out_lines.push(line.to_string());
            continue;
        }
        if in_inline_block
            || trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
        {
            out_lines.push(line.to_string());
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let directive = tokens[0].to_lowercase();

        // 1. Strip Windows-only directives that cause Linux OpenVPN to fail
        if WINDOWS_ONLY_DIRECTIVES.contains(&directive.as_str()) {
            stripped_windows.push(directive);
            out_lines.push(format!("# [VeloxVPN stripped Windows-only directive]: {trimmed}"));
            continue;
        }

        // 2. Strip conflicting management / daemon / log directives controlled by VeloxVPN
        if matches!(
            directive.as_str(),
            "management" | "management-query-passwords" | "management-hold" | "daemon"
        ) {
            out_lines.push(format!("# [VeloxVPN managed]: {trimmed}"));
            continue;
        }

        match directive.as_str() {
            "remote" => {
                if server_host.is_empty() && tokens.len() >= 2 {
                    server_host = tokens[1].to_string();
                    if tokens.len() >= 3 {
                        if let Ok(p) = tokens[2].parse::<u16>() {
                            server_port = p;
                        }
                    }
                    if tokens.len() >= 4 {
                        proto = normalize_proto(tokens[3]);
                    }
                }
                out_lines.push(line.to_string());
            }
            "port" => {
                if tokens.len() >= 2 {
                    if let Ok(p) = tokens[1].parse::<u16>() {
                        server_port = p;
                    }
                }
                out_lines.push(line.to_string());
            }
            "proto" => {
                if tokens.len() >= 2 {
                    proto = normalize_proto(tokens[1]);
                }
                out_lines.push(line.to_string());
            }
            "auth-user-pass" => {
                requires_auth = true;
                if tokens.len() > 1 {
                    compat_notes.push("Normalized auth-user-pass for secure keyring prompt".into());
                }
                out_lines.push("auth-user-pass".to_string());
            }
            "up" | "down" => {
                if tokens.len() >= 2 {
                    let script = tokens[1].trim_matches('"').trim_matches('\'');
                    if !Path::new(script).exists() {
                        compat_notes.push(format!(
                            "Removed missing script `{script}` (handled by VeloxVPN DNS Guard)"
                        ));
                        out_lines.push(format!("# [VeloxVPN stripped missing script]: {trimmed}"));
                        continue;
                    }
                }
                out_lines.push(line.to_string());
            }
            "cipher" => {
                if tokens.len() >= 2 {
                    let c = tokens[1].to_uppercase();
                    if LEGACY_OPENSSL_CIPHERS.iter().any(|lc| c.contains(lc)) {
                        needs_legacy_provider = true;
                    }
                    legacy_cipher = Some(c);
                }
                out_lines.push(format!("# [VeloxVPN mapped to data-ciphers]: {trimmed}"));
            }
            "data-ciphers" => {
                has_data_ciphers = true;
                if tokens.len() >= 2 {
                    let upper = tokens[1].to_uppercase();
                    if LEGACY_OPENSSL_CIPHERS.iter().any(|lc| upper.contains(lc)) {
                        needs_legacy_provider = true;
                    }
                }
                out_lines.push(line.to_string());
            }
            "data-ciphers-fallback" => {
                has_data_ciphers_fallback = true;
                out_lines.push(line.to_string());
            }
            "comp-lzo" | "compress" => {
                uses_compression = true;
                out_lines.push(line.to_string());
            }
            d if EXTERNAL_FILE_DIRECTIVES.contains(&d) => {
                if tokens.len() >= 2 && tokens[1] != "[inline]" {
                    let raw_ref = tokens[1].trim_matches('"').trim_matches('\'');
                    let candidate = PathBuf::from(raw_ref);
                    let resolved = if candidate.is_absolute() {
                        candidate
                    } else if let Some(dir) = source_dir {
                        dir.join(raw_ref)
                    } else {
                        candidate
                    };
                    if resolved.exists() {
                        external_files.push((d.to_string(), resolved));
                    }
                }
                out_lines.push(line.to_string());
            }
            _ => {
                out_lines.push(line.to_string());
            }
        }
    }

    if !stripped_windows.is_empty() {
        stripped_windows.sort();
        stripped_windows.dedup();
        compat_notes.push(format!(
            "Stripped Windows-only directives ({})",
            stripped_windows.join(", ")
        ));
    }

    let display_cipher = if let Some(ref lc) = legacy_cipher {
        if !has_data_ciphers {
            out_lines.push(format!(
                "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:{lc}"
            ));
        }
        if !has_data_ciphers_fallback {
            out_lines.push(format!("data-ciphers-fallback {lc}"));
        }
        let already_modern = matches!(
            lc.as_str(),
            "AES-256-GCM" | "AES-128-GCM" | "CHACHA20-POLY1305"
        );
        if already_modern {
            compat_notes.push(format!("Upgraded cipher {lc} → data-ciphers"));
            lc.clone()
        } else {
            compat_notes.push(format!("Mapped legacy cipher {lc} → data-ciphers + fallback"));
            format!("{lc} → GCM")
        }
    } else {
        "AES-256-GCM".to_string()
    };

    if needs_legacy_provider {
        out_lines.push("providers legacy default".to_string());
        compat_notes.push("Enabled OpenSSL legacy provider for older cipher".into());
    }

    if uses_compression {
        out_lines.push("allow-compression yes".to_string());
        compat_notes.push("Enabled OpenVPN 2.6/2.7 compression compatibility".into());
    }

    if server_host.is_empty() {
        return Err(
            "Invalid VPN config: missing `remote <host>` (OpenVPN) or `[Interface]/[Peer]` (WireGuard)"
                .into(),
        );
    }

    if compat_notes.is_empty() {
        compat_notes.push("Native OpenVPN 2.6/2.7 compatible · DNS guard ready".into());
    }

    let suggested_name = make_friendly_name(original_filename, &server_host);

    Ok(ParsedConfig {
        protocol: VpnProtocol::OpenVpn,
        suggested_name,
        original_filename: original_filename.to_string(),
        server_host,
        server_port,
        proto,
        cipher: display_cipher,
        requires_auth,
        needs_legacy_provider,
        uses_compression,
        compat_notes,
        sanitized_body: out_lines.join("\n") + "\n",
        external_files,
    })
}

/// Copies the sanitized config (and any external cert/key files) into
/// `~/.local/share/velox-vpn/profiles/<id>/` with strict `0600` permissions on WireGuard
/// configs (protecting `PrivateKey` on disk).
pub fn import_parsed_profile(
    parsed: &ParsedConfig,
    custom_name: Option<String>,
) -> Result<VpnProfile, String> {
    let prefix = match parsed.protocol {
        VpnProtocol::OpenVpn => "ovpn",
        VpnProtocol::WireGuard => "wg",
    };
    let id = format!(
        "{prefix}-{}-{:04x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        rand::random::<u16>()
    );
    let dir = profiles_dir().join(&id);
    fs::create_dir_all(&dir).map_err(|e| format!("Cannot create profile dir: {e}"))?;

    let mut body = parsed.sanitized_body.clone();
    for (_directive, ext_path) in &parsed.external_files {
        if let Some(fname) = ext_path.file_name() {
            let dest = dir.join(fname);
            let _ = fs::copy(ext_path, &dest);
            if let Some(orig) = ext_path.to_str() {
                if let Some(dest_str) = dest.to_str() {
                    body = body.replace(orig, dest_str);
                }
            }
        }
    }

    let filename = match parsed.protocol {
        VpnProtocol::OpenVpn => "profile.ovpn",
        VpnProtocol::WireGuard => "velox0.conf",
    };
    let config_path = dir.join(filename);
    fs::write(&config_path, body).map_err(|e| format!("Failed saving profile config: {e}"))?;
    let _ = fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600));

    let name = custom_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| parsed.suggested_name.clone());

    Ok(VpnProfile {
        id,
        name,
        protocol: parsed.protocol,
        source: ProfileSource::Default,
        pinned: false,
        original_filename: parsed.original_filename.clone(),
        config_path,
        server_host: parsed.server_host.clone(),
        server_port: parsed.server_port,
        proto: parsed.proto.clone(),
        cipher: parsed.cipher.clone(),
        requires_auth: parsed.requires_auth,
        has_saved_credentials: false,
        saved_username_hint: None,
        compat_notes: parsed.compat_notes.clone(),
        is_simulated: false,
        country_code: None,
        last_ping_ms: None,
        load_pct: None,
        proton_server_key: None,
    })
}

fn normalize_proto(raw: &str) -> String {
    let up = raw.to_uppercase();
    if up.starts_with("TCP") {
        "TCP".into()
    } else {
        "UDP".into()
    }
}

fn make_friendly_name(filename: &str, host: &str) -> String {
    let stem = filename
        .trim_end_matches(".ovpn")
        .trim_end_matches(".OVPN")
        .trim_end_matches(".conf")
        .trim_end_matches(".CONF")
        .trim_end_matches(".wg")
        .replace(['_', '-'], " ");
    let clean = stem.trim();
    if clean.is_empty() {
        return host.to_string();
    }
    clean
        .split_whitespace()
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_windows_ovpn_for_linux_openvpn_2_7() {
        let windows_cfg = r#"
client
dev tun
proto udp
remote vpn.example.com 1194
cipher BF-CBC
comp-lzo
block-outside-dns
register-dns
route-method exe
auth-user-pass C:\Users\Ali\creds.txt
<ca>
-----BEGIN CERTIFICATE-----
FAKECERT
-----END CERTIFICATE-----
</ca>
"#;
        let parsed = parse_config_str("de-frankfurt-win.ovpn", windows_cfg, None).unwrap();
        assert_eq!(parsed.protocol, VpnProtocol::OpenVpn);
        assert_eq!(parsed.server_host, "vpn.example.com");
        assert_eq!(parsed.server_port, 1194);
        assert_eq!(parsed.proto, "UDP");
        assert!(parsed.requires_auth);
        assert!(parsed.needs_legacy_provider);
        assert!(parsed.uses_compression);

        assert!(parsed.sanitized_body.contains("data-ciphers AES-256-GCM"));
        assert!(parsed.sanitized_body.contains("data-ciphers-fallback BF-CBC"));
        assert!(parsed.sanitized_body.contains("providers legacy default"));
        assert!(parsed.sanitized_body.contains("allow-compression yes"));
        assert!(parsed.sanitized_body.contains("\nauth-user-pass\n"));
        assert!(!parsed.sanitized_body.contains("\nblock-outside-dns"));
    }

    #[test]
    fn parses_wireguard_conf_with_ipv4_and_ipv6_endpoints() {
        let wg_cfg = r#"
[Interface]
PrivateKey = YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=
Address = 10.2.0.2/32, fc00:bbbb:bbbb:bb01::1/128
DNS = 10.2.0.1, 1.1.1.1
MTU = 1420

[Peer]
PublicKey = YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=
PresharedKey = Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = nl-free-101.protonvpn.net:51820
"#;
        let parsed = parse_config_str("proton-nl-wg.conf", wg_cfg, None).unwrap();
        assert_eq!(parsed.protocol, VpnProtocol::WireGuard);
        assert_eq!(parsed.server_host, "nl-free-101.protonvpn.net");
        assert_eq!(parsed.server_port, 51820);
        assert!(!parsed.requires_auth);
        assert!(parsed.cipher.contains("PSK"));
        assert!(parsed.sanitized_body.contains("PersistentKeepalive = 25"));

        // IPv6 bracketed endpoint
        assert_eq!(
            parse_wg_endpoint("[2001:db8::42]:51820"),
            Some(("2001:db8::42".into(), 51820))
        );
    }

    #[test]
    fn rejects_invalid_configs() {
        let bad_ovpn = "client\ndev tun\nproto udp\n";
        assert!(parse_config_str("broken.ovpn", bad_ovpn, None).is_err());

        let bad_wg = "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nEndpoint = 1.2.3.4:51820\n";
        assert!(parse_config_str("broken.conf", bad_wg, None).is_err());
    }
}
