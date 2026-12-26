use std::fs;
use std::path::{Path, PathBuf};

use crate::storage::state::{profiles_dir, VpnProfile};

#[derive(Debug, Clone)]
pub struct ParsedOvpn {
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

/// Parses and sanitizes any .ovpn config (especially Windows-exported ones)
/// so it connects smoothly on modern Linux OpenVPN 2.6 / 2.7 + OpenSSL 3/4.
pub fn parse_ovpn_file(source_path: &Path) -> Result<ParsedOvpn, String> {
    let raw = fs::read_to_string(source_path)
        .map_err(|e| format!("Failed to read .ovpn file: {e}"))?;
    let file_name = source_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("profile.ovpn")
        .to_string();
    parse_ovpn_str(&file_name, &raw, source_path.parent())
}

pub fn parse_ovpn_str(
    original_filename: &str,
    raw: &str,
    source_dir: Option<&Path>,
) -> Result<ParsedOvpn, String> {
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
        if in_inline_block || trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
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
                // Windows configs often contain broken local paths like `auth-user-pass C:\...`
                if tokens.len() > 1 {
                    compat_notes.push("Normalized auth-user-pass for secure keyring prompt".into());
                }
                out_lines.push("auth-user-pass".to_string());
            }
            "up" | "down" => {
                // Distro-specific DNS scripts (e.g. /etc/openvpn/update-resolv-conf in ProtonVPN configs)
                // frequently don't exist on Arch/Fedora and cause OpenVPN to fail on connect!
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
                // Keep directive intact, but record referenced external files so we can copy them!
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

    // OpenVPN 2.6/2.7 compatibility: map legacy `cipher X` to `data-ciphers` + `data-ciphers-fallback`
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
        return Err("Invalid .ovpn config: missing `remote <host>` directive".into());
    }

    if compat_notes.is_empty() {
        compat_notes.push("Native OpenVPN 2.6/2.7 compatible · DNS guard ready".into());
    }

    let suggested_name = make_friendly_name(original_filename, &server_host);

    Ok(ParsedOvpn {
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

/// Copies the sanitized .ovpn (and any external cert/key files) into
/// `~/.local/share/velox-vpn/profiles/<id>/` so the profile keeps working even if
/// the user cleans up `~/Downloads`.
pub fn import_parsed_profile(
    parsed: &ParsedOvpn,
    custom_name: Option<String>,
) -> Result<VpnProfile, String> {
    let id = format!(
        "ovpn-{}-{:04x}",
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

    let config_path = dir.join("profile.ovpn");
    fs::write(&config_path, body).map_err(|e| format!("Failed saving profile config: {e}"))?;

    let name = custom_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| parsed.suggested_name.clone());

    Ok(VpnProfile {
        id,
        name,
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
        let parsed = parse_ovpn_str("de-frankfurt-win.ovpn", windows_cfg, None).unwrap();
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
        assert!(!parsed.sanitized_body.contains("\nregister-dns"));
        assert!(!parsed.sanitized_body.contains("\nroute-method"));
    }

    #[test]
    fn rejects_config_without_remote() {
        let bad = "client\ndev tun\nproto udp\n";
        assert!(parse_ovpn_str("broken.ovpn", bad, None).is_err());
    }
}
