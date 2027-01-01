use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledApp {
    pub name: String,
    pub binary: String,
    pub icon: String,
}

/// Hard safety blocklist of system/desktop/VPN binaries that must NEVER be bypassed
/// so per-app split tunneling can never break the OS, compositor, D-Bus, or VPN engine.
pub const BLOCKED_SYSTEM_BINARIES: &[&str] = &[
    "velox-vpn",
    "velox-vpn-helper",
    "openvpn",
    "wg",
    "wg-quick",
    "systemd",
    "dbus-daemon",
    "dbus-broker",
    "polkitd",
    "networkmanager",
    "systemd-resolved",
    "systemd-networkd",
    "hyprland",
    "kwin_wayland",
    "kwin_x11",
    "gnome-shell",
    "sway",
    "niri",
    "xwayland",
    "sshd",
    "pipewire",
    "wireplumber",
];

pub fn is_blocked_system_binary(bin: &str) -> bool {
    let low = bin.trim().to_lowercase();
    low.is_empty() || BLOCKED_SYSTEM_BINARIES.contains(&low.as_str())
}

/// Normalizes a binary name for storage/matching (`lowercase`, safe ASCII chars only).
pub fn normalize_binary_name(raw: &str) -> Option<String> {
    let base = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .rsplit('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if base.is_empty() || base.len() > 64 {
        return None;
    }
    if !base
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'))
    {
        return None;
    }
    if is_blocked_system_binary(&base) {
        return None;
    }
    Some(base)
}

/// Extracts a clean executable basename from a Freedesktop `.desktop` `Exec=` line.
/// Handles quotes, `env VAR=val ...`, `flatpak run <app-id>`, paths, and field codes (`%U`, `%f`).
pub fn extract_exec_binary(exec_line: &str) -> Option<String> {
    let tokens = split_shell_words(exec_line);
    if tokens.is_empty() {
        return None;
    }

    let mut i = 0;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        let base = t.rsplit('/').next().unwrap_or(t);
        if base == "env" {
            i += 1;
            continue;
        }
        // Skip KEY=VALUE env assignments after `env` or directly before command
        if t.contains('=') && !t.starts_with('-') && !t.starts_with('/') {
            i += 1;
            continue;
        }
        if base == "flatpak" {
            // Look for `flatpak run [--opt] <app-id>`
            if let Some(run_pos) = tokens[i + 1..].iter().position(|x| x == "run") {
                for cand in &tokens[i + 1 + run_pos + 1..] {
                    if !cand.starts_with('-') && !cand.starts_with('%') {
                        return normalize_binary_name(cand);
                    }
                }
            }
            return None;
        }
        if matches!(base, "sh" | "bash" | "dash" | "pkexec" | "sudo") {
            return None;
        }
        if t.starts_with('%') {
            return None;
        }
        return normalize_binary_name(t);
    }
    None
}

fn split_shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Discovers user-visible installed desktop applications from XDG `.desktop` directories,
/// deduplicated by lowercase binary basename and filtered against `BLOCKED_SYSTEM_BINARIES`.
pub fn discover_installed_apps() -> Vec<InstalledApp> {
    let mut dirs_to_scan: Vec<PathBuf> = Vec::new();
    if let Some(data_local) = dirs::data_local_dir() {
        dirs_to_scan.push(data_local.join("applications"));
    }
    dirs_to_scan.push(PathBuf::from("/usr/share/applications"));
    dirs_to_scan.push(PathBuf::from("/usr/local/share/applications"));
    dirs_to_scan.push(PathBuf::from("/var/lib/flatpak/exports/share/applications"));

    let mut seen: HashSet<String> = HashSet::new();
    let mut apps: Vec<InstalledApp> = Vec::new();

    for dir in dirs_to_scan {
        collect_desktop_apps_from_dir(&dir, &mut seen, &mut apps);
    }

    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps
}

fn collect_desktop_apps_from_dir(
    dir: &Path,
    seen: &mut HashSet<String>,
    out: &mut Vec<InstalledApp>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some(app) = parse_desktop_entry(&content) {
            if seen.insert(app.binary.clone()) {
                out.push(app);
            }
        }
    }
}

fn parse_desktop_entry(content: &str) -> Option<InstalledApp> {
    let mut in_main = false;
    let mut name: Option<String> = None;
    let mut exec_line: Option<String> = None;
    let mut icon: Option<String> = None;
    let mut is_app = true;
    let mut hidden = false;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_main = line == "[Desktop Entry]";
            continue;
        }
        if !in_main {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "Type" => {
                    is_app = val == "Application";
                }
                "NoDisplay" | "Hidden" => {
                    if val.eq_ignore_ascii_case("true") {
                        hidden = true;
                    }
                }
                "Name" => {
                    if name.is_none() && !val.is_empty() {
                        name = Some(val.to_string());
                    }
                }
                "Exec" => {
                    if exec_line.is_none() && !val.is_empty() {
                        exec_line = Some(val.to_string());
                    }
                }
                "Icon" => {
                    if icon.is_none() && !val.is_empty() {
                        icon = Some(val.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    if !is_app || hidden {
        return None;
    }
    let name = name?;
    let binary = extract_exec_binary(&exec_line?)?;
    Some(InstalledApp {
        name,
        binary,
        icon: icon.unwrap_or_else(|| "application-x-executable-symbolic".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_binary_from_diverse_desktop_exec_lines() {
        assert_eq!(
            extract_exec_binary("/usr/lib/firefox/firefox %u"),
            Some("firefox".into())
        );
        assert_eq!(
            extract_exec_binary("\"/opt/Google Chrome/chrome\" --new-window %U"),
            Some("chrome".into())
        );
        assert_eq!(
            extract_exec_binary("env MESA_GL_VERSION_OVERRIDE=4.5 /usr/bin/discord %u"),
            Some("discord".into())
        );
        assert_eq!(
            extract_exec_binary("flatpak run --branch=stable org.telegram.desktop %u"),
            Some("org.telegram.desktop".into())
        );
        assert_eq!(extract_exec_binary("velox-vpn"), None);
        assert_eq!(extract_exec_binary("/usr/bin/openvpn --config a.ovpn"), None);
        assert_eq!(extract_exec_binary("sh -c 'echo hi'"), None);
    }

    #[test]
    fn blocks_critical_system_and_vpn_binaries() {
        assert!(is_blocked_system_binary("velox-vpn"));
        assert!(is_blocked_system_binary("OpenVPN"));
        assert!(is_blocked_system_binary("systemd-resolved"));
        assert!(is_blocked_system_binary("Hyprland"));
        assert!(is_blocked_system_binary(""));
        assert!(!is_blocked_system_binary("firefox"));
        assert!(!is_blocked_system_binary("telegram-desktop"));
    }
}
