use std::fs;
use std::path::{Path, PathBuf};

/// Returns the standard XDG autostart desktop file path (`~/.config/autostart/velox-vpn.desktop`).
pub fn autostart_desktop_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("autostart")
        .join("velox-vpn.desktop")
}

pub fn is_enabled() -> bool {
    is_enabled_at(&autostart_desktop_path())
}

pub fn is_enabled_at(path: &Path) -> bool {
    path.exists()
}

pub fn set_enabled(enabled: bool, start_minimized: bool) -> Result<(), String> {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .unwrap_or_else(|| "velox-vpn".to_string());
    set_enabled_at(&autostart_desktop_path(), enabled, &exe, start_minimized)
}

pub fn set_enabled_at(
    path: &Path,
    enabled: bool,
    exec_path: &str,
    start_minimized: bool,
) -> Result<(), String> {
    if !enabled {
        if path.exists() {
            fs::remove_file(path)
                .map_err(|e| format!("Failed removing autostart entry: {e}"))?;
        }
        return Ok(());
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating autostart directory: {e}"))?;
    }

    let exec_cmd = if start_minimized {
        format!("\"{exec_path}\" --minimized")
    } else {
        format!("\"{exec_path}\"")
    };

    let content = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=VeloxVPN\n\
         Comment=Native Linux OpenVPN client\n\
         Exec={exec_cmd}\n\
         Icon=velox-vpn\n\
         Terminal=false\n\
         StartupWMClass=io.github.veloxvpn.Client\n\
         Categories=Network;RemoteAccess;GTK;\n\
         X-GNOME-Autostart-enabled=true\n"
    );

    fs::write(path, content).map_err(|e| format!("Failed writing autostart entry: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autostart_desktop_entry_creates_and_removes_cleanly() {
        let tmp = std::env::temp_dir().join(format!(
            "velox_autostart_test_{}.desktop",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

        assert!(!is_enabled_at(&tmp));
        set_enabled_at(&tmp, true, "/usr/bin/velox-vpn", true).unwrap();
        assert!(is_enabled_at(&tmp));

        let body = fs::read_to_string(&tmp).unwrap();
        assert!(body.contains("Exec=\"/usr/bin/velox-vpn\" --minimized"));
        assert!(body.contains("X-GNOME-Autostart-enabled=true"));

        set_enabled_at(&tmp, false, "/usr/bin/velox-vpn", true).unwrap();
        assert!(!is_enabled_at(&tmp));
    }
}
