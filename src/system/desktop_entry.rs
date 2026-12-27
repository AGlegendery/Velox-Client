use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

const MANAGED_MARKER: &str = "# Managed-By: VeloxVPN";
const APP_ICON_SVG: &str = include_str!("../../assets/velox-vpn.svg");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopEntryOutcome {
    Created,
    Updated,
    AlreadyUpToDate,
    SkippedSystemInstalled,
    SkippedCustomUserFile,
    SkippedTemporaryPath,
}

/// Standard user XDG applications desktop entry (`~/.local/share/applications/velox-vpn.desktop`).
pub fn user_desktop_entry_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("applications")
        .join("velox-vpn.desktop")
}

/// Standard user XDG scalable hicolor icon (`~/.local/share/icons/hicolor/scalable/apps/velox-vpn.svg`).
pub fn user_icon_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("icons")
        .join("hicolor")
        .join("scalable")
        .join("apps")
        .join("velox-vpn.svg")
}

/// Automatically installs (or updates if the binary moved) VeloxVPN's user-level XDG `.desktop`
/// entry and vector icon on first run so the app immediately appears in GNOME, KDE, Hyprland,
/// Rofi, Wofi, Fuzzel, and Quickshell launchers — with zero sudo required!
pub fn ensure_desktop_entry() -> Result<DesktopEntryOutcome, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Could not resolve current executable: {e}"))?;
    let canonical = fs::canonicalize(&exe).unwrap_or(exe);

    let outcome = ensure_desktop_entry_with_paths(
        &canonical,
        &user_desktop_entry_path(),
        &user_icon_path(),
        Path::new("/usr/share/applications/velox-vpn.desktop"),
    )?;

    if matches!(
        outcome,
        DesktopEntryOutcome::Created | DesktopEntryOutcome::Updated
    ) {
        refresh_desktop_caches_async();
    }

    Ok(outcome)
}

pub fn ensure_desktop_entry_with_paths(
    exe_path: &Path,
    user_desktop_path: &Path,
    user_icon_path: &Path,
    system_desktop_path: &Path,
) -> Result<DesktopEntryOutcome, String> {
    let exe_str = exe_path.to_string_lossy();

    // Avoid polluting the launcher if launched from ephemeral `/tmp` scratch dirs
    if exe_str.starts_with("/tmp/") || exe_str.starts_with("/var/tmp/") {
        return Ok(DesktopEntryOutcome::SkippedTemporaryPath);
    }

    // If installed system-wide (e.g. via .deb or Arch PKGBUILD) and running that system binary,
    // don't create a duplicate user entry in `~/.local/share/applications`.
    if system_desktop_path.exists()
        && (exe_path == Path::new("/usr/bin/velox-vpn")
            || exe_path == Path::new("/usr/local/bin/velox-vpn"))
    {
        return Ok(DesktopEntryOutcome::SkippedSystemInstalled);
    }

    // Ensure the scalable vector icon is present in user hicolor theme
    if !user_icon_path.exists() {
        if let Some(parent) = user_icon_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(user_icon_path, APP_ICON_SVG);
    }

    let desired = render_desktop_entry(exe_path);

    if user_desktop_path.exists() {
        let existing = fs::read_to_string(user_desktop_path).unwrap_or_default();
        if existing == desired {
            return Ok(DesktopEntryOutcome::AlreadyUpToDate);
        }
        if !existing.contains(MANAGED_MARKER) {
            return Ok(DesktopEntryOutcome::SkippedCustomUserFile);
        }
        fs::write(user_desktop_path, desired)
            .map_err(|e| format!("Failed updating desktop entry: {e}"))?;
        return Ok(DesktopEntryOutcome::Updated);
    }

    if let Some(parent) = user_desktop_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating applications directory: {e}"))?;
    }
    fs::write(user_desktop_path, desired)
        .map_err(|e| format!("Failed writing desktop entry: {e}"))?;
    Ok(DesktopEntryOutcome::Created)
}

fn render_desktop_entry(exe_path: &Path) -> String {
    let raw = exe_path.to_string_lossy();
    let escaped_exec = raw.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=VeloxVPN\n\
         GenericName=OpenVPN Client\n\
         Comment=Lightweight native Linux OpenVPN client in Rust (GTK4 + Libadwaita)\n\
         Comment[fa]=کلاینت بومی، سریع و سبک OpenVPN برای لینوکس\n\
         Exec=\"{escaped_exec}\"\n\
         TryExec={raw}\n\
         Icon=velox-vpn\n\
         Terminal=false\n\
         StartupNotify=true\n\
         StartupWMClass=io.github.veloxvpn.Client\n\
         SingleMainWindow=true\n\
         Categories=Network;RemoteAccess;GTK;\n\
         Keywords=vpn;openvpn;network;tunnel;security;proxy;وی‌پی‌ان;\n\
         {MANAGED_MARKER}\n"
    )
}

fn refresh_desktop_caches_async() {
    let apps_dir = user_desktop_entry_path()
        .parent()
        .map(|p| p.to_path_buf());
    let icons_root = dirs::data_local_dir().map(|d| d.join("icons").join("hicolor"));

    thread::spawn(move || {
        if let Some(dir) = apps_dir {
            let _ = Command::new("update-desktop-database")
                .arg(dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if let Some(icon_dir) = icons_root {
            let _ = Command::new("gtk-update-icon-cache")
                .args(["-q", "-t", "-f"])
                .arg(icon_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_updates_and_respects_custom_or_system_desktop_entries() {
        let base = std::env::temp_dir().join(format!("velox_de_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let user_desktop = base.join("apps/velox-vpn.desktop");
        let user_icon = base.join("icons/velox-vpn.svg");
        let missing_sys = base.join("sys/none.desktop");
        let exe1 = Path::new("/home/user/bin/velox-vpn");
        let exe2 = Path::new("/home/user/.local/bin/velox-vpn");

        // 1. First run creates both .desktop and .svg icon
        let r1 = ensure_desktop_entry_with_paths(exe1, &user_desktop, &user_icon, &missing_sys)
            .unwrap();
        assert_eq!(r1, DesktopEntryOutcome::Created);
        assert!(user_desktop.exists());
        assert!(user_icon.exists());
        let body = fs::read_to_string(&user_desktop).unwrap();
        assert!(body.contains("Exec=\"/home/user/bin/velox-vpn\""));
        assert!(body.contains("SingleMainWindow=true"));
        assert!(body.contains("StartupWMClass=io.github.veloxvpn.Client"));

        // 2. Second run with identical path is a clean no-op
        let r2 = ensure_desktop_entry_with_paths(exe1, &user_desktop, &user_icon, &missing_sys)
            .unwrap();
        assert_eq!(r2, DesktopEntryOutcome::AlreadyUpToDate);

        // 3. Moving binary updates managed desktop entry automatically
        let r3 = ensure_desktop_entry_with_paths(exe2, &user_desktop, &user_icon, &missing_sys)
            .unwrap();
        assert_eq!(r3, DesktopEntryOutcome::Updated);
        let body2 = fs::read_to_string(&user_desktop).unwrap();
        assert!(body2.contains("Exec=\"/home/user/.local/bin/velox-vpn\""));

        // 4. Custom hand-edited user file (no marker) is never overwritten
        fs::write(&user_desktop, "[Desktop Entry]\nName=My Custom Velox\n").unwrap();
        let r4 = ensure_desktop_entry_with_paths(exe2, &user_desktop, &user_icon, &missing_sys)
            .unwrap();
        assert_eq!(r4, DesktopEntryOutcome::SkippedCustomUserFile);

        // 5. System-installed binary skips duplicating user entry
        let sys_desktop = base.join("sys/velox-vpn.desktop");
        fs::create_dir_all(sys_desktop.parent().unwrap()).unwrap();
        fs::write(&sys_desktop, "[Desktop Entry]\nName=VeloxVPN\n").unwrap();
        let r5 = ensure_desktop_entry_with_paths(
            Path::new("/usr/bin/velox-vpn"),
            &user_desktop,
            &user_icon,
            &sys_desktop,
        )
        .unwrap();
        assert_eq!(r5, DesktopEntryOutcome::SkippedSystemInstalled);

        let _ = fs::remove_dir_all(&base);
    }
}
