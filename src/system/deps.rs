use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistroInstallPlan {
    pub distro_name: String,
    pub pkg_manager: String,
    /// Human-readable command users can copy & run in a terminal.
    pub manual_command: String,
    /// Exact privileged command + args executed via `pkexec` for 1-click auto-install.
    /// `None` for declarative distros (e.g. NixOS) where editing system config is required.
    pub auto_install_argv: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub enum InstallProgress {
    Log(String),
    Finished { ok: bool, message: String },
}

/// Checks whether the `openvpn` executable is installed on this Linux system.
pub fn is_openvpn_installed() -> bool {
    for p in [
        "/usr/bin/openvpn",
        "/usr/sbin/openvpn",
        "/sbin/openvpn",
        "/usr/local/bin/openvpn",
        "/usr/local/sbin/openvpn",
    ] {
        if Path::new(p).exists() {
            return true;
        }
    }
    Command::new("which")
        .arg("openvpn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Detects the current Linux distribution and best available package manager
/// to produce an exact manual command AND 1-click auto-install command for `openvpn`.
pub fn detect_install_plan() -> DistroInstallPlan {
    let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    detect_install_plan_from(&os_release, command_exists)
}

pub fn detect_install_plan_from<F>(os_release: &str, has_cmd: F) -> DistroInstallPlan
where
    F: Fn(&str) -> bool,
{
    let pretty_name = parse_os_release_field(os_release, "PRETTY_NAME")
        .or_else(|| parse_os_release_field(os_release, "NAME"))
        .unwrap_or_else(|| "Linux".to_string());
    let id = parse_os_release_field(os_release, "ID")
        .unwrap_or_default()
        .to_lowercase();
    let id_like = parse_os_release_field(os_release, "ID_LIKE")
        .unwrap_or_default()
        .to_lowercase();

    // Immutable / declarative special cases first
    if id == "nixos" {
        return DistroInstallPlan {
            distro_name: pretty_name,
            pkg_manager: "NixOS".into(),
            manual_command: "nix-shell -p openvpn  # or add pkgs.openvpn to configuration.nix".into(),
            auto_install_argv: None,
        };
    }

    // Prefer concrete detected package manager binaries so derivatives (CachyOS, Pop!_OS, Nobara, Mint, etc.) always work!
    if has_cmd("pacman") || id == "arch" || id_like.contains("arch") {
        return DistroInstallPlan {
            distro_name: pretty_name,
            pkg_manager: "pacman".into(),
            manual_command: "sudo pacman -S --needed openvpn".into(),
            auto_install_argv: Some(vec![
                resolve_bin("pacman"),
                "-S".into(),
                "--noconfirm".into(),
                "--needed".into(),
                "openvpn".into(),
            ]),
        };
    }

    if has_cmd("apt-get") || id == "debian" || id == "ubuntu" || id_like.contains("debian") || id_like.contains("ubuntu") {
        return DistroInstallPlan {
            distro_name: pretty_name,
            pkg_manager: "apt".into(),
            manual_command: "sudo apt update && sudo apt install -y openvpn".into(),
            auto_install_argv: Some(vec![
                "/bin/sh".into(),
                "-c".into(),
                "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y openvpn".into(),
            ]),
        };
    }

    if has_cmd("dnf") || id == "fedora" || id_like.contains("fedora") || id_like.contains("rhel") {
        return DistroInstallPlan {
            distro_name: pretty_name,
            pkg_manager: "dnf".into(),
            manual_command: "sudo dnf install -y openvpn".into(),
            auto_install_argv: Some(vec![
                resolve_bin("dnf"),
                "install".into(),
                "-y".into(),
                "openvpn".into(),
            ]),
        };
    }

    if has_cmd("zypper") || id.contains("suse") || id_like.contains("suse") {
        return DistroInstallPlan {
            distro_name: pretty_name,
            pkg_manager: "zypper".into(),
            manual_command: "sudo zypper install -y openvpn".into(),
            auto_install_argv: Some(vec![
                resolve_bin("zypper"),
                "--non-interactive".into(),
                "install".into(),
                "openvpn".into(),
            ]),
        };
    }

    if has_cmd("xbps-install") || id == "void" {
        return DistroInstallPlan {
            distro_name: pretty_name,
            pkg_manager: "xbps".into(),
            manual_command: "sudo xbps-install -Sy openvpn".into(),
            auto_install_argv: Some(vec![
                resolve_bin("xbps-install"),
                "-Sy".into(),
                "openvpn".into(),
            ]),
        };
    }

    if has_cmd("apk") || id == "alpine" {
        return DistroInstallPlan {
            distro_name: pretty_name,
            pkg_manager: "apk".into(),
            manual_command: "sudo apk add openvpn".into(),
            auto_install_argv: Some(vec![resolve_bin("apk"), "add".into(), "openvpn".into()]),
        };
    }

    if has_cmd("rpm-ostree") {
        return DistroInstallPlan {
            distro_name: pretty_name,
            pkg_manager: "rpm-ostree".into(),
            manual_command: "rpm-ostree install openvpn".into(),
            auto_install_argv: Some(vec![
                resolve_bin("rpm-ostree"),
                "install".into(),
                "openvpn".into(),
            ]),
        };
    }

    DistroInstallPlan {
        distro_name: pretty_name,
        pkg_manager: "system package manager".into(),
        manual_command: "Install the `openvpn` package using your distro's package manager".into(),
        auto_install_argv: None,
    }
}

/// Runs the auto-install command in a background thread via `pkexec` (or directly if root),
/// streaming stdout & stderr lines live to `tx`.
pub fn spawn_auto_install(plan: DistroInstallPlan, tx: Sender<InstallProgress>) {
    thread::spawn(move || {
        let Some(argv) = plan.auto_install_argv else {
            let _ = tx.send(InstallProgress::Finished {
                ok: false,
                message: "Automatic installation is not supported on this distro. Please run the manual command.".into(),
            });
            return;
        };

        let is_root = Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim() == "0")
            .unwrap_or(false);

        let _ = tx.send(InstallProgress::Log(format!(
            "$ {}",
            plan.manual_command
        )));

        let mut cmd = if is_root {
            let mut c = Command::new(&argv[0]);
            c.args(&argv[1..]);
            c
        } else {
            let mut c = Command::new("pkexec");
            c.args(&argv);
            c
        };

        let spawn_res = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();

        let mut child = match spawn_res {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.send(InstallProgress::Finished {
                    ok: false,
                    message: format!("Failed to start installer via pkexec: {e}"),
                });
                return;
            }
        };

        let out_handle = child.stdout.take().map(|out| {
            let tx_out = tx.clone();
            thread::spawn(move || {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    let t = line.trim();
                    if !t.is_empty() {
                        let _ = tx_out.send(InstallProgress::Log(t.to_string()));
                    }
                }
            })
        });

        let err_handle = child.stderr.take().map(|err| {
            let tx_err = tx.clone();
            thread::spawn(move || {
                for line in BufReader::new(err).lines().map_while(Result::ok) {
                    let t = line.trim();
                    if !t.is_empty() {
                        let _ = tx_err.send(InstallProgress::Log(t.to_string()));
                    }
                }
            })
        });

        let status = child.wait();
        if let Some(h) = out_handle {
            let _ = h.join();
        }
        if let Some(h) = err_handle {
            let _ = h.join();
        }

        match status {
            Ok(st) if st.success() => {
                if is_openvpn_installed() {
                    let _ = tx.send(InstallProgress::Finished {
                        ok: true,
                        message: "OpenVPN installed successfully!".into(),
                    });
                } else {
                    let _ = tx.send(InstallProgress::Finished {
                        ok: true,
                        message: "Package command finished. Restart if on an immutable distro (rpm-ostree).".into(),
                    });
                }
            }
            Ok(st) if st.code() == Some(126) => {
                let _ = tx.send(InstallProgress::Finished {
                    ok: false,
                    message: "Administrator permission was cancelled.".into(),
                });
            }
            Ok(st) if st.code() == Some(127) => {
                let _ = tx.send(InstallProgress::Finished {
                    ok: false,
                    message: "Administrator authentication failed (pkexec 127).".into(),
                });
            }
            Ok(st) => {
                let _ = tx.send(InstallProgress::Finished {
                    ok: false,
                    message: format!("Installer exited with status: {st}"),
                });
            }
            Err(e) => {
                let _ = tx.send(InstallProgress::Finished {
                    ok: false,
                    message: format!("Installer error: {e}"),
                });
            }
        }
    });
}

fn parse_os_release_field(content: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix(&prefix) {
            return Some(val.trim_matches('"').trim_matches('\'').to_string());
        }
    }
    None
}

fn resolve_bin(name: &str) -> String {
    for dir in ["/usr/bin", "/usr/sbin", "/bin", "/sbin"] {
        let full = format!("{dir}/{name}");
        if Path::new(&full).exists() {
            return full;
        }
    }
    name.to_string()
}

fn command_exists(name: &str) -> bool {
    for dir in ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"] {
        if Path::new(&format!("{dir}/{name}")).exists() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_arch_debian_fedora_opensuse_void_alpine_nixos() {
        let arch = detect_install_plan_from(
            "PRETTY_NAME=\"Arch Linux\"\nID=arch\n",
            |c| c == "pacman",
        );
        assert_eq!(arch.pkg_manager, "pacman");
        assert!(arch.manual_command.contains("pacman -S"));
        assert!(arch.auto_install_argv.is_some());

        let ubuntu = detect_install_plan_from(
            "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\nID=ubuntu\nID_LIKE=debian\n",
            |c| c == "apt-get",
        );
        assert_eq!(ubuntu.pkg_manager, "apt");
        assert!(ubuntu.manual_command.contains("apt install"));
        assert!(ubuntu.auto_install_argv.is_some());

        let fedora = detect_install_plan_from(
            "PRETTY_NAME=\"Fedora Linux 41\"\nID=fedora\n",
            |c| c == "dnf",
        );
        assert_eq!(fedora.pkg_manager, "dnf");
        assert!(fedora.manual_command.contains("dnf install"));
        assert!(fedora.auto_install_argv.is_some());

        let suse = detect_install_plan_from(
            "PRETTY_NAME=\"openSUSE Tumbleweed\"\nID=opensuse-tumbleweed\n",
            |c| c == "zypper",
        );
        assert_eq!(suse.pkg_manager, "zypper");
        assert!(suse.auto_install_argv.is_some());

        let void_linux = detect_install_plan_from(
            "PRETTY_NAME=\"Void Linux\"\nID=void\n",
            |c| c == "xbps-install",
        );
        assert_eq!(void_linux.pkg_manager, "xbps");
        assert!(void_linux.auto_install_argv.is_some());

        let alpine = detect_install_plan_from(
            "PRETTY_NAME=\"Alpine Linux\"\nID=alpine\n",
            |c| c == "apk",
        );
        assert_eq!(alpine.pkg_manager, "apk");
        assert!(alpine.auto_install_argv.is_some());

        let nixos = detect_install_plan_from(
            "PRETTY_NAME=\"NixOS 24.11\"\nID=nixos\n",
            |_| false,
        );
        assert_eq!(nixos.pkg_manager, "NixOS");
        assert!(nixos.auto_install_argv.is_none());
    }
}
