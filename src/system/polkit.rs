use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;

pub const HELPER_PATH: &str = "/usr/local/libexec/velox-vpn-helper";
pub const POLICY_PATH: &str = "/usr/share/polkit-1/actions/io.github.veloxvpn.policy";
pub const RULES_PATH: &str = "/etc/polkit-1/rules.d/50-velox-vpn.rules";

/// Returns true if the locked-down root helper is installed at `/usr/local/libexec/velox-vpn-helper`.
pub fn is_helper_installed() -> bool {
    Path::new(HELPER_PATH).exists()
}

/// Returns true when 1-click Passwordless VPN Connect is configured.
/// Note: `/etc/polkit-1/rules.d` is `0750 polkitd` on most distros, so unprivileged users
/// cannot stat files inside it; we check the world-readable helper + policy installed atomically with the rule.
pub fn is_passwordless_enabled() -> bool {
    Path::new(HELPER_PATH).exists() && Path::new(POLICY_PATH).exists()
}

pub fn render_helper_script() -> &'static str {
    r##"#!/usr/bin/env bash
# Locked-down privileged helper for VeloxVPN (root-owned 0755).
# Permits ONLY OpenVPN execution, VeloxVPN WireGuard session runner, and Kill Switch reset.
set -euo pipefail

SUBCMD="${1:-}"
shift || true

case "$SUBCMD" in
    openvpn)
        OVPN=""
        for c in /usr/bin/openvpn /usr/sbin/openvpn /sbin/openvpn; do
            if [[ -x "$c" ]]; then
                OVPN="$c"
                break
            fi
        done
        if [[ -z "$OVPN" ]]; then
            echo "VeloxVPN helper: openvpn binary not found" >&2
            exit 127
        fi
        exec "$OVPN" "$@"
        ;;
    wireguard)
        SCRIPT="${1:-}"
        CALLER_UID="${PKEXEC_UID:-0}"
        ALLOWED_A="/run/user/${CALLER_UID}/velox-vpn/velox-wg-session.sh"
        ALLOWED_B="/tmp/velox-vpn-${CALLER_UID}/velox-wg-session.sh"
        if [[ "$SCRIPT" != "$ALLOWED_A" && "$SCRIPT" != "$ALLOWED_B" ]]; then
            echo "VeloxVPN helper: rejected unauthorized WireGuard script path" >&2
            exit 2
        fi
        if [[ ! -f "$SCRIPT" || -L "$SCRIPT" ]]; then
            echo "VeloxVPN helper: WireGuard session script missing or invalid" >&2
            exit 2
        fi
        OWNER_UID="$(stat -c '%u' "$SCRIPT" 2>/dev/null || echo -1)"
        if [[ "$OWNER_UID" != "$CALLER_UID" && "$OWNER_UID" != "0" ]]; then
            echo "VeloxVPN helper: script owner mismatch" >&2
            exit 2
        fi
        exec /usr/bin/env bash "$SCRIPT"
        ;;
    reset-killswitch)
        if command -v nft >/dev/null 2>&1; then
            nft delete table inet velox_killswitch 2>/dev/null || true
            nft delete table inet velox_bypass 2>/dev/null || true
        fi
        if command -v ip >/dev/null 2>&1; then
            ip -4 rule del fwmark 0x51830 lookup 51830 2>/dev/null || true
            ip -4 route flush table 51830 2>/dev/null || true
            ip -6 rule del fwmark 0x51830 lookup 51830 2>/dev/null || true
            ip -6 route flush table 51830 2>/dev/null || true
        fi
        if command -v iptables >/dev/null 2>&1; then
            iptables -D OUTPUT -j VELOX_KS 2>/dev/null || true
            iptables -F VELOX_KS 2>/dev/null || true
            iptables -X VELOX_KS 2>/dev/null || true
        fi
        exit 0
        ;;
    *)
        echo "VeloxVPN helper: unsupported action '$SUBCMD'" >&2
        exit 2
        ;;
esac
"##
}

pub fn render_polkit_policy() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>VeloxVPN</vendor>
  <vendor_url>https://github.com/AGlegendery/Velox-Client</vendor_url>
  <action id="io.github.veloxvpn.helper">
    <description>Manage VeloxVPN OpenVPN and WireGuard tunnels</description>
    <message>Authentication is required to manage VeloxVPN tunnels</message>
    <icon_name>network-vpn-symbolic</icon_name>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/local/libexec/velox-vpn-helper</annotate>
  </action>
  <action id="io.github.veloxvpn.openvpn">
    <description>Start or stop OpenVPN tunnel via VeloxVPN</description>
    <message>Authentication is required to start the OpenVPN tunnel</message>
    <icon_name>network-vpn-symbolic</icon_name>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/bin/openvpn</annotate>
  </action>
</policyconfig>
"#
}

pub fn render_polkit_rule(username: &str) -> String {
    let safe_user: String = username
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    let user_clause = if safe_user.is_empty() {
        String::new()
    } else {
        format!("subject.user == \"{safe_user}\" || ")
    };

    format!(
        "// Installed by VeloxVPN — enables passwordless VPN connect for the active desktop user.\n\
         polkit.addRule(function(action, subject) {{\n\
             if (action.id == \"io.github.veloxvpn.helper\" &&\n\
                 subject.local && subject.active &&\n\
                 ({user_clause}subject.isInGroup(\"wheel\") || subject.isInGroup(\"sudo\") || subject.isInGroup(\"adm\"))) {{\n\
                 return polkit.Result.YES;\n\
             }}\n\
         }});\n"
    )
}

/// Installs (enable=true) or removes (enable=false) the Polkit passwordless rule & helper
/// using a SINGLE `pkexec` prompt on a background thread so the GTK UI never blocks!
pub fn set_passwordless_async(enable: bool, tx: Sender<Result<bool, String>>) {
    thread::spawn(move || {
        let res = if enable {
            install_passwordless_sync()
        } else {
            remove_passwordless_sync()
        };
        let _ = tx.send(res);
    });
}

fn install_passwordless_sync() -> Result<bool, String> {
    let username = current_username();
    let tmp = std::env::temp_dir().join(format!("velox-polkit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| format!("Failed creating temp dir: {e}"))?;

    let helper_src = tmp.join("velox-vpn-helper");
    let policy_src = tmp.join("io.github.veloxvpn.policy");
    let rules_src = tmp.join("50-velox-vpn.rules");
    let apply_sh = tmp.join("apply.sh");

    fs::write(&helper_src, render_helper_script()).map_err(|e| e.to_string())?;
    fs::write(&policy_src, render_polkit_policy()).map_err(|e| e.to_string())?;
    fs::write(&rules_src, render_polkit_rule(&username)).map_err(|e| e.to_string())?;

    let script = format!(
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         install -Dm755 -o root -g root {} {HELPER_PATH}\n\
         install -Dm644 -o root -g root {} {POLICY_PATH}\n\
         install -Dm644 -o root -g root {} {RULES_PATH}\n",
        shell_quote(&helper_src),
        shell_quote(&policy_src),
        shell_quote(&rules_src),
    );
    fs::write(&apply_sh, script).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&apply_sh, fs::Permissions::from_mode(0o755));

    let status = run_privileged_script(&apply_sh);
    let _ = fs::remove_dir_all(&tmp);

    match status {
        Ok(st) if st.success() => Ok(true),
        Ok(st) if st.code() == Some(126) => Err("Administrator permission cancelled.".into()),
        Ok(st) if st.code() == Some(127) => {
            Err("Administrator authentication failed (pkexec 127).".into())
        }
        Ok(st) => Err(format!("Polkit setup exited with {st}")),
        Err(e) => Err(format!("Failed running pkexec: {e}")),
    }
}

fn remove_passwordless_sync() -> Result<bool, String> {
    let tmp = std::env::temp_dir().join(format!("velox-polkit-rm-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| format!("Failed creating temp dir: {e}"))?;

    let rm_sh = tmp.join("remove.sh");
    let script = format!(
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         rm -f {RULES_PATH} {HELPER_PATH}\n"
    );
    fs::write(&rm_sh, script).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&rm_sh, fs::Permissions::from_mode(0o755));

    let status = run_privileged_script(&rm_sh);
    let _ = fs::remove_dir_all(&tmp);

    match status {
        Ok(st) if st.success() => Ok(false),
        Ok(st) if st.code() == Some(126) => Err("Administrator permission cancelled.".into()),
        Ok(st) => Err(format!("Polkit removal exited with {st}")),
        Err(e) => Err(format!("Failed running pkexec: {e}")),
    }
}

fn run_privileged_script(script: &Path) -> std::io::Result<std::process::ExitStatus> {
    let is_root = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false);

    if is_root {
        Command::new("/usr/bin/env")
            .args(["bash", &script.to_string_lossy()])
            .stdin(Stdio::null())
            .status()
    } else {
        Command::new("pkexec")
            .args(["/usr/bin/env", "bash", &script.to_string_lossy()])
            .stdin(Stdio::null())
            .status()
    }
}

fn current_username() -> String {
    if let Ok(u) = std::env::var("USER") {
        if !u.trim().is_empty() {
            return u;
        }
    }
    Command::new("id")
        .arg("-un")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn shell_quote(p: &Path) -> String {
    let s = p.to_string_lossy();
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_polkit_helper_policy_and_rule() {
        let helper = render_helper_script();
        assert!(helper.contains("openvpn)"));
        assert!(helper.contains("wireguard)"));
        assert!(helper.contains("reset-killswitch)"));
        assert!(helper.contains("PKEXEC_UID"));

        let policy = render_polkit_policy();
        assert!(policy.contains("io.github.veloxvpn.helper"));
        assert!(policy.contains("/usr/local/libexec/velox-vpn-helper"));

        let rule = render_polkit_rule("aglegend");
        assert!(rule.contains("subject.user == \"aglegend\""));
        assert!(rule.contains("subject.local && subject.active"));
        assert!(rule.contains("polkit.Result.YES"));

        // Sanitization prevents JS injection in username
        let hostile = render_polkit_rule("evil\"; alert(1);//");
        assert!(!hostile.contains("alert(1)"));
    }
}
