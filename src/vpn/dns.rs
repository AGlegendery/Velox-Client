use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

/// Writes a self-contained cross-distro OpenVPN --up/--down DNS helper script
/// that automatically supports:
/// 1. systemd-resolved (`resolvectl`) — Arch, Fedora, Ubuntu 20+, Pop!_OS
/// 2. openresolv / resolvconf (`resolvconf`) — Debian, Void, Gentoo
/// 3. Clean `/etc/resolv.conf` backup & restore fallback — Alpine, minimal distros
pub fn ensure_dns_helper_script(runtime_dir: &PathBuf) -> Result<PathBuf, String> {
    fs::create_dir_all(runtime_dir).map_err(|e| format!("Failed creating runtime dir: {e}"))?;
    let script_path = runtime_dir.join("velox-dns-helper.sh");

    let script = r##"#!/usr/bin/env bash
set -euo pipefail

ACTION="${script_type:-up}"
IFACE="${dev:-tun0}"
BACKUP="/tmp/velox-vpn-resolv-${IFACE}.bak"

DNS_SERVERS=()
DOMAINS=()

# OpenVPN passes pushed options as foreign_option_1, foreign_option_2, ...
for var in $(compgen -v foreign_option_ || true); do
    val="${!var}"
    if [[ "$val" =~ ^dhcp-option[[:space:]]+DNS[[:space:]]+([^[:space:]]+)$ ]]; then
        DNS_SERVERS+=("${BASH_REMATCH[1]}")
    elif [[ "$val" =~ ^dhcp-option[[:space:]]+DOMAIN[[:space:]]+([^[:space:]]+)$ ]]; then
        DOMAINS+=("${BASH_REMATCH[1]}")
    fi
done

if command -v resolvectl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    if [[ "$ACTION" == "up" ]]; then
        if (( ${#DNS_SERVERS[@]} > 0 )); then
            resolvectl dns "$IFACE" "${DNS_SERVERS[@]}" || true
            if (( ${#DOMAINS[@]} > 0 )); then
                resolvectl domain "$IFACE" "${DOMAINS[@]}" "~." || true
            else
                resolvectl domain "$IFACE" "~." || true
            fi
            resolvectl default-route "$IFACE" true || true
        fi
    else
        resolvectl revert "$IFACE" || true
    fi
elif command -v resolvconf >/dev/null 2>&1; then
    if [[ "$ACTION" == "up" ]]; then
        if (( ${#DNS_SERVERS[@]} > 0 )); then
            {
                for d in "${DOMAINS[@]}"; do echo "search $d"; done
                for s in "${DNS_SERVERS[@]}"; do echo "nameserver $s"; done
            } | resolvconf -a "${IFACE}.velox" || true
        fi
    else
        resolvconf -d "${IFACE}.velox" || true
    fi
else
    if [[ "$ACTION" == "up" ]]; then
        if (( ${#DNS_SERVERS[@]} > 0 )); then
            [[ -f /etc/resolv.conf && ! -f "$BACKUP" ]] && cp /etc/resolv.conf "$BACKUP" || true
            {
                echo "# Managed by VeloxVPN ($IFACE)"
                for d in "${DOMAINS[@]}"; do echo "search $d"; done
                for s in "${DNS_SERVERS[@]}"; do echo "nameserver $s"; done
            } > /etc/resolv.conf
        fi
    else
        if [[ -f "$BACKUP" ]]; then
            mv "$BACKUP" /etc/resolv.conf || true
        fi
    fi
fi
"##;

    fs::write(&script_path, script).map_err(|e| format!("Failed writing DNS script: {e}"))?;
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("Failed setting DNS script permissions: {e}"))?;
    Ok(script_path)
}
