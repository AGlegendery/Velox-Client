use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use crate::vpn::bypass::{render_bypass_bash_helpers, sanitize_bypass_list, BYPASS_FWMARK};

/// Writes a self-contained cross-distro OpenVPN `--up`/`--down` network helper script
/// handling:
/// 1. DNS Leak Protection (`resolvectl` / `resolvconf` / safe `/etc/resolv.conf` backup & restore)
/// 2. Firewall Kill Switch (`nftables` `table inet velox_killswitch` with `iptables` fallback)
/// 3. Safe Per-App Bypass (`cgroup v2` + `nftables` `table inet velox_bypass` + table `51830`)
///
/// Running inside OpenVPN's elevated lifecycle guarantees zero extra `pkexec` prompts
/// and automatic teardown when the tunnel exits.
pub fn ensure_net_helper_script(
    runtime_dir: &PathBuf,
    enable_dns_guard: bool,
    enable_kill_switch: bool,
    bypass_apps: &[String],
    caller_uid: u32,
) -> Result<PathBuf, String> {
    fs::create_dir_all(runtime_dir).map_err(|e| format!("Failed creating runtime dir: {e}"))?;
    let script_path = runtime_dir.join("velox-net-helper.sh");

    let clean_bypass = sanitize_bypass_list(bypass_apps);
    let has_bypass = !clean_bypass.is_empty();
    let bypass_flag = if has_bypass { "1" } else { "0" };
    let bypass_helpers = render_bypass_bash_helpers(&clean_bypass, caller_uid);

    let dns_flag = if enable_dns_guard { "1" } else { "0" };
    let ks_flag = if enable_kill_switch { "1" } else { "0" };

    let script = format!(
        r##"#!/usr/bin/env bash
set -euo pipefail

ACTION="${{script_type:-up}}"
IFACE="${{dev:-tun0}}"
BACKUP="/tmp/velox-vpn-resolv-${{IFACE}}.bak"
VELOX_DNS_GUARD="{dns_flag}"
VELOX_KILL_SWITCH="{ks_flag}"
VELOX_BYPASS_ENABLED="{bypass_flag}"
NFT_TABLE="velox_killswitch"
{bypass_helpers}

apply_dns() {{
    local DNS_SERVERS=()
    local DOMAINS=()
    for var in $(compgen -v foreign_option_ || true); do
        val="${{!var}}"
        if [[ "$val" =~ ^dhcp-option[[:space:]]+DNS[[:space:]]+([^[:space:]]+)$ ]]; then
            DNS_SERVERS+=("${{BASH_REMATCH[1]}}")
        elif [[ "$val" =~ ^dhcp-option[[:space:]]+DOMAIN[[:space:]]+([^[:space:]]+)$ ]]; then
            DOMAINS+=("${{BASH_REMATCH[1]}}")
        fi
    done

    if command -v resolvectl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        if [[ "$ACTION" == "up" ]]; then
            if (( ${{#DNS_SERVERS[@]}} > 0 )); then
                resolvectl dns "$IFACE" "${{DNS_SERVERS[@]}}" || true
                if (( ${{#DOMAINS[@]}} > 0 )); then
                    resolvectl domain "$IFACE" "${{DOMAINS[@]}}" "~." || true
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
            if (( ${{#DNS_SERVERS[@]}} > 0 )); then
                {{
                    for d in "${{DOMAINS[@]}}"; do echo "search $d"; done
                    for s in "${{DNS_SERVERS[@]}}"; do echo "nameserver $s"; done
                }} | resolvconf -a "${{IFACE}}.velox" || true
            fi
        else
            resolvconf -d "${{IFACE}}.velox" || true
        fi
    else
        if [[ "$ACTION" == "up" ]]; then
            if (( ${{#DNS_SERVERS[@]}} > 0 )); then
                [[ -f /etc/resolv.conf && ! -f "$BACKUP" ]] && cp /etc/resolv.conf "$BACKUP" || true
                {{
                    echo "# Managed by VeloxVPN ($IFACE)"
                    for d in "${{DOMAINS[@]}}"; do echo "search $d"; done
                    for s in "${{DNS_SERVERS[@]}}"; do echo "nameserver $s"; done
                }} > /etc/resolv.conf
            fi
        else
            if [[ -f "$BACKUP" ]]; then
                mv "$BACKUP" /etc/resolv.conf || true
            fi
        fi
    fi
}}

arm_killswitch() {{
    local REMOTE_IP="${{trusted_ip:-${{untrusted_ip:-}}}}"
    local REMOTE_PORT="${{trusted_port:-${{untrusted_port:-}}}}"
    local RAW_PROTO="${{proto_1:-udp}}"
    local PROTO="udp"
    [[ "$RAW_PROTO" == tcp* ]] && PROTO="tcp"

    if command -v nft >/dev/null 2>&1; then
        nft delete table inet "$NFT_TABLE" 2>/dev/null || true
        local EP_RULE=""
        if [[ -n "$REMOTE_IP" && -n "$REMOTE_PORT" ]]; then
            if [[ "$REMOTE_IP" == *:* ]]; then
                EP_RULE="ip6 daddr $REMOTE_IP $PROTO dport $REMOTE_PORT accept"
            else
                EP_RULE="ip daddr $REMOTE_IP $PROTO dport $REMOTE_PORT accept"
            fi
        elif [[ -n "$REMOTE_IP" ]]; then
            if [[ "$REMOTE_IP" == *:* ]]; then
                EP_RULE="ip6 daddr $REMOTE_IP accept"
            else
                EP_RULE="ip daddr $REMOTE_IP accept"
            fi
        fi

        nft -f - <<EOF || true
table inet $NFT_TABLE {{
    chain output {{
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        oifname "$IFACE" accept
        oifname "tun*" accept
        oifname "tap*" accept
        ct state established,related accept
        meta mark {BYPASS_FWMARK} accept
        $EP_RULE
        ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} accept
        ip6 daddr {{ fe80::/10, fc00::/7 }} accept
        udp dport {{ 67, 68 }} accept
    }}
}}
EOF
    elif command -v iptables >/dev/null 2>&1; then
        iptables -N VELOX_KS 2>/dev/null || iptables -F VELOX_KS
        iptables -A VELOX_KS -o lo -j ACCEPT
        iptables -A VELOX_KS -o "$IFACE" -j ACCEPT
        iptables -A VELOX_KS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -A VELOX_KS -m mark --mark {BYPASS_FWMARK} -j ACCEPT
        if [[ -n "$REMOTE_IP" && "$REMOTE_IP" != *:* ]]; then
            if [[ -n "$REMOTE_PORT" ]]; then
                iptables -A VELOX_KS -d "$REMOTE_IP" -p "$PROTO" --dport "$REMOTE_PORT" -j ACCEPT
            else
                iptables -A VELOX_KS -d "$REMOTE_IP" -j ACCEPT
            fi
        fi
        iptables -A VELOX_KS -d 10.0.0.0/8 -j ACCEPT
        iptables -A VELOX_KS -d 172.16.0.0/12 -j ACCEPT
        iptables -A VELOX_KS -d 192.168.0.0/16 -j ACCEPT
        iptables -A VELOX_KS -j DROP
        iptables -C OUTPUT -j VELOX_KS 2>/dev/null || iptables -I OUTPUT 1 -j VELOX_KS
    fi
}}

disarm_killswitch() {{
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet "$NFT_TABLE" 2>/dev/null || true
    fi
    if command -v iptables >/dev/null 2>&1; then
        iptables -D OUTPUT -j VELOX_KS 2>/dev/null || true
        iptables -F VELOX_KS 2>/dev/null || true
        iptables -X VELOX_KS 2>/dev/null || true
    fi
}}

if [[ "$VELOX_DNS_GUARD" == "1" ]]; then
    apply_dns
fi

if [[ "$VELOX_KILL_SWITCH" == "1" ]]; then
    if [[ "$ACTION" == "up" ]]; then
        arm_killswitch
    else
        disarm_killswitch
    fi
fi

if [[ "$VELOX_BYPASS_ENABLED" == "1" ]]; then
    if [[ "$ACTION" == "up" ]]; then
        setup_bypass || true
        (
            while nft list table inet "$VELOX_BYPASS_NFT" >/dev/null 2>&1; do
                sleep 2
                sync_bypass_pids || true
            done
        ) </dev/null >/dev/null 2>&1 &
        echo "$!" > "$VELOX_BYPASS_WATCH_PID" 2>/dev/null || true
    else
        teardown_bypass || true
    fi
fi
"##
    );

    fs::write(&script_path, script).map_err(|e| format!("Failed writing network helper: {e}"))?;
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("Failed setting network helper permissions: {e}"))?;
    Ok(script_path)
}
