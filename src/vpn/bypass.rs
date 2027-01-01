use std::collections::HashSet;

use crate::system::apps::normalize_binary_name;

pub const BYPASS_FWMARK: &str = "0x51830";
pub const BYPASS_TABLE: &str = "51830";
pub const BYPASS_NFT_TABLE: &str = "velox_bypass";
pub const BYPASS_CGROUP: &str = "velox_bypass.slice";

/// Deduplicates, normalizes, and strips unsafe/blocked binaries from a user bypass list.
pub fn sanitize_bypass_list(apps: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in apps {
        if let Some(norm) = normalize_binary_name(raw) {
            if seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
    }
    out
}

/// Generates self-contained, fail-open bash functions for safe per-app VPN bypass using:
/// - `cgroup v2` (`/sys/fs/cgroup/velox_bypass.slice`) for zero-invasive process grouping
/// - Isolated `nftables` table `inet velox_bypass` with `policy accept;` (never drops host traffic!)
/// - Isolated routing table `51830` (never modifies the `main` routing table!)
/// - Strict UID check (`$VELOX_CALLER_UID`) so root/system processes are never touched
pub fn render_bypass_bash_helpers(apps: &[String], caller_uid: u32) -> String {
    let clean = sanitize_bypass_list(apps);
    let quoted_apps = clean
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");

    format!(
        r##"
VELOX_BYPASS_APPS=({quoted_apps})
VELOX_CALLER_UID="{caller_uid}"
VELOX_BYPASS_MARK="{BYPASS_FWMARK}"
VELOX_BYPASS_TABLE="{BYPASS_TABLE}"
VELOX_BYPASS_NFT="{BYPASS_NFT_TABLE}"
VELOX_BYPASS_CG="{BYPASS_CGROUP}"
VELOX_BYPASS_CG_DIR="/sys/fs/cgroup/${{VELOX_BYPASS_CG}}"
VELOX_BYPASS_WATCH_PID="/tmp/velox-vpn-bypass-watch.pid"

sync_bypass_pids() {{
    if (( ${{#VELOX_BYPASS_APPS[@]}} == 0 )); then
        return 0
    fi
    if [[ ! -d "$VELOX_BYPASS_CG_DIR" || ! -w "$VELOX_BYPASS_CG_DIR/cgroup.procs" ]]; then
        return 0
    fi
    local p p_uid comm exe_path exe_base target
    for p in /proc/[0-9]*; do
        [[ -d "$p" ]] || continue
        p_uid="$(stat -c '%u' "$p" 2>/dev/null || echo -1)"
        # Strictly migrate ONLY processes owned by the invoking desktop user (never root!)
        [[ "$p_uid" == "$VELOX_CALLER_UID" ]] || continue

        comm=""
        if [[ -r "$p/comm" ]]; then
            IFS= read -r comm < "$p/comm" || true
            comm="${{comm,,}}"
        fi
        exe_base=""
        exe_path="$(readlink "$p/exe" 2>/dev/null || true)"
        if [[ -n "$exe_path" ]]; then
            exe_path="${{exe_path% (deleted)}}"
            exe_base="${{exe_path##*/}}"
            exe_base="${{exe_base,,}}"
        fi

        # Hard safety guard: never migrate critical desktop/VPN processes
        case "$comm:$exe_base" in
            *velox-vpn*|*openvpn*|*wg-quick*|*systemd*|*dbus-*|*polkitd*|*networkmanager*|*hyprland*|*kwin_*|*gnome-shell*|*xwayland*|*sshd*)
                continue
                ;;
        esac

        for target in "${{VELOX_BYPASS_APPS[@]}}"; do
            if [[ "$comm" == "$target" || "$exe_base" == "$target" ]]; then
                echo "${{p##*/}}" > "$VELOX_BYPASS_CG_DIR/cgroup.procs" 2>/dev/null || true
                break
            fi
        done
    done
}}

setup_bypass() {{
    if (( ${{#VELOX_BYPASS_APPS[@]}} == 0 )); then
        return 0
    fi
    if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
        echo "VeloxVPN bypass: cgroup v2 not available; skipping safely." >&2
        return 0
    fi
    if ! command -v nft >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
        echo "VeloxVPN bypass: nft or ip missing; skipping safely." >&2
        return 0
    fi

    # Find physical non-tunnel IPv4 default gateway (never touch `main` routing table)
    local PHY_LINE PHY_GW PHY_DEV
    PHY_LINE="$(ip -4 route show default 2>/dev/null | awk '$0 !~ / dev (tun|tap|wg|velox)/ {{print; exit}}' || true)"
    PHY_GW="$(awk '{{for(i=1;i<=NF;i++) if($i=="via") {{print $(i+1); exit}}}}' <<< "$PHY_LINE")"
    PHY_DEV="$(awk '{{for(i=1;i<=NF;i++) if($i=="dev") {{print $(i+1); exit}}}}' <<< "$PHY_LINE")"
    if [[ -z "$PHY_GW" || -z "$PHY_DEV" ]]; then
        echo "VeloxVPN bypass: no physical IPv4 gateway found; skipping safely." >&2
        return 0
    fi

    # Optional physical IPv6 default gateway
    local PHY6_LINE PHY6_GW PHY6_DEV
    PHY6_LINE="$(ip -6 route show default 2>/dev/null | awk '$0 !~ / dev (tun|tap|wg|velox)/ {{print; exit}}' || true)"
    PHY6_GW="$(awk '{{for(i=1;i<=NF;i++) if($i=="via") {{print $(i+1); exit}}}}' <<< "$PHY6_LINE")"
    PHY6_DEV="$(awk '{{for(i=1;i<=NF;i++) if($i=="dev") {{print $(i+1); exit}}}}' <<< "$PHY6_LINE")"

    mkdir -p "$VELOX_BYPASS_CG_DIR" || return 0

    # Isolated routing table 51830 + policy rule (pref 500)
    ip -4 route replace default via "$PHY_GW" dev "$PHY_DEV" table "$VELOX_BYPASS_TABLE" 2>/dev/null || return 0
    ip -4 rule del fwmark "$VELOX_BYPASS_MARK" lookup "$VELOX_BYPASS_TABLE" 2>/dev/null || true
    ip -4 rule add fwmark "$VELOX_BYPASS_MARK" lookup "$VELOX_BYPASS_TABLE" pref 500 2>/dev/null || true
    sysctl -qw "net.ipv4.conf.${{PHY_DEV}}.rp_filter=2" 2>/dev/null || true

    local V6_MARK_RULE=""
    if [[ -n "$PHY6_GW" && -n "$PHY6_DEV" ]]; then
        ip -6 route replace default via "$PHY6_GW" dev "$PHY6_DEV" table "$VELOX_BYPASS_TABLE" 2>/dev/null || true
        ip -6 rule del fwmark "$VELOX_BYPASS_MARK" lookup "$VELOX_BYPASS_TABLE" 2>/dev/null || true
        ip -6 rule add fwmark "$VELOX_BYPASS_MARK" lookup "$VELOX_BYPASS_TABLE" pref 500 2>/dev/null || true
        V6_MARK_RULE="meta nfproto ipv6 socket cgroupv2 level 1 \"${{VELOX_BYPASS_CG}}\" meta mark set ${{VELOX_BYPASS_MARK}}"
    fi

    # Isolated nftables table with `policy accept;` (fail-open, can never drop system traffic)
    nft delete table inet "$VELOX_BYPASS_NFT" 2>/dev/null || true
    nft -f - <<EOF || true
table inet ${{VELOX_BYPASS_NFT}} {{
    chain output {{
        type route hook output priority mangle; policy accept;
        ip daddr {{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} accept
        ip6 daddr {{ ::1, fe80::/10, fc00::/7 }} accept
        meta nfproto ipv4 socket cgroupv2 level 1 "${{VELOX_BYPASS_CG}}" meta mark set ${{VELOX_BYPASS_MARK}}
        ${{V6_MARK_RULE}}
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "${{PHY_DEV}}" meta mark ${{VELOX_BYPASS_MARK}} masquerade
    }}
}}
EOF

    sync_bypass_pids
}}

teardown_bypass() {{
    set +e
    if [[ -f "$VELOX_BYPASS_WATCH_PID" ]]; then
        local wpid
        wpid="$(cat "$VELOX_BYPASS_WATCH_PID" 2>/dev/null || true)"
        if [[ -n "$wpid" ]]; then
            kill "$wpid" 2>/dev/null || true
        fi
        rm -f "$VELOX_BYPASS_WATCH_PID" 2>/dev/null || true
    fi
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet "$VELOX_BYPASS_NFT" 2>/dev/null || true
    fi
    if command -v ip >/dev/null 2>&1; then
        ip -4 rule del fwmark "$VELOX_BYPASS_MARK" lookup "$VELOX_BYPASS_TABLE" 2>/dev/null || true
        ip -4 route flush table "$VELOX_BYPASS_TABLE" 2>/dev/null || true
        ip -6 rule del fwmark "$VELOX_BYPASS_MARK" lookup "$VELOX_BYPASS_TABLE" 2>/dev/null || true
        ip -6 route flush table "$VELOX_BYPASS_TABLE" 2>/dev/null || true
    fi
}}
"##
    )
}

pub fn current_uid() -> u32 {
    if let Ok(u) = std::env::var("UID") {
        if let Ok(n) = u.trim().parse::<u32>() {
            return n;
        }
    }
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_bypass_list_and_excludes_system_binaries() {
        let raw = vec![
            "Firefox".into(),
            "firefox".into(),
            "/usr/bin/discord".into(),
            "velox-vpn".into(),
            "openvpn".into(),
            "bad;rm -rf /".into(),
            "telegram-desktop".into(),
        ];
        let clean = sanitize_bypass_list(&raw);
        assert_eq!(clean, vec!["firefox", "discord", "telegram-desktop"]);
    }

    #[test]
    fn renders_fail_open_isolated_bypass_helpers() {
        let script = render_bypass_bash_helpers(&["firefox".into(), "openvpn".into()], 1000);
        assert!(script.contains("VELOX_BYPASS_APPS=('firefox')"));
        assert!(!script.contains("'openvpn'"));
        assert!(script.contains("policy accept;"));
        assert!(script.contains("VELOX_BYPASS_TABLE=\"51830\""));
        assert!(script.contains("VELOX_BYPASS_MARK=\"0x51830\""));
        assert!(script.contains("VELOX_CALLER_UID=\"1000\""));
        assert!(script.contains("socket cgroupv2 level 1"));
    }
}
