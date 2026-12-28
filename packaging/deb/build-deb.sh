#!/usr/bin/env bash
# Builds a spec-compliant Debian/Ubuntu .deb package for VeloxVPN.
# Works with either `dpkg-deb` (Debian/Ubuntu) OR pure GNU `ar` + `tar` (Arch/Fedora/CI)!
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${1:-0.3.1}"
ARCH="${2:-amd64}"
BIN_PATH="${3:-$ROOT_DIR/target/release/velox-vpn}"
OUT_DIR="${4:-$ROOT_DIR/dist}"

if [[ ! -f "$BIN_PATH" ]]; then
    echo "Error: release binary not found at $BIN_PATH. Run 'cargo build --release' first." >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

STAGE="$WORK/root"
mkdir -p \
    "$STAGE/usr/bin" \
    "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/icons/hicolor/scalable/apps" \
    "$STAGE/usr/share/polkit-1/actions" \
    "$STAGE/usr/share/metainfo" \
    "$STAGE/usr/share/doc/velox-vpn"

install -Dm755 "$BIN_PATH" "$STAGE/usr/bin/velox-vpn"
install -Dm644 "$ROOT_DIR/assets/velox-vpn.desktop" "$STAGE/usr/share/applications/velox-vpn.desktop"
install -Dm644 "$ROOT_DIR/assets/velox-vpn.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/velox-vpn.svg"
install -Dm644 "$ROOT_DIR/assets/io.github.veloxvpn.policy" "$STAGE/usr/share/polkit-1/actions/io.github.veloxvpn.policy"
install -Dm644 "$ROOT_DIR/assets/io.github.veloxvpn.Client.metainfo.xml" "$STAGE/usr/share/metainfo/io.github.veloxvpn.Client.metainfo.xml"
install -Dm644 "$ROOT_DIR/LICENSE" "$STAGE/usr/share/doc/velox-vpn/copyright"

INSTALLED_SIZE="$(du -sk "$STAGE" | awk '{print $1}')"
OUT_DEB="$OUT_DIR/velox-vpn_${VERSION}_${ARCH}.deb"

mkdir -p "$WORK/control"
cat > "$WORK/control/control" <<EOF
Package: velox-vpn
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: libgtk-4-1 (>= 4.12), libadwaita-1-0 (>= 1.5), openvpn, policykit-1 | polkitd, libsecret-tools
Recommends: nftables, wireguard-tools
Maintainer: AGlegend <arashghasemabadi600@gmail.com>
Homepage: https://github.com/AGlegendery/Velox-Client
Description: Lightweight native Linux OpenVPN GUI client in Rust
 VeloxVPN is a fast, cross-distro OpenVPN desktop client built with Rust,
 GTK4, and Libadwaita (~1 MB native binary, zero Electron). Features Windows
 .ovpn auto-compatibility, smart Keyring credential memory, System Tray
 (StatusNotifierItem), nftables Kill Switch, 6 live themes, and English/Persian RTL.
EOF

if command -v dpkg-deb >/dev/null 2>&1; then
    mkdir -p "$STAGE/DEBIAN"
    cp "$WORK/control/control" "$STAGE/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$STAGE" "$OUT_DEB"
else
    # Pure POSIX ar + tar assembly (produces a 100% valid Debian binary package on Arch/Fedora too)
    printf '2.0\n' > "$WORK/debian-binary"
    (cd "$WORK/control" && tar --owner=0 --group=0 -czf "$WORK/control.tar.gz" ./control)
    (cd "$STAGE" && tar --owner=0 --group=0 -czf "$WORK/data.tar.gz" ./usr)
    rm -f "$OUT_DEB"
    (cd "$WORK" && ar rcs "$OUT_DEB" debian-binary control.tar.gz data.tar.gz)
fi

echo "Built Debian package: $OUT_DEB"
ls -lh "$OUT_DEB"
