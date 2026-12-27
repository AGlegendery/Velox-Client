#!/usr/bin/env bash
# Universal cross-distro installer for VeloxVPN (Arch, Fedora, Debian, Ubuntu, etc.)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT_DIR/target/release/velox-vpn}"

if [[ ! -f "$BIN" ]]; then
    echo "Release binary not found at $BIN — building with cargo..."
    (cd "$ROOT_DIR" && cargo build --release)
    BIN="$ROOT_DIR/target/release/velox-vpn"
fi

echo "==> Installing VeloxVPN binary, launcher, metainfo, and Polkit policy..."
sudo install -Dm755 "$BIN" /usr/local/bin/velox-vpn
sudo install -Dm644 "$ROOT_DIR/assets/velox-vpn.desktop" /usr/share/applications/velox-vpn.desktop
sudo install -Dm644 "$ROOT_DIR/assets/velox-vpn.svg" /usr/share/icons/hicolor/scalable/apps/velox-vpn.svg
sudo install -Dm644 "$ROOT_DIR/assets/io.github.veloxvpn.policy" /usr/share/polkit-1/actions/io.github.veloxvpn.policy
sudo install -Dm644 "$ROOT_DIR/assets/io.github.veloxvpn.Client.metainfo.xml" /usr/share/metainfo/io.github.veloxvpn.Client.metainfo.xml

echo "✓ VeloxVPN installed! Launch it from your app menu or run: velox-vpn"
