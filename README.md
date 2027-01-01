<div align="center">

# VeloxVPN

### Fast, Native Linux OpenVPN & WireGuard GUI Client — Built in Rust (GTK4 + Libadwaita)

**OpenVPN (`.ovpn`) & WireGuard (`.conf`) · ~1.3 MB native binary · Zero Electron · System Tray · nftables Kill Switch · Auto-Updater · 6 Enchanted Themes · 60fps Particle Physics**

<p>
  <a href="https://github.com/AGlegendery/Velox-Client/releases/latest">
    <img src="https://img.shields.io/github/v/release/AGlegendery/Velox-Client?style=for-the-badge&color=2ec27e&label=Release" alt="Latest Release" />
  </a>
  <img src="https://img.shields.io/badge/Rust-2021-orange?style=for-the-badge&logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/UI-GTK4%20%2B%20Libadwaita-3584e4?style=for-the-badge&logo=gnome&logoColor=white" alt="GTK4 + Libadwaita" />
  <img src="https://img.shields.io/badge/Binary-~1%20MB%20Native-10b981?style=for-the-badge" alt="1 MB Native Binary" />
  <img src="https://img.shields.io/badge/Linux-Arch%20%7C%20Fedora%20%7C%20Debian%20%7C%20Ubuntu-6366f1?style=for-the-badge&logo=linux&logoColor=white" alt="Cross-Distro Linux" />
  <img src="https://img.shields.io/badge/Languages-English%20%26%20%D9%81%D8%A7%D8%B1%D8%B3%DB%8C%20RTL-8b5cf6?style=for-the-badge" alt="English & Persian RTL" />
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-a855f7?style=for-the-badge" alt="MIT License" />
  </a>
</p>

<br />

<img src="assets/velox-motion.gif" alt="VeloxVPN Motion Graphic Showcase" width="900" />

<br />

*Drop any `.ovpn` file onto the window and connect in one click — no README hunting, no connection loops, no 2 GB RAM Electron bloat.*

</div>

---

## Why VeloxVPN?

On Windows, the official OpenVPN GUI connects most `.ovpn` profiles in two seconds. On Linux, users are often stuck between cryptic CLI flags, outdated wrappers that choke on modern OpenVPN 2.6/2.7 + OpenSSL 3/4, or heavy Electron apps eating over 1.5–2 GB of RAM.

**VeloxVPN** solves all four problems in a single ~1 MB native Rust binary:

| Pain Point | Typical Linux OpenVPN Clients | VeloxVPN |
| :--- | :--- | :--- |
| **Memory & Footprint** | 500 MB – 2 GB RAM (Electron / Chromium) | **~1 MB stripped Rust binary**, ultra-low native RAM |
| **Adding a Config** | Buried menus or manual CLI setup | **Drag & drop `.ovpn` anywhere** or click `+ Import .ovpn` |
| **Windows `.ovpn` Compatibility** | Fails on `block-outside-dns`, legacy `cipher`, or DNS | **Automatic Windows → Linux config sanitizer** + DNS guard |
| **Saved Credentials** | Re-type every time, or silently saves bad passwords | **Smart Keyring memory** (default ON, remembers opt-out, never saves on `AUTH_FAILED`) |
| **Distro & Compositor Support** | Breaks across distros or Wayland | Native **Wayland & X11** on **Arch, Fedora, Debian, Ubuntu** & more |

---

## Key Features

### 1. Windows-Grade OpenVPN Compatibility on Linux
VeloxVPN parses every `.ovpn` profile you import, copies external certificate/key references into its managed local store (so cleaning `~/Downloads` never breaks your VPN), and automatically repairs common Linux failure traps:

- **Strips Windows-only directives** that crash Linux OpenVPN (`block-outside-dns`, `register-dns`, `route-method`, `win-sys`, `windows-driver`, `tap-sleep`).
- **Fixes OpenVPN 2.6 / 2.7 cipher rejections** by mapping legacy `cipher <X>` directives into `data-ciphers` + `data-ciphers-fallback` and enabling `providers legacy default` on OpenSSL 3/4 when older ciphers are encountered.
- **Handles `comp-lzo` / `compress`** automatically with `allow-compression yes`.
- **Zero-Loop Management Socket**: Drives `openvpn` over a per-session localhost management socket (`--management-query-passwords`, `--management-hold`, `--auth-retry interact`, `--bytecount 1`) — passwords are **never written to plaintext temp files**, and `AUTH_FAILED` terminates cleanly instead of hanging in infinite retry loops.
- **Cross-Distro DNS Leak Protection**: Automatically applies server-pushed DNS and restores it cleanly on exit across **`systemd-resolved` (`resolvectl`)**, **`resolvconf`**, and safe **`/etc/resolv.conf`** backup/restore fallback.

### 2. Smart Credential Memory
Designed specifically so 1-click connect feels effortless without compromising security:

- **Checked by default** the first time you sign in to a password-protected profile.
- **Remembers opt-out**: If you uncheck *"Save username & password"*, VeloxVPN persists that preference as **OFF** for future prompts so you never accidentally store credentials.
- **Validated before saving**: Credentials are committed to **Linux Secret Service (`secret-tool`)** (with a user-private `0600` fallback vault for minimal WMs like bare Hyprland/Sway) **strictly after authentication succeeds**.
- **Wrong password safety**: On `AUTH_FAILED`, pending credentials are immediately discarded, never saved, and the sign-in dialog re-opens cleanly with your username preserved and a clear inline error alert.

### 3. Live 60fps Particle Hero & Network Health Intelligence
Inside the enchanted Adwaita Hero Card, a subtle hardware-composited **60fps Cairo particle field** reflects your tunnel's real-time state at a glance:

| Connection State | Particle Behavior | Visual Feedback |
| :--- | :--- | :--- |
| **Disconnected** | Delicate micro-particles rest **completely stationary** | Calm neutral pill · ~0% idle CPU |
| **Connecting** | Particles accelerate rapidly in **one cohesive direction** with motion streaks | Accent glow · Live handshake log |
| **Connected** | The **exact same particles** smoothly decelerate into a calm flow scaled by real throughput | Emerald tint · Inline IP, ↓/↑ speed, ping & uptime |
| **Low Speed** | Particle speed throttles down to a slow amber crawl | Amber warning banner: *"Low connection speed"* |
| **Internet Dropped** | Forward flow stalls with subtle rose jitter while VPN is active | Alert banner: *"Connection lost — attempting to reconnect..."* |
| **On Disconnect** | Particles **scatter radially outward** and damp smoothly back to stationary rest | Clean teardown & DNS restoration |

### 4. Native System Tray, Firewall Kill Switch (`nftables`), Autostart & Auto-Installer *(New in `v0.2.x`)*
- **Native Linux System Tray (SNI D-Bus)**: Registers seamlessly with **Hyprland (Quickshell / Waybar)**, **KDE Plasma**, **GNOME (AppIndicator)**, **XFCE**, and **Sway** — live status icon, 1-click **Connect / Disconnect**, quick profile switcher, **Close to System Tray**, and automatic re-registration if your bar restarts.
- **Firewall-Level Kill Switch (`nftables` + `iptables` fallback)**: Arms a dedicated `table inet velox_killswitch` rule inside OpenVPN's elevated lifecycle (zero extra sudo prompts!) blocking all non-VPN IPv4 & IPv6 traffic while preserving loopback, LAN/DHCP, and your VPN endpoint; automatically disarms on disconnect, plus emergency `velox-vpn --disable-killswitch` recovery.
- **Launch on Login & Auto-Connect**: Standard XDG Autostart (`~/.config/autostart/velox-vpn.desktop`) starting minimized to tray, plus optional automatic 1-click connection on startup.
- **Automatic Missing-OpenVPN Detection & 1-Click Installer**: If `openvpn` isn't installed yet on your Linux system, VeloxVPN detects your distro & package manager (`pacman`, `apt`, `dnf`, `zypper`, `xbps-install`, `apk`, `rpm-ostree`, NixOS), shows a clear top warning banner with a copyable terminal command, and lets you install OpenVPN automatically in one click with live terminal progress.
- **Built-in SHA-256 Verified Auto-Updater**: Checks GitHub Releases silently on startup (toggleable in Settings + manual *Check Now* button), shows a native emerald Update Banner & Software Update dialog with release notes, verifies downloads cryptographically against `SHA256SUMS.txt`, atomically updates `.deb` / system / local binaries, and relaunches in one click.
- **Native Kernel WireGuard (`.conf`) Support**: Drag & drop `.conf` files or **paste WireGuard/OpenVPN configs directly from clipboard**! Runs via a single `pkexec` kernel session with real-time `wg show` telemetry, managed DNS Guard (never crashes on missing `resolvconf`!), `nftables` Kill Switch, strict `0600` private-key storage, and 1-click `wireguard-tools` auto-installer if missing.
- **Single-Instance & Automatic Desktop Entry**: Enforces strict single-instance execution via D-Bus (`io.github.veloxvpn.Client`) so re-launching brings your running or tray-minimized window right to front without conflicting tunnels; on first run, automatically installs `~/.local/share/applications/velox-vpn.desktop` and its vector app icon with zero sudo required.
- **1-Click Passwordless VPN Connect (Polkit)**: Optional toggle under *Credentials & Protection* installs a locked-down `/usr/local/libexec/velox-vpn-helper` + Polkit rule with a single admin prompt so connecting, switching OpenVPN/WireGuard servers, or resetting Kill Switch never asks for your sudo password again.
- **Safe Bypass Apps (Split Tunneling)**: Pick installed apps (or custom binaries) to bypass the VPN tunnel directly via isolated **`cgroup v2` (`velox_bypass.slice`) + fail-open `nftables` (`inet velox_bypass`) + routing table `51830`** — never alters your `main` routing table, excludes critical system/VPN processes, works cleanly with Kill Switch, and cleans up automatically on disconnect.
- **Bulletproof Drag & Drop + Clipboard Paste (`Ctrl+V`)**: Capture-phase multi-MIME file/text Drag & Drop (`COPY|MOVE|LINK`), FileList/URI-list/`wl-paste`/`xclip` clipboard fallback, and a manual multi-line Paste dialog.
- **ProtonVPN Workspace, SRP-6a Login Wizard & Smart Parallel Server Scanner *(New in `v0.4.0`)***: Switch cleanly between **`Default`** (manual configs) and **`ProtonVPN`** via the top-left **`Profiles ▾`** dropdown without mixing profiles. Includes a 3-step pure-Rust **SRP-6a + 2FA Login Wizard** (with optional API proxy and automatic Free vs Plus/Pro plan tier detection), **automatic Iran (`IR`) IPv6 server stripping**, and a **hardware-scaled 4–24 worker reachability scanner** that tests gateways against your real network filter and sorts reachable locations fastest → slowest.
- **Sidebar Pinning & Drag-to-Reorder *(New in `v0.4.0`)***: Pin favorite configs to lock them at the top of either workspace (preserved across Proton rescans) and smoothly drag profile rows up or down to customize your exact order.

### 5. Enchanted Adwaita Native + 6 Live Themes + English & فارسی (RTL)
Open the **2×3 Live Appearance & Themes Gallery** to preview and switch palettes instantaneously without restarting:

- **Adwaita Obsidian** *(Dark)* — Refined native Linux dark with electric blue & emerald accents
- **Adwaita Pearl** *(Light)* — Crisp, airy daylight Adwaita with sapphire accents
- **Nordic Aurora** *(Dark)* — Cool Arctic slate with frost cyan & aurora green
- **Catppuccin Mocha** *(Dark)* — Velvet midnight with lavender & mint
- **Emerald Abyss** *(Dark)* — Deep forest obsidian with bioluminescent teal
- **Rosé Pine Moon** *(Dark)* — Warm twilight plum with iris & foam

Instant **English / فارسی (RTL)** toggle in the headerbar with native Pango bidi handling and full Vazirmatn + Adwaita Sans typography.

---

## Screenshots

<table>
  <tr>
    <td width="50%">
      <img src="assets/screenshots/dark-obsidian.png" alt="Adwaita Obsidian Connected" />
      <p align="center"><b>Adwaita Obsidian (Dark)</b> — Connected with live telemetry &amp; particles</p>
    </td>
    <td width="50%">
      <img src="assets/screenshots/light-pearl.png" alt="Adwaita Pearl Light" />
      <p align="center"><b>Adwaita Pearl (Light)</b> — Airy native GNOME light mode</p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="assets/screenshots/theme-gallery.png" alt="Live 2x3 Theme Gallery" />
      <p align="center"><b>2×3 Live Theme Gallery</b> — Instant live palette &amp; particle switching</p>
    </td>
    <td width="50%">
      <img src="assets/screenshots/emerald-abyss.png" alt="Emerald Abyss Theme" />
      <p align="center"><b>Emerald Abyss</b> — Bioluminescent midnight forest palette</p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="assets/screenshots/persian-rtl.png" alt="Persian RTL Mode" />
      <p align="center"><b>Persian (فارسی) Full RTL</b> — Rosé Pine Moon theme</p>
    </td>
    <td width="50%">
      <img src="assets/screenshots/smart-auth.png" alt="Smart Credential Dialog" />
      <p align="center"><b>Smart Credential Prompt</b> — Stateful keyring checkbox &amp; auth safety</p>
    </td>
  </tr>
</table>

---

## Installation

### Option 1: Prebuilt Debian / Ubuntu `.deb` Package (`v0.3.2`)

Download `velox-vpn_0.3.2_amd64.deb` from [GitHub Releases](https://github.com/AGlegendery/Velox-Client/releases/latest) and install with one command:

```bash
sudo apt install ./velox-vpn_0.3.2_amd64.deb
```

### Option 2: Arch Linux (`PKGBUILD` / AUR)

```bash
git clone https://github.com/AGlegendery/Velox-Client.git
cd Velox-Client/packaging/aur
makepkg -si
```

### Option 3: Prebuilt Universal Linux `x86_64` Tarball (`v0.3.2`)

Grab `velox-vpn-v0.3.2-linux-x86_64.tar.gz` from [GitHub Releases](https://github.com/AGlegendery/Velox-Client/releases/latest):

```bash
tar -xzf velox-vpn-v0.3.2-linux-x86_64.tar.gz
sudo install -Dm755 velox-vpn /usr/local/bin/velox-vpn
sudo install -Dm644 velox-vpn.desktop /usr/share/applications/velox-vpn.desktop
sudo install -Dm644 io.github.veloxvpn.policy /usr/share/polkit-1/actions/io.github.veloxvpn.policy
```

### Option 4: Flatpak Manifest

```bash
flatpak-builder --user --install --force-clean build-dir packaging/flatpak/io.github.veloxvpn.Client.yml
```

### Option 5: Build from Source (All Linux Distros)

#### 1. Install Runtime & Build Dependencies

- **Arch Linux / EndeavourOS / CachyOS / Manjaro**:
  ```bash
  sudo pacman -S gtk4 libadwaita openvpn polkit libsecret nftables rust
  ```
- **Fedora / Nobara**:
  ```bash
  sudo dnf install gtk4-devel libadwaita-devel openvpn polkit libsecret nftables rust cargo
  ```
- **Debian / Ubuntu / Pop!_OS / Linux Mint**:
  ```bash
  sudo apt install libgtk-4-dev libadwaita-1-dev openvpn policykit-1 libsecret-tools nftables pkg-config build-essential
  ```

#### 2. Compile & Install

```bash
git clone https://github.com/AGlegendery/Velox-Client.git
cd Velox-Client
cargo build --release
./packaging/install.sh
```

#### Useful CLI Flags
- `velox-vpn --lab` — Interactive Simulation Lab to preview all particle states, speed warnings, themes, and auth error flows without a remote server.
- `velox-vpn --minimized` — Start minimized in the System Tray (used by Launch on Login).
- `velox-vpn --disable-killswitch` — Emergency cleanup of the `inet velox_killswitch` firewall table.
- `velox-vpn --theme emerald-abyss --lang fa` — Launch directly with a specific theme or language.

---

## Project Architecture

```text
src/
├── main.rs                  # GTK4/Libadwaita bootstrap & CLI flags (--lab, --minimized, --disable-killswitch)
├── i18n.rs                  # Bilingual English & Persian (RTL) strings + Pango markup escaping
├── system/
│   ├── apps.rs              # XDG .desktop app discovery & protected-system-binary blocklist
│   ├── autostart.rs         # Cross-distro XDG Autostart (~/.config/autostart/velox-vpn.desktop)
│   ├── deps.rs              # Cross-distro missing-OpenVPN detector & pkexec 1-click installer
│   ├── desktop_entry.rs     # First-run XDG .desktop launcher & scalable SVG icon auto-installer
│   ├── polkit.rs            # Locked-down Polkit helper & passwordless connect manager
│   └── updater.rs           # GitHub Releases auto-updater with SHA-256 verification & atomic swap
├── storage/
│   ├── state.rs             # Profiles, Kill Switch, tray/autostart & stateful save_credentials_default
│   └── credentials.rs       # Linux Secret Service (secret-tool) + 0600 machine-bound fallback vault
├── vpn/
│   ├── bypass.rs            # Fail-open cgroup v2 + nftables Bypass Apps (table 51830) generator
│   ├── config.rs            # .ovpn/.conf parser, external cert copier & Windows → Linux sanitizer
│   ├── dns.rs               # Unified --up/--down helper (resolvectl/resolvconf DNS + nftables Kill Switch)
│   ├── killswitch.rs        # nftables inet velox_killswitch generator & emergency cleanup
│   ├── engine.rs            # Native OpenVPN management-socket engine, AUTH_FAILED guard & health monitor
│   ├── wireguard.rs         # Native Linux kernel WireGuard engine (wg-quick + managed DNS/Kill Switch)
│   └── lab.rs               # Interactive simulation driver sharing the exact same VpnEvent stream
└── ui/
    ├── window.rs            # Enchanted Adwaita Native window, drag & drop, live logs & telemetry
    ├── tray.rs              # Native GLib/GIO D-Bus StatusNotifierItem + Canonical DBusMenu System Tray
    ├── particles.rs         # 60fps Cairo continuous particle physics engine
    ├── themes.rs            # 6 Libadwaita 1.6+ / 1.10 CSS palettes + particle color palettes
    ├── theme_dialog.rs      # 2×3 live Cairo preview Theme Gallery dialog
    ├── auth_dialog.rs       # Smart Credential Prompt dialog with stateful checkbox
    ├── bypass_dialog.rs     # Searchable Bypass Apps (Split Tunneling) picker dialog
    ├── deps_dialog.rs       # Missing-OpenVPN guidance & 1-click live auto-installer dialog
    ├── update_dialog.rs     # Native Software Update dialog with live progress & 1-click restart
    └── import_dialog.rs     # Zero-friction .ovpn preview & compatibility report dialog

packaging/
├── aur/PKGBUILD             # Arch Linux AUR package build
├── deb/build-deb.sh         # Debian / Ubuntu .deb package builder
├── flatpak/                 # GNOME 47 Flatpak manifest
└── install.sh               # Universal cross-distro installer
```

### Security Model
- The GUI runs strictly as your **normal unprivileged user** (preserving Wayland security, desktop themes, and user keyring access).
- Only the `openvpn` tunnel worker elevates via `pkexec`.
- Management socket communication binds strictly to `127.0.0.1` on an ephemeral port protected by a random per-session secret (`0600` temp file immediately unlinked after handshake).

---

## Contributing & License

Issues, PRs, distro packages (AUR, Flatpak, `.deb`, `.rpm`), and new enchanted themes are welcome!
Licensed under the [MIT License](./LICENSE).
