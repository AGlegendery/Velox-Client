use serde::Deserialize;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/AGlegendery/Velox-Client/releases/latest";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallStrategy {
    /// Installed via Debian/Ubuntu `.deb` package — upgrades cleanly with `pkexec apt-get install`.
    DebianPackage,
    /// Running binary sits in a user-writable directory — atomic in-place upgrade with zero sudo!
    UserWritableBinary(PathBuf),
    /// Running binary sits in a system directory (e.g. `/usr/local/bin` or `/usr/bin`) —
    /// atomic upgrade via a single `pkexec` install step.
    SystemBinary(PathBuf),
    /// Unsupported architecture or missing asset — directs user to GitHub Releases.
    ManualOnly,
}

impl InstallStrategy {
    pub fn label_en(&self) -> String {
        match self {
            InstallStrategy::DebianPackage => "Debian Package · apt".into(),
            InstallStrategy::UserWritableBinary(p) => {
                format!("Local Binary (no sudo) · {}", p.display())
            }
            InstallStrategy::SystemBinary(p) => format!("System Binary · {}", p.display()),
            InstallStrategy::ManualOnly => "Manual Download (GitHub Releases)".into(),
        }
    }

    pub fn label_fa(&self) -> String {
        match self {
            InstallStrategy::DebianPackage => "بستهٔ دبیان · \u{2066}apt\u{2069}".into(),
            InstallStrategy::UserWritableBinary(p) => {
                format!("باینری محلی (بدون sudo) · \u{2066}{}\u{2069}", p.display())
            }
            InstallStrategy::SystemBinary(p) => {
                format!("باینری سیستمی · \u{2066}{}\u{2069}", p.display())
            }
            InstallStrategy::ManualOnly => "دانلود دستی از گیت‌هاب".into(),
        }
    }

    pub fn can_auto_install(&self) -> bool {
        !matches!(self, InstallStrategy::ManualOnly)
    }
}

#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub version: String,
    pub title: String,
    pub notes: String,
    pub html_url: String,
    pub tarball_name: Option<String>,
    pub tarball_url: Option<String>,
    pub deb_name: Option<String>,
    pub deb_url: Option<String>,
    pub checksums_url: Option<String>,
    pub strategy: InstallStrategy,
    pub is_simulated: bool,
}

#[derive(Debug, Clone)]
pub enum UpdateCheckResult {
    Available(ReleaseInfo),
    UpToDate(String),
    Error(String),
}

#[derive(Debug, Clone)]
pub enum UpdateProgress {
    Stage { fraction: f64, message: String },
    Log(String),
    Finished {
        ok: bool,
        message: String,
        restart_exe: Option<PathBuf>,
    },
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

/// Parses a semver string like `"v0.2.1"`, `"0.3.0"`, or `"v1.2.3-rc1"` into `(major, minor, patch)`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v').trim_start_matches('V');
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns true iff `latest` is strictly newer than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

/// Detects how the currently running VeloxVPN executable should be updated on this machine.
pub fn detect_install_strategy(has_deb: bool, has_tarball: bool) -> InstallStrategy {
    if std::env::consts::ARCH != "x86_64" {
        return InstallStrategy::ManualOnly;
    }

    // 1. Check if installed via Debian/Ubuntu dpkg
    if has_deb && is_installed_via_dpkg() {
        return InstallStrategy::DebianPackage;
    }

    if !has_tarball {
        return InstallStrategy::ManualOnly;
    }

    if let Ok(exe) = std::env::current_exe() {
        let canonical = fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(parent) = canonical.parent() {
            if is_dir_writable(parent) {
                return InstallStrategy::UserWritableBinary(canonical);
            }
        }
        return InstallStrategy::SystemBinary(canonical);
    }

    InstallStrategy::SystemBinary(PathBuf::from("/usr/local/bin/velox-vpn"))
}

fn is_installed_via_dpkg() -> bool {
    Command::new("dpkg-query")
        .args(["-W", "-f=${Status}", "velox-vpn"])
        .output()
        .ok()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains("install ok installed")
        })
        .unwrap_or(false)
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".velox-write-probe-{}", std::process::id()));
    match fs::File::create(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Parses GitHub Releases JSON into a structured `ReleaseInfo`.
pub fn parse_github_release_json(json_str: &str) -> Result<ReleaseInfo, String> {
    let rel: GhRelease =
        serde_json::from_str(json_str).map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;

    let version = rel
        .tag_name
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .to_string();

    let tarball = rel
        .assets
        .iter()
        .find(|a| a.name.ends_with("linux-x86_64.tar.gz"));
    let deb = rel.assets.iter().find(|a| a.name.ends_with("_amd64.deb"));
    let checksums = rel.assets.iter().find(|a| a.name == "SHA256SUMS.txt");

    let strategy = detect_install_strategy(deb.is_some(), tarball.is_some());

    Ok(ReleaseInfo {
        version,
        title: if rel.name.is_empty() {
            "VeloxVPN Update".into()
        } else {
            rel.name
        },
        notes: rel.body,
        html_url: if rel.html_url.is_empty() {
            "https://github.com/AGlegendery/Velox-Client/releases/latest".into()
        } else {
            rel.html_url
        },
        tarball_name: tarball.map(|a| a.name.clone()),
        tarball_url: tarball.map(|a| a.browser_download_url.clone()),
        deb_name: deb.map(|a| a.name.clone()),
        deb_url: deb.map(|a| a.browser_download_url.clone()),
        checksums_url: checksums.map(|a| a.browser_download_url.clone()),
        strategy,
        is_simulated: false,
    })
}

/// Synthetic preview release used only when launching with `--simulate-update`.
pub fn simulated_release_info() -> ReleaseInfo {
    let strategy = detect_install_strategy(false, true);
    ReleaseInfo {
        version: "0.9.0".into(),
        title: "VeloxVPN v0.9.0 — Preview Update".into(),
        notes: "## Highlights\n- Instant zero-freeze disconnect & smoother 60fps scatter particles\n- Cold-start OpenVPN management handshake reliability fix\n- Built-in SHA-256 verified Auto-Updater for Arch, Debian, Ubuntu & Fedora".into(),
        html_url: "https://github.com/AGlegendery/Velox-Client/releases/latest".into(),
        tarball_name: Some("velox-vpn-v0.9.0-linux-x86_64.tar.gz".into()),
        tarball_url: None,
        deb_name: Some("velox-vpn_0.9.0_amd64.deb".into()),
        deb_url: None,
        checksums_url: None,
        strategy,
        is_simulated: true,
    }
}

/// Checks GitHub Releases asynchronously on a background thread (never blocks GTK UI).
pub fn check_for_update_async(tx: Sender<UpdateCheckResult>) {
    thread::spawn(move || {
        match http_get_text(LATEST_RELEASE_API) {
            Ok(body) => match parse_github_release_json(&body) {
                Ok(info) => {
                    if is_newer_version(CURRENT_VERSION, &info.version) {
                        let _ = tx.send(UpdateCheckResult::Available(info));
                    } else {
                        let _ = tx.send(UpdateCheckResult::UpToDate(CURRENT_VERSION.to_string()));
                    }
                }
                Err(e) => {
                    let _ = tx.send(UpdateCheckResult::Error(e));
                }
            },
            Err(e) => {
                let _ = tx.send(UpdateCheckResult::Error(e));
            }
        }
    });
}

/// Downloads, SHA-256 verifies, and installs the release on a background thread.
pub fn spawn_update_install(release: ReleaseInfo, tx: Sender<UpdateProgress>) {
    thread::spawn(move || {
        if release.is_simulated {
            let _ = tx.send(UpdateProgress::Stage {
                fraction: 0.35,
                message: "Simulated preview mode — skipping real download.".into(),
            });
            let _ = tx.send(UpdateProgress::Log(
                "Simulation mode active (--simulate-update): no system files were modified.".into(),
            ));
            let _ = tx.send(UpdateProgress::Finished {
                ok: false,
                message: "Preview mode: disable --simulate-update to run a real update.".into(),
                restart_exe: None,
            });
            return;
        }

        let tmp_dir = std::env::temp_dir().join(format!(
            "velox-vpn-update-{}-{}",
            release.version,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        if let Err(e) = fs::create_dir_all(&tmp_dir) {
            let _ = tx.send(UpdateProgress::Finished {
                ok: false,
                message: format!("Failed creating temp update directory: {e}"),
                restart_exe: None,
            });
            return;
        }

        let res = run_update_pipeline(&release, &tmp_dir, &tx);
        let _ = fs::remove_dir_all(&tmp_dir);

        match res {
            Ok(restart_exe) => {
                let _ = tx.send(UpdateProgress::Stage {
                    fraction: 1.0,
                    message: format!("VeloxVPN v{} installed cleanly!", release.version),
                });
                let _ = tx.send(UpdateProgress::Finished {
                    ok: true,
                    message: format!(
                        "Updated to VeloxVPN v{} successfully. Click Restart to launch the new version.",
                        release.version
                    ),
                    restart_exe: Some(restart_exe),
                });
            }
            Err(err) => {
                let _ = tx.send(UpdateProgress::Finished {
                    ok: false,
                    message: err,
                    restart_exe: None,
                });
            }
        }
    });
}

fn run_update_pipeline(
    release: &ReleaseInfo,
    tmp_dir: &Path,
    tx: &Sender<UpdateProgress>,
) -> Result<PathBuf, String> {
    let (asset_name, asset_url) = match &release.strategy {
        InstallStrategy::DebianPackage => (
            release
                .deb_name
                .as_deref()
                .ok_or("No Debian package found in this release")?,
            release
                .deb_url
                .as_deref()
                .ok_or("No Debian download URL found in this release")?,
        ),
        InstallStrategy::UserWritableBinary(_) | InstallStrategy::SystemBinary(_) => (
            release
                .tarball_name
                .as_deref()
                .ok_or("No Linux x86_64 archive found in this release")?,
            release
                .tarball_url
                .as_deref()
                .ok_or("No Linux x86_64 archive URL found in this release")?,
        ),
        InstallStrategy::ManualOnly => {
            return Err(format!(
                "Automatic update is unavailable for this architecture. Download manually from {}",
                release.html_url
            ));
        }
    };

    // Step 1: Download release package
    let _ = tx.send(UpdateProgress::Stage {
        fraction: 0.20,
        message: format!("Downloading {asset_name}..."),
    });
    let _ = tx.send(UpdateProgress::Log(format!("GET {asset_url}")));
    let asset_path = tmp_dir.join(asset_name);
    http_download_file(asset_url, &asset_path)?;
    let _ = tx.send(UpdateProgress::Log(format!("Downloaded {asset_name}")));

    // Step 2: Verify SHA-256 checksum if SHA256SUMS.txt is published with the release
    if let Some(ref sums_url) = release.checksums_url {
        let _ = tx.send(UpdateProgress::Stage {
            fraction: 0.50,
            message: "Verifying SHA-256 cryptographic checksum...".into(),
        });
        let sums_txt = http_get_text(sums_url)?;
        verify_file_sha256(&asset_path, &sums_txt, asset_name)?;
        let _ = tx.send(UpdateProgress::Log(
            "SHA-256 checksum verified cleanly.".into(),
        ));
    }

    // Step 3: Install according to detected strategy
    match &release.strategy {
        InstallStrategy::DebianPackage => {
            let _ = tx.send(UpdateProgress::Stage {
                fraction: 0.72,
                message: "Installing Debian package via apt (admin permission required)...".into(),
            });
            run_streaming_command(
                "pkexec",
                &[
                    "apt-get".to_string(),
                    "install".to_string(),
                    "-y".to_string(),
                    asset_path.to_string_lossy().into_owned(),
                ],
                tx,
            )?;
            Ok(PathBuf::from("/usr/bin/velox-vpn"))
        }
        InstallStrategy::UserWritableBinary(target_exe) => {
            let _ = tx.send(UpdateProgress::Stage {
                fraction: 0.75,
                message: "Extracting & replacing binary atomically...".into(),
            });
            let extract_dir = tmp_dir.join("extracted");
            fs::create_dir_all(&extract_dir).map_err(|e| e.to_string())?;
            run_streaming_command(
                "tar",
                &[
                    "-xzf".to_string(),
                    asset_path.to_string_lossy().into_owned(),
                    "-C".to_string(),
                    extract_dir.to_string_lossy().into_owned(),
                ],
                tx,
            )?;

            let new_bin = extract_dir.join("velox-vpn");
            if !new_bin.exists() {
                return Err("Archive did not contain velox-vpn executable".into());
            }
            let staged = target_exe.with_extension("velox-new");
            fs::copy(&new_bin, &staged)
                .map_err(|e| format!("Failed staging new binary: {e}"))?;
            fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("Failed setting executable permission: {e}"))?;
            fs::rename(&staged, target_exe)
                .map_err(|e| format!("Failed atomic binary swap: {e}"))?;
            let _ = tx.send(UpdateProgress::Log(format!(
                "Atomically updated {}",
                target_exe.display()
            )));
            Ok(target_exe.clone())
        }
        InstallStrategy::SystemBinary(target_exe) => {
            let _ = tx.send(UpdateProgress::Stage {
                fraction: 0.72,
                message: "Extracting & installing system binary (admin permission required)..."
                    .into(),
            });
            let extract_dir = tmp_dir.join("extracted");
            fs::create_dir_all(&extract_dir).map_err(|e| e.to_string())?;
            run_streaming_command(
                "tar",
                &[
                    "-xzf".to_string(),
                    asset_path.to_string_lossy().into_owned(),
                    "-C".to_string(),
                    extract_dir.to_string_lossy().into_owned(),
                ],
                tx,
            )?;

            let new_bin = extract_dir.join("velox-vpn");
            if !new_bin.exists() {
                return Err("Archive did not contain velox-vpn executable".into());
            }

            // Build a minimal atomic install script executed with a single `pkexec` prompt
            let install_script = tmp_dir.join("apply-update.sh");
            let mut script_lines = vec![
                "#!/usr/bin/env bash".to_string(),
                "set -euo pipefail".to_string(),
                format!(
                    "install -Dm755 {} {}",
                    shell_quote(&new_bin),
                    shell_quote(target_exe)
                ),
            ];
            let desktop = extract_dir.join("velox-vpn.desktop");
            if desktop.exists() {
                script_lines.push(format!(
                    "install -Dm644 {} /usr/share/applications/velox-vpn.desktop",
                    shell_quote(&desktop)
                ));
            }
            let policy = extract_dir.join("io.github.veloxvpn.policy");
            if policy.exists() {
                script_lines.push(format!(
                    "install -Dm644 {} /usr/share/polkit-1/actions/io.github.veloxvpn.policy",
                    shell_quote(&policy)
                ));
            }
            let metainfo = extract_dir.join("io.github.veloxvpn.Client.metainfo.xml");
            if metainfo.exists() {
                script_lines.push(format!(
                    "install -Dm644 {} /usr/share/metainfo/io.github.veloxvpn.Client.metainfo.xml",
                    shell_quote(&metainfo)
                ));
            }
            let icon = extract_dir.join("velox-vpn.svg");
            if icon.exists() {
                script_lines.push(format!(
                    "install -Dm644 {} /usr/share/icons/hicolor/scalable/apps/velox-vpn.svg",
                    shell_quote(&icon)
                ));
            }
            fs::write(&install_script, script_lines.join("\n") + "\n")
                .map_err(|e| format!("Failed creating install script: {e}"))?;
            fs::set_permissions(&install_script, fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;

            run_streaming_command(
                "pkexec",
                &[
                    "/usr/bin/env".to_string(),
                    "bash".to_string(),
                    install_script.to_string_lossy().into_owned(),
                ],
                tx,
            )?;
            Ok(target_exe.clone())
        }
        InstallStrategy::ManualOnly => Err("Manual install required".into()),
    }
}

/// Spawns the freshly installed VeloxVPN binary passing `--wait-for-pid <old_pid>` so
/// single-instance registration hands off cleanly once the old process exits.
pub fn relaunch_app(exe_path: &Path) -> Result<(), String> {
    let my_pid = std::process::id().to_string();
    Command::new(exe_path)
        .args(["--wait-for-pid", &my_pid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed launching updated binary {}: {e}", exe_path.display()))?;
    Ok(())
}

pub fn verify_file_sha256(
    file_path: &Path,
    checksums_text: &str,
    expected_filename: &str,
) -> Result<(), String> {
    let expected_hash = checksums_text
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = parts.next()?;
            let fname = parts.next()?.trim_start_matches('*');
            if fname == expected_filename {
                Some(hash.to_lowercase())
            } else {
                None
            }
        })
        .ok_or_else(|| format!("Checksum entry for {expected_filename} not found in SHA256SUMS.txt"))?;

    let out = Command::new("sha256sum")
        .arg(file_path)
        .output()
        .map_err(|e| format!("Failed running sha256sum: {e}"))?;
    if !out.status.success() {
        return Err("sha256sum failed on downloaded archive".into());
    }
    let actual_hash = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();

    if actual_hash != expected_hash {
        return Err(format!(
            "SHA-256 mismatch! Expected {expected_hash}, got {actual_hash}. Update aborted for safety."
        ));
    }
    Ok(())
}

fn http_get_text(url: &str) -> Result<String, String> {
    let ua = format!("VeloxVPN/{CURRENT_VERSION}");
    if has_bin("curl") {
        let out = Command::new("curl")
            .args([
                "-fsSL",
                "--connect-timeout",
                "8",
                "--max-time",
                "15",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                &format!("User-Agent: {ua}"),
                url,
            ])
            .output()
            .map_err(|e| format!("curl error: {e}"))?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        return Err(format!(
            "Network request failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    if has_bin("wget") {
        let out = Command::new("wget")
            .args(["-qO-", "--timeout=12", &format!("--user-agent={ua}"), url])
            .output()
            .map_err(|e| format!("wget error: {e}"))?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        return Err("Network request failed via wget".into());
    }

    Err("Neither curl nor wget is installed for update checks.".into())
}

fn http_download_file(url: &str, dest: &Path) -> Result<(), String> {
    let ua = format!("VeloxVPN/{CURRENT_VERSION}");
    if has_bin("curl") {
        let out = Command::new("curl")
            .args([
                "-fsSL",
                "--connect-timeout",
                "12",
                "--max-time",
                "180",
                "-H",
                &format!("User-Agent: {ua}"),
                "-o",
                &dest.to_string_lossy(),
                url,
            ])
            .output()
            .map_err(|e| format!("curl download error: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        return Err(format!(
            "Download failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    if has_bin("wget") {
        let out = Command::new("wget")
            .args([
                "-q",
                "--timeout=30",
                &format!("--user-agent={ua}"),
                "-O",
                &dest.to_string_lossy(),
                url,
            ])
            .output()
            .map_err(|e| format!("wget download error: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        return Err("Download failed via wget".into());
    }

    Err("Neither curl nor wget is available to download updates.".into())
}

fn run_streaming_command(
    bin: &str,
    args: &[String],
    tx: &Sender<UpdateProgress>,
) -> Result<(), String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed starting {bin}: {e}"))?;

    let tx_out = tx.clone();
    let out_handle = child.stdout.take().map(|stdout| {
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let t = line.trim();
                if !t.is_empty() {
                    let _ = tx_out.send(UpdateProgress::Log(t.to_string()));
                }
            }
        })
    });

    let tx_err = tx.clone();
    let err_handle = child.stderr.take().map(|stderr| {
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let t = line.trim();
                if !t.is_empty() {
                    let _ = tx_err.send(UpdateProgress::Log(t.to_string()));
                }
            }
        })
    });

    let status = child
        .wait()
        .map_err(|e| format!("Error waiting for {bin}: {e}"))?;
    if let Some(h) = out_handle {
        let _ = h.join();
    }
    if let Some(h) = err_handle {
        let _ = h.join();
    }

    if status.success() {
        Ok(())
    } else if status.code() == Some(126) {
        Err("Administrator permission cancelled.".into())
    } else {
        Err(format!("{bin} exited with {status}"))
    }
}

fn has_bin(name: &str) -> bool {
    for dir in ["/usr/bin", "/bin", "/usr/local/bin"] {
        if Path::new(dir).join(name).exists() {
            return true;
        }
    }
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(name).exists()))
        .unwrap_or(false)
}

fn shell_quote(p: &Path) -> String {
    let s = p.to_string_lossy();
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semantic_versions_accurately() {
        assert!(is_newer_version("0.2.1", "0.2.2"));
        assert!(is_newer_version("v0.2.1", "v0.3.0"));
        assert!(is_newer_version("0.2.9", "0.10.0"));
        assert!(is_newer_version("0.9.9", "1.0.0"));
        assert!(!is_newer_version("0.2.1", "0.2.1"));
        assert!(!is_newer_version("0.3.0", "0.2.9"));
    }

    #[test]
    fn parses_github_release_payload_and_extracts_assets() {
        let sample = r#"{
            "tag_name": "v0.3.0",
            "name": "VeloxVPN v0.3.0",
            "body": "Auto-updater + async disconnect",
            "html_url": "https://github.com/AGlegendery/Velox-Client/releases/tag/v0.3.0",
            "assets": [
                {"name": "velox-vpn-v0.3.0-linux-x86_64.tar.gz", "browser_download_url": "https://example.com/app.tar.gz"},
                {"name": "velox-vpn_0.3.0_amd64.deb", "browser_download_url": "https://example.com/app.deb"},
                {"name": "SHA256SUMS.txt", "browser_download_url": "https://example.com/SHA256SUMS.txt"}
            ]
        }"#;
        let info = parse_github_release_json(sample).unwrap();
        assert_eq!(info.version, "0.3.0");
        assert_eq!(info.tarball_url.as_deref(), Some("https://example.com/app.tar.gz"));
        assert_eq!(info.deb_url.as_deref(), Some("https://example.com/app.deb"));
        assert_eq!(info.checksums_url.as_deref(), Some("https://example.com/SHA256SUMS.txt"));
    }

    #[test]
    fn verifies_sha256_matches_and_rejects_tampered_file() {
        let tmp = std::env::temp_dir().join(format!("velox_sha_test_{}.bin", std::process::id()));
        fs::write(&tmp, b"velox-vpn-payload").unwrap();

        let out = Command::new("sha256sum").arg(&tmp).output().unwrap();
        let good_hash = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();

        let sums = format!("{good_hash}  velox-vpn-v0.3.0-linux-x86_64.tar.gz\n");
        assert!(verify_file_sha256(&tmp, &sums, "velox-vpn-v0.3.0-linux-x86_64.tar.gz").is_ok());

        let bad_sums = "0000000000000000000000000000000000000000000000000000000000000000  velox-vpn-v0.3.0-linux-x86_64.tar.gz\n";
        assert!(verify_file_sha256(&tmp, bad_sums, "velox-vpn-v0.3.0-linux-x86_64.tar.gz").is_err());

        let _ = fs::remove_file(&tmp);
    }
}
