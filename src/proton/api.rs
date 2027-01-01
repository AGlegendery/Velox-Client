//! Official ProtonVPN REST API client (SRP-6a auth, 2FA, token refresh, logicals, certificate)
//! and WireGuard / OpenVPN profile generators.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::proton::crypto::{
    base64_decode, compute_proton_srp, generate_proton_keypair, verify_and_extract_modulus,
};
use crate::storage::credentials::CredentialStore;
use crate::storage::state::{
    profiles_dir, ProfileSource, ProtonAccountMeta, ProtonProtocolPref, VpnProfile, VpnProtocol,
};

pub const PROTON_SECRET_KEY: &str = "__proton_session__";

const PROTON_API_BASES: &[&str] = &["https://vpn-api.proton.me", "https://api.protonvpn.ch"];
const PROTON_APP_VERSION: &str = "linux-vpn-gtk-app@4.10.0";
const PROTON_USER_AGENT: &str = "ProtonVPN/4.10.0 (Linux; VeloxVPN/0.4.0)";

/// Proton server feature bitflags (from `ProtonVPN/python-proton-vpn-api-core`).
pub const SERVER_FEATURE_SECURE_CORE: u32 = 1 << 0;
pub const SERVER_FEATURE_P2P: u32 = 1 << 2;
pub const SERVER_FEATURE_STREAMING: u32 = 1 << 3;
pub const SERVER_FEATURE_IPV6: u32 = 1 << 4;

/// Official ProtonVPN Root CA certificate (from `python-proton-vpn-api-core/constants.py`).
pub const PROTON_ROOT_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIFnTCCA4WgAwIBAgIUCI574SM3Lyh47GyNl0WAOYrqb5QwDQYJKoZIhvcNAQEL
BQAwXjELMAkGA1UEBhMCQ0gxHzAdBgNVBAoMFlByb3RvbiBUZWNobm9sb2dpZXMg
QUcxEjAQBgNVBAsMCVByb3RvblZQTjEaMBgGA1UEAwwRUHJvdG9uVlBOIFJvb3Qg
Q0EwHhcNMTkxMDE3MDgwNjQxWhcNMzkxMDEyMDgwNjQxWjBeMQswCQYDVQQGEwJD
SDEfMB0GA1UECgwWUHJvdG9uIFRlY2hub2xvZ2llcyBBRzESMBAGA1UECwwJUHJv
dG9uVlBOMRowGAYDVQQDDBFQcm90b25WUE4gUm9vdCBDQTCCAiIwDQYJKoZIhvcN
AQEBBQADggIPADCCAgoCggIBAMkUT7zMUS5C+NjQ7YoGpVFlfbN9HFgG4JiKfHB8
QxnPPRgyTi0zVOAj1ImsRilauY8Ddm5dQtd8qcApoz6oCx5cFiiSQG2uyhS/59Zl
5wqIkw1o+CgwZgeWkq04lcrxhhfPgJZRFjrYVezy/Z2Ssd18s3/FFNQ+2iV1KC2K
z8eSPr50u+l9vEKsKiNGkJTdlWjoDKZM2C15i/h8Smi+PdJlx7WMTtYoVC1Fzq0r
aCPDQl18kspu11b6d8ECPWghKcDIIKuA0r0nGqF1GvH1AmbC/xUaNrKgz9AfioZL
MP/l22tVG3KKM1ku0eYHX7NzNHgkM2JKnBBannImQQBGTAcvvUlnfF3AHx4vzx7H
ahpBz8ebThx2uv+vzu8lCVEcKjQObGwLbAONJN2enug8hwSSZQv7tz7onDQWlYh0
El5fnkrEQGbukNnSyOqTwfobvBllIPzBqdO38eZFA0YTlH9plYjIjPjGl931lFAA
3G9t0x7nxAauLXN5QVp1yoF1tzXc5kN0SFAasM9VtVEOSMaGHLKhF+IMyVX8h5Iu
IRC8u5O672r7cHS+Dtx87LjxypqNhmbf1TWyLJSoh0qYhMr+BbO7+N6zKRIZPI5b
MXc8Be2pQwbSA4ZrDvSjFC9yDXmSuZTyVo6Bqi/KCUZeaXKof68oNxVYeGowNeQd
g/znAgMBAAGjUzBRMB0GA1UdDgQWBBR44WtTuEKCaPPUltYEHZoyhJo+4TAfBgNV
HSMEGDAWgBR44WtTuEKCaPPUltYEHZoyhJo+4TAPBgNVHRMBAf8EBTADAQH/MA0G
CSqGSIb3DQEBCwUAA4ICAQBBmzCQlHxOJ6izys3TVpaze+rUkA9GejgsB2DZXIcm
4Lj/SNzQsPlZRu4S0IZV253dbE1DoWlHanw5lnXwx8iU82X7jdm/5uZOwj2NqSqT
bTn0WLAC6khEKKe5bPTf18UOcwN82Le3AnkwcNAaBO5/TzFQVgnVedXr2g6rmpp9
gdedeEl9acB7xqfYfkrmijqYMm+xeG2rXaanch3HjweMDuZdT/Ub5G6oir0Kowft
lA1ytjXRg+X+yWymTpF/zGLYfSodWWjMKhpzZtRJZ+9B0pWXUyY7SuCj5T5SMIAu
x3NQQ46wSbHRolIlwh7zD7kBgkyLe7ByLvGFKa2Vw4PuWjqYwrRbFjb2+EKAwPu6
VTWz/QQTU8oJewGFipw94Bi61zuaPvF1qZCHgYhVojRy6KcqncX2Hx9hjfVxspBZ
DrVH6uofCmd99GmVu+qizybWQTrPaubfc/a2jJIbXc2bRQjYj/qmjE3hTlmO3k7V
EP6i8CLhEl+dX75aZw9StkqjdpIApYwX6XNDqVuGzfeTXXclk4N4aDPwPFM/Yo/e
KnvlNlKbljWdMYkfx8r37aOHpchH34cv0Jb5Im+1H07ywnshXNfUhRazOpubJRHn
bjDuBwWS1/Vwp5AJ+QHsPXhJdl3qHc1szJZVJb3VyAWvG/bWApKfFuZX18tiI4N0
EA==
-----END CERTIFICATE-----";

/// Official ProtonVPN OpenVPN `tls-crypt` static key (from `python-proton-vpn-api-core`).
pub const PROTON_TLS_CRYPT_KEY: &str = "\
-----BEGIN OpenVPN Static key V1-----
6acef03f62675b4b1bbd03e53b187727
423cea742242106cb2916a8a4c829756
3d22c7e5cef430b1103c6f66eb1fc5b3
75a672f158e2e2e936c3faa48b035a6d
e17beaac23b5f03b10b868d53d03521d
8ba115059da777a60cbfd7b2c9c57472
78a15b8f6e68a3ef7fd583ec9f398c8b
d4735dab40cbd1e3c62a822e97489186
c30a0b48c7c38ea32ceb056d3fa5a710
e10ccc7a0ddb363b08c3d2777a3395e1
0c0b6080f56309192ab5aacd4b45f55d
a61fc77af39bd81a19218a79762c3386
2df55785075f37d8c71dc8a42097ee43
344739a0dd48d03025b0450cf1fb5e8c
aeb893d9a96d1f15519bb3c4dcb40ee3
16672ea16c012664f8a9f11255518deb
-----END OpenVPN Static key V1-----";

/// Sensitive Proton session data stored ONLY in `CredentialStore` (keyring / `0600` vault).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtonSessionSecrets {
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    pub openvpn_username: String,
    pub openvpn_password: String,
    pub ed25519_sk_pem: String,
    pub ed25519_pk_pem: String,
    pub wg_private_key_b64: String,
    pub client_cert_pem: Option<String>,
    pub cert_expires_at: u64,
}

impl ProtonSessionSecrets {
    pub fn save_to_vault(&self, store: &CredentialStore) -> Result<(), String> {
        let json = serde_json::to_string(self).map_err(|e| e.to_string())?;
        store.save_secret_blob(PROTON_SECRET_KEY, &json)
    }

    pub fn load_from_vault(store: &CredentialStore) -> Option<Self> {
        let raw = store.load_secret_blob(PROTON_SECRET_KEY)?;
        serde_json::from_str(&raw).ok()
    }

    pub fn clear_from_vault(store: &CredentialStore) {
        store.delete(PROTON_SECRET_KEY);
    }
}

#[derive(Debug, Clone)]
pub struct PendingTwoFa {
    pub username: String,
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    pub protocol_pref: ProtonProtocolPref,
    pub proxy_url: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ProtonLoginOutcome {
    Authenticated {
        account: ProtonAccountMeta,
        secrets: ProtonSessionSecrets,
    },
    NeedsTwoFa(PendingTwoFa),
    HumanVerificationRequired {
        methods: Vec<String>,
        message: String,
    },
    InvalidCredentials(String),
    NetworkError(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProtonPhysicalServer {
    #[serde(rename = "EntryIP", default)]
    pub entry_ip: String,
    #[serde(rename = "ExitIP", default)]
    pub exit_ip: String,
    #[serde(rename = "Status", default)]
    pub status: u8,
    #[serde(rename = "X25519PublicKey", default)]
    pub x25519_public_key: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProtonLogicalServer {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "EntryCountry", default)]
    pub entry_country: String,
    #[serde(rename = "ExitCountry", default)]
    pub exit_country: String,
    #[serde(rename = "City", default)]
    pub city: Option<String>,
    #[serde(rename = "Tier", default)]
    pub tier: u8,
    #[serde(rename = "Features", default)]
    pub features: u32,
    #[serde(rename = "Load", default)]
    pub load: u8,
    #[serde(rename = "Score", default)]
    pub score: f64,
    #[serde(rename = "Status", default)]
    pub status: u8,
    #[serde(rename = "Servers", default)]
    pub servers: Vec<ProtonPhysicalServer>,
}

#[derive(Debug, Clone)]
pub struct ProtonServerCandidate {
    pub logical_name: String,
    pub country_code: String,
    pub city: String,
    pub tier: u8,
    pub features: u32,
    pub load_pct: u8,
    pub entry_ip: String,
    pub x25519_public_key: String,
}

/// RAII temp curl config file (`0600`) so Authorization/UID tokens never appear in `/proc/<pid>/cmdline`.
struct TempCurlConfig(PathBuf);

impl Drop for TempCurlConfig {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[derive(Debug)]
struct ApiResponse {
    http_code: u16,
    json: Option<Value>,
    raw_body: String,
}

fn proton_http_request(
    method: &str,
    endpoint: &str,
    json_body: Option<&Value>,
    uid: Option<&str>,
    access_token: Option<&str>,
    proxy_url: Option<&str>,
    timeout_secs: u64,
) -> Result<ApiResponse, String> {
    let mut last_err = String::new();
    let proxy_clean = proxy_url.map(|s| s.trim()).filter(|s| !s.is_empty());

    for base in PROTON_API_BASES {
        let url = format!("{base}{endpoint}");
        let cfg_path = std::env::temp_dir().join(format!(
            "velox_proton_{}_{:06x}.cfg",
            std::process::id(),
            rand::random::<u32>() & 0x00ff_ffff
        ));
        let mut cfg_content = String::new();
        cfg_content.push_str(&format!("header = \"x-pm-appversion: {PROTON_APP_VERSION}\"\n"));
        cfg_content.push_str(&format!("header = \"User-Agent: {PROTON_USER_AGENT}\"\n"));
        cfg_content.push_str("header = \"Accept: application/vnd.protonmail.v1+json\"\n");
        if json_body.is_some() {
            cfg_content.push_str("header = \"Content-Type: application/json\"\n");
        }
        if let Some(u) = uid {
            cfg_content.push_str(&format!("header = \"x-pm-uid: {}\"\n", sanitize_cfg_val(u)));
        }
        if let Some(tok) = access_token {
            cfg_content.push_str(&format!(
                "header = \"Authorization: Bearer {}\"\n",
                sanitize_cfg_val(tok)
            ));
        }
        if let Some(p) = proxy_clean {
            cfg_content.push_str(&format!("proxy = \"{}\"\n", sanitize_cfg_val(p)));
        }

        let mut f = fs::File::create(&cfg_path)
            .map_err(|e| format!("Failed creating curl config file: {e}"))?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f.write_all(cfg_content.as_bytes())
            .map_err(|e| format!("Failed writing curl config: {e}"))?;
        let _guard = TempCurlConfig(cfg_path.clone());

        let mut cmd = Command::new("curl");
        cmd.args([
            "-sS",
            "--connect-timeout",
            "10",
            "--max-time",
            &timeout_secs.to_string(),
            "-X",
            method,
            "-K",
            &cfg_path.to_string_lossy(),
            "-w",
            "\n__VELOX_HTTP__:%{http_code}",
            &url,
        ]);
        if json_body.is_some() {
            cmd.args(["--data-binary", "@-"]);
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return Err(format!("Failed running curl (is curl installed?): {e}")),
        };
        if let Some(body) = json_body {
            if let Some(mut stdin) = child.stdin.take() {
                let bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
                let _ = stdin.write_all(&bytes);
            }
        }
        let out = match child.wait_with_output() {
            Ok(o) => o,
            Err(e) => {
                last_err = format!("curl wait failed: {e}");
                continue;
            }
        };

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            last_err = if stderr.is_empty() {
                format!("Network error connecting to {base}")
            } else {
                stderr
            };
            continue;
        }

        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let (body_part, code_part) = match stdout.rsplit_once("\n__VELOX_HTTP__:") {
            Some((b, c)) => (b.to_string(), c.trim().parse::<u16>().unwrap_or(0)),
            None => (stdout, 0),
        };
        let parsed_json = serde_json::from_str::<Value>(&body_part).ok();
        return Ok(ApiResponse {
            http_code: code_part,
            json: parsed_json,
            raw_body: body_part,
        });
    }

    Err(if last_err.is_empty() {
        "Unable to reach ProtonVPN API".into()
    } else {
        last_err
    })
}

fn sanitize_cfg_val(raw: &str) -> String {
    raw.replace(['\\', '"', '\r', '\n'], "")
}

fn check_human_verification(resp: &ApiResponse) -> Option<ProtonLoginOutcome> {
    let json = resp.json.as_ref()?;
    let code = json.get("Code").and_then(|v| v.as_i64()).unwrap_or(0);
    if code == 9001 || code == 12087 {
        let methods = json
            .pointer("/Details/HumanVerificationMethods")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let msg = json
            .get("Error")
            .and_then(|v| v.as_str())
            .unwrap_or("Proton requested Human Verification (CAPTCHA / challenge).")
            .to_string();
        return Some(ProtonLoginOutcome::HumanVerificationRequired {
            methods,
            message: msg,
        });
    }
    None
}

/// Step 1 of Proton login: performs official SRP-6a handshake (`/auth/v4/info` -> `/auth/v4`).
/// If 2FA is not required, immediately fetches `/vpn/v2` plan tier & registers keypair via `/vpn/v1/certificate`.
pub fn login_proton(
    username: &str,
    password: &str,
    protocol_pref: ProtonProtocolPref,
    proxy_url: Option<&str>,
) -> ProtonLoginOutcome {
    let username = username.trim();
    if username.is_empty() || password.is_empty() {
        return ProtonLoginOutcome::InvalidCredentials("Username and password are required.".into());
    }

    // 1. POST /auth/v4/info
    let info_req = serde_json::json!({ "Username": username });
    let info_resp = match proton_http_request(
        "POST",
        "/auth/v4/info",
        Some(&info_req),
        None,
        None,
        proxy_url,
        20,
    ) {
        Ok(r) => r,
        Err(e) => return ProtonLoginOutcome::NetworkError(e),
    };
    if let Some(hv) = check_human_verification(&info_resp) {
        return hv;
    }
    let Some(info_json) = info_resp.json else {
        return ProtonLoginOutcome::NetworkError(format!(
            "Unexpected response from Proton /auth/v4/info (HTTP {})",
            info_resp.http_code
        ));
    };
    let info_code = info_json.get("Code").and_then(|v| v.as_i64()).unwrap_or(0);
    if info_code != 1000 && info_code != 1001 {
        let err = info_json
            .get("Error")
            .and_then(|v| v.as_str())
            .unwrap_or("Authentication info request failed")
            .to_string();
        return if info_code == 8002 || info_resp.http_code == 401 || info_resp.http_code == 422 {
            ProtonLoginOutcome::InvalidCredentials(err)
        } else {
            ProtonLoginOutcome::NetworkError(format!("{err} (code {info_code})"))
        };
    }

    let armored_mod = info_json
        .get("Modulus")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let server_eph_b64 = info_json
        .get("ServerEphemeral")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let salt_b64 = info_json.get("Salt").and_then(|v| v.as_str()).unwrap_or("");
    let srp_session = info_json
        .get("SRPSession")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let version = info_json
        .get("Version")
        .and_then(|v| v.as_u64())
        .unwrap_or(4) as u32;

    let modulus_bytes = match verify_and_extract_modulus(armored_mod) {
        Ok(m) => m,
        Err(e) => return ProtonLoginOutcome::NetworkError(e),
    };
    let server_eph = match base64_decode(server_eph_b64) {
        Ok(b) => b,
        Err(e) => return ProtonLoginOutcome::NetworkError(format!("Invalid ServerEphemeral: {e}")),
    };
    let salt = match base64_decode(salt_b64) {
        Ok(b) => b,
        Err(e) => return ProtonLoginOutcome::NetworkError(format!("Invalid Salt: {e}")),
    };

    let proofs = match compute_proton_srp(password, &modulus_bytes, &salt, &server_eph, version, None)
    {
        Ok(p) => p,
        Err(e) => return ProtonLoginOutcome::InvalidCredentials(e),
    };

    // 2. POST /auth/v4
    let auth_req = serde_json::json!({
        "Username": username,
        "ClientEphemeral": proofs.client_ephemeral_b64,
        "ClientProof": proofs.client_proof_b64,
        "SRPSession": srp_session,
    });
    let auth_resp = match proton_http_request(
        "POST",
        "/auth/v4",
        Some(&auth_req),
        None,
        None,
        proxy_url,
        20,
    ) {
        Ok(r) => r,
        Err(e) => return ProtonLoginOutcome::NetworkError(e),
    };
    if let Some(hv) = check_human_verification(&auth_resp) {
        return hv;
    }
    let Some(auth_json) = auth_resp.json else {
        return ProtonLoginOutcome::NetworkError(format!(
            "Unexpected response from Proton /auth/v4 (HTTP {})",
            auth_resp.http_code
        ));
    };
    let auth_code = auth_json.get("Code").and_then(|v| v.as_i64()).unwrap_or(0);
    if auth_code != 1000 && auth_code != 1001 {
        let err = auth_json
            .get("Error")
            .and_then(|v| v.as_str())
            .unwrap_or("Incorrect username or password")
            .to_string();
        return ProtonLoginOutcome::InvalidCredentials(err);
    }

    // Verify ServerProof to defeat rogue servers
    let server_proof = auth_json
        .get("ServerProof")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if server_proof != proofs.expected_server_proof_b64 {
        return ProtonLoginOutcome::NetworkError(
            "Proton ServerProof verification failed — aborting login for security.".into(),
        );
    }

    let uid = auth_json
        .get("UID")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let access_token = auth_json
        .get("AccessToken")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let refresh_token = auth_json
        .get("RefreshToken")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let scopes: Vec<String> = auth_json
        .get("Scopes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let needs_2fa = auth_json
        .pointer("/2FA/Enabled")
        .and_then(|v| v.as_i64())
        .map(|v| v != 0)
        .unwrap_or(false)
        || scopes.iter().any(|s| s.eq_ignore_ascii_case("twofactor"));

    if needs_2fa {
        return ProtonLoginOutcome::NeedsTwoFa(PendingTwoFa {
            username: username.to_string(),
            uid,
            access_token,
            refresh_token,
            protocol_pref,
            proxy_url: proxy_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        });
    }

    finalize_authenticated_session(
        username,
        uid,
        access_token,
        refresh_token,
        protocol_pref,
        proxy_url,
    )
}

/// Step 2 of Proton login (conditional): validates 6-digit TOTP 2FA code via `/auth/v4/2fa`.
pub fn verify_proton_2fa(pending: &PendingTwoFa, totp_code: &str) -> ProtonLoginOutcome {
    let code_clean: String = totp_code.chars().filter(|c| c.is_ascii_digit()).collect();
    if code_clean.len() < 6 {
        return ProtonLoginOutcome::InvalidCredentials("Please enter the 6-digit 2FA code.".into());
    }

    let req = serde_json::json!({ "TwoFactorCode": code_clean });
    let resp = match proton_http_request(
        "POST",
        "/auth/v4/2fa",
        Some(&req),
        Some(&pending.uid),
        Some(&pending.access_token),
        pending.proxy_url.as_deref(),
        20,
    ) {
        Ok(r) => r,
        Err(e) => return ProtonLoginOutcome::NetworkError(e),
    };
    if let Some(hv) = check_human_verification(&resp) {
        return hv;
    }
    let Some(json) = resp.json else {
        return ProtonLoginOutcome::NetworkError(format!(
            "Unexpected /auth/v4/2fa response (HTTP {})",
            resp.http_code
        ));
    };
    let code = json.get("Code").and_then(|v| v.as_i64()).unwrap_or(0);
    if code != 1000 && code != 1001 {
        let err = json
            .get("Error")
            .and_then(|v| v.as_str())
            .unwrap_or("Invalid 2FA code")
            .to_string();
        return ProtonLoginOutcome::InvalidCredentials(err);
    }

    finalize_authenticated_session(
        &pending.username,
        pending.uid.clone(),
        pending.access_token.clone(),
        pending.refresh_token.clone(),
        pending.protocol_pref,
        pending.proxy_url.as_deref(),
    )
}

fn finalize_authenticated_session(
    username: &str,
    uid: String,
    access_token: String,
    refresh_token: String,
    protocol_pref: ProtonProtocolPref,
    proxy_url: Option<&str>,
) -> ProtonLoginOutcome {
    // 1. Fetch `/vpn/v2` to discover user plan (Free vs Plus/Pro) and OpenVPN credentials
    let vpn_resp = match proton_http_request(
        "GET",
        "/vpn/v2",
        None,
        Some(&uid),
        Some(&access_token),
        proxy_url,
        20,
    ) {
        Ok(r) => r,
        Err(e) => return ProtonLoginOutcome::NetworkError(e),
    };
    if let Some(hv) = check_human_verification(&vpn_resp) {
        return hv;
    }
    let Some(vpn_json) = vpn_resp.json else {
        return ProtonLoginOutcome::NetworkError(format!(
            "Failed reading Proton VPN plan info (/vpn/v2 HTTP {})",
            vpn_resp.http_code
        ));
    };
    let code = vpn_json.get("Code").and_then(|v| v.as_i64()).unwrap_or(0);
    if code != 1000 && code != 1001 {
        let err = vpn_json
            .get("Error")
            .and_then(|v| v.as_str())
            .unwrap_or("Could not read Proton VPN account plan")
            .to_string();
        return ProtonLoginOutcome::NetworkError(err);
    }

    let vpn_obj = vpn_json.get("VPN").unwrap_or(&Value::Null);
    let plan_name = vpn_obj
        .get("PlanName")
        .and_then(|v| v.as_str())
        .unwrap_or("free")
        .to_string();
    let plan_title = vpn_obj
        .get("PlanTitle")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(if plan_name == "free" {
            "Proton VPN Free"
        } else {
            "Proton VPN Plus"
        })
        .to_string();
    let max_tier = vpn_obj
        .get("MaxTier")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u8;
    let ovpn_user = vpn_obj
        .get("Name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let ovpn_pass = vpn_obj
        .get("Password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // 2. Generate Ed25519 + X25519 keypair & register with `/vpn/v1/certificate`
    let kp = match generate_proton_keypair() {
        Ok(k) => k,
        Err(e) => return ProtonLoginOutcome::NetworkError(e),
    };

    let (client_cert_pem, cert_expires_at) =
        match request_proton_certificate(&uid, &access_token, &kp.ed25519_pk_pem, proxy_url) {
            Ok((cert, exp)) => (Some(cert), exp),
            Err(_) => (None, 0),
        };

    let secrets = ProtonSessionSecrets {
        uid,
        access_token,
        refresh_token,
        openvpn_username: ovpn_user,
        openvpn_password: ovpn_pass,
        ed25519_sk_pem: kp.ed25519_sk_pem,
        ed25519_pk_pem: kp.ed25519_pk_pem,
        wg_private_key_b64: kp.wg_private_key_b64,
        client_cert_pem,
        cert_expires_at,
    };

    let account = ProtonAccountMeta {
        username: username.to_string(),
        plan_name,
        plan_title,
        max_tier,
        protocol_pref,
        proxy_url: proxy_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        last_synced_unix: None,
        last_detected_country: None,
        last_ipv6_filtered_count: 0,
        is_lab_demo: false,
    };

    ProtonLoginOutcome::Authenticated { account, secrets }
}

/// Registers our Ed25519 public key with Proton (`/vpn/v1/certificate`), activating BOTH
/// the WireGuard X25519 keypair AND the OpenVPN X.509 client certificate on Proton's gateways.
pub fn request_proton_certificate(
    uid: &str,
    access_token: &str,
    ed25519_pk_pem: &str,
    proxy_url: Option<&str>,
) -> Result<(String, u64), String> {
    let req = serde_json::json!({
        "ClientPublicKey": ed25519_pk_pem,
        "Duration": "1440 min",
    });
    let resp = proton_http_request(
        "POST",
        "/vpn/v1/certificate",
        Some(&req),
        Some(uid),
        Some(access_token),
        proxy_url,
        20,
    )?;
    let json = resp
        .json
        .ok_or_else(|| format!("Invalid /vpn/v1/certificate response (HTTP {})", resp.http_code))?;
    let code = json.get("Code").and_then(|v| v.as_i64()).unwrap_or(0);
    if code != 1000 && code != 1001 {
        let err = json
            .get("Error")
            .and_then(|v| v.as_str())
            .unwrap_or("Certificate request rejected");
        return Err(format!("{err} (code {code})"));
    }
    let cert = json
        .get("Certificate")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing Certificate field in /vpn/v1/certificate response".to_string())?
        .to_string();
    let exp = json
        .get("ExpirationTime")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    Ok((cert, exp))
}

/// Refreshes expired Proton access token using `/auth/v4/refresh`.
pub fn refresh_proton_tokens(
    secrets: &mut ProtonSessionSecrets,
    proxy_url: Option<&str>,
) -> Result<(), String> {
    let req = serde_json::json!({
        "UID": secrets.uid,
        "RefreshToken": secrets.refresh_token,
        "ResponseType": "token",
        "GrantType": "refresh_token",
        "RedirectURI": "https://protonvpn.com",
    });
    let resp = proton_http_request(
        "POST",
        "/auth/v4/refresh",
        Some(&req),
        Some(&secrets.uid),
        Some(&secrets.access_token),
        proxy_url,
        20,
    )?;
    let json = resp
        .json
        .ok_or_else(|| format!("Refresh failed (HTTP {})", resp.http_code))?;
    let code = json.get("Code").and_then(|v| v.as_i64()).unwrap_or(0);
    if code != 1000 && code != 1001 {
        return Err("Proton session expired — please sign in again.".into());
    }
    if let Some(a) = json.get("AccessToken").and_then(|v| v.as_str()) {
        secrets.access_token = a.to_string();
    }
    if let Some(r) = json.get("RefreshToken").and_then(|v| v.as_str()) {
        secrets.refresh_token = r.to_string();
    }
    Ok(())
}

/// Fetches the latest live Proton logical server list (automatically refreshing expired tokens
/// and renewing the client WireGuard/OpenVPN certificate if expired).
pub fn fetch_logical_servers(
    secrets: &mut ProtonSessionSecrets,
    proxy_url: Option<&str>,
) -> Result<(Vec<ProtonLogicalServer>, Option<u8>, Option<String>), String> {
    let mut refreshed = false;
    loop {
        let resp = proton_http_request(
            "GET",
            "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true",
            None,
            Some(&secrets.uid),
            Some(&secrets.access_token),
            proxy_url,
            30,
        )?;
        if resp.http_code == 401 && !refreshed {
            refresh_proton_tokens(secrets, proxy_url)?;
            refreshed = true;
            continue;
        }
        let json = resp.json.ok_or_else(|| {
            format!(
                "Invalid Proton logicals response (HTTP {}): {}",
                resp.http_code,
                resp.raw_body.chars().take(120).collect::<String>()
            )
        })?;
        let code = json.get("Code").and_then(|v| v.as_i64()).unwrap_or(0);
        if code != 1000 && code != 1001 {
            let err = json
                .get("Error")
                .and_then(|v| v.as_str())
                .unwrap_or("Failed fetching Proton server list");
            return Err(format!("{err} (code {code})"));
        }

        let servers_val = json
            .get("LogicalServers")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        let logicals: Vec<ProtonLogicalServer> = serde_json::from_value(servers_val)
            .map_err(|e| format!("Failed parsing Proton logical servers: {e}"))?;

        // Renew certificate if missing or expiring within 2 hours
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if secrets.client_cert_pem.is_none() || secrets.cert_expires_at < now.saturating_add(7200) {
            if let Ok((cert, exp)) = request_proton_certificate(
                &secrets.uid,
                &secrets.access_token,
                &secrets.ed25519_pk_pem,
                proxy_url,
            ) {
                secrets.client_cert_pem = Some(cert);
                secrets.cert_expires_at = exp;
            }
        }

        // Also opportunistically re-check plan tier in case user upgraded Free -> Plus!
        let mut updated_tier = None;
        let mut updated_title = None;
        if let Ok(v2) = proton_http_request(
            "GET",
            "/vpn/v2",
            None,
            Some(&secrets.uid),
            Some(&secrets.access_token),
            proxy_url,
            15,
        ) {
            if let Some(j) = v2.json {
                if let Some(vpn_obj) = j.get("VPN") {
                    updated_tier = vpn_obj
                        .get("MaxTier")
                        .and_then(|v| v.as_u64())
                        .map(|t| t as u8);
                    updated_title = vpn_obj
                        .get("PlanTitle")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string());
                }
            }
        }

        return Ok((logicals, updated_tier, updated_title));
    }
}

/// Logs out cleanly on Proton backend (best-effort, never blocks local logout).
pub fn logout_proton_remote(secrets: &ProtonSessionSecrets, proxy_url: Option<&str>) {
    let _ = proton_http_request(
        "DELETE",
        "/auth/v4",
        None,
        Some(&secrets.uid),
        Some(&secrets.access_token),
        proxy_url,
        8,
    );
}

/// Filters Proton logical servers by user plan tier (Free = ONLY Tier 0; Plus/Pro = ALL tiers <= max_tier)
/// and removes ALL IPv6 servers when `strip_ipv6` is enabled (automatic for Iran `IR` IPs!).
/// Deduplicates identical physical `EntryIP` gateways while preserving lowest load per IP.
pub fn filter_servers_for_plan_and_network(
    logicals: &[ProtonLogicalServer],
    max_tier: u8,
    strip_ipv6: bool,
) -> (Vec<ProtonServerCandidate>, usize) {
    let mut ipv6_filtered_count: usize = 0;
    let mut candidates: Vec<ProtonServerCandidate> = Vec::new();
    let mut seen_ips: HashSet<String> = HashSet::new();

    // Sort by (load, score) before deduping so the best logical server wins each physical IP
    let mut sorted_refs: Vec<&ProtonLogicalServer> = logicals.iter().collect();
    sorted_refs.sort_by(|a, b| {
        a.load
            .cmp(&b.load)
            .then_with(|| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal))
    });

    for logical in sorted_refs {
        // Must be online
        if logical.status != 1 {
            continue;
        }
        // Strict plan tier enforcement:
        // Free (max_tier == 0) => ONLY Tier 0 servers
        // Plus/Pro (max_tier >= 2) => ALL servers up to max_tier
        if max_tier == 0 {
            if logical.tier != 0 {
                continue;
            }
        } else if logical.tier > max_tier {
            continue;
        }

        // Iran mode: exclude ALL IPv6-flagged logical servers!
        let has_ipv6_flag = (logical.features & SERVER_FEATURE_IPV6) != 0;
        if strip_ipv6 && has_ipv6_flag {
            ipv6_filtered_count += 1;
            continue;
        }

        // Pick first online physical server (skipping IPv6 endpoints if strip_ipv6)
        let mut chosen_phys: Option<&ProtonPhysicalServer> = None;
        let mut skipped_phys_ipv6 = false;
        for phys in &logical.servers {
            if phys.status != 1 || phys.entry_ip.trim().is_empty() {
                continue;
            }
            if strip_ipv6 && (phys.entry_ip.contains(':') || phys.exit_ip.contains(':')) {
                skipped_phys_ipv6 = true;
                continue;
            }
            chosen_phys = Some(phys);
            break;
        }

        let Some(phys) = chosen_phys else {
            if skipped_phys_ipv6 {
                ipv6_filtered_count += 1;
            }
            continue;
        };

        if !seen_ips.insert(phys.entry_ip.clone()) {
            continue;
        }

        let country = if !logical.exit_country.is_empty() {
            logical.exit_country.clone()
        } else {
            logical.entry_country.clone()
        };
        let city = logical
            .city
            .clone()
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_else(|| country_code_to_name(&country).to_string());

        candidates.push(ProtonServerCandidate {
            logical_name: logical.name.clone(),
            country_code: country,
            city,
            tier: logical.tier,
            features: logical.features,
            load_pct: logical.load,
            entry_ip: phys.entry_ip.clone(),
            x25519_public_key: phys.x25519_public_key.clone(),
        });
    }

    (candidates, ipv6_filtered_count)
}

/// Generates a clean, ready-to-connect WireGuard `.conf` or OpenVPN `.ovpn` `VpnProfile`
/// on disk for a reachable scanned Proton server.
pub fn materialize_proton_profile(
    candidate: &ProtonServerCandidate,
    secrets: &ProtonSessionSecrets,
    protocol_pref: ProtonProtocolPref,
    ipv4_only: bool,
    latency_ms: u32,
    reachable_tcp_port: u16,
    is_simulated: bool,
    cred_store: &CredentialStore,
) -> Result<VpnProfile, String> {
    let use_wg = protocol_pref == ProtonProtocolPref::WireGuard
        && !candidate.x25519_public_key.trim().is_empty();

    let safe_key: String = candidate
        .logical_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    let id = format!(
        "proton-{}-{:04x}",
        safe_key.trim_matches('-'),
        rand::random::<u16>()
    );

    let display_name = format!(
        "{} · {} ({})",
        country_flag_prefix(&candidate.country_code),
        candidate.logical_name,
        candidate.city
    );

    let tier_label = if candidate.tier == 0 { "Free" } else { "Plus" };
    let mut compat_notes = vec![format!(
        "ProtonVPN ({tier_label}) · Load {}% · {} ms",
        candidate.load_pct, latency_ms
    )];
    if ipv4_only {
        compat_notes.push("IPv4-only route (Iran IPv6 filter active)".into());
    }
    if (candidate.features & SERVER_FEATURE_P2P) != 0 {
        compat_notes.push("P2P supported".into());
    }
    if (candidate.features & SERVER_FEATURE_STREAMING) != 0 {
        compat_notes.push("Streaming optimized".into());
    }
    if (candidate.features & SERVER_FEATURE_SECURE_CORE) != 0 {
        compat_notes.push("Secure Core multi-hop".into());
    }

    if use_wg {
        let wg_port: u16 = 51820;
        let enable_v6 = !ipv4_only && (candidate.features & SERVER_FEATURE_IPV6) != 0;
        let address_line = if enable_v6 {
            "10.2.0.2/32, 2a07:b944::2:2/128"
        } else {
            "10.2.0.2/32"
        };
        let dns_line = if enable_v6 {
            "10.2.0.1, 2a07:b944::2:1"
        } else {
            "10.2.0.1"
        };
        let allowed_line = if enable_v6 {
            "0.0.0.0/0, ::/0"
        } else {
            "0.0.0.0/0"
        };
        let body = format!(
            "# Managed by VeloxVPN (ProtonVPN WireGuard)\n\
             [Interface]\n\
             PrivateKey = {}\n\
             Address = {address_line}\n\
             DNS = {dns_line}\n\
             \n\
             [Peer]\n\
             PublicKey = {}\n\
             AllowedIPs = {allowed_line}\n\
             Endpoint = {}:{wg_port}\n\
             PersistentKeepalive = 25\n",
            secrets.wg_private_key_b64, candidate.x25519_public_key, candidate.entry_ip
        );

        let config_path = if is_simulated {
            PathBuf::from(format!("lab://proton-{safe_key}.conf"))
        } else {
            let dir = profiles_dir().join(&id);
            fs::create_dir_all(&dir).map_err(|e| format!("Cannot create proton profile dir: {e}"))?;
            let path = dir.join("velox0.conf");
            fs::write(&path, body).map_err(|e| format!("Failed writing Proton WG config: {e}"))?;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            path
        };

        compat_notes.push("Registered Proton X25519 keypair · 1-click WireGuard".into());

        Ok(VpnProfile {
            id,
            name: display_name,
            protocol: VpnProtocol::WireGuard,
            source: ProfileSource::Proton,
            pinned: false,
            original_filename: format!("{}.proton.conf", candidate.logical_name),
            config_path,
            server_host: candidate.entry_ip.clone(),
            server_port: wg_port,
            proto: "WireGuard".into(),
            cipher: "Curve25519 · ChaCha20".into(),
            requires_auth: false,
            has_saved_credentials: false,
            saved_username_hint: None,
            compat_notes,
            is_simulated,
            country_code: Some(candidate.country_code.clone()),
            last_ping_ms: Some(latency_ms),
            load_pct: Some(candidate.load_pct),
            proton_server_key: Some(candidate.logical_name.clone()),
        })
    } else {
        let is_tcp = protocol_pref == ProtonProtocolPref::OpenVpnTcp;
        let proto_lower = if is_tcp { "tcp" } else { "udp" };
        let proto_upper = if is_tcp { "TCP" } else { "UDP" };
        let primary_port = if is_tcp { reachable_tcp_port } else { 1194 };
        let extra_ports: &[u16] = if is_tcp {
            &[443, 8443, 7770]
        } else {
            &[1194, 4569, 5060, 51820, 80]
        };

        let mut remotes = format!("remote {} {}\n", candidate.entry_ip, primary_port);
        for &p in extra_ports {
            if p != primary_port {
                remotes.push_str(&format!("remote {} {}\n", candidate.entry_ip, p));
            }
        }

        let has_cert = secrets
            .client_cert_pem
            .as_deref()
            .map(|c| c.contains("BEGIN CERTIFICATE"))
            .unwrap_or(false)
            && secrets.ed25519_sk_pem.contains("BEGIN PRIVATE KEY");

        let auth_block = if has_cert {
            format!(
                "<cert>\n{}\n</cert>\n<key>\n{}\n</key>\n",
                secrets.client_cert_pem.as_deref().unwrap_or("").trim(),
                secrets.ed25519_sk_pem.trim()
            )
        } else {
            "auth-user-pass\n".to_string()
        };

        let v6_block = if !ipv4_only && (candidate.features & SERVER_FEATURE_IPV6) != 0 {
            "push-peer-info\nsetenv UV_IPV6 1\n"
        } else {
            ""
        };

        let body = format!(
            "# Managed by VeloxVPN (ProtonVPN OpenVPN {proto_upper})\n\
             {v6_block}\
             client\n\
             dev tun\n\
             proto {proto_lower}\n\
             {remotes}\
             remote-random\n\
             resolv-retry infinite\n\
             nobind\n\
             data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n\
             verb 3\n\
             tun-mtu 1500\n\
             mssfix 0\n\
             persist-key\n\
             persist-tun\n\
             reneg-sec 0\n\
             remote-cert-tls server\n\
             <ca>\n{PROTON_ROOT_CA_PEM}\n</ca>\n\
             <tls-crypt>\n{PROTON_TLS_CRYPT_KEY}\n</tls-crypt>\n\
             {auth_block}"
        );

        let config_path = if is_simulated {
            PathBuf::from(format!("lab://proton-{safe_key}.ovpn"))
        } else {
            let dir = profiles_dir().join(&id);
            fs::create_dir_all(&dir).map_err(|e| format!("Cannot create proton profile dir: {e}"))?;
            let path = dir.join("profile.ovpn");
            fs::write(&path, body).map_err(|e| format!("Failed writing Proton OVPN config: {e}"))?;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            path
        };

        let mut has_saved = false;
        let mut user_hint = None;
        if !has_cert && !secrets.openvpn_username.is_empty() && !is_simulated {
            let _ = cred_store.save(
                &id,
                &crate::storage::credentials::SavedCredentials {
                    username: secrets.openvpn_username.clone(),
                    password: secrets.openvpn_password.clone(),
                },
            );
            has_saved = true;
            user_hint = Some(secrets.openvpn_username.clone());
        }

        compat_notes.push(if has_cert {
            "Proton X.509 certificate auth · 1-click OpenVPN".into()
        } else {
            "Proton OpenVPN credentials auto-stored in Keyring".into()
        });

        Ok(VpnProfile {
            id,
            name: display_name,
            protocol: VpnProtocol::OpenVpn,
            source: ProfileSource::Proton,
            pinned: false,
            original_filename: format!("{}.proton.ovpn", candidate.logical_name),
            config_path,
            server_host: candidate.entry_ip.clone(),
            server_port: primary_port,
            proto: proto_upper.into(),
            cipher: "AES-256-GCM".into(),
            requires_auth: !has_cert,
            has_saved_credentials: has_saved,
            saved_username_hint: user_hint,
            compat_notes,
            is_simulated,
            country_code: Some(candidate.country_code.clone()),
            last_ping_ms: Some(latency_ms),
            load_pct: Some(candidate.load_pct),
            proton_server_key: Some(candidate.logical_name.clone()),
        })
    }
}

pub fn country_flag_prefix(code: &str) -> String {
    let up = code.trim().to_ascii_uppercase();
    if up.len() == 2 && up.bytes().all(|b| b.is_ascii_uppercase()) {
        let mut flag = String::new();
        for b in up.bytes() {
            if let Some(ch) = char::from_u32(0x1F1E6 + (b - b'A') as u32) {
                flag.push(ch);
            }
        }
        return flag;
    }
    "🌐".to_string()
}

pub fn country_code_to_name(code: &str) -> &'static str {
    match code.to_ascii_uppercase().as_str() {
        "NL" => "Netherlands",
        "DE" => "Germany",
        "US" => "United States",
        "JP" => "Japan",
        "CH" => "Switzerland",
        "SE" => "Sweden",
        "GB" | "UK" => "United Kingdom",
        "FR" => "France",
        "FI" => "Finland",
        "NO" => "Norway",
        "PL" => "Poland",
        "RO" => "Romania",
        "SG" => "Singapore",
        "CA" => "Canada",
        "AT" => "Austria",
        "BE" => "Belgium",
        "ES" => "Spain",
        "IT" => "Italy",
        "TR" => "Turkey",
        "AE" => "UAE",
        "IR" => "Iran",
        _ => "Global",
    }
}

/// Demo Proton account + servers used ONLY when `--lab` Simulation Lab mode is active.
pub fn lab_demo_proton_account(pro_plan: bool) -> (ProtonAccountMeta, ProtonSessionSecrets) {
    let account = ProtonAccountMeta {
        username: if pro_plan {
            "demo.pro@proton.me".into()
        } else {
            "demo.free@proton.me".into()
        },
        plan_name: if pro_plan { "vpn2024".into() } else { "free".into() },
        plan_title: if pro_plan {
            "Proton VPN Plus (Lab)".into()
        } else {
            "Proton VPN Free (Lab)".into()
        },
        max_tier: if pro_plan { 2 } else { 0 },
        protocol_pref: ProtonProtocolPref::WireGuard,
        proxy_url: None,
        last_synced_unix: None,
        last_detected_country: None,
        last_ipv6_filtered_count: 0,
        is_lab_demo: true,
    };
    let secrets = ProtonSessionSecrets {
        uid: "lab-uid".into(),
        access_token: "lab-token".into(),
        refresh_token: "lab-refresh".into(),
        openvpn_username: "lab-ovpn".into(),
        openvpn_password: "lab-pass".into(),
        ed25519_sk_pem: String::new(),
        ed25519_pk_pem: String::new(),
        wg_private_key_b64: "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".into(),
        client_cert_pem: None,
        cert_expires_at: u64::MAX,
    };
    (account, secrets)
}

pub fn lab_demo_logical_servers() -> Vec<ProtonLogicalServer> {
    let specs: &[(&str, &str, &str, u8, u32, u8, &str)] = &[
        ("NL-FREE#101", "NL", "Amsterdam", 0, 0, 28, "185.159.157.10"),
        ("NL-FREE#104", "NL", "Amsterdam", 0, SERVER_FEATURE_IPV6, 19, "185.159.157.14"),
        ("US-FREE#22", "US", "New York", 0, 0, 41, "149.88.24.11"),
        ("JP-FREE#8", "JP", "Tokyo", 0, 0, 35, "138.199.21.8"),
        ("RO-FREE#12", "RO", "Bucharest", 0, 0, 22, "89.39.107.12"),
        ("PL-FREE#5", "PL", "Warsaw", 0, SERVER_FEATURE_IPV6, 18, "2a07:b944::10"),
        ("DE#42", "DE", "Frankfurt", 2, SERVER_FEATURE_P2P | SERVER_FEATURE_STREAMING, 16, "146.70.118.42"),
        ("CH#19", "CH", "Zurich", 2, SERVER_FEATURE_STREAMING, 14, "185.159.156.19"),
        ("SE#31", "SE", "Stockholm", 2, SERVER_FEATURE_P2P, 24, "185.159.158.31"),
        ("TR#7", "TR", "Istanbul", 2, 0, 33, "146.70.82.7"),
        ("FI#14", "FI", "Helsinki", 2, SERVER_FEATURE_IPV6 | SERVER_FEATURE_P2P, 12, "185.159.159.14"),
    ];
    specs
        .iter()
        .enumerate()
        .map(|(_i, (name, cc, city, tier, feat, load, ip))| ProtonLogicalServer {
            name: (*name).into(),
            entry_country: (*cc).into(),
            exit_country: (*cc).into(),
            city: Some((*city).into()),
            tier: *tier,
            features: *feat,
            load: *load,
            score: 1.0 + (*load as f64 / 100.0),
            status: 1,
            servers: vec![ProtonPhysicalServer {
                entry_ip: (*ip).into(),
                exit_ip: (*ip).into(),
                status: 1,
                x25519_public_key: "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=".into(),
            }],
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_plan_keeps_only_tier_zero_and_iran_mode_removes_all_ipv6_servers() {
        let logicals = lab_demo_logical_servers();

        // Free user outside Iran -> all Tier 0 servers (including IPv6 ones)
        let (free_global, v6_removed_global) =
            filter_servers_for_plan_and_network(&logicals, 0, false);
        assert_eq!(v6_removed_global, 0);
        assert!(free_global.iter().all(|s| s.tier == 0));
        assert_eq!(free_global.len(), 6);

        // Free user in Iran (`strip_ipv6 = true`) -> ONLY Tier 0 AND ZERO IPv6 servers!
        let (free_iran, v6_removed_iran) =
            filter_servers_for_plan_and_network(&logicals, 0, true);
        assert_eq!(v6_removed_iran, 2, "Must drop NL-FREE#104 (IPV6 flag) and PL-FREE#5 (IPv6 addr)");
        assert_eq!(free_iran.len(), 4);
        assert!(free_iran.iter().all(|s| s.tier == 0));
        assert!(free_iran.iter().all(|s| (s.features & SERVER_FEATURE_IPV6) == 0));
        assert!(free_iran.iter().all(|s| !s.entry_ip.contains(':')));

        // Pro user in Iran (`max_tier = 2, strip_ipv6 = true`) -> Free + Plus, ZERO IPv6!
        let (pro_iran, v6_removed_pro) =
            filter_servers_for_plan_and_network(&logicals, 2, true);
        assert_eq!(v6_removed_pro, 3, "Must also drop FI#14 (Plus IPv6 server)");
        assert_eq!(pro_iran.len(), 8);
        assert!(pro_iran.iter().any(|s| s.tier == 2));
        assert!(pro_iran.iter().all(|s| (s.features & SERVER_FEATURE_IPV6) == 0));
    }
}
