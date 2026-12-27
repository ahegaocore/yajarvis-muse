//! Real HTTPS transport + host persistence for the native login
//! driver (`muse_auth::native_login`, owner order 2026-12-25).
//!
//! - Transport: the same rustls HTTP/1.1 stack as the proven live
//!   BFF leg (`bff::https_request`), no redirect following (the
//!   provisioning walk reads `Location` itself), request timeout
//!   honored. Named deviations from the original SocketsHttpHandler:
//!   HTTP/1.1 instead of HTTP/2, no system proxy, and no
//!   `Accept-Encoding: gzip` (no decoder linked; an unexpected gzip
//!   body is a named transport failure, never parsed blind).
//! - Errors are sanitized to names: the underlying `HttpError` can
//!   embed a URL carrying `code`/`state`, so it never leaves this
//!   module. The driver sees status 0 + problem type `network`.
//! - Persistence: the provisioned `hatch_sess` is DPAPI-sealed and
//!   atomically renamed over `session.dpapi` — only called after a
//!   successful native login, so the previous (imported) session is
//!   untouched until then. Native credentials (abra/frl/refresh)
//!   are sealed beside it for a future refresh leg. The device id
//!   persists uppercase in `auth/device-id`, mirroring the
//!   original's durable GUID file; any IO failure falls back to a
//!   launch-scoped id, as the original does.

use crate::bff;
use crate::live::{sealed_session_path, scrub};
use crate::platform::{platform_random, platform_sealer};
use muse_auth::hatch_auth::{
    AuthApiError, AuthHttpRequest, AuthHttpResponse, AuthHttpTransport,
    AuthProblem, AuthResult, HatchAuthCredentials,
};
use muse_auth::native_login::ProvisionedSession;
use std::path::PathBuf;

/// Live transport for HatchAuthAPI + provisioning hosts.
pub struct HttpsAuthTransport;

fn network_error() -> AuthApiError {
    AuthApiError::api(
        0,
        AuthProblem {
            problem_type: Some("network".to_string()),
            title: None,
            detail: None,
            status: Some(0),
            password_login_available: None,
            auth_state: None,
            checkpoint_url: None,
            payment_error_code: None,
            remember_device_available: None,
            password_copy_present: false,
            has_muse_account: None,
            resend_cooldown_seconds: None,
            no_linked_account: None,
        },
    )
}

impl AuthHttpTransport for HttpsAuthTransport {
    fn send(
        &mut self,
        request: &AuthHttpRequest,
    ) -> AuthResult<AuthHttpResponse> {
        let body: &[u8] = request.body.as_deref().unwrap_or(&[]);
        let response = bff::https_request(
            &request.method,
            &request.url,
            &request.headers,
            body,
            request.timeout,
        )
        .map_err(|_| network_error())?;
        if let Some(encoding) = response.header("content-encoding") {
            let encoding = encoding.trim().to_ascii_lowercase();
            if !encoding.is_empty() && encoding != "identity" {
                // We never advertise gzip/deflate; a compressed body
                // we cannot decode must not reach the JSON layer.
                return Err(network_error());
            }
        }
        Ok(AuthHttpResponse {
            status_code: response.status as i64,
            body: response.body,
            headers: response.headers,
            final_url: None,
        })
    }
}

/// Fresh GUID-shaped id (waterfall ids) from the OS CSPRNG.
/// Panics only if the platform CSPRNG is unavailable — the login
/// must not proceed on a weak id, and there is no fallback.
pub fn new_guid() -> String {
    let mut bytes = [0u8; 16];
    platform_random()
        .fill(&mut bytes)
        .expect("OS CSPRNG unavailable; refusing to mint a login id");
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
        bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn auth_dir() -> Option<PathBuf> {
    sealed_session_path()
        .ok()
        .and_then(|path| path.parent().map(|p| p.to_path_buf()))
}

fn looks_like_guid(value: &str) -> bool {
    value.len() == 36
        && value.chars().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Durable device id (uppercase GUID in `auth/device-id`, the
/// original's shape). Minted once and persisted; any failure gives
/// a launch-scoped id instead of failing the login.
pub fn device_id() -> String {
    if let Some(dir) = auth_dir() {
        let path = dir.join("device-id");
        if let Ok(existing) = std::fs::read_to_string(&path) {
            let existing = existing.trim();
            if looks_like_guid(existing) {
                return existing.to_ascii_uppercase();
            }
        }
        let minted = new_guid().to_ascii_uppercase();
        if std::fs::create_dir_all(&dir).is_ok() {
            let _ = std::fs::write(&path, &minted);
        }
        return minted;
    }
    new_guid().to_ascii_uppercase()
}

fn atomic_write(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create_auth_dir_{:?}", e.kind()))?;
    }
    let staging = path.with_extension(format!("staging-{}", std::process::id()));
    std::fs::write(&staging, bytes)
        .map_err(|e| format!("write_staging_{:?}", e.kind()))?;
    std::fs::rename(&staging, path).map_err(|e| {
        let _ = std::fs::remove_file(&staging);
        format!("rename_into_place_{:?}", e.kind())
    })
}

/// Seal the freshly provisioned session over `session.dpapi`.
/// Called by the driver only after provisioning succeeded; the
/// previous session file is replaced atomically at this point and
/// not before. Error strings are names/kinds only.
pub fn seal_native_session(session: &ProvisionedSession) -> Result<(), String> {
    if session.cookie_name != "hatch_sess"
        || session.cookie_value.is_empty()
        || session
            .cookie_value
            .chars()
            .any(|c| c == ';' || c.is_whitespace() || c.is_control())
    {
        return Err("session_cookie_shape".to_string());
    }
    let path = sealed_session_path().map_err(|_| "session_path".to_string())?;
    let sealed = platform_sealer()
        .seal(session.cookie_value.as_bytes())
        .map_err(|_| "seal_failed".to_string())?;
    atomic_write(&path, &sealed)
}

/// Seal native credentials beside the session
/// (`auth/native-credentials.dpapi`, JSON inside the DPAPI blob)
/// for a future ABRA refresh leg. Values never leave the blob.
pub fn store_native_credentials(
    credentials: &HatchAuthCredentials,
) -> Result<(), String> {
    let dir = auth_dir().ok_or_else(|| "session_path".to_string())?;
    let mut json = serde_json::json!({
        "abra_access_token": credentials.abra_access_token,
        "abra_user_id": credentials.abra_user_id,
        "frl_access_token": credentials.frl_access_token,
        "frl_account_id": credentials.frl_account_id,
        "account_id": credentials.account_id,
        "refresh_token": credentials.refresh_token,
    })
    .to_string();
    let sealed = platform_sealer()
        .seal(json.as_bytes())
        .map_err(|_| "seal_failed".to_string());
    scrub(&mut json);
    atomic_write(&dir.join("native-credentials.dpapi"), &sealed?)
}

/// Password-encryptor sources from the OS CSPRNG + system time
/// (the host injection `PasswordEncryptor::with_sources` requires;
/// the default encryptor is fail-closed).
pub fn password_encryptor() -> muse_auth::password_crypto::PasswordEncryptor {
    muse_auth::password_crypto::PasswordEncryptor::with_sources(
        Box::new(|n| {
            let mut buf = vec![0u8; n];
            platform_random().fill(&mut buf).ok()?;
            Some(buf)
        }),
        Box::new(|| {
            let mut key = [0u8; 32];
            platform_random().fill(&mut key).ok()?;
            Some(key)
        }),
        Box::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        }),
    )
}
