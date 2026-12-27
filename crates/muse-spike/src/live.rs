//! Live-spike path (owner-authorized single attempt, 2026-12-25):
//! owner-local session import + tolerant live-shape evidence parsing.
//!
//! The import prompt runs ONLY on the owner's Windows PC: the pasted
//! `hatch_sess` value is read with console echo disabled
//! (`SetConsoleMode` clearing `ENABLE_ECHO_INPUT`; plain-read fallback
//! with a warning when the console mode cannot be changed), shape-
//! validated by [`crate::live_plan::validate_cookie_shape`], sealed
//! through [`crate::platform::platform_sealer`] (DPAPI CurrentUser)
//! and written to `%LOCALAPPDATA%\MuseRust\auth\session.dpapi`.
//! Only the value length and the sealed path are ever printed; the
//! value itself is never logged, and the in-memory copy is scrubbed
//! after sealing. Off Windows the import refuses BEFORE any prompt,
//! so no secret is ever read on the VM.
//!
//! The parsing helpers below exist because the live response shapes
//! are unverified (live_plan blockers 5-6): they extract what the
//! chain needs (vm target, gateway token, sessions rows) from the
//! recorded field names plus reasonable alternatives, and reduce
//! everything else to evidence that is safe to print — statuses,
//! key names, presence booleans, counts. Key/outcome/event names
//! are sanitized through [`safe_name`] so a hostile or merely odd
//! server string can never smuggle a token-like run into a report.

use crate::live_plan::validate_cookie_shape;
#[cfg(windows)]
use crate::live_plan::SessionImport;
use crate::platform::platform_sealer;
use serde_json::Value;
use std::path::PathBuf;

/// The one live BFF base. Fixed by construction: `--live` takes no
/// base-URL argument, so the sealed cookie can only ever ride to
/// muse.ai over HTTPS.
pub const LIVE_BFF_BASE: &str = "https://muse.ai";

// ---- Sealed session file ---------------------------------------------------

/// `%LOCALAPPDATA%\MuseRust\auth\session.dpapi` from an explicit
/// LOCALAPPDATA value (split out for tests).
pub fn sealed_session_path_from(local_app_data: Option<&str>) -> Option<PathBuf> {
    let base = local_app_data?.trim();
    if base.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(base)
            .join("MuseRust")
            .join("auth")
            .join("session.dpapi"),
    )
}

pub fn sealed_session_path() -> Result<PathBuf, String> {
    sealed_session_path_from(std::env::var("LOCALAPPDATA").ok().as_deref()).ok_or_else(|| {
        "LOCALAPPDATA is not set; sealed session path unavailable (Windows owner PC only)"
            .to_string()
    })
}

/// Write the sealed blob via a staging sibling + rename, creating
/// the auth directory. The blob is DPAPI ciphertext; the plaintext
/// value never touches disk.
#[allow(dead_code)] // exercised by the Windows import; tested on unix
fn write_sealed(path: &PathBuf, sealed: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create {} failed: {}", parent.display(), e.kind()))?;
    }
    let staging = path.with_extension(format!("dpapi.staging-{}", std::process::id()));
    std::fs::write(&staging, sealed)
        .map_err(|e| format!("write sealed staging failed: {}", e.kind()))?;
    match std::fs::rename(&staging, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&staging);
            Err(format!("rename sealed session into place failed: {}", e.kind()))
        }
    }
}

pub struct ImportEvidence {
    pub value_len: usize,
    pub path: PathBuf,
}

/// Owner-local import: hidden prompt -> shape gate -> DPAPI seal ->
/// sealed file. Prints nothing itself; the caller prints only
/// `value_len` and `path` from the returned evidence.
#[cfg(windows)]
pub fn import_session_interactive() -> Result<ImportEvidence, String> {
    use std::io::Write;
    let path = sealed_session_path()?;
    eprint!("Paste the hatch_sess value only (input hidden), then press Enter: ");
    let _ = std::io::stderr().flush();
    let mut value = read_hidden_line().map_err(|e| format!("read import input failed: {e}"))?;
    eprintln!();
    // The line terminator is framing, not part of the value. Any
    // other whitespace stays and fails the shape gate by name —
    // a bad paste is re-pasted by the owner, never auto-fixed.
    while value.ends_with('\n') || value.ends_with('\r') {
        value.pop();
    }
    let mut import = SessionImport::new();
    let sealed = import
        .import_and_seal(&value, &*platform_sealer())
        .map_err(|e| e.to_string());
    scrub(&mut value);
    let sealed = sealed?;
    let value_len = import.meta.map(|m| m.value_len).unwrap_or(0);
    write_sealed(&path, &sealed)?;
    Ok(ImportEvidence { value_len, path })
}

/// Off Windows there is no DPAPI and no import: refuse before any
/// prompt so a secret value is never read on the VM.
#[cfg(not(windows))]
pub fn import_session_interactive() -> Result<ImportEvidence, String> {
    Err(
        "session import runs only on the owner's Windows PC (DPAPI); \
         refusing here without reading any secret value"
            .to_string(),
    )
}

/// Best-effort scrub of an in-memory secret copy before drop.
pub fn scrub(value: &mut String) {
    // SAFETY: overwriting the bytes of a String we own and are
    // about to drop; the result is still valid UTF-8 (all NULs)
    // and is never read again.
    unsafe {
        for byte in value.as_bytes_mut() {
            *byte = 0;
        }
    }
    value.clear();
}

/// Read one line with console echo disabled (Windows). Falls back
/// to a plain read with a stderr warning when the console mode
/// cannot be queried or changed (redirected stdin, no console).
#[cfg(windows)]
fn read_hidden_line() -> std::io::Result<String> {
    use std::ffi::c_void;
    use std::io::BufRead;

    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6; // -10 as u32
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn GetConsoleMode(h_console: *mut c_void, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console: *mut c_void, dw_mode: u32) -> i32;
    }

    // SAFETY: standard console calls on the process stdin handle;
    // mode is restored on every path after a successful change.
    let (handle, original_mode) = unsafe {
        let handle = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode: u32 = 0;
        if handle.is_null() || GetConsoleMode(handle, &mut mode) == 0 {
            (handle, None)
        } else if SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) == 0 {
            (handle, None)
        } else {
            (handle, Some(mode))
        }
    };
    if original_mode.is_none() {
        eprintln!(
            "warning: console echo could not be disabled; the pasted value may be visible"
        );
    }
    let mut line = String::new();
    let result = std::io::stdin().lock().read_line(&mut line);
    if let Some(mode) = original_mode {
        // SAFETY: same handle, restoring the mode we read above.
        unsafe {
            SetConsoleMode(handle, mode);
        }
    }
    result.map(|_| line)
}

/// Unseal the imported session for the one live attempt. The value
/// is shape-checked again after unsealing; errors carry lengths /
/// shape names / OS kinds only, never the value.
pub fn unseal_session() -> Result<(String, PathBuf), String> {
    let path = sealed_session_path()?;
    let sealed = std::fs::read(&path).map_err(|e| {
        format!(
            "sealed session not readable at {} ({:?}); run --import-session first",
            path.display(),
            e.kind()
        )
    })?;
    let plain = platform_sealer()
        .unseal(&sealed)
        .map_err(|e| format!("unseal sealed session failed: {e}"))?;
    let value = String::from_utf8(plain)
        .map_err(|_| "unsealed session is not UTF-8; re-import".to_string())?;
    validate_cookie_shape(&value)
        .map_err(|e| format!("unsealed session failed shape gate: {e}; re-import"))?;
    Ok((value, path))
}

/// Wipe the sealed session (401 on auth/check, plan §3/§4).
/// Missing file is already wiped, not an error.
pub fn wipe_sealed_session() -> Result<PathBuf, String> {
    let path = sealed_session_path()?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(path),
        Err(e) => Err(format!("wipe sealed session failed: {:?}", e.kind())),
    }
}

// ---- Evidence-safe names ---------------------------------------------------

/// A server-supplied name (key, outcome, event, code) is printable
/// evidence only if it is short and name-shaped. Anything else is
/// reduced to its length — the report can never carry a token-like
/// run or free text from the server.
pub fn safe_name(raw: &str) -> String {
    if !raw.is_empty()
        && raw.len() <= 64
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        raw.to_string()
    } else {
        format!("<redacted-name len={}>", raw.len())
    }
}

pub fn value_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Sorted, sanitized top-level key names (capped, with the overflow
/// counted). Non-objects yield an empty list; pair with
/// [`value_kind`] in evidence lines.
pub fn top_level_keys(value: &Value) -> Vec<String> {
    // An array body (e.g. a session list) reports the first row's
    // key names — still names only, never row contents.
    let value = match value.as_array() {
        Some(rows) => rows.first().unwrap_or(&Value::Null),
        None => value,
    };
    let Some(obj) = value.as_object() else {
        return Vec::new();
    };
    let mut keys: Vec<String> = obj.keys().map(|k| safe_name(k)).collect();
    keys.sort();
    if keys.len() > 64 {
        let extra = keys.len() - 64;
        keys.truncate(64);
        keys.push(format!("<more keys count={extra}>"));
    }
    keys
}

// ---- Tolerant field extraction ---------------------------------------------

/// One found field: the key path (names only, safe to print) and
/// the value (internal use only, never printed).
pub struct FoundField {
    pub key_path: String,
    pub value: Value,
}

fn search_key(value: &Value, key: &str, depth: usize, path: &str) -> Option<FoundField> {
    if let Some(rows) = value.as_array() {
        // Array body: search row objects in order (first match).
        for row in rows.iter().filter(|r| r.is_object()) {
            if let Some(found) = search_key(row, key, depth, path) {
                return Some(found);
            }
        }
        return None;
    }
    let obj = value.as_object()?;
    if let Some(found) = obj.get(key) {
        if !found.is_null() {
            let key_path = if path.is_empty() {
                safe_name(key)
            } else {
                format!("{path}.{}", safe_name(key))
            };
            return Some(FoundField { key_path, value: found.clone() });
        }
    }
    if depth == 0 {
        return None;
    }
    // Deterministic nested search: sorted child object names.
    let mut names: Vec<&String> = obj.keys().collect();
    names.sort();
    for name in names {
        let child = &obj[name];
        if child.is_object() || child.is_array() {
            let child_path = if path.is_empty() {
                safe_name(name)
            } else {
                format!("{path}.{}", safe_name(name))
            };
            if let Some(found) = search_key(child, key, depth - 1, &child_path) {
                return Some(found);
            }
        }
    }
    None
}

/// Find the first candidate (in priority order) present at the top
/// level or nested up to `depth` objects deep.
pub fn find_field(value: &Value, candidates: &[&str], depth: usize) -> Option<FoundField> {
    candidates
        .iter()
        .find_map(|key| search_key(value, key, depth, ""))
}

/// Token-shaped values (cycle 14D): a JSON number is never a
/// gateway/notary token — stringifying it would invent a credential
/// the server did not send.
fn usable_token_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    }
}

fn usable_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Presence boolean for evidence: field exists with a non-empty
/// string / number / bool / non-empty container value.
pub fn presence(value: &Value, candidates: &[&str]) -> bool {
    match find_field(value, candidates, 2) {
        Some(found) => match &found.value {
            Value::String(s) => !s.trim().is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::Object(o) => !o.is_empty(),
            Value::Null => false,
            _ => true,
        },
        None => false,
    }
}

/// The outcome/status name of an auth/check-style body, sanitized.
/// Numeric statuses are not names and yield None.
pub fn outcome_name(value: &Value) -> Option<String> {
    let found = find_field(value, &["outcome", "status", "state", "result_outcome"], 1)?;
    found.value.as_str().map(safe_name)
}

pub fn outcome_is_checkpoint(outcome: &str) -> bool {
    outcome.to_ascii_lowercase().contains("checkpoint")
}

/// Outcomes that mean the session itself was rejected (stop; wipe
/// is reserved for the 401 case per plan §4).
pub fn outcome_is_rejected(outcome: &str) -> bool {
    matches!(
        outcome.to_ascii_lowercase().as_str(),
        "invalid"
            | "unauthenticated"
            | "unauthorized"
            | "expired"
            | "session_expired"
            | "rejected"
            | "denied"
            | "not_authenticated"
            | "logged_out"
    )
}

// ---- /api/session -> VM target ---------------------------------------------

/// What the chain needs from `/api/session`, extracted tolerantly.
/// Values are internal (vm_id/address are never printed); only the
/// `*_key` names and presence booleans become evidence.
pub struct VmTarget {
    pub vm_id: Option<String>,
    pub vm_id_key: Option<String>,
    pub vm_name: Option<String>,
    pub vm_name_key: Option<String>,
    /// `vmAddress` for the hatch/token body.
    pub token_address: String,
    /// Endpoint handed to NoiseUrl building.
    pub endpoint: String,
    pub address_key: Option<String>,
    /// True when no address field existed and the endpoint was
    /// derived from the vm id / name alone.
    pub address_derived: bool,
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("0");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_uuid_shape(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn plausible_address(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 2048
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
        && !value.contains('@')
        && (value.contains("://") || value.contains('.'))
}

/// Derive a vm id from an address: `?vm_id=` query first, then the
/// `<uuid>.metaaivm.com` host label (the recorded NoiseUrl rule).
fn vm_id_from_address(address: &str) -> Option<String> {
    if let Some(query) = address.split_once('?').map(|(_, q)| q) {
        for pair in query.split('&') {
            if let Some(v) = pair.strip_prefix("vm_id=") {
                // Cycle 14D: fragment is not part of the id, and a
                // percent-encoded id decodes before use.
                let v = v.split('#').next().unwrap_or("");
                if !v.is_empty() {
                    return Some(percent_decode(v));
                }
            }
        }
    }
    let authority = address
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(address)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host = authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority);
    let label = host.split('.').next().unwrap_or("");
    if is_uuid_shape(label) && host.to_ascii_lowercase().ends_with(".metaaivm.com") {
        Some(label.to_string())
    } else {
        None
    }
}

/// Extract the VM target from a live `/api/session` body. Recorded
/// keys are `vm_id` / `notary_token` (presence only); `vm_address`
/// is a mock invention, so address alternatives (gatewayUrl from
/// lease-vm, endpoint, host, url, ...) are searched too. With only
/// a uuid vm_id, the endpoint derives as `<uuid>.metaaivm.com`
/// (the recorded host shape). None = nothing usable; the caller
/// stops and reports the key names.
pub fn extract_vm_target(session: &Value) -> Option<VmTarget> {
    let id_found = find_field(
        session,
        &["vm_id", "vmId", "vm_uuid", "vmUuid", "machine_id", "instance_id"],
        2,
    )
    .and_then(|f| usable_string(&f.value).map(|v| (v, f.key_path)));
    // Generic "name" only at the top level: a nested name is too
    // likely to be the viewer's, not the VM's.
    let name_found = find_field(session, &["vm_name", "vmName"], 2)
        .or_else(|| find_field(session, &["name"], 0))
        .and_then(|f| usable_string(&f.value).map(|v| (v, f.key_path)));

    let mut address_found: Option<(String, String)> = None;
    for candidate in [
        "vm_address",
        "vmAddress",
        "gateway_url",
        "gatewayUrl",
        "noise_url",
        "noiseUrl",
        "ws_url",
        "wsUrl",
        "websocket_url",
        "endpoint",
        "address",
        "host",
        "hostname",
        "domain",
        "url",
    ] {
        if let Some(found) = find_field(session, &[candidate], 2) {
            if let Some(value) = usable_string(&found.value) {
                if plausible_address(&value) {
                    address_found = Some((value, found.key_path));
                    break;
                }
            }
        }
    }

    let (mut vm_id, mut vm_id_key) = match id_found {
        Some((v, k)) => (Some(v), Some(k)),
        None => (None, None),
    };
    let (vm_name, vm_name_key) = match name_found {
        Some((v, k)) => (Some(v), Some(k)),
        None => (None, None),
    };

    match address_found {
        Some((address, key)) => {
            if vm_id.is_none() {
                if let Some(derived) = vm_id_from_address(&address) {
                    vm_id = Some(derived);
                    vm_id_key = Some("<derived-from-address>".to_string());
                }
            }
            Some(VmTarget {
                vm_id,
                vm_id_key,
                vm_name,
                vm_name_key,
                token_address: address.clone(),
                endpoint: address,
                address_key: Some(key),
                address_derived: false,
            })
        }
        None => {
            // No address field at all: a uuid vm_id still names the
            // recorded `<uuid>.metaaivm.com` host. A bare vm_name is
            // passed as the token address and endpoint as-is; the
            // NoiseUrl credential policy will refuse it by name if
            // it is not a gateway host (stop, evidence keys only).
            let seed = vm_id.clone().or_else(|| vm_name.clone())?;
            let endpoint = if is_uuid_shape(&seed) {
                format!("{seed}.metaaivm.com")
            } else {
                seed.clone()
            };
            Some(VmTarget {
                vm_id,
                vm_id_key,
                vm_name,
                vm_name_key,
                token_address: endpoint.clone(),
                endpoint,
                address_key: None,
                address_derived: true,
            })
        }
    }
}

/// Notary token from a session/token body (recorded `notary_token`,
/// camelCase alternative). Internal value only.
pub fn extract_notary(body: &Value) -> Option<(String, String)> {
    find_field(body, &["notary_token", "notaryToken", "notary"], 2)
        .and_then(|f| usable_token_string(&f.value).map(|v| (v, f.key_path)))
}

// ---- /api/hatch/token --------------------------------------------------------

pub struct GatewayToken {
    pub token: String,
    pub token_key: String,
    pub notary: Option<(String, String)>,
}

/// Recorded shape `{token, notary_token}`; alternatives searched so
/// a camelCase live shape does not stop the attempt. None = no
/// token field (plan stop `token_missing_stop`).
pub fn extract_gateway_token(body: &Value) -> Option<GatewayToken> {
    let found = find_field(
        body,
        &[
            "token",
            "auth_token",
            "authToken",
            "gateway_token",
            "gatewayToken",
            "access_token",
            "accessToken",
        ],
        2,
    )?;
    let token = usable_token_string(&found.value)?;
    Some(GatewayToken {
        token,
        token_key: found.key_path,
        notary: extract_notary(body),
    })
}

// ---- sessions.list result ----------------------------------------------------

pub enum SessionsShape {
    Rows {
        count: usize,
        first_keys: Vec<String>,
        /// Container the rows were found in ("<array>", "sessions",
        /// "result.items", ...). A name, safe to print.
        container: String,
    },
    Unknown {
        top_keys: Vec<String>,
        kind: &'static str,
    },
}

const SESSION_CONTAINERS: &[&str] = &[
    "sessions",
    "items",
    "data",
    "results",
    "list",
    "chats",
    "threads",
];

fn rows_shape(rows: &[Value], container: String) -> SessionsShape {
    let first_keys = match rows.first() {
        Some(Value::Object(obj)) => {
            let mut keys: Vec<String> = obj.keys().map(|k| safe_name(k)).collect();
            keys.sort();
            if keys.len() > 64 {
                let extra = keys.len() - 64;
                keys.truncate(64);
                keys.push(format!("<more keys count={extra}>"));
            }
            keys
        }
        Some(other) => vec![format!("<{}>", value_kind(other))],
        None => Vec::new(),
    };
    SessionsShape::Rows { count: rows.len(), first_keys, container }
}

fn extract_sessions_at(value: &Value, prefix: &str, depth: usize) -> Option<SessionsShape> {
    if let Some(rows) = value.as_array() {
        let container = if prefix.is_empty() {
            "<array>".to_string()
        } else {
            prefix.to_string()
        };
        return Some(rows_shape(rows, container));
    }
    let obj = value.as_object()?;
    for name in SESSION_CONTAINERS {
        if let Some(rows) = obj.get(*name).and_then(|v| v.as_array()) {
            let container = if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{prefix}.{name}")
            };
            return Some(rows_shape(rows, container));
        }
    }
    if depth > 0 {
        for wrapper in ["result", "data"] {
            if let Some(inner) = obj.get(wrapper) {
                if inner.is_object() || inner.is_array() {
                    let inner_prefix = if prefix.is_empty() {
                        wrapper.to_string()
                    } else {
                        format!("{prefix}.{wrapper}")
                    };
                    if let Some(shape) = extract_sessions_at(inner, &inner_prefix, depth - 1) {
                        return Some(shape);
                    }
                }
            }
        }
    }
    None
}

/// Tolerant sessions.list result extraction (blocker 6): bare
/// array, `{sessions|items|data|...: [...]}`, or a `result`/`data`
/// wrapper around either. Anything else is `Unknown` with the
/// top-level key names — a stop-report, never a panic, and row
/// contents are never read beyond first-row key names.
pub fn extract_sessions(result: &Value) -> SessionsShape {
    extract_sessions_at(result, "", 2).unwrap_or_else(|| SessionsShape::Unknown {
        top_keys: top_level_keys(result),
        kind: value_kind(result),
    })
}
