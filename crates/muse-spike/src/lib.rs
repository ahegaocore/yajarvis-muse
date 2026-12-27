//! Live client for the Muse agent: session -> Noise XX ->
//! register_capabilities -> chat.subscribe, chat send/history and
//! the native-login HTTPS transport.
//!
//! Vendored subset for the YaJarvis Muse plugin: only the modules
//! reachable from the plugin are kept (see crates/README.md).
pub mod auth_transport;
pub mod bff;
pub mod chat_send;
pub mod client;
pub mod http;
pub mod live;
pub mod live_plan;
pub mod mutations;
pub mod platform;
pub mod sxs;
pub mod thread_events;
pub mod widget_kinds;

pub use bff::ClientIdentity;
pub use chat_send::{
    chat_cancel_params, gateway_command_params, gateway_command_wire_text, ActiveChat,
    AttachmentDraft, ContextItem, EagerUpload, FeedUnitView, SendDraft, SendItems,
    SendOutcome, UnreadRow, UnreadSummary, UploadCallError, UploadOutcome, UploadPlan,
    GATEWAY_COMMAND_TEXTS,
};
pub use client::{ClientHealth, HistoryMessage, LiveClient, SessionRow};
pub use thread_events::{SubscribeAck, SubscribeAnchor, THREAD_EVENTS};

use muse_auth::session::SESSION_COOKIES;
use muse_auth::{AuthEvent, AuthMachine, AuthState, HatchAuthApiMethod};
use muse_proto::attestation::{is_downgrade, parse_msg2_payload, ObservedType};
use muse_proto::envelope::{
    ApplicationRequest, Header, ServiceFrame, ServiceFrameKind, ServiceRequest, ServiceResponse,
    ServiceType, StreamRegistry,
};
use muse_proto::handshake::{DialKind, Initiator, Msg3Payload, Transport};
use muse_proto::subscription::{
    parse_register_capabilities_response, web_register_capabilities_request, CursorKind,
    FeedOutcome, SubscriptionState, WebRegisterCapabilities, SUBSCRIPTION_CAPABILITIES,
};
use muse_proto::transport::{chunk_message, NoiseTransportFrame, Reassembler};
use muse_proto::ws::{build_noise_url, NoiseUrlParams, ReconnectAction, ReconnectPlanner, WsChannel, WsError, MAX_WS_PAYLOAD};
use muse_proto::zstd_codec::{self, RequestCodec, ResponseEncoding};
use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SleepMode {
    /// Record wake/backoff delays in the report, do not sleep (tests).
    RecordOnly,
    /// Sleep for real (a live run).
    Real,
}

#[derive(Clone)]
pub struct SpikeConfig {
    /// BFF base, e.g. `http://127.0.0.1:PORT` for the mock,
    /// `https://muse.ai` for the one live attempt.
    pub bff_base: String,
    /// Session cookie value: a placeholder in tests, the unsealed
    /// owner import only inside the live attempt. Debug redacts it.
    pub session_cookie: String,
    /// Live attempt branching: tolerant live-shape parsing,
    /// keys/counts-only evidence, plan §4 stop codes, no mock-only
    /// strictness (cookie attributes, duplicate-event wait, drain
    /// to stream end). False = the mock chain, byte-for-byte the
    /// behaviour the replay cases pin.
    pub live: bool,
    /// Pinned identity for the whole chain (cycle 16): web session
    /// import + web register body only run as hatch-web/2; the
    /// Windows identity is refused, never a fallback.
    pub identity: ClientIdentity,
    pub request_id: String,
    /// Fresh 32-byte msg1 nonce; caller supplies randomness.
    pub nonce: [u8; 32],
    pub dial: DialKind,
    /// Refuse a standard-VM msg2 (downgrade gate).
    pub expected_confidential: bool,
    /// Loopback mock only: production endpoints must stay wss metaaivm.
    pub any_host: bool,
    pub sleep_mode: SleepMode,
    pub now_ms: i64,
    /// False exercises the register-before-subscribe gate.
    pub register: bool,
    pub timeout: Duration,
}

impl fmt::Debug for SpikeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpikeConfig")
            .field("bff_base", &self.bff_base)
            .field(
                "session_cookie",
                &format_args!("<redacted len={}>", self.session_cookie.len()),
            )
            .field("live", &self.live)
            .field("identity", &self.identity)
            .field("request_id", &self.request_id)
            .field("dial", &self.dial)
            .field("expected_confidential", &self.expected_confidential)
            .field("any_host", &self.any_host)
            .field("sleep_mode", &self.sleep_mode)
            .field("now_ms", &self.now_ms)
            .field("register", &self.register)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Default for SpikeConfig {
    fn default() -> Self {
        SpikeConfig {
            bff_base: String::new(),
            session_cookie: "mock-session-cookie".into(),
            live: false,
            identity: ClientIdentity::HatchWeb,
            request_id: "11111111-2222-4333-8444-555555555555".into(),
            nonce: [0u8; 32],
            dial: DialKind::PrimaryWeb,
            expected_confidential: false,
            any_host: true,
            sleep_mode: SleepMode::RecordOnly,
            now_ms: 1_767_225_600_000, // mock epoch default (mock module not vendored)
            register: true,
            timeout: Duration::from_secs(10),
        }
    }
}

/// Counts, names and key structure only — no token/id/title values.
#[derive(Debug, Clone, Default)]
pub struct SpikeReport {
    pub identity: String,
    pub steps: Vec<String>,
    pub auth_history: Vec<String>,
    pub session_cookies: Vec<String>,
    pub access_token_present: bool,
    pub viewer_present: bool,
    pub ws_attempts: usize,
    pub upgrade_statuses: Vec<u16>,
    pub wake_delays_ms: Vec<u64>,
    pub wake_calls: usize,
    pub token_refreshes: usize,
    pub msg1_bytes: usize,
    pub msg2_bytes: usize,
    pub msg3_bytes: usize,
    pub attestation: String,
    pub remote_static_present: bool,
    pub handshake_hash_len: usize,
    pub zstd_enabled: bool,
    pub register_platform: Option<String>,
    pub daemon_capabilities: usize,
    pub subscription_ack: bool,
    pub subscription_events: Vec<(String, i64)>,
    pub subscription_duplicates: usize,
    pub subscription_cursor: Option<i64>,
    pub sessions_count: usize,
    pub sessions_keys: Vec<String>,
    pub sessions_response_encoding: String,
    // Live evidence (populated only when SpikeConfig.live): statuses,
    // sanitized key names, presence booleans, container names.
    // Never values: no vm_id, token, title, id or body content.
    pub live: bool,
    pub auth_check_status: Option<u16>,
    pub auth_check_keys: Vec<String>,
    pub auth_check_json: bool,
    pub auth_outcome: Option<String>,
    pub session_status: Option<u16>,
    pub session_keys: Vec<String>,
    pub session_json: bool,
    pub vm_id_present: bool,
    pub vm_id_key: Option<String>,
    pub vm_name_present: bool,
    pub vm_address_present: bool,
    pub vm_address_key: Option<String>,
    pub vm_address_derived: bool,
    pub hatch_token_status: Option<u16>,
    pub hatch_token_keys: Vec<String>,
    pub hatch_token_json: bool,
    pub gateway_token_present: bool,
    pub gateway_token_key: Option<String>,
    pub notary_present: bool,
    pub sessions_container: Option<String>,
    pub sessions_top_keys: Vec<String>,
    pub subscription_event_count: usize,
    pub subscription_stale: usize,
    pub subscription_malformed: usize,
    /// Subscription head evidence: content-encoding / content-type
    /// header values (safe tokens) and capped frame/line shape
    /// samples (kind/status/body_len/magic; line len/json/keys).
    /// Live 2026-12-25: 32 subscription frames, 232 malformed
    /// lines, no ack — shape evidence decides the next fix.
    pub subscription_content_encoding: Option<String>,
    pub subscription_content_type: Option<String>,
    pub subscription_frame_shapes: Vec<String>,
    pub subscription_line_shapes: Vec<String>,
    pub stream_ids: Vec<i64>,
    /// Server-initiated / foreign-stream frames seen while waiting
    /// for our own answer (live 2026-12-25: the VM sent one before
    /// the zstd probe answer and the strict demux stopped the run).
    /// Evidence lines carry stream_id, frame kind, status/reset
    /// code and body length only — never body content. The list is
    /// capped; the count is total.
    pub foreign_frames: Vec<String>,
    pub foreign_frame_count: usize,
    pub chunks_in: usize,
    pub chunks_out: usize,
    pub max_chunk_payload_in: usize,
    pub max_chunk_payload_out: usize,
}

impl SpikeReport {
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("identity: {}", self.identity),
            format!("steps: {}", self.steps.join(" -> ")),
            format!("auth history: {}", self.auth_history.join(" -> ")),
            format!("session cookies: {}", self.session_cookies.join(",")),
            format!(
                "ws attempts: {} upgrades: {:?} wake calls: {} wake delays ms: {:?}",
                self.ws_attempts, self.upgrade_statuses, self.wake_calls, self.wake_delays_ms
            ),
            format!(
                "noise msg bytes: {}/{}/{} attestation: {} remote_static: {} hash_len: {}",
                self.msg1_bytes,
                self.msg2_bytes,
                self.msg3_bytes,
                self.attestation,
                self.remote_static_present,
                self.handshake_hash_len
            ),
            format!(
                "zstd enabled: {} register platform: {:?} daemon capabilities: {}",
                self.zstd_enabled, self.register_platform, self.daemon_capabilities
            ),
            format!(
                "subscription ack: {} events: {:?} duplicates: {} cursor: {:?}",
                self.subscription_ack,
                self.subscription_events,
                self.subscription_duplicates,
                self.subscription_cursor
            ),
            format!(
                "sessions.list count: {} keys: {} response encoding: {}",
                self.sessions_count,
                self.sessions_keys.join(","),
                self.sessions_response_encoding
            ),
            format!(
                "streams: {:?} chunks in/out: {}/{} max chunk payload in/out: {}/{}",
                self.stream_ids,
                self.chunks_in,
                self.chunks_out,
                self.max_chunk_payload_in,
                self.max_chunk_payload_out
            ),
            format!(
                "foreign/server-initiated frames: {} [{}]",
                self.foreign_frame_count,
                self.foreign_frames.join("; ")
            ),
        ];
        if self.live {
            // Live evidence: statuses / key names / presence only.
            lines.push(format!(
                "auth/check status: {:?} json: {} keys: {} outcome: {:?} access_token present: {} viewer present: {}",
                self.auth_check_status,
                self.auth_check_json,
                self.auth_check_keys.join(","),
                self.auth_outcome,
                self.access_token_present,
                self.viewer_present
            ));
            lines.push(format!(
                "session status: {:?} json: {} keys: {} vm_id present: {} (key {:?}) vm_name present: {} vm_address present: {} (key {:?}, derived: {}) notary present: {}",
                self.session_status,
                self.session_json,
                self.session_keys.join(","),
                self.vm_id_present,
                self.vm_id_key,
                self.vm_name_present,
                self.vm_address_present,
                self.vm_address_key,
                self.vm_address_derived,
                self.notary_present
            ));
            lines.push(format!(
                "hatch/token status: {:?} json: {} keys: {} token present: {} (key {:?}) notary present: {}",
                self.hatch_token_status,
                self.hatch_token_json,
                self.hatch_token_keys.join(","),
                self.gateway_token_present,
                self.gateway_token_key,
                self.notary_present
            ));
            lines.push(format!(
                "subscription events total: {} stale: {} malformed: {}",
                self.subscription_event_count,
                self.subscription_stale,
                self.subscription_malformed
            ));
            lines.push(format!(
                "subscription head content-encoding: {:?} content-type: {:?} frame shapes: [{}] line shapes: [{}]",
                self.subscription_content_encoding,
                self.subscription_content_type,
                self.subscription_frame_shapes.join("; "),
                self.subscription_line_shapes.join("; ")
            ));
            lines.push(format!(
                "sessions shape container: {:?} top keys: {}",
                self.sessions_container,
                self.sessions_top_keys.join(",")
            ));
        }
        lines
    }
}

#[derive(Debug, Clone)]
pub struct SpikeError {
    pub kind: &'static str,
    pub stage: &'static str,
    pub message: String,
    pub steps: Vec<String>,
}

impl SpikeError {
    fn new(kind: &'static str, stage: &'static str, message: impl Into<String>) -> Self {
        SpikeError { kind, stage, message: message.into(), steps: Vec::new() }
    }
}

impl fmt::Display for SpikeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}: {}", self.kind, self.stage, self.message)
    }
}
impl std::error::Error for SpikeError {}

type SpikeResult<T> = Result<T, SpikeError>;

fn err<T>(kind: &'static str, stage: &'static str, message: impl Into<String>) -> SpikeResult<T> {
    Err(SpikeError::new(kind, stage, message))
}

/// 32 fresh bytes from the OS CSPRNG (CNG on Windows,
/// /dev/urandom on unix) behind `platform::RandomSource`.
/// Failure is an error — the old time+pid xorshift fallback is
/// deleted (cycle 16, blocker 4).
pub fn fresh_nonce() -> Result<[u8; 32], platform::RandomError> {
    platform::nonce_from(&*platform::platform_random())
}

pub fn fresh_request_id() -> Result<String, platform::RandomError> {
    platform::request_id_from(&*platform::platform_random())
}

/// Run the whole chain once. On error the partial step list rides along.
pub fn run(config: &SpikeConfig) -> Result<SpikeReport, SpikeError> {
    let (report, result) = run_reporting(config);
    result.map(|()| report)
}

/// Run once and always return the (possibly partial) report, so a
/// live stop still yields its counts/keys-only evidence lines.
pub fn run_reporting(config: &SpikeConfig) -> (SpikeReport, Result<(), SpikeError>) {
    let mut report = SpikeReport { live: config.live, ..SpikeReport::default() };
    let result = run_inner(config, &mut report).map_err(|mut e| {
        e.steps = report.steps.clone();
        e
    });
    (report, result)
}

/// WS error text safe for a live report: statuses and variant names
/// only. The raw messages can embed the endpoint host (which may
/// carry the vm id) or a server close description — neither is
/// evidence. Mock runs keep the detailed text.
fn ws_error_text(live: bool, error: &WsError) -> String {
    if !live {
        return error.to_string();
    }
    match error {
        WsError::Rejected(status) => format!("gateway rejected credential ({status})"),
        WsError::Upgrade { status, resolution } => {
            format!("websocket upgrade failed: HTTP {status} resolution: {resolution:?}")
        }
        WsError::Closed { status, .. } => {
            format!("gateway closed connection (status {status:?}, description redacted)")
        }
        WsError::Refused(_) => "gateway endpoint refused by credential policy (host redacted)".into(),
        WsError::Protocol(message) => format!("websocket protocol error: {message}"),
        WsError::Io(_) => "websocket io error (details redacted)".into(),
        WsError::Timeout => "websocket operation timed out".into(),
    }
}

fn step(report: &mut SpikeReport, name: &str) {
    report.steps.push(name.to_string());
}

fn bff_headers(config: &SpikeConfig, method: &str, has_body: bool) -> Vec<(String, String)> {
    // Browser-fetch shape (inventory §6.1): Sec-Fetch trio, Origin
    // on non-GET, Referer. Whether Meta accepts them from a rustls
    // client is the live gate, not something the mock can prove.
    bff::bff_headers(
        method,
        &bff::origin_of(&config.bff_base),
        &config.session_cookie,
        has_body,
    )
}

pub(crate) fn bff_json(
    config: &SpikeConfig,
    stage: &'static str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> SpikeResult<http::HttpResponse> {
    bff_json_extra(config, stage, method, path, body, &[])
}

/// `bff_json` plus caller headers the browser fetch would add
/// itself (cycle 37A: Accept-Language on the invite page GET —
/// the bundle fetch sets no locale, the browser supplies it,
/// and without it the server answers English texts while the
/// original shows the UI language).
pub(crate) fn bff_json_extra(
    config: &SpikeConfig,
    stage: &'static str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    extra: &[(String, String)],
) -> SpikeResult<http::HttpResponse> {
    let url = format!("{}{}", config.bff_base.trim_end_matches('/'), path);
    let body_bytes = body.map(|b| serde_json::to_vec(b).unwrap()).unwrap_or_default();
    let mut headers = bff_headers(config, method, body.is_some());
    headers.extend(extra.iter().cloned());
    // https:// via rustls (live shape), http:// plain loopback
    // only (mock) — enforced in bff::bff_request / http::request.
    bff::bff_request(method, &url, &headers, &body_bytes, config.timeout)
        .map_err(|e| SpikeError::new("http", stage, e.to_string()))
}

/// Steps 1-9 of the chain (identity pin -> auth.check -> session ->
/// hatch/token -> wake/Noise connect -> handshake -> zstd probe ->
/// register -> subscribe), returning the connected client with the
/// subscription stream open. `run_inner` (the one-shot spike) and
/// `client::LiveClient` (the app's live client) share exactly this
/// pass — one chain, no second implementation to drift.
fn connect_inner(
    config: &SpikeConfig,
    report: &mut SpikeReport,
) -> SpikeResult<(NoiseClient, SubscriptionState)> {
    // Identity pin (blocker 3): one identity for the whole chain.
    // A web session import + web register body under the Windows
    // app_id was the cycle-15 mock mismatch; refuse by name, never
    // fall back automatically.
    if !config.identity.spike_runnable() {
        return err(
            "identity_mismatch",
            "identity.pin",
            format!(
                "identity {} cannot run the web-session spike; pin hatch-web (no automatic fallback)",
                config.identity.name()
            ),
        );
    }
    report.identity = format!(
        "{}/{} dial={:?}",
        config.identity.app_id(),
        config.identity.app_version(),
        config.dial
    );
    if !config.live {
        // 1. Native auth state machine (mock composition only; the
        // live attempt imports an existing web session and starts
        // at auth/check, plan §2): OTP login to Authenticated, with
        // endpoint gating on the credential outcome. No credential
        // value exists in this pass — events only, as muse-auth is
        // built.
        step(report, "auth.machine");
        let mut machine = AuthMachine::new();
        machine.set_contact_point(muse_auth::AuthContactPointType::Email);
        for event in [AuthEvent::AccountsLoadedNone, AuthEvent::ContactSubmittedOtp] {
            machine
                .apply(event)
                .map_err(|e| SpikeError::new("auth_machine", "auth.machine", format!("{e:?}")))?;
        }
        machine
            .apply_server_outcome(HatchAuthApiMethod::ConfirmOtp, AuthState::Authenticated)
            .map_err(|e| SpikeError::new("auth_machine", "auth.machine", format!("{e:?}")))?;
        report.auth_history = machine.history().iter().map(|s| s.name().to_string()).collect();
    }

    // 2. BFF session validation: POST /api/auth/check.
    step(report, "auth.check");
    let resp = bff_json(config, "auth.check", "POST", "/api/auth/check", Some(&json!({})))?;
    if config.live {
        // Live shape is unverified: evidence is status + top-level
        // key names + outcome name + presence booleans. Stop codes
        // per plan §4: 401 = wipe + reimport, 403 = TLS/Sec-Fetch
        // wall, checkpoint = owner decides in the original. A 200
        // with an unrecognized outcome proceeds — the mock's exact
        // "validated" form is not required live.
        report.auth_check_status = Some(resp.status);
        let check = resp.json().ok();
        report.auth_check_json = check.is_some();
        if let Some(check) = &check {
            report.auth_check_keys = live::top_level_keys(check);
            report.auth_outcome = live::outcome_name(check);
            report.access_token_present =
                live::presence(check, &["access_token", "accessToken"]);
            report.viewer_present =
                live::presence(check, &["viewer", "viewer_id", "viewerId", "user", "user_id"]);
        }
        // Cookie names only (sanitized, capped); attributes and
        // values are not evidence and not required live.
        for cookie in resp.headers_all("set-cookie").into_iter().take(16) {
            let name = cookie.split('=').next().unwrap_or("").trim();
            report.session_cookies.push(live::safe_name(name));
        }
        match resp.status {
            200 => {}
            401 => {
                return err(
                    "session_expired_wipe_reimport",
                    "auth.check",
                    "status 401; sealed session must be wiped and re-imported by the owner, no retry",
                );
            }
            403 => {
                return err(
                    "tls_or_secfetch_403",
                    "auth.check",
                    "status 403; TLS fingerprint / Sec-Fetch wall, stop without retry",
                );
            }
            status => {
                return err(
                    "auth_check_rejected",
                    "auth.check",
                    format!("status {status}; stop, keys/outcome in evidence"),
                );
            }
        }
        if let Some(outcome) = &report.auth_outcome {
            if live::outcome_is_checkpoint(outcome) {
                return err(
                    "checkpoint_stop",
                    "auth.check",
                    "checkpoint outcome; owner decides in the original client, spike does not pass checkpoints",
                );
            }
            if live::outcome_is_rejected(outcome) {
                return err(
                    "auth_check_rejected",
                    "auth.check",
                    "outcome reports the session rejected; stop without retry",
                );
            }
        }
    } else {
        if resp.status != 200 {
            return err(
                "auth_check_rejected",
                "auth.check",
                format!("status {} outcome not validated", resp.status),
            );
        }
        let check = resp
            .json()
            .map_err(|e| SpikeError::new("protocol", "auth.check", e.to_string()))?;
        if check.get("outcome").and_then(|v| v.as_str()) != Some("validated") {
            return err("auth_check_rejected", "auth.check", "outcome != validated");
        }
        report.access_token_present =
            check.get("access_token").and_then(|v| v.as_str()).is_some_and(|t| !t.is_empty());
        report.viewer_present = check.get("viewer_id").is_some();
        if !report.access_token_present {
            return err("protocol", "auth.check", "validated without access_token");
        }
        // Session cookies by name + attributes (muse-auth session constants).
        for cookie in resp.headers_all("set-cookie") {
            let name = cookie.split('=').next().unwrap_or("").trim().to_string();
            for attr in muse_auth::session::SESSION_COOKIE_ATTRIBUTES {
                if !cookie.to_ascii_lowercase().contains(&attr.to_ascii_lowercase()) {
                    return err("protocol", "auth.check", format!("cookie {name} missing {attr}"));
                }
            }
            report.session_cookies.push(name);
        }
        for expected in SESSION_COOKIES {
            if !report.session_cookies.iter().any(|c| c == expected) {
                return err("protocol", "auth.check", format!("missing session cookie {expected}"));
            }
        }
    }

    // 3. VM identity: GET /api/session.
    step(report, "session");
    let resp = bff_json(config, "session", "GET", "/api/session", None)?;
    let (vm_id, vm_name, token_address, endpoint, mut notary_token) = if config.live {
        report.session_status = Some(resp.status);
        let session = resp.json().ok();
        report.session_json = session.is_some();
        if let Some(session) = &session {
            report.session_keys = live::top_level_keys(session);
            report.notary_present =
                live::presence(session, &["notary_token", "notaryToken", "notary"]);
        }
        match resp.status {
            200 => {}
            403 => {
                return err(
                    "tls_or_secfetch_403",
                    "session",
                    "status 403; TLS fingerprint / Sec-Fetch wall, stop without retry",
                );
            }
            status => {
                return err(
                    "http",
                    "session",
                    format!("status {status}; stop, keys in evidence"),
                );
            }
        }
        let session = match session {
            Some(session) => session,
            None => {
                return err(
                    "protocol",
                    "session",
                    "status 200 but body is not JSON; stop, no vm target",
                );
            }
        };
        let notary = live::extract_notary(&session).map(|(value, _key)| value);
        match live::extract_vm_target(&session) {
            Some(target) => {
                report.vm_id_present = target.vm_id.is_some();
                report.vm_id_key = target.vm_id_key.clone();
                report.vm_name_present = target.vm_name.is_some();
                report.vm_address_present = target.address_key.is_some();
                report.vm_address_key = target.address_key.clone();
                report.vm_address_derived = target.address_derived;
                (
                    target.vm_id,
                    target.vm_name,
                    target.token_address,
                    target.endpoint,
                    notary,
                )
            }
            None => {
                return err(
                    "vm_target_missing_stop",
                    "session",
                    "no vm_id/vm_address or known alternative in response; stop, key names in evidence",
                );
            }
        }
    } else {
        if resp.status != 200 {
            return err("http", "session", format!("status {}", resp.status));
        }
        let session = resp
            .json()
            .map_err(|e| SpikeError::new("protocol", "session", e.to_string()))?;
        let vm_id = session
            .get("vm_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| SpikeError::new("protocol", "session", "no vm_id"))?
            .to_string();
        let vm_address = session
            .get("vm_address")
            .and_then(|v| v.as_str())
            .ok_or_else(|| SpikeError::new("protocol", "session", "no vm_address"))?
            .to_string();
        let notary = session
            .get("notary_token")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        (Some(vm_id), None, vm_address.clone(), vm_address, notary)
    };
    report.notary_present = report.notary_present || notary_token.is_some();

    // 4. Gateway token: POST /api/hatch/token.
    step(report, "hatch.token");
    let vm_name_for_token = vm_name.as_deref().or(vm_id.as_deref());
    let mut gateway_token = fetch_gateway_token(
        config,
        report,
        &token_address,
        vm_name_for_token,
        false,
        &mut notary_token,
    )?;

    // 5. Noise connect, waking a sleeping VM on 502/503/504.
    step(report, "noise.connect");
    let mut planner = ReconnectPlanner::new(false);
    // Cycle 74A: bundle `w = H.nextConnectionID()`
    // @19911010 — one ws-N per connect attempt, taken
    // before the dial so a failed attempt consumes it;
    // the successful socket carries it for its life
    // (`setCurrentSocket(he, w)`), a reconnect takes
    // the next, a resubscribe never increments.
    let (mut channel, websocket_connection_id) = loop {
        report.ws_attempts += 1;
        let attempt_connection_id =
            sxs::next_websocket_connection_id();
        if report.ws_attempts > 8 {
            return err("protocol", "noise.connect", "connect attempt budget exhausted");
        }
        // NoiseUrl.Build derives vm_id from a `<uuid>.metaaivm.com`
        // host and preserves an existing query; when the session
        // gave vm_id separately from a generic endpoint, seed the
        // query ourselves (plan step 8 params include vm_id).
        let endpoint_with_vm = match &vm_id {
            Some(id)
                if !endpoint.contains("vm_id=")
                    && !endpoint
                        .to_ascii_lowercase()
                        .contains(&format!("{}.metaaivm.com", id.to_ascii_lowercase())) =>
            {
                let sep = if endpoint.contains('?') { '&' } else { '?' };
                format!(
                    "{endpoint}{sep}vm_id={}",
                    muse_proto::ws::escape_query(id)
                )
            }
            _ => endpoint.clone(),
        };
        let url = build_noise_url(&NoiseUrlParams {
            endpoint: &endpoint_with_vm,
            auth_token: &gateway_token,
            any_host: config.any_host,
            notary_token: notary_token.as_deref(),
            request_id: Some(&config.request_id),
            app_id: Some(config.identity.app_id()),
            drop_notary: config.dial == DialKind::PrivateAuthCvm,
            app_version: Some(config.identity.app_version()),
        })
        .map_err(|e| {
            SpikeError::new("ws", "noise.connect", ws_error_text(config.live, &e))
        })?;
        match WsChannel::connect(&url, &[]) {
            Ok(channel) => {
                report.upgrade_statuses.push(101);
                planner.on_connected();
                break (channel, attempt_connection_id);
            }
            Err(WsError::Rejected(status)) => {
                report.upgrade_statuses.push(status);
                return err(
                    "gateway_rejected",
                    "noise.connect",
                    format!("credential rejected ({status}), no retry"),
                );
            }
            Err(WsError::Upgrade { status, .. }) => {
                report.upgrade_statuses.push(status);
                match planner.on_upgrade_failure(Some(status), 0.0) {
                    ReconnectAction::WakeAndRetry(delay) => {
                        step(report, "hatch.wake");
                        report.wake_delays_ms.push(delay.as_millis() as u64);
                        report.wake_calls += 1;
                        // Wake body shape is unverified live; send
                        // the identifiers we have under the recorded
                        // names. Mock body stays exactly {vm_id}.
                        let wake_body = if config.live {
                            let mut body = serde_json::Map::new();
                            if let Some(id) = &vm_id {
                                body.insert("vm_id".into(), json!(id));
                            }
                            if let Some(name) = vm_name_for_token {
                                body.insert("vmName".into(), json!(name));
                            }
                            body.insert("vmAddress".into(), json!(token_address));
                            Value::Object(body)
                        } else {
                            json!({"vm_id": vm_id})
                        };
                        let resp = bff_json(
                            config,
                            "hatch.wake",
                            "POST",
                            "/api/hatch/vm/wake",
                            Some(&wake_body),
                        )?;
                        if config.live && resp.status == 403 {
                            return err(
                                "tls_or_secfetch_403",
                                "hatch.wake",
                                "status 403; TLS fingerprint / Sec-Fetch wall, stop without retry",
                            );
                        }
                        if resp.status != 200 {
                            return err("http", "hatch.wake", format!("status {}", resp.status));
                        }
                        sleep(config, delay);
                    }
                    ReconnectAction::ForceRefreshRetry => {
                        report.token_refreshes += 1;
                        gateway_token = fetch_gateway_token(
                            config,
                            report,
                            &token_address,
                            vm_name_for_token,
                            true,
                            &mut notary_token,
                        )?;
                    }
                    ReconnectAction::GiveUpRejected(status) => {
                        return err(
                            "gateway_rejected",
                            "noise.connect",
                            format!("credential rejected ({status}), no retry"),
                        );
                    }
                    ReconnectAction::RetryAfter(delay) | ReconnectAction::SlowRetry(delay) => {
                        if config.live {
                            // Plan §4 budget: wake 2/3/5s + one
                            // force-refresh, then stop. The planner's
                            // open-ended backoff is for a real client,
                            // not the one authorized attempt.
                            return err(
                                "sleeping_vm_wake_budget_exhausted",
                                "noise.connect",
                                format!(
                                    "upgrade status {status} after wake/refresh budget; stop, no further retry"
                                ),
                            );
                        }
                        sleep(config, delay);
                    }
                }
            }
            Err(e) => {
                return err("ws", "noise.connect", ws_error_text(config.live, &e));
            }
        }
    };
    channel.set_read_timeout(Some(config.timeout)).map_err(|e| {
        SpikeError::new("ws", "noise.connect", ws_error_text(config.live, &e))
    })?;

    // 6. Noise XX handshake + attestation gate on msg2.
    step(report, "noise.handshake");
    let mut initiator = Initiator::new()
        .map_err(|e| SpikeError::new("noise", "noise.handshake", e.to_string()))?;
    let msg1 = initiator
        .write_msg1(&config.dial.msg1_payload(config.nonce))
        .map_err(|e| SpikeError::new("noise", "noise.handshake", e.to_string()))?;
    report.msg1_bytes = msg1.len();
    channel.send_binary(&msg1).map_err(|e| {
        SpikeError::new("ws", "noise.handshake", ws_error_text(config.live, &e))
    })?;
    let msg2 = channel.receive_binary(MAX_WS_PAYLOAD).map_err(|e| {
        SpikeError::new("ws", "noise.handshake", ws_error_text(config.live, &e))
    })?;
    report.msg2_bytes = msg2.len();
    let msg2_payload = initiator
        .read_msg2(&msg2)
        .map_err(|e| SpikeError::new("noise", "noise.handshake", e.to_string()))?;
    match parse_msg2_payload(&msg2_payload) {
        Ok(Some(_rv)) => {
            // Confidential/RV: full SEV-SNP verification + RV msg3 is
            // muse-proto::attestation territory; this spike refuses to
            // fake it against a mock that cannot produce a real bundle.
            channel.close();
            return err(
                "attestation_unverified",
                "noise.handshake",
                "RV challenge present; spike does not fake SEV-SNP verification",
            );
        }
        Ok(None) => {
            if is_downgrade(config.expected_confidential, ObservedType::Standard) {
                channel.close();
                return err(
                    "downgrade_refused",
                    "noise.handshake",
                    "expected confidential VM, msg2 is standard",
                );
            }
            report.attestation = "standard_verdict_not_run".into();
        }
        Err(e) => {
            channel.close();
            return err(
                "attestation_unverified",
                "noise.handshake",
                if config.live {
                    "msg2 attestation payload unparseable; stop before msg3, verification not faked"
                        .to_string()
                } else {
                    e.to_string()
                },
            );
        }
    }
    report.remote_static_present = initiator.remote_static().is_some_and(|s| !s.is_empty());
    let msg3 = initiator
        .write_msg3(&Msg3Payload::Empty)
        .map_err(|e| SpikeError::new("noise", "noise.handshake", e.to_string()))?;
    report.msg3_bytes = msg3.len();
    channel.send_binary(&msg3).map_err(|e| {
        SpikeError::new("ws", "noise.handshake", ws_error_text(config.live, &e))
    })?;
    report.handshake_hash_len = initiator.handshake_hash().map(|h| h.len()).unwrap_or(0);
    let transport = initiator
        .into_transport()
        .map_err(|e| SpikeError::new("noise", "noise.handshake", e.to_string()))?;

    let mut client = NoiseClient::new(
        channel,
        transport,
        config,
        websocket_connection_id,
    );

    // 7. zstd probe (fs.stat identity -> zstd) before first real use.
    // Client evidence (streams/chunks/foreign frames) is synced into
    // the report after every stage, before propagating an error, so
    // a live STOP still carries the counters that explain it.
    step(report, "zstd.probe");
    let probe_result = client.zstd_probe();
    sync_client_evidence(report, &client);
    probe_result?;
    report.zstd_enabled = client.codec.state() == zstd_codec::RequestCodecState::Enabled;

    // 8. client.register_capabilities (registry route, web body).
    let mut subscription = SubscriptionState::new(CursorKind::Stream, config.now_ms);
    if config.register {
        step(report, "register");
        let (verb, path, body) = web_register_capabilities_request(&WebRegisterCapabilities {
            client_id: config.identity.app_id().into(),
            display_name: "Muse Web".into(),
            hatch_app_commands: json!({}),
            rendering: json!({}),
            ..Default::default()
        });
        report.register_platform =
            body.get("platform").and_then(|v| v.as_str()).map(str::to_string);
        let built = muse_api::build("client.register_capabilities", body, &client.build_options(&[]))
            .map_err(|e| SpikeError::new("registry", "register", e.to_string()))?;
        if built.verb != verb || built.path != path {
            return err("registry", "register", "muse-api route != proto register route");
        }
        let call_result = client.call_ok(built);
        sync_client_evidence(report, &client);
        let result = call_result?;
        let parsed = parse_register_capabilities_response(&result);
        report.daemon_capabilities = parsed.capabilities.len();
        subscription.mark_capabilities_registered();
    }

    // 9. chat.subscribe (gate: register first), ack + events + dedup.
    step(report, "subscribe");
    subscription
        .ensure_can_subscribe()
        .map_err(|e| SpikeError::new("capabilities_not_registered", "subscribe", e.to_string()))?;
    let subscribe_result = client.subscribe(&mut subscription, report);
    sync_client_evidence(report, &client);
    subscribe_result?;
    Ok((client, subscription))
}

fn run_inner(config: &SpikeConfig, report: &mut SpikeReport) -> SpikeResult<()> {
    let (mut client, mut subscription) = connect_inner(config, report)?;

    // 10. sessions.list on the same connection while the subscription
    // stream is still open (multiplexed dispatch), then drain the
    // subscription's final chunk (mock only: the live stream does
    // not end, and waiting for its end would hang the attempt).
    step(report, "sessions.list");
    let sessions_result = client.call_sessions(&mut subscription, report);
    sync_client_evidence(report, &client);
    let (result, encoding) = sessions_result?;
    report.sessions_response_encoding = encoding;
    if config.live {
        // Blocker 6: result may be a bare array or an object with
        // sessions/items/data/... — count + first-row key names
        // only. Any other shape is a stop-report with top-level
        // key names, never a panic, never row contents.
        match live::extract_sessions(&result) {
            live::SessionsShape::Rows { count, first_keys, container } => {
                report.sessions_count = count;
                report.sessions_keys = first_keys;
                report.sessions_container = Some(container);
                report.sessions_top_keys = live::top_level_keys(&result);
            }
            live::SessionsShape::Unknown { top_keys, kind } => {
                report.sessions_top_keys = top_keys;
                client.channel.close();
                return err(
                    "sessions_shape_unknown_stop",
                    "sessions.list",
                    format!(
                        "result kind {kind} with no sessions/items/data array; stop, top-level key names in evidence"
                    ),
                );
            }
        }
    } else {
        let sessions = result.get("sessions").and_then(|v| v.as_array()).ok_or_else(|| {
            SpikeError::new("protocol", "sessions.list", "result.sessions not an array")
        })?;
        report.sessions_count = sessions.len();
        if let Some(first) = sessions.first().and_then(|v| v.as_object()) {
            let mut keys: Vec<String> = first.keys().cloned().collect();
            keys.sort();
            report.sessions_keys = keys;
        }
        let drain_result = client.drain_subscription(&mut subscription, report);
        sync_client_evidence(report, &client);
        drain_result?;
    }
    report.subscription_cursor = match (report.subscription_cursor, subscription.cursor()) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    sync_client_evidence(report, &client);
    client.channel.close();
    Ok(())
}

fn sleep(config: &SpikeConfig, delay: Duration) {
    if config.sleep_mode == SleepMode::Real {
        std::thread::sleep(delay);
    }
}

fn fetch_gateway_token(
    config: &SpikeConfig,
    report: &mut SpikeReport,
    vm_address: &str,
    vm_name: Option<&str>,
    force_refresh: bool,
    notary_token: &mut Option<String>,
) -> SpikeResult<String> {
    // Recorded body {vmAddress, vmName?, force_refresh?}; vmName
    // omitted when neither vm_name nor vm_id is known.
    let mut body = serde_json::Map::new();
    body.insert("vmAddress".into(), json!(vm_address));
    if let Some(name) = vm_name {
        body.insert("vmName".into(), json!(name));
    }
    body.insert("force_refresh".into(), json!(force_refresh));
    let resp = bff_json(
        config,
        "hatch.token",
        "POST",
        "/api/hatch/token",
        Some(&Value::Object(body)),
    )?;
    if config.live {
        report.hatch_token_status = Some(resp.status);
        let parsed = resp.json().ok();
        report.hatch_token_json = parsed.is_some();
        if let Some(parsed) = &parsed {
            report.hatch_token_keys = live::top_level_keys(parsed);
        }
        match resp.status {
            200 => {}
            403 => {
                return err(
                    "tls_or_secfetch_403",
                    "hatch.token",
                    "status 403; TLS fingerprint / Sec-Fetch wall, stop without retry",
                );
            }
            status => {
                return err(
                    "http",
                    "hatch.token",
                    format!("status {status}; stop, keys in evidence"),
                );
            }
        }
        let parsed = match parsed {
            Some(parsed) => parsed,
            None => {
                return err(
                    "token_missing",
                    "hatch.token",
                    "status 200 but body is not JSON; no token, stop before WS",
                );
            }
        };
        return match live::extract_gateway_token(&parsed) {
            Some(found) => {
                report.gateway_token_present = true;
                report.gateway_token_key = Some(found.token_key);
                if let Some((notary, _key)) = found.notary {
                    *notary_token = Some(notary);
                    report.notary_present = true;
                }
                Ok(found.token)
            }
            None => err(
                "token_missing",
                "hatch.token",
                "response without token/auth_token or known alternative; stop before WS, key names in evidence",
            ),
        };
    }
    if resp.status != 200 {
        return err("http", "hatch.token", format!("status {}", resp.status));
    }
    let body = resp
        .json()
        .map_err(|e| SpikeError::new("protocol", "hatch.token", e.to_string()))?;
    if let Some(n) = body.get("notary_token").and_then(|v| v.as_str()) {
        *notary_token = Some(n.to_string());
    }
    match body.get("token").and_then(|v| v.as_str()) {
        Some(t) if !t.is_empty() => Ok(t.to_string()),
        _ => err("token_missing", "hatch.token", "response without token"),
    }
}

// ---- Noise application client --------------------------------------------

/// Copy client counters into the report. Called after every stage
/// (before propagating its error) so a live STOP report still shows
/// stream ids, chunk counts and foreign-frame evidence.
fn sync_client_evidence(report: &mut SpikeReport, client: &NoiseClient) {
    report.stream_ids = client.stream_ids.clone();
    report.foreign_frames = client.foreign_frames.clone();
    report.foreign_frame_count = client.foreign_frame_count;
    report.chunks_in = client.chunks_in;
    report.chunks_out = client.chunks_out;
    report.max_chunk_payload_in = client.max_chunk_payload_in;
    report.max_chunk_payload_out = client.max_chunk_payload_out;
}

/// Hard bound on foreign/server-initiated frames tolerated while
/// waiting for our own answers across the whole connection. The
/// original client demultiplexes by stream_id and drops frames for
/// unknown streams (GatewayRpc.Dispatch: DeliverEvents no-ops when
/// no subscription owns the stream; a reset for an unknown stream
/// is abandoned, never fatal). We do the same, counting evidence,
/// but a flood past this bound is a stop, not an infinite wait.
const MAX_FOREIGN_FRAMES: usize = 4096;
/// Evidence lines kept in the report (the count stays total).
const MAX_FOREIGN_EVIDENCE: usize = 32;

struct NoiseClient {
    channel: WsChannel,
    transport: Transport,
    registry: StreamRegistry,
    reassembler: Reassembler,
    codec: RequestCodec,
    app_id: &'static str,
    request_id: String,
    now_ms: i64,
    next_chunk_id: i64,
    stream_ids: Vec<i64>,
    foreign_frames: Vec<String>,
    foreign_frame_count: usize,
    chunks_in: usize,
    chunks_out: usize,
    max_chunk_payload_in: usize,
    max_chunk_payload_out: usize,
    sub_stream: Option<i64>,
    sub_buffer: String,
    sub_ended: bool,
    /// Streaming zstd decoder when the subscription head (or the
    /// first body bytes' magic) says the NDJSON stream is
    /// compressed — we advertise Accept-Encoding: zstd, so the VM
    /// may use it for the subscription too.
    sub_decoder: Option<zstd_codec::ZstdStreamDecoder>,
    live: bool,
    /// Cycle 65A: window dispatch queue + subscribe anchor/ack.
    /// Delivered subscription records land here instead of being
    /// counted and dropped; the app drains them to the window.
    thread_queue: thread_events::ThreadEventQueue,
    subscribe_anchor: thread_events::SubscribeAnchor,
    subscribe_ack: Option<thread_events::SubscribeAck>,
    /// Cycle 66A: per-route resubscribe state.
    resubscribe: thread_events::ResubscribeState,
    /// Cycle 74A: client ws-N of this socket
    /// (`nextConnectionID` @19686487), stamped as
    /// `meta.websocketConnectionID` on every window
    /// event dispatched from this connection.
    websocket_connection_id: String,
}

impl NoiseClient {
    fn new(
        channel: WsChannel,
        transport: Transport,
        config: &SpikeConfig,
        websocket_connection_id: String,
    ) -> Self {
        NoiseClient {
            channel,
            transport,
            registry: StreamRegistry::new(),
            reassembler: Reassembler::new(),
            codec: RequestCodec::new(),
            app_id: config.identity.app_id(),
            request_id: config.request_id.clone(),
            now_ms: config.now_ms,
            next_chunk_id: 1_000,
            stream_ids: Vec::new(),
            foreign_frames: Vec::new(),
            foreign_frame_count: 0,
            chunks_in: 0,
            chunks_out: 0,
            max_chunk_payload_in: 0,
            max_chunk_payload_out: 0,
            sub_stream: None,
            sub_buffer: String::new(),
            sub_ended: false,
            sub_decoder: None,
            live: config.live,
            thread_queue: thread_events::ThreadEventQueue::default(),
            subscribe_anchor: thread_events::SubscribeAnchor::default(),
            subscribe_ack: None,
            resubscribe: thread_events::ResubscribeState::default(),
            websocket_connection_id,
        }
    }

    fn send_app(
        &mut self,
        service: ServiceType,
        stream_id: i64,
        verb: &str,
        path: &str,
        headers: Vec<Header>,
        body: Vec<u8>,
    ) -> SpikeResult<()> {
        let frame = ServiceFrame {
            stream_id,
            kind: ServiceFrameKind::Request(ApplicationRequest {
                verb: verb.to_string(),
                path: path.to_string(),
                headers,
                body,
                end_body: true,
                unknown: Vec::new(),
            }),
            unknown: Vec::new(),
        };
        let message = ServiceRequest::new(service, &frame).encode();
        self.next_chunk_id += 1;
        let chunks = chunk_message(self.next_chunk_id, &message)
            .map_err(|e| SpikeError::new("protocol", "noise.send", e.to_string()))?;
        for chunk in chunks {
            self.chunks_out += 1;
            self.max_chunk_payload_out = self.max_chunk_payload_out.max(chunk.payload.len());
            let cipher = self
                .transport
                .encrypt(&chunk.encode())
                .map_err(|e| SpikeError::new("noise", "noise.send", e.to_string()))?;
            self.channel.send_binary(&cipher).map_err(|e| {
                SpikeError::new("ws", "noise.send", ws_error_text(self.live, &e))
            })?;
        }
        Ok(())
    }

    fn read_frame(&mut self) -> SpikeResult<ServiceFrame> {
        loop {
            let cipher = self.channel.receive_binary(MAX_WS_PAYLOAD).map_err(|e| {
                SpikeError::new("ws", "noise.recv", ws_error_text(self.live, &e))
            })?;
            let plain = self
                .transport
                .decrypt(&cipher)
                .map_err(|e| SpikeError::new("noise", "noise.recv", e.to_string()))?;
            let chunk = NoiseTransportFrame::decode(&plain)
                .map_err(|e| SpikeError::new("protocol", "noise.recv", e.to_string()))?;
            self.chunks_in += 1;
            self.max_chunk_payload_in = self.max_chunk_payload_in.max(chunk.payload.len());
            match self.reassembler.push(chunk) {
                Ok(Some(message)) => {
                    let response = ServiceResponse::decode(&message)
                        .map_err(|e| SpikeError::new("protocol", "noise.recv", e.to_string()))?;
                    return response
                        .frame()
                        .map_err(|e| SpikeError::new("protocol", "noise.recv", e.to_string()));
                }
                Ok(None) => continue,
                Err(e) => return err("protocol", "noise.recv", e.to_string()),
            }
        }
    }

    /// Account for a frame that is not the answer we are waiting
    /// for: a server-initiated stream (the live VM sent one before
    /// the first probe answer, 2026-12-25), a late frame for a
    /// closed stream, or a server request (client.invoke shape).
    /// Like the original's Dispatch, it is dropped, never fatal —
    /// but counted, with stream_id/kind/status/body-length evidence
    /// only (never content), and bounded by MAX_FOREIGN_FRAMES.
    fn note_foreign(&mut self, stage: &'static str, frame: &ServiceFrame) -> SpikeResult<()> {
        // Служебные фреймы (reset, серверный request, пустые body/response)
        // флудом не считаются: после обновления/переподключения сервер шлёт
        // их пачкой, и прежний порог 256 ложно останавливал первый запрос.
        let service = match &frame.kind {
            ServiceFrameKind::Reset(_) | ServiceFrameKind::Request(_) => true,
            ServiceFrameKind::BodyChunk(c) => c.data.is_empty(),
            ServiceFrameKind::Response(r) => r.body.is_empty(),
        };
        if !service {
            self.foreign_frame_count += 1;
        }
        if self.foreign_frames.len() < MAX_FOREIGN_EVIDENCE {
            let (kind, status, body_len, end_body) = match &frame.kind {
                ServiceFrameKind::Request(req) => {
                    ("request", "-".to_string(), req.body.len(), req.end_body)
                }
                ServiceFrameKind::Response(resp) => {
                    ("response", resp.status.to_string(), resp.body.len(), resp.end_body)
                }
                ServiceFrameKind::BodyChunk(chunk) => {
                    ("body_chunk", "-".to_string(), chunk.data.len(), chunk.end_body)
                }
                ServiceFrameKind::Reset(reset) => {
                    ("reset", format!("{:?}", reset.code_enum()), 0, true)
                }
            };
            self.foreign_frames.push(format!(
                "{stage} stream={} kind={kind} status={status} body_len={body_len} end_body={end_body}",
                frame.stream_id
            ));
        }
        if self.foreign_frame_count > MAX_FOREIGN_FRAMES {
            return err(
                "foreign_frame_flood_stop",
                stage,
                format!(
                    "more than {MAX_FOREIGN_FRAMES} foreign/server-initiated frames while waiting; stop, counts in evidence"
                ),
            );
        }
        Ok(())
    }

    /// muse-api build inputs for this connection (cycle 14: every
    /// Noise request below is built by muse-api, not by hand).
    /// Cycle 27A side-by-side: locale was hard-coded en-US, so
    /// idea-cards came back English while the original (and this
    /// front) render Russian; the account language preference
    /// the original sends is Russian, so requests say ru-RU.
    fn build_options(&self, extra: &[(String, String)]) -> muse_api::BuildOptions {
        muse_api::BuildOptions {
            app_id: self.app_id.to_string(),
            request_id: Some(self.request_id.clone()),
            locale: Some("ru-RU".into()),
            extra_headers: extra.to_vec(),
            ..Default::default()
        }
    }

    fn service_of(built: &muse_api::BuiltRequest) -> SpikeResult<ServiceType> {
        muse_proto::SERVICES
            .iter()
            .position(|name| *name == built.service)
            .and_then(|i| ServiceType::from_u32(i as u32))
            .ok_or_else(|| SpikeError::new("registry", "noise.call", "unknown service"))
    }

    fn proto_headers(built: &muse_api::BuiltRequest) -> Vec<Header> {
        built
            .headers
            .iter()
            .map(|(k, v)| Header::new(k.clone(), v.clone()))
            .collect()
    }

    /// muse-api-built unary call. Returns (status, parsed JSON, encoding).
    /// Subscription frames arriving meanwhile are fed to the subscription.
    fn call_raw(
        &mut self,
        built: muse_api::BuiltRequest,
        subscription: Option<&mut SubscriptionState>,
        report: Option<&mut SpikeReport>,
    ) -> SpikeResult<(i32, Value, String)> {
        let (status, _headers, response_body, encoding) =
            self.call_raw_bytes(built, subscription, report)?;
        // Cycle 21A live evidence: fs.library preset=documents
        // (candidate preset) answered a non-JSON body; parsing
        // it as protocol killed the whole connection slot
        // (needs_owner) and every later surface read
        // not_connected. A per-call HTTP rejection is not a
        // transport death: non-JSON with an error status rides
        // to unwrap_ok as Null so the status is named; non-JSON
        // with 200 is a response-shape stop. Both keep the slot
        // (classify: shape). Body bytes are never surfaced.
        let value: Value = if response_body.is_empty() {
            Value::Null
        } else {
            match serde_json::from_slice(&response_body) {
                Ok(value) => value,
                Err(_) if status != 200 => Value::Null,
                Err(e) => {
                    return err(
                        "response_not_json_stop",
                        "noise.call",
                        format!(
                            "status {status}, body {} bytes not JSON: {e}",
                            response_body.len()
                        ),
                    )
                }
            }
        };
        Ok((status, value, encoding))
    }

    /// Binary sibling of `call_raw` (cycle 22A fs.thumbnail):
    /// returns (status, response headers, body bytes, encoding)
    /// without JSON parsing. The caller caps and classifies.
    fn call_raw_bytes(
        &mut self,
        built: muse_api::BuiltRequest,
        subscription: Option<&mut SubscriptionState>,
        report: Option<&mut SpikeReport>,
    ) -> SpikeResult<(i32, Vec<Header>, Vec<u8>, String)> {
        let service = Self::service_of(&built)?;
        let headers = zstd_codec::response_accept_encoding(
            service,
            &Self::proto_headers(&built),
            true,
        );
        let prepared = self.codec.prepare(
            service,
            built.verb,
            built.method.name,
            &built.path,
            built.body.is_empty(),
            &built.body,
            &headers,
        );
        let stream_id = self
            .registry
            .open_request()
            .map_err(|e| SpikeError::new("protocol", "noise.call", e.to_string()))?;
        self.stream_ids.push(stream_id);
        self.send_app(service, stream_id, built.verb, &built.path, prepared.headers, prepared.body)?;

        let mut subscription = subscription;
        let mut report = report;
        let mut status: Option<i32> = None;
        let mut response_headers: Vec<Header> = Vec::new();
        let mut response_body: Vec<u8> = Vec::new();
        loop {
            let frame = self.read_frame()?;
            if frame.stream_id != stream_id {
                if Some(frame.stream_id) == self.sub_stream {
                    if let (Some(sub), Some(rep)) = (subscription.as_deref_mut(), report.as_deref_mut()) {
                        self.feed_subscription_frame(frame, sub, rep)?;
                        continue;
                    }
                }
                // Server-initiated / foreign stream: count and keep
                // waiting for our answer (original Dispatch drops
                // unknown-stream frames; never fatal).
                self.note_foreign("noise.call", &frame)?;
                continue;
            }
            if matches!(frame.kind, ServiceFrameKind::Request(_)) {
                // Server request on our stream (client.invoke shape):
                // count as foreign evidence, keep waiting.
                self.note_foreign("noise.call", &frame)?;
                continue;
            }
            match frame.kind {
                ServiceFrameKind::Response(resp) => {
                    status = Some(resp.status);
                    response_headers = resp.headers;
                    response_body.extend_from_slice(&resp.body);
                    if resp.end_body {
                        break;
                    }
                }
                ServiceFrameKind::BodyChunk(chunk) => {
                    response_body.extend_from_slice(&chunk.data);
                    if chunk.end_body {
                        break;
                    }
                }
                ServiceFrameKind::Reset(reset) => {
                    let _ = self.registry.close(stream_id);
                    return err(
                        "reset_received",
                        "noise.call",
                        if self.live {
                            // Reset reason is server free text: not evidence.
                            format!("stream reset code {:?}", reset.code_enum())
                        } else {
                            format!(
                                "stream reset code {:?} reason {}",
                                reset.code_enum(),
                                reset.reason
                            )
                        },
                    );
                }
                ServiceFrameKind::Request(_) => {
                    unreachable!("request frames are noted as foreign above")
                }
            }
        }
        let _ = self.registry.close(stream_id);
        let status = status.unwrap_or(0);
        let encoding = match zstd_codec::classify_response_head(
            service,
            status,
            true,
            response_body.len(),
            &response_headers,
        ) {
            Ok(ResponseEncoding::Zstd) => {
                response_body = zstd_codec::decompress(&response_body, 64 * 1024 * 1024)
                    .map_err(|e| SpikeError::new("protocol", "noise.call", e.to_string()))?;
                "zstd"
            }
            Ok(ResponseEncoding::Identity) => "identity",
            Ok(ResponseEncoding::Passthrough) => "passthrough",
            Err(e) => return err("protocol", "noise.call", e.to_string()),
        };
        Ok((status, response_headers, response_body, encoding.to_string()))
    }

    fn call_ok(&mut self, built: muse_api::BuiltRequest) -> SpikeResult<Value> {
        let name = built.method.name;
        let (status, value, _encoding) = self.call_raw(built, None, None)?;
        unwrap_ok(name, status, value)
    }

    /// sessions.list (typed muse-api builder) while the subscription
    /// stream is open: subscription frames arriving during the unary
    /// wait are dispatched by stream_id.
    fn call_sessions(
        &mut self,
        subscription: &mut SubscriptionState,
        report: &mut SpikeReport,
    ) -> SpikeResult<(Value, String)> {
        self.call_sessions_view(None, subscription, report)
    }

    /// Cycle 34A: sessions.list with a bundle view
    /// (`view:"archived"` is the archived-chats sidebar); the
    /// default view stays byte-identical to the recorded call.
    fn call_sessions_view(
        &mut self,
        view: Option<&str>,
        subscription: &mut SubscriptionState,
        report: &mut SpikeReport,
    ) -> SpikeResult<(Value, String)> {
        let built = muse_api::groups::sessions_list(true, view, &self.build_options(&[]))
            .map_err(|e| SpikeError::new("registry", "sessions.list", e.to_string()))?;
        let (status, value, encoding) =
            self.call_raw(built, Some(subscription), Some(report))?;
        unwrap_ok("sessions.list", status, value).map(|v| (v, encoding))
    }

    fn zstd_probe(&mut self) -> SpikeResult<()> {
        let probe = |client: &mut Self, body: Vec<u8>, headers: Vec<Header>| {
            let extra: Vec<(String, String)> =
                headers.iter().map(|h| (h.key.clone(), h.value.clone())).collect();
            let built = muse_api::groups::fs_stat("", &client.build_options(&extra))
                .map_err(|e| SpikeError::new("registry", "zstd.probe", e.to_string()))?;
            if built.body != zstd_codec::PROBE_BODY {
                return err("registry", "zstd.probe", "fs.stat built body != probe body");
            }
            let stream_id = client
                .registry
                .open_request()
                .map_err(|e| SpikeError::new("protocol", "zstd.probe", e.to_string()))?;
            client.stream_ids.push(stream_id);
            client.send_app(
                ServiceType::Daemon,
                stream_id,
                built.verb,
                &built.path,
                Self::proto_headers(&built),
                body,
            )?;
            // Live 2026-12-25: the VM sent a server-initiated frame
            // before the probe answer and the strict demux stopped
            // the run here. The original demultiplexes by stream_id
            // and drops unknown-stream frames (GatewayRpc.Dispatch);
            // do the same: count foreign evidence, keep waiting for
            // the probe answer (which may itself arrive chunked).
            let mut status: Option<i32> = None;
            let mut body: Vec<u8> = Vec::new();
            loop {
                let frame = client.read_frame()?;
                if frame.stream_id != stream_id
                    || matches!(frame.kind, ServiceFrameKind::Request(_))
                {
                    client.note_foreign("zstd.probe", &frame)?;
                    continue;
                }
                match frame.kind {
                    ServiceFrameKind::Response(resp) => {
                        status = Some(resp.status);
                        body.extend_from_slice(&resp.body);
                        if resp.end_body {
                            let _ = client.registry.close(stream_id);
                            let value: Value =
                                serde_json::from_slice(&body).unwrap_or(Value::Null);
                            return Ok((status.unwrap_or(0), value));
                        }
                    }
                    ServiceFrameKind::BodyChunk(chunk) => {
                        body.extend_from_slice(&chunk.data);
                        if chunk.end_body {
                            let _ = client.registry.close(stream_id);
                            let value: Value =
                                serde_json::from_slice(&body).unwrap_or(Value::Null);
                            return Ok((status.unwrap_or(0), value));
                        }
                    }
                    ServiceFrameKind::Reset(reset) => {
                        let _ = client.registry.close(stream_id);
                        return err("reset_received", "zstd.probe", format!("{:?}", reset.code_enum()));
                    }
                    ServiceFrameKind::Request(_) => {
                        unreachable!("request frames are noted as foreign above")
                    }
                }
            }
        };
        let (identity_body, identity_headers) = RequestCodec::probe_identity();
        let (status, value) = probe(self, identity_body, identity_headers)?;
        let identity_path =
            zstd_codec::probe_dir_path(u16::try_from(status).unwrap_or(0), value.get("result").unwrap_or(&Value::Null));
        let zstd_path = match self.codec.probe_zstd() {
            Some((body, headers)) => {
                let (status, value) = probe(self, body, headers)?;
                if status == 415 {
                    self.codec.observe_rejection(u16::try_from(status).ok(), Some("unsupported_content_encoding"));
                }
                zstd_codec::probe_dir_path(u16::try_from(status).unwrap_or(0), value.get("result").unwrap_or(&Value::Null))
            }
            None => None,
        };
        self.codec.probe_result(identity_path.as_deref(), zstd_path.as_deref());
        Ok(())
    }

    fn subscribe(
        &mut self,
        subscription: &mut SubscriptionState,
        report: &mut SpikeReport,
    ) -> SpikeResult<()> {
        let built = muse_api::groups::chat_subscribe(
            &muse_api::groups::ChatSubscribeTarget::Main,
            0,
            0,
            &SUBSCRIPTION_CAPABILITIES,
            &self.build_options(&[]),
        )
        .map_err(|e| SpikeError::new("registry", "subscribe", e.to_string()))?;
        if built.stream_mode != Some("subscription") || !built.method.noise_only {
            return err("registry", "subscribe", "chat.subscribe route shape changed");
        }
        let stream_id = self
            .registry
            .open_stream()
            .map_err(|e| SpikeError::new("protocol", "subscribe", e.to_string()))?;
        self.stream_ids.push(stream_id);
        self.sub_stream = Some(stream_id);
        let headers = zstd_codec::response_accept_encoding(
            ServiceType::Daemon,
            &Self::proto_headers(&built),
            true,
        );
        self.send_app(
            ServiceType::Daemon,
            stream_id,
            built.verb,
            &built.path,
            headers,
            built.body.clone(),
        )?;
        if self.live {
            // Live: the stream stays open indefinitely and no
            // duplicate is owed. Wait only for the ack (explicit,
            // or implicit via the first event) within the read
            // timeout, bounded by frames so a chatty unknown shape
            // cannot hold the attempt; then sessions.list runs
            // multiplexed and later frames are dispatched there.
            let mut frames = 0usize;
            while !report.subscription_ack && report.subscription_event_count == 0 {
                let frame = self.read_frame()?;
                if frame.stream_id != stream_id {
                    // Server-initiated / foreign stream before the
                    // ack: count and keep waiting (bounded by the
                    // foreign-frame cap, not the ack frame budget).
                    self.note_foreign("subscribe", &frame)?;
                    continue;
                }
                frames += 1;
                if frames > 32 {
                    return err(
                        "subscribe_no_ack_stop",
                        "subscribe",
                        "no ack or event within 32 subscription frames; stop, counts in evidence",
                    );
                }
                self.feed_subscription_frame(frame, subscription, report)?;
                if self.sub_ended {
                    return err("protocol", "subscribe", "stream ended before ack/event");
                }
            }
            self.resubscribe.note_initial();
            return Ok(());
        }
        // Mock: read until ack + first event + its duplicate are
        // accounted for; the stream stays open for sessions.list.
        while !(report.subscription_ack
            && !report.subscription_events.is_empty()
            && report.subscription_duplicates >= 1)
        {
            let frame = self.read_frame()?;
            if frame.stream_id != stream_id {
                self.note_foreign("subscribe", &frame)?;
                continue;
            }
            self.feed_subscription_frame(frame, subscription, report)?;
            if self.sub_ended {
                return err("protocol", "subscribe", "stream ended before ack/event");
            }
        }
        self.resubscribe.note_initial();
        Ok(())
    }


    /// Cycle 66A: per-thread resubscribe on route change.
    /// Bundle: subscribe effect reruns per route, anchor
    /// {sourceKey, seq:ir} set before chat.subscribe, body
    /// w3e(route, rr, ir) with persisted cursors; cleanup
    /// aborts the previous subscription. Same route = no-op.
    /// Replayed records dedup through the shared
    /// SubscriptionState, so switch + return loses/duplicates
    /// nothing. Returns true when a new subscribe was sent.
    fn resubscribe_route(
        &mut self,
        source_key: &str,
        subscription: &mut SubscriptionState,
        report: &mut SpikeReport,
    ) -> SpikeResult<bool> {
        // Anchor source follows the route before subscribing.
        self.subscribe_anchor.source_key = source_key.to_string();
        let Some((_generation, _body)) =
            self.resubscribe.plan(source_key, &self.subscribe_anchor)
        else {
            return Ok(false);
        };
        let target = if source_key.is_empty() {
            muse_api::groups::ChatSubscribeTarget::Main
        } else {
            muse_api::groups::ChatSubscribeTarget::Thread(source_key.to_string())
        };
        let built = muse_api::groups::chat_subscribe(
            &target,
            thread_events::p3e(self.subscribe_anchor.stream_seq as f64),
            thread_events::p3e(self.subscribe_anchor.chat_event_seq as f64),
            &SUBSCRIPTION_CAPABILITIES,
            &self.build_options(&[]),
        )
        .map_err(|e| SpikeError::new("registry", "resubscribe", e.to_string()))?;
        if built.stream_mode != Some("subscription") || !built.method.noise_only {
            self.resubscribe.source_key = None;
            return err("registry", "resubscribe", "chat.subscribe route shape changed");
        }
        // Abort previous subscription stream (effect cleanup).
        if let Some(old) = self.sub_stream.take() {
            let _ = self.registry.close(old);
        }
        self.sub_ended = false;
        self.sub_buffer.clear();
        self.sub_decoder = None;
        let stream_id = self.registry.open_stream()
            .map_err(|e| SpikeError::new("protocol", "resubscribe", e.to_string()))?;
        self.stream_ids.push(stream_id);
        self.sub_stream = Some(stream_id);
        let headers = zstd_codec::response_accept_encoding(
            ServiceType::Daemon,
            &Self::proto_headers(&built),
            true,
        );
        if let Err(e) = self.send_app(
            ServiceType::Daemon, stream_id, built.verb, &built.path,
            headers, built.body.clone(),
        ) {
            self.resubscribe.source_key = None;
            return Err(e);
        }
        // Wait for the new ack (or first event = implicit ack),
        // bounded; later frames stay queued for poll/drain.
        let ack_before = self.subscribe_ack.clone();
        let queue_before = self.thread_queue.len();
        let dups_before = report.subscription_duplicates;
        let mut frames = 0usize;
        loop {
            if frames >= 32 {
                self.resubscribe.source_key = None;
                return err("subscribe_no_ack_stop", "resubscribe",
                    "no ack or event within 32 resubscribe frames; stop");
            }
            let frame = match self.read_frame() {
                Ok(f) => f,
                Err(e) => {
                    self.resubscribe.source_key = None;
                    return Err(e);
                }
            };
            if frame.stream_id != stream_id {
                self.note_foreign("resubscribe", &frame)?;
                continue;
            }
            frames += 1;
            self.feed_subscription_frame(frame, subscription, report)?;
            if self.sub_ended {
                self.resubscribe.source_key = None;
                return err("protocol", "resubscribe", "stream ended before ack/event");
            }
            if self.subscribe_ack != ack_before
                || self.thread_queue.len() > queue_before
                || report.subscription_duplicates > dups_before
            {
                break;
            }
        }
        Ok(true)
    }

    fn feed_subscription_frame(
        &mut self,
        frame: ServiceFrame,
        subscription: &mut SubscriptionState,
        report: &mut SpikeReport,
    ) -> SpikeResult<()> {
        if matches!(frame.kind, ServiceFrameKind::Request(_)) {
            // Server request on the subscription stream: foreign
            // evidence, not a protocol stop.
            self.note_foreign("subscribe", &frame)?;
            return Ok(());
        }
        let (data, end_body) = match frame.kind {
            ServiceFrameKind::Response(resp) => {
                if self.live && report.subscription_frame_shapes.len() < 8 {
                    report.subscription_frame_shapes.push(format!(
                        "response status={} body_len={} end_body={} zstd_magic={}",
                        resp.status,
                        resp.body.len(),
                        resp.end_body,
                        resp.body.starts_with(&zstd_codec::ZSTD_MAGIC)
                    ));
                }
                if resp.status != 200 {
                    return err("protocol", "subscribe", format!("status {}", resp.status));
                }
                // Head evidence + compression decision. Header
                // values here are safe tokens (zstd/identity,
                // application/x-ndjson), sanitized before storing.
                for header in &resp.headers {
                    let key = header.key.trim().to_ascii_lowercase();
                    let value = live::safe_name(&header.value.trim().to_ascii_lowercase());
                    match key.as_str() {
                        "content-encoding" => {
                            if header.value.to_ascii_lowercase().contains("zstd")
                                && self.sub_decoder.is_none()
                            {
                                self.sub_decoder = Some(
                                    zstd_codec::ZstdStreamDecoder::new().map_err(|e| {
                                        SpikeError::new("protocol", "subscribe", e.to_string())
                                    })?,
                                );
                            }
                            report.subscription_content_encoding = Some(value);
                        }
                        "content-type" => {
                            report.subscription_content_type = Some(value);
                        }
                        _ => {}
                    }
                }
                (resp.body, resp.end_body)
            }
            ServiceFrameKind::BodyChunk(chunk) => {
                if self.live && report.subscription_frame_shapes.len() < 8 {
                    report.subscription_frame_shapes.push(format!(
                        "body_chunk body_len={} end_body={} zstd_magic={}",
                        chunk.data.len(),
                        chunk.end_body,
                        chunk.data.starts_with(&zstd_codec::ZSTD_MAGIC)
                    ));
                }
                (chunk.data, chunk.end_body)
            }
            ServiceFrameKind::Reset(reset) => {
                return err("reset_received", "subscribe", format!("{:?}", reset.code_enum()));
            }
            ServiceFrameKind::Request(_) => {
                unreachable!("request frames are noted as foreign above")
            }
        };
        // Compressed subscription stream (head said zstd, or the
        // first body bytes carry the zstd magic): decode
        // incrementally; plaintext NDJSON feeds the line splitter.
        if self.sub_decoder.is_none()
            && self.sub_buffer.is_empty()
            && data.starts_with(&zstd_codec::ZSTD_MAGIC)
        {
            self.sub_decoder = Some(zstd_codec::ZstdStreamDecoder::new().map_err(|e| {
                SpikeError::new("protocol", "subscribe", e.to_string())
            })?);
            if report.subscription_content_encoding.is_none() {
                report.subscription_content_encoding = Some("zstd_magic".to_string());
            }
        }
        let data = match &mut self.sub_decoder {
            Some(decoder) => decoder
                .push(&data, 16 * 1024 * 1024)
                .map_err(|e| SpikeError::new("protocol", "subscribe", e.to_string()))?,
            None => data,
        };
        self.sub_buffer.push_str(&String::from_utf8_lossy(&data));
        if self.live && self.sub_buffer.len() > 1024 * 1024 && !self.sub_buffer.contains('\n') {
            // Unbounded line: count and drop it; contents are never
            // evidence and must not grow memory without limit.
            report.subscription_malformed += 1;
            self.sub_buffer.clear();
        }
        while let Some(pos) = self.sub_buffer.find('\n') {
            let line: String = self.sub_buffer.drain(..=pos).collect();
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            // SSE framing tolerance (live): `data: {...}` carries
            // the record; `event:`/`id:`/`retry:`/comment lines are
            // framing, not malformed records.
            let line = if self.live {
                if let Some(rest) = line.strip_prefix("data:") {
                    rest.trim()
                } else if line.starts_with("event:")
                    || line.starts_with("id:")
                    || line.starts_with("retry:")
                    || line.starts_with(':')
                {
                    continue;
                } else {
                    line
                }
            } else {
                line
            };
            if line.is_empty() {
                continue;
            }
            if self.live && live_ack_line(line) {
                // Ack shapes beyond the recorded
                // {ok,result:{subscribed}}: {subscribed:true},
                // {ack:true}, {type:"ack"|"subscribed"}.
                report.subscription_ack = true;
                if let Some(ack) = thread_events::parse_subscribe_ack(line) {
                    self.subscribe_ack = Some(ack);
                }
                continue;
            }
            match subscription.feed(line, self.now_ms) {
                Ok(FeedOutcome::Ack { .. }) => {
                    report.subscription_ack = true;
                    if let Some(ack) = thread_events::parse_subscribe_ack(line) {
                        self.subscribe_ack = Some(ack);
                    }
                }
                Ok(FeedOutcome::Event(record)) => {
                    report.subscription_event_count += 1;
                    // Cycle 65A: dispatch to the window queue
                    // (anchor Rr/zr + typed event) instead of
                    // counting and dropping the record.
                    // Cycle 74A: `eMt(record, w, tag)`
                    // meta; chat.subscribe passes no
                    // subscriptionTag (@20894872), so
                    // the key is omitted.
                    let meta = sxs::EventMeta::new(
                        record.ts_ms,
                        record.seq,
                        self.websocket_connection_id.clone(),
                        None,
                    );
                    thread_events::dispatch_record_with_meta(
                        &record,
                        Some(&meta),
                        &mut self.subscribe_anchor,
                        &mut self.thread_queue,
                    );
                    // Names+seq only; live names sanitized and the
                    // stored list capped (total counted above).
                    if !self.live || report.subscription_events.len() < 50 {
                        let name = if self.live {
                            live::safe_name(&record.event)
                        } else {
                            record.event
                        };
                        report.subscription_events.push((name, record.seq.unwrap_or(0)));
                    }
                }
                Ok(FeedOutcome::Duplicate) => report.subscription_duplicates += 1,
                Ok(FeedOutcome::StaleReplay) => {
                    if self.live {
                        report.subscription_stale += 1;
                    } else {
                        return err("protocol", "subscribe", "stale replay in spike stream");
                    }
                }
                Err(e) => {
                    if self.live {
                        // Alternative event shape {type|kind, seq}:
                        // count name+seq only. Anything else unknown
                        // is counted malformed and the attempt keeps
                        // going; contents are never printed.
                        match live_event_line(line) {
                            Some((name, seq)) => {
                                report.subscription_event_count += 1;
                                if report.subscription_events.len() < 50 {
                                    report.subscription_events.push((name, seq));
                                }
                                if seq > 0 {
                                    report.subscription_cursor = Some(
                                        report.subscription_cursor.map_or(seq, |c| c.max(seq)),
                                    );
                                }
                            }
                            None => {
                                report.subscription_malformed += 1;
                                // Shape sample (cap 8): length,
                                // JSON-ness, top-level key names or
                                // first-char class. Never content.
                                if report.subscription_line_shapes.len() < 8 {
                                    report
                                        .subscription_line_shapes
                                        .push(live_line_shape(line));
                                }
                            }
                        }
                    } else {
                        return err("protocol", "subscribe", e.to_string());
                    }
                }
            }
        }
        if end_body {
            self.sub_ended = true;
            if let Some(id) = self.sub_stream.take() {
                let _ = self.registry.close(id);
            }
        }
        Ok(())
    }

    /// Cycle 65A: idle poll — read subscription frames for up
    /// to `wait`, dispatching them to the window queue, then
    /// restore the call read timeout. A timeout with nothing
    /// read is success (no events); foreign frames are counted
    /// like everywhere else. Bounded by frames so a chatty
    /// stream cannot hold the poll (and the client mutex) open.
    fn poll_subscription(
        &mut self,
        subscription: &mut SubscriptionState,
        report: &mut SpikeReport,
        wait: Duration,
        restore: Duration,
    ) -> SpikeResult<usize> {
        let before = self.thread_queue.len();
        self.channel
            .set_read_timeout(Some(wait))
            .map_err(|e| SpikeError::new("ws", "subscribe.poll", e.to_string()))?;
        let mut frames = 0usize;
        let result = loop {
            if frames >= 64 {
                break Ok(());
            }
            match self.read_frame() {
                Ok(frame) => {
                    frames += 1;
                    if Some(frame.stream_id) == self.sub_stream {
                        if let Err(e) =
                            self.feed_subscription_frame(frame, subscription, report)
                        {
                            break Err(e);
                        }
                    } else if let Err(e) =
                        self.note_foreign("subscribe.poll", &frame)
                    {
                        break Err(e);
                    }
                    // One short window: after the first frame,
                    // only drain what is already buffered.
                    let _ = self
                        .channel
                        .set_read_timeout(Some(Duration::from_millis(10)));
                }
                Err(e) if e.message.contains("timed out") => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        let _ = self.channel.set_read_timeout(Some(restore));
        result?;
        Ok(self.thread_queue.len().saturating_sub(before))
    }

    fn drain_subscription(
        &mut self,
        subscription: &mut SubscriptionState,
        report: &mut SpikeReport,
    ) -> SpikeResult<()> {
        while !self.sub_ended {
            let frame = self.read_frame()?;
            if Some(frame.stream_id) != self.sub_stream {
                self.note_foreign("subscribe.drain", &frame)?;
                continue;
            }
            self.feed_subscription_frame(frame, subscription, report)?;
        }
        Ok(())
    }
}

/// Live ack shapes beyond the recorded `{ok,result:{subscribed}}`.
fn live_ack_line(line: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return false;
    };
    let truthy = |v: Option<&Value>| v.and_then(|v| v.as_bool()).unwrap_or(false);
    if truthy(value.get("subscribed")) || truthy(value.get("ack")) {
        return true;
    }
    if let Some(result) = value.get("result") {
        if truthy(result.get("subscribed")) || truthy(result.get("ack")) {
            return true;
        }
        // {ok:true,result:{conn_id|agent_id,...}}: a subscription
        // ack that names the connection instead of `subscribed`.
        if truthy(value.get("ok"))
            && (result.get("conn_id").is_some() || result.get("agent_id").is_some())
        {
            return true;
        }
    }
    matches!(
        value
            .get("type")
            .or_else(|| value.get("event"))
            .and_then(|v| v.as_str()),
        Some("ack" | "subscribed" | "subscription_ack" | "chat.subscribed")
    )
}

/// Alternative live event shape `{type|kind|name, seq|cursor}`:
/// sanitized name + seq only, payload never read.
fn live_event_line(line: &str) -> Option<(String, i64)> {
    let value: Value = serde_json::from_str(line).ok()?;
    let name = ["type", "kind", "name", "method"]
        .iter()
        .find_map(|key| value.get(key).and_then(|v| v.as_str()))?;
    let seq = ["seq", "cursor", "sequence"]
        .iter()
        .find_map(|key| value.get(key).and_then(|v| v.as_i64()))
        .or_else(|| {
            value
                .get("params")
                .and_then(|p| p.get("seq"))
                .and_then(|v| v.as_i64())
        })
        .unwrap_or(0);
    Some((live::safe_name(name), seq))
}

/// Malformed-line shape evidence: length + JSON top-level key
/// names (sanitized, capped) or first-char class. Never content.
fn live_line_shape(line: &str) -> String {
    match serde_json::from_str::<Value>(line) {
        Ok(Value::Object(map)) => {
            let mut keys: Vec<String> =
                map.keys().take(12).map(|k| live::safe_name(k)).collect();
            keys.sort();
            format!("len={} json=object keys={}", line.len(), keys.join(","))
        }
        Ok(Value::Array(items)) => {
            format!("len={} json=array items={}", line.len(), items.len())
        }
        Ok(_) => format!("len={} json=scalar", line.len()),
        Err(_) => {
            let first = line.chars().next().unwrap_or('?');
            let class = if first.is_ascii_alphabetic() {
                "alpha"
            } else if first.is_ascii_digit() {
                "digit"
            } else if first == '{' || first == '[' {
                "brace"
            } else {
                "other"
            };
            let printable = line
                .chars()
                .filter(|c| !c.is_control())
                .count()
                .saturating_mul(100)
                / line.chars().count().max(1);
            format!("len={} json=no first={class} printable_pct={printable}", line.len())
        }
    }
}

fn unwrap_ok(method_name: &str, status: i32, value: Value) -> SpikeResult<Value> {
    if status != 200 {
        // 401/403 keep the protocol parking discipline (auth /
        // wall); any other per-call HTTP rejection (cycle 21A:
        // invalid fs.library preset) fails the call only and
        // keeps the connection slot.
        let kind = if matches!(status, 401 | 403) {
            "protocol"
        } else {
            "call_http_error_stop"
        };
        return err(kind, "noise.call", format!("{method_name} status {status}"));
    }
    match value.get("ok").and_then(|v| v.as_bool()) {
        Some(true) => Ok(value.get("result").cloned().unwrap_or(Value::Null)),
        Some(false) => err(
            "call_http_error_stop",
            "noise.call",
            format!(
                "{method_name} ok=false code={}",
                value
                    .get("code")
                    .and_then(|v| v.as_str())
                    .map(live::safe_name)
                    .unwrap_or_else(|| "?".to_string())
            ),
        ),
        None => Ok(value),
    }
}
