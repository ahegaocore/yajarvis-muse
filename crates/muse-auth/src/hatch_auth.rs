//! `HatchAuthAPI` transport model: all 25 methods over 23 endpoints
//! (cycle 41), ported from decompiled 7.19 `Muse.Auth`
//! (`HatchAuthAPI.cs`, `HatchAuthEndpoint*.cs`, `*Params.cs`,
//! `*Response.cs`, `AuthWire.cs`, `EnvelopedRequestBody.cs`,
//! `AuthEnvironment.cs`, `AuthTimeouts.cs`, `AuthDatrStore.cs`,
//! `AuthProblem.cs`, `AuthException.cs`, `LoginResponse.cs`,
//! `AuthLoginOutcomeGates.cs`, `HttpClientAuthTransport.cs`).
//!
//! Every method is a POST to `{HatchApiBaseUrl}{path}` with headers
//! `Content-Type: application/json`, `X-API-Version`, `User-Agent`,
//! optional `Authorization: Bearer …` and optional `Cookie: datr=…`;
//! bodies are JSON with null fields omitted (`WhenWritingNull`), the
//! recorded capability fields of each `*Params` record, and the envelope
//! fields (`device_id` upper-cased, `waterfall_id`,
//! `caa_reg_entry_point`) selected per endpoint. Two methods reuse
//! endpoints: `SavedAccountPasskeyAsync` → `login_options`,
//! `TwoFactorSecurityKeyAsync` → `two_factor`.
//!
//! The transport itself is a trait seam (original: `IAuthHttpTransport`,
//! async; this model is synchronous — the host adapts). No live request
//! is made by this crate; tests drive a mock. Secret-bearing values
//! (tokens, codes, states, the password envelope) are carried only where
//! the caller explicitly hands them in, are redacted in `Debug`, and are
//! never logged: event-sink lines carry method/path/status/problem-type
//! exactly like the original.
//!
//! Named deviations from the original, by design of the port:
//! - `AuthTos` / `AuthNtPUpsell` / `AuthLinkingDisclosure` deep parsing
//!   (346-line Tos renderer model) is represented by presence/drawable
//!   flags (`tos_present`, …), not the full document model. Where the
//!   original requires a *usable* Tos block, this model requires a
//!   present non-empty `tos` object — a weaker check, named here.
//! - `SsoAccountInfo` rows return member refs + source apps, not the
//!   caller's access tokens echoed back.
//! - Password-encryption randomness/time are injected; the default
//!   encryptor fails closed (no CSPRNG dependency in this crate).
//! - RP allowlists follow the decompilation (`AuthPasskeyRelyingParty`:
//!   login 5 parties incl. `www.muse.ai`, `accounts.meta.com`), which
//!   is wider than the inventory's recorded lists in `crate::passkey` —
//!   the discrepancy is preserved, not silently merged.

use std::fmt;
use std::time::Duration;

use serde_json::Value;

use crate::password_crypto::{PasswordEncryptionKey, PasswordEncryptor};
use crate::{AuthOtpFlow, AuthSsoSourceApp, AuthTwoFactorMethodType, HatchAuthApiMethod};

// ------------------------------------------------------------- endpoints

/// `HatchAuthEndpoint` (23), in the original enum order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HatchAuthEndpoint {
    Start,
    SsoAccountInfo,
    LoginOptions,
    SendOtp,
    ConfirmOtp,
    ConfirmPasskey,
    ConfirmPassword,
    SelectAccount,
    TwoFactorSendCode,
    TwoFactorSecurityKeyOptions,
    TwoFactor,
    CancelDeletion,
    SsoExchange,
    RegisterCompletion,
    RegisterCompletionLinked,
    SavedAccounts,
    SendSavedAccountOtp,
    DblLogin,
    SaveAccount,
    DblProvision,
    RemoveSavedAccount,
    CookieConsentStatus,
    CookieConsentRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointAuthorization {
    None,
    Optional,
    Required,
}

/// `HatchAuthEndpointEnvelope` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointEnvelope(pub u8);
impl EndpointEnvelope {
    pub const NONE: Self = EndpointEnvelope(0);
    pub const WATERFALL_ID: Self = EndpointEnvelope(1);
    pub const DEVICE_ID: Self = EndpointEnvelope(2);
    pub const REG_ENTRY_POINT: Self = EndpointEnvelope(4);
    pub const ANALYTICS: Self = EndpointEnvelope(1 | 2);
    pub const REGISTRATION_ANALYTICS: Self = EndpointEnvelope(1 | 2 | 4);
    pub fn has(self, flag: EndpointEnvelope) -> bool {
        self.0 & flag.0 == flag.0 && flag.0 != 0
    }
    pub fn name(self) -> &'static str {
        match self {
            EndpointEnvelope::NONE => "none",
            EndpointEnvelope::WATERFALL_ID => "waterfall",
            EndpointEnvelope::ANALYTICS => "analytics",
            EndpointEnvelope::REGISTRATION_ANALYTICS => "registration",
            _ => "custom",
        }
    }
}

/// `AuthTimeouts` defaults (seconds): Start 15, SsoAccountInfo 15,
/// CancelDeletion 90, Standard 30, LoginOptions 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthTimeouts {
    pub start: Duration,
    pub sso_account_info: Duration,
    pub cancel_deletion: Duration,
    pub standard: Duration,
    pub login_options: Duration,
}

impl Default for AuthTimeouts {
    fn default() -> Self {
        AuthTimeouts {
            start: Duration::from_secs(15),
            sso_account_info: Duration::from_secs(15),
            cancel_deletion: Duration::from_secs(90),
            standard: Duration::from_secs(30),
            login_options: Duration::from_secs(3),
        }
    }
}

impl HatchAuthEndpoint {
    pub const ALL: [HatchAuthEndpoint; 23] = [
        HatchAuthEndpoint::Start,
        HatchAuthEndpoint::SsoAccountInfo,
        HatchAuthEndpoint::LoginOptions,
        HatchAuthEndpoint::SendOtp,
        HatchAuthEndpoint::ConfirmOtp,
        HatchAuthEndpoint::ConfirmPasskey,
        HatchAuthEndpoint::ConfirmPassword,
        HatchAuthEndpoint::SelectAccount,
        HatchAuthEndpoint::TwoFactorSendCode,
        HatchAuthEndpoint::TwoFactorSecurityKeyOptions,
        HatchAuthEndpoint::TwoFactor,
        HatchAuthEndpoint::CancelDeletion,
        HatchAuthEndpoint::SsoExchange,
        HatchAuthEndpoint::RegisterCompletion,
        HatchAuthEndpoint::RegisterCompletionLinked,
        HatchAuthEndpoint::SavedAccounts,
        HatchAuthEndpoint::SendSavedAccountOtp,
        HatchAuthEndpoint::DblLogin,
        HatchAuthEndpoint::SaveAccount,
        HatchAuthEndpoint::DblProvision,
        HatchAuthEndpoint::RemoveSavedAccount,
        HatchAuthEndpoint::CookieConsentStatus,
        HatchAuthEndpoint::CookieConsentRecord,
    ];

    pub fn name(self) -> &'static str {
        use HatchAuthEndpoint as E;
        match self {
            E::Start => "Start",
            E::SsoAccountInfo => "SsoAccountInfo",
            E::LoginOptions => "LoginOptions",
            E::SendOtp => "SendOtp",
            E::ConfirmOtp => "ConfirmOtp",
            E::ConfirmPasskey => "ConfirmPasskey",
            E::ConfirmPassword => "ConfirmPassword",
            E::SelectAccount => "SelectAccount",
            E::TwoFactorSendCode => "TwoFactorSendCode",
            E::TwoFactorSecurityKeyOptions => "TwoFactorSecurityKeyOptions",
            E::TwoFactor => "TwoFactor",
            E::CancelDeletion => "CancelDeletion",
            E::SsoExchange => "SsoExchange",
            E::RegisterCompletion => "RegisterCompletion",
            E::RegisterCompletionLinked => "RegisterCompletionLinked",
            E::SavedAccounts => "SavedAccounts",
            E::SendSavedAccountOtp => "SendSavedAccountOtp",
            E::DblLogin => "DblLogin",
            E::SaveAccount => "SaveAccount",
            E::DblProvision => "DblProvision",
            E::RemoveSavedAccount => "RemoveSavedAccount",
            E::CookieConsentStatus => "CookieConsentStatus",
            E::CookieConsentRecord => "CookieConsentRecord",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.name() == name)
    }

    /// `HatchAuthEndpointExtensions.Path`.
    pub fn path(self) -> &'static str {
        use HatchAuthEndpoint as E;
        match self {
            E::Start => "/hatch/auth/start",
            E::SsoAccountInfo => "/hatch/auth/sso_account_info",
            E::LoginOptions => "/hatch/auth/login_options",
            E::SendOtp => "/hatch/auth/send_otp",
            E::ConfirmOtp => "/hatch/auth/confirm_otp",
            E::ConfirmPasskey => "/hatch/auth/confirm_passkey",
            E::ConfirmPassword => "/hatch/auth/confirm_password",
            E::SelectAccount => "/hatch/auth/select_account",
            E::TwoFactorSendCode => "/hatch/auth/two_factor/send_code",
            E::TwoFactorSecurityKeyOptions => {
                "/hatch/auth/two_factor/security_key_options"
            }
            E::TwoFactor => "/hatch/auth/two_factor",
            E::CancelDeletion => "/hatch/auth/cancel_deletion",
            E::SsoExchange => "/hatch/auth/sso_exchange",
            E::RegisterCompletion => "/hatch/auth/register_completion",
            E::RegisterCompletionLinked => "/hatch/auth/register_completion_linked",
            E::SavedAccounts => "/hatch/auth/saved_accounts",
            E::SendSavedAccountOtp => "/hatch/auth/send_saved_account_otp",
            E::DblLogin => "/hatch/auth/dbl_login",
            E::SaveAccount => "/hatch/auth/save_account",
            E::DblProvision => "/hatch/auth/dbl_provision",
            E::RemoveSavedAccount => "/hatch/auth/remove_saved_account",
            E::CookieConsentStatus => "/hatch/consent",
            E::CookieConsentRecord => "/hatch/consent_record",
        }
    }

    pub fn authorization(self) -> EndpointAuthorization {
        use HatchAuthEndpoint as E;
        match self {
            E::Start | E::CookieConsentStatus | E::CookieConsentRecord => {
                EndpointAuthorization::None
            }
            E::SsoAccountInfo => EndpointAuthorization::Optional,
            _ => EndpointAuthorization::Required,
        }
    }

    pub fn envelope(self) -> EndpointEnvelope {
        use HatchAuthEndpoint as E;
        match self {
            E::SendOtp
            | E::ConfirmOtp
            | E::SsoExchange
            | E::RegisterCompletion
            | E::RegisterCompletionLinked => EndpointEnvelope::REGISTRATION_ANALYTICS,
            E::Start
            | E::SsoAccountInfo
            | E::LoginOptions
            | E::ConfirmPasskey
            | E::ConfirmPassword
            | E::SelectAccount
            | E::TwoFactorSendCode
            | E::TwoFactorSecurityKeyOptions
            | E::TwoFactor
            | E::CancelDeletion
            | E::SavedAccounts
            | E::SendSavedAccountOtp
            | E::DblLogin => EndpointEnvelope::ANALYTICS,
            E::SaveAccount | E::DblProvision | E::RemoveSavedAccount => {
                EndpointEnvelope::WATERFALL_ID
            }
            E::CookieConsentStatus | E::CookieConsentRecord => EndpointEnvelope::NONE,
        }
    }

    pub fn timeout(self, timeouts: &AuthTimeouts) -> Duration {
        use HatchAuthEndpoint as E;
        match self {
            E::Start | E::CookieConsentStatus | E::CookieConsentRecord => timeouts.start,
            E::SsoAccountInfo | E::SavedAccounts => timeouts.sso_account_info,
            E::CancelDeletion => timeouts.cancel_deletion,
            E::LoginOptions => timeouts.login_options,
            _ => timeouts.standard,
        }
    }
}

/// The endpoint each of the 25 `HatchAuthAPI` methods posts to.
pub fn method_endpoint(method: HatchAuthApiMethod) -> HatchAuthEndpoint {
    use HatchAuthApiMethod as M;
    use HatchAuthEndpoint as E;
    match method {
        M::Start => E::Start,
        M::SsoAccountInfo => E::SsoAccountInfo,
        M::SendOtp => E::SendOtp,
        M::LoginOptions => E::LoginOptions,
        M::ConfirmOtp => E::ConfirmOtp,
        M::SavedAccountPasskey => E::LoginOptions,
        M::ConfirmPasskey => E::ConfirmPasskey,
        M::ConfirmPassword => E::ConfirmPassword,
        M::SelectAccount => E::SelectAccount,
        M::TwoFactorSendCode => E::TwoFactorSendCode,
        M::TwoFactor => E::TwoFactor,
        M::TwoFactorSecurityKeyOptions => E::TwoFactorSecurityKeyOptions,
        M::TwoFactorSecurityKey => E::TwoFactor,
        M::CancelDeletion => E::CancelDeletion,
        M::SsoExchange => E::SsoExchange,
        M::CompleteRegistration => E::RegisterCompletion,
        M::CompleteRegistrationLinked => E::RegisterCompletionLinked,
        M::SavedAccounts => E::SavedAccounts,
        M::SendSavedAccountOtp => E::SendSavedAccountOtp,
        M::DblLogin => E::DblLogin,
        M::SaveAccount => E::SaveAccount,
        M::DblProvision => E::DblProvision,
        M::RemoveSavedAccount => E::RemoveSavedAccount,
        M::CookieConsentStatus => E::CookieConsentStatus,
        M::RecordCookieConsent => E::CookieConsentRecord,
    }
}

impl HatchAuthApiMethod {
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }
    pub fn endpoint(self) -> HatchAuthEndpoint {
        method_endpoint(self)
    }
}

// ------------------------------------------------------------ environment

/// `AuthEnvironment`: base URL, API version, user agent, device id.
/// Defaults: `https://hatch-api.meta.ai`, API version `1.0.0`
/// (`DefaultApiVersion`); the user agent is host-supplied in the
/// original (`required`), composed there from the web product token +
/// system comment + mobile-config token.
#[derive(Debug, Clone)]
pub struct AuthEnvironment {
    pub hatch_api_base_url: String,
    pub proton_login_url: String,
    pub api_version: String,
    pub user_agent: String,
    /// `DeviceId()` value; the wire form is upper-cased (`WireDeviceId`).
    pub device_id: String,
    pub timeouts: AuthTimeouts,
}

pub const DEFAULT_HATCH_API_BASE_URL: &str = "https://hatch-api.meta.ai";
pub const DEFAULT_PROTON_LOGIN_URL: &str = "https://api.meta.ai/proton/login";
pub const DEFAULT_API_VERSION: &str = "1.0.0";

impl AuthEnvironment {
    pub fn new(user_agent: impl Into<String>, device_id: impl Into<String>) -> Self {
        AuthEnvironment {
            hatch_api_base_url: DEFAULT_HATCH_API_BASE_URL.to_string(),
            proton_login_url: DEFAULT_PROTON_LOGIN_URL.to_string(),
            api_version: DEFAULT_API_VERSION.to_string(),
            user_agent: user_agent.into(),
            device_id: device_id.into(),
            timeouts: AuthTimeouts::default(),
        }
    }
    pub fn wire_device_id(&self) -> String {
        self.device_id.to_uppercase()
    }
}

/// `HttpClientAuthTransport.CreateHandler` facts, for the host that
/// implements the real transport: no cookie container (datr is set by
/// hand), no auto-redirect, gzip|deflate decompression, system proxy
/// with default credentials, 2-minute pooled-connection lifetime,
/// HTTP/2 with `RequestVersionOrLower`, per-request timeout via a
/// linked cancellation token, response-headers-read streaming.
pub mod http_transport_facts {
    pub const USE_COOKIES: bool = false;
    pub const ALLOW_AUTO_REDIRECT: bool = false;
    pub const AUTOMATIC_DECOMPRESSION: &str = "gzip|deflate";
    pub const USE_PROXY: bool = true;
    pub const DEFAULT_PROXY_CREDENTIALS: bool = true;
    pub const POOLED_CONNECTION_LIFETIME_SECS: u64 = 120;
    pub const HTTP_VERSION: &str = "2.0";
    pub const VERSION_POLICY: &str = "RequestVersionOrLower";
    pub const NETWORK_DIAGNOSTICS_KEY: &str = "AuthRequestNetworkDiagnostics";
}

// --------------------------------------------------------------- datr

/// `AuthDatrStore`: sanitized `datr` cookie value + update callback.
/// The value itself is a tracking cookie, redacted in `Debug`.
pub struct AuthDatrStore {
    stored: Option<String>,
    on_update: Box<dyn FnMut(Option<&str>, bool) + Send>,
    /// Every `onUpdate(datr, recordedEssentialOnly)` call, for hosts/tests
    /// that do not install a callback (values are the sanitized datr).
    pub updates: Vec<(Option<String>, bool)>,
}

impl fmt::Debug for AuthDatrStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthDatrStore {{ has_datr: {} }}", self.stored.is_some())
    }
}

impl Default for AuthDatrStore {
    fn default() -> Self {
        Self::new(None)
    }
}

impl AuthDatrStore {
    pub fn new(datr: Option<&str>) -> Self {
        AuthDatrStore {
            stored: Self::sanitized(datr),
            on_update: Box::new(|_, _| {}),
            updates: Vec::new(),
        }
    }

    pub fn with_callback(
        datr: Option<&str>,
        on_update: Box<dyn FnMut(Option<&str>, bool) + Send>,
    ) -> Self {
        AuthDatrStore {
            stored: Self::sanitized(datr),
            on_update,
            updates: Vec::new(),
        }
    }

    /// `Sanitized`: non-empty, ≤ 3000 chars, ASCII letters/digits/`-`/`_`.
    pub fn sanitized(datr: Option<&str>) -> Option<String> {
        let datr = datr?;
        if datr.is_empty()
            || datr.len() > 3000
            || !datr
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        Some(datr.to_string())
    }

    pub fn datr(&self) -> Option<&str> {
        self.stored.as_deref()
    }

    pub fn id_for_aymh(&self, saved: Option<&str>) -> Option<String> {
        non_empty(saved).map(|s| s.to_string()).or_else(|| self.stored.clone())
    }

    /// `Update`: stores only a sanitized value; the callback fires when
    /// a value was stored or essential-only consent was recorded.
    pub fn update(&mut self, datr: Option<&str>, recorded_essential_only: bool) {
        let text = Self::sanitized(datr);
        if let Some(t) = &text {
            self.stored = Some(t.clone());
        }
        if text.is_some() || recorded_essential_only {
            (self.on_update)(text.as_deref(), recorded_essential_only);
            self.updates.push((text, recorded_essential_only));
        }
    }
}

// ---------------------------------------------------------------- errors

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthErrorKind {
    InvalidEndpoint,
    MalformedResponse,
    EncryptionUnavailable,
    FlowExpired,
    Api,
}

/// `AuthProblem`: RFC-7807-ish problem body. `auth_state` and
/// `checkpoint_url` are carried but redacted in `Debug` (the original's
/// `ToString` shows only type/status).
#[derive(Clone, PartialEq)]
pub struct AuthProblem {
    pub problem_type: Option<String>,
    pub title: Option<String>,
    pub detail: Option<String>,
    pub status: Option<i64>,
    pub password_login_available: Option<bool>,
    pub auth_state: Option<String>,
    pub checkpoint_url: Option<String>,
    pub payment_error_code: Option<String>,
    pub remember_device_available: Option<bool>,
    pub password_copy_present: bool,
    pub has_muse_account: Option<bool>,
    pub resend_cooldown_seconds: Option<i64>,
    pub no_linked_account: Option<bool>,
}

impl fmt::Debug for AuthProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AuthProblem {{ type: {:?}, status: {:?} }}",
            self.problem_type, self.status
        )
    }
}

impl AuthProblem {
    pub fn new(problem_type: Option<String>) -> Self {
        AuthProblem {
            problem_type,
            title: None,
            detail: None,
            status: None,
            password_login_available: None,
            auth_state: None,
            checkpoint_url: None,
            payment_error_code: None,
            remember_device_available: None,
            password_copy_present: false,
            has_muse_account: None,
            resend_cooldown_seconds: None,
            no_linked_account: None,
        }
    }

    /// `AuthProblem.Decode`: non-object / unparseable bodies decode to
    /// `None`; a 400 titled "Invalid Code" without a type becomes
    /// `invalidCode`.
    pub fn decode(body: &[u8], status_code: Option<i64>) -> Option<AuthProblem> {
        let value: Value = serde_json::from_slice(body).ok()?;
        let obj = value.as_object()?;
        let title = json_string(obj, "title");
        let problem_type = json_string(obj, "type").or_else(|| {
            if status_code == Some(400) && title.as_deref() == Some("Invalid Code") {
                Some("invalidCode".to_string())
            } else {
                None
            }
        });
        Some(AuthProblem {
            problem_type,
            title,
            detail: json_string(obj, "detail"),
            status: obj.get("status").and_then(|v| v.as_i64()),
            password_login_available: json_bool(obj, "password_login_available"),
            auth_state: json_string(obj, "auth_state"),
            checkpoint_url: json_string(obj, "checkpoint_url"),
            payment_error_code: obj
                .get("payment_error")
                .and_then(|v| v.as_object())
                .and_then(|pe| pe.get("error_code"))
                .and_then(|code| match code {
                    Value::Number(n) => n.as_i64().map(|i| i.to_string()),
                    Value::String(s) => Some(s.clone()),
                    _ => None,
                }),
            remember_device_available: json_bool(obj, "remember_device_available"),
            password_copy_present: obj.contains_key("password_copy"),
            has_muse_account: json_bool(obj, "has_muse_account"),
            resend_cooldown_seconds: decode_resend_cooldown_value(&value),
            no_linked_account: json_bool(obj, "no_linked_account"),
        })
    }

    /// Checkpoint continuation, only for `checkpointRequired` problems
    /// with a trusted URL (`AuthProblem.Checkpoint`).
    pub fn checkpoint_url_trusted(&self) -> Option<String> {
        if self.problem_type.as_deref() != Some("checkpointRequired") {
            return None;
        }
        sanitized_checkpoint_url(self.checkpoint_url.as_deref())
    }
}

/// `DecodeResendCooldownSeconds`: positive integer only.
pub fn decode_resend_cooldown(body: &[u8]) -> Option<i64> {
    let value: Value = serde_json::from_slice(body).ok()?;
    decode_resend_cooldown_value(&value)
}

fn decode_resend_cooldown_value(value: &Value) -> Option<i64> {
    let seconds = value.as_object()?.get("resend_cooldown_seconds")?.as_i64()?;
    if seconds <= 0 {
        None
    } else {
        Some(seconds)
    }
}

/// `AuthException`.
#[derive(Clone, PartialEq)]
pub struct AuthApiError {
    pub kind: AuthErrorKind,
    pub endpoint_path: Option<String>,
    pub status_code: Option<i64>,
    pub problem: Option<AuthProblem>,
}

impl AuthApiError {
    pub fn invalid_endpoint(path: &str) -> Self {
        AuthApiError {
            kind: AuthErrorKind::InvalidEndpoint,
            endpoint_path: Some(path.to_string()),
            status_code: None,
            problem: None,
        }
    }
    pub fn malformed() -> Self {
        AuthApiError {
            kind: AuthErrorKind::MalformedResponse,
            endpoint_path: None,
            status_code: None,
            problem: None,
        }
    }
    pub fn encryption_unavailable() -> Self {
        AuthApiError {
            kind: AuthErrorKind::EncryptionUnavailable,
            endpoint_path: None,
            status_code: None,
            problem: None,
        }
    }
    pub fn flow_expired() -> Self {
        AuthApiError {
            kind: AuthErrorKind::FlowExpired,
            endpoint_path: None,
            status_code: None,
            problem: None,
        }
    }
    pub fn api(status_code: i64, problem: AuthProblem) -> Self {
        AuthApiError {
            kind: AuthErrorKind::Api,
            endpoint_path: None,
            status_code: Some(status_code),
            problem: Some(problem),
        }
    }
    pub fn is_session_invalid(&self) -> bool {
        self.kind == AuthErrorKind::Api
            && self.status_code == Some(401)
            && self.problem.as_ref().and_then(|p| p.problem_type.as_deref())
                == Some("session_invalid")
    }
    pub fn is_underage_registration(&self) -> bool {
        self.problem.as_ref().and_then(|p| p.problem_type.as_deref())
            == Some("underageRegistration")
    }
    pub fn is_no_linked_account_passkey(&self) -> bool {
        self.kind == AuthErrorKind::Api
            && self.status_code == Some(400)
            && self.problem.as_ref().map(|p| {
                p.problem_type.as_deref() == Some("passkeyAuthenticationFailed")
                    && p.no_linked_account == Some(true)
            }) == Some(true)
    }
}

impl fmt::Display for AuthApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            AuthErrorKind::InvalidEndpoint => write!(
                f,
                "Invalid auth endpoint: {}",
                self.endpoint_path.as_deref().unwrap_or("")
            ),
            AuthErrorKind::MalformedResponse => write!(f, "Malformed auth response"),
            AuthErrorKind::EncryptionUnavailable => {
                write!(f, "Password encryption unavailable")
            }
            AuthErrorKind::FlowExpired => write!(f, "Auth flow expired"),
            AuthErrorKind::Api => write!(
                f,
                "Auth API error {} [{}]: {}",
                self.status_code.unwrap_or(0),
                self.problem
                    .as_ref()
                    .and_then(|p| p.problem_type.as_deref())
                    .unwrap_or("?"),
                self.problem
                    .as_ref()
                    .and_then(|p| p.title.as_deref())
                    .unwrap_or("")
            ),
        }
    }
}
impl fmt::Debug for AuthApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthApiError({self})")
    }
}
impl std::error::Error for AuthApiError {}

pub type AuthResult<T> = Result<T, AuthApiError>;

// ------------------------------------------------------------ wire types

/// `AuthHttpRequest`. `Debug` shows method + path only, like the
/// original's `ToString` (no query, headers, or body).
#[derive(Clone, PartialEq)]
pub struct AuthHttpRequest {
    pub method: String,
    pub url: String,
    pub timeout: Duration,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

impl AuthHttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn with_header(mut self, name: &str, value: Option<String>) -> Self {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        if let Some(value) = value {
            self.headers.push((name.to_string(), value));
        }
        self
    }
    pub fn body_string(&self) -> Option<String> {
        self.body
            .as_ref()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }
}

impl fmt::Debug for AuthHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.url.split('?').next().unwrap_or(&self.url);
        write!(f, "AuthHttpRequest {{ Method = {}, Url = {} }}", self.method, path)
    }
}

/// `AuthHttpResponse`.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthHttpResponse {
    pub status_code: i64,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
    pub final_url: Option<String>,
}

impl AuthHttpResponse {
    pub fn new(status_code: i64, body: Vec<u8>) -> Self {
        AuthHttpResponse {
            status_code,
            body,
            headers: Vec::new(),
            final_url: None,
        }
    }
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
    pub fn header(&self, name: &str) -> Option<String> {
        let values = self.header_values(name);
        if values.is_empty() {
            None
        } else {
            Some(values.join(", "))
        }
    }
}

/// `IAuthHttpTransport` seam (synchronous model of the async original).
/// A transport failure is reported as an `AuthApiError` by the host
/// adapter; the original lets `HttpRequestException`/`IOException`/
/// timeout propagate with network diagnostics attached.
pub trait AuthHttpTransport {
    fn send(&mut self, request: &AuthHttpRequest) -> AuthResult<AuthHttpResponse>;
}

/// `IAuthEventSink` seam. Lines never contain secret values.
pub trait AuthEventSink {
    fn info(&mut self, message: &str);
    fn warn(&mut self, message: &str);
    fn error(&mut self, message: &str);
}

/// Collecting sink for hosts/tests.
#[derive(Debug, Default, Clone)]
pub struct VecEventSink {
    pub lines: Vec<String>,
}
impl AuthEventSink for VecEventSink {
    fn info(&mut self, message: &str) {
        self.lines.push(format!("info:{message}"));
    }
    fn warn(&mut self, message: &str) {
        self.lines.push(format!("warn:{message}"));
    }
    fn error(&mut self, message: &str) {
        self.lines.push(format!("error:{message}"));
    }
}

// ---------------------------------------------------------- JSON helpers

pub fn non_empty(raw: Option<&str>) -> Option<&str> {
    raw.filter(|s| !s.is_empty())
}

pub fn trimmed(raw: Option<&str>) -> Option<&str> {
    raw.map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn json_string(obj: &serde_json::Map<String, Value>, name: &str) -> Option<String> {
    obj.get(name)?.as_str().map(|s| s.to_string())
}

fn json_bool(obj: &serde_json::Map<String, Value>, name: &str) -> Option<bool> {
    obj.get(name)?.as_bool()
}

/// `Bool(JsonElement)`: true/false only, anything else is `None`.
fn json_element_bool(value: Option<&Value>) -> Option<bool> {
    value.and_then(|v| v.as_bool())
}

fn json_true(value: Option<&Value>) -> bool {
    value.map(|v| v.as_bool() == Some(true)).unwrap_or(false)
}

/// Ordered JSON object writer matching `AuthWire.Options`
/// (null-omission is the caller's job; relaxed escaping: only `"`, `\`
/// and control characters are escaped).
#[derive(Default)]
pub struct JsonBody {
    fields: Vec<String>,
}

impl JsonBody {
    pub fn new() -> Self {
        JsonBody { fields: Vec::new() }
    }
    fn raw(&mut self, name: &str, value: String) {
        self.fields.push(format!("{}:{}", json_escape(name), value));
    }
    pub fn string(&mut self, name: &str, value: &str) {
        self.raw(name, json_escape(value));
    }
    pub fn opt_string(&mut self, name: &str, value: Option<&str>) {
        if let Some(value) = value {
            self.string(name, value);
        }
    }
    pub fn boolean(&mut self, name: &str, value: bool) {
        self.raw(name, value.to_string());
    }
    pub fn opt_boolean(&mut self, name: &str, value: Option<bool>) {
        if let Some(value) = value {
            self.boolean(name, value);
        }
    }
    pub fn string_array(&mut self, name: &str, values: &[&str]) {
        let items: Vec<String> = values.iter().map(|v| json_escape(v)).collect();
        self.raw(name, format!("[{}]", items.join(",")));
    }
    pub fn raw_json(&mut self, name: &str, value: String) {
        self.raw(name, value);
    }
    pub fn build(self) -> String {
        format!("{{{}}}", self.fields.join(","))
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// Capability presentation lists (AuthLandingPresentationExtensions,
// AuthTos.DrawnCompletionPresentations, AuthLinkingDisclosure.DrawnPresentations).
pub const LANDING_DRAWN: [&str; 1] = ["neutral"];
pub const LANDING_MUSE_LINK_CAPABILITIES: [&str; 3] = [
    "neutral",
    "registration_data_choice_v1",
    "registration_data_choice_uk_v1",
];
pub const LANDING_SAVED_ACCOUNTS_CAPABILITIES: [&str; 4] = [
    "neutral",
    "registration_data_choice_v1",
    "registration_data_choice_uk_v1",
    "saved_account_unknown_neutral_v1",
];
pub const LANDING_UPSELL_CAPABILITIES: [&str; 4] = [
    "neutral",
    "registration_data_choice_v1",
    "registration_data_choice_uk_v1",
    "registration_data_choice_post_factor_v1",
];
pub const DISCLOSURE_PRESENTATIONS: [&str; 1] = ["itemized_consent_screen"];
pub const NTP_DISCLOSURE_PRESENTATIONS: [&str; 2] =
    ["dedicated_prose_screen", "itemized_consent_screen"];

pub fn upsell_capabilities(supports_registration_choice: bool) -> &'static [&'static str] {
    if supports_registration_choice {
        &LANDING_UPSELL_CAPABILITIES
    } else {
        &LANDING_DRAWN
    }
}

/// `AuthPasskeyRelyingParty` (decompiled; wider than the inventory list).
pub const PASSKEY_LOGIN_PARTIES: [&str; 5] = [
    "agent.meta.ai",
    "muse.ai",
    "www.muse.ai",
    "accounts.meta.com",
    "meta.com",
];
pub const PASSKEY_SECURITY_KEY_PARTIES: [&str; 1] = ["facebook.com"];
pub const PASSKEY_ENROLLMENT_PARTIES: [&str; 2] = ["accounts.meta.com", "agent.meta.ai"];

pub fn sso_source_wire(source: AuthSsoSourceApp) -> &'static str {
    match source {
        AuthSsoSourceApp::Facebook => "facebook",
        AuthSsoSourceApp::Instagram => "instagram",
        AuthSsoSourceApp::Frl => "frl",
        AuthSsoSourceApp::Google => "google",
    }
}

pub fn sso_source_parse(raw: Option<&str>) -> Option<AuthSsoSourceApp> {
    match raw {
        Some("facebook") => Some(AuthSsoSourceApp::Facebook),
        Some("instagram") => Some(AuthSsoSourceApp::Instagram),
        Some("frl") => Some(AuthSsoSourceApp::Frl),
        Some("google") => Some(AuthSsoSourceApp::Google),
        _ => None,
    }
}

pub fn two_factor_type_wire(t: AuthTwoFactorMethodType) -> &'static str {
    match t {
        AuthTwoFactorMethodType::Sms => "SMS",
        AuthTwoFactorMethodType::Totp => "TOTP",
        AuthTwoFactorMethodType::RecoveryCodes => "RECOVERY_CODES",
        AuthTwoFactorMethodType::AdminCodes => "ADMIN_CODES",
        AuthTwoFactorMethodType::SecurityKey => "SECURITY_KEY",
    }
}

pub fn two_factor_type_parse(raw: Option<&str>) -> Option<AuthTwoFactorMethodType> {
    match raw {
        Some("SMS") => Some(AuthTwoFactorMethodType::Sms),
        Some("TOTP") => Some(AuthTwoFactorMethodType::Totp),
        Some("RECOVERY_CODES") => Some(AuthTwoFactorMethodType::RecoveryCodes),
        Some("ADMIN_CODES") => Some(AuthTwoFactorMethodType::AdminCodes),
        Some("SECURITY_KEY") => Some(AuthTwoFactorMethodType::SecurityKey),
        _ => None,
    }
}

/// `AuthCheckpoint.SanitizedUrl`: trusted auth navigation
/// (`auth.meta.com`, single-label `*.od.auth.meta.com`) or the Meta AI
/// checkpoint path (`www.meta.ai/checkpoints/…`), https/443/no-userinfo.
pub fn sanitized_checkpoint_url(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let (host, path) = https_host_path(raw)?;
    if is_trusted_auth_host(&host) {
        return Some(raw.to_string());
    }
    if host == "www.meta.ai" && path.starts_with("/checkpoints/") {
        return Some(raw.to_string());
    }
    None
}

pub fn is_trusted_auth_host(host: &str) -> bool {
    if host == "auth.meta.com" {
        return true;
    }
    if let Some(label) = host.strip_suffix(".od.auth.meta.com") {
        return !label.is_empty() && !label.contains('.');
    }
    false
}

/// Parse `https://host[:443]/path…` with no userinfo; returns
/// (lower-cased host, path). Anything else refuses.
pub fn https_host_path(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    if rest.contains(char::is_whitespace) {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || authority.is_empty() {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) => {
            if port != "443" {
                return None;
            }
            h
        }
        None => authority,
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_lowercase(), path.to_string()))
}

// ------------------------------------------------------------ result types

/// `HatchAuthCredentials`. Token values are the caller's to vault;
/// `Debug` is fully redacted like the original's `ToString`.
#[derive(Clone, PartialEq)]
pub struct HatchAuthCredentials {
    pub abra_access_token: String,
    pub abra_user_id: String,
    pub frl_access_token: String,
    pub frl_account_id: String,
    pub account_id: Option<String>,
    pub checkpoint_url: Option<String>,
    pub registration_state: Option<String>,
    pub refresh_token: Option<String>,
}

impl fmt::Debug for HatchAuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<hatch auth credentials redacted>")
    }
}

fn credentials_from(obj: &serde_json::Map<String, Value>) -> Option<HatchAuthCredentials> {
    let abra = json_string(obj, "abra_access_token").filter(|s| !s.is_empty())?;
    let abra_id = json_string(obj, "abra_user_id").filter(|s| !s.is_empty())?;
    let frl = json_string(obj, "frl_access_token").filter(|s| !s.is_empty())?;
    let frl_id = json_string(obj, "frl_account_id").filter(|s| !s.is_empty())?;
    Some(HatchAuthCredentials {
        abra_access_token: abra,
        abra_user_id: abra_id,
        frl_access_token: frl,
        frl_account_id: frl_id,
        account_id: json_string(obj, "account_id"),
        checkpoint_url: sanitized_checkpoint_url(
            json_string(obj, "checkpoint_url").as_deref(),
        ),
        registration_state: json_string(obj, "registration_state"),
        refresh_token: non_empty(json_string(obj, "refresh_token").as_deref())
            .map(|s| s.to_string()),
    })
}

/// `AuthStartResult` (tos deep model → presence flag, see module docs).
#[derive(Clone, PartialEq)]
pub struct AuthStartResult {
    pub access_token: String,
    pub id_for_aymh: String,
    pub password_encryption: Option<PasswordEncryptionKey>,
    pub tos_present: bool,
}
impl fmt::Debug for AuthStartResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthStartResult(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuthCookieConsentStatus {
    pub needs_cookie_consent: bool,
    pub datr_present: bool,
}

/// `AuthSsoTokenInput` (caller-supplied; token redacted in Debug).
#[derive(Clone, PartialEq)]
pub struct SsoTokenInput {
    pub source_app: AuthSsoSourceApp,
    pub access_token: String,
}
impl fmt::Debug for SsoTokenInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SsoTokenInput {{ source_app: {:?} }}", self.source_app)
    }
}

/// One `AuthMetaAccountRow`, refs resolved to source apps (tokens are
/// not echoed back — named deviation).
#[derive(Debug, Clone, PartialEq)]
pub struct SsoAccountRow {
    pub display_label: String,
    pub has_hatch: bool,
    pub has_meta_ai: bool,
    pub one_tap_login_eligible: bool,
    pub is_f3: bool,
    /// `(ref, source_app)` in row order, primary ref first.
    pub members: Vec<(String, AuthSsoSourceApp)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SsoAccountInfoResult {
    pub rows: Vec<SsoAccountRow>,
    pub tos_present: bool,
    /// Zari candidate `(ref, source_app)` — Facebook/Instagram only.
    pub zari_candidate: Option<(String, AuthSsoSourceApp)>,
}

/// `AuthOtpSendResult`. `auth_state` is a flow token: redacted in Debug.
#[derive(Clone, PartialEq)]
pub struct OtpSendResult {
    pub auth_state: String,
    pub password_login_available: bool,
    pub flow: Option<AuthOtpFlow>,
    pub ntp_source_app: Option<AuthSsoSourceApp>,
    pub has_muse_account: Option<bool>,
    pub code_sent: Option<bool>,
    pub sign_up_on_web: bool,
    pub remember_device_available: bool,
    pub password_copy_present: bool,
}
impl fmt::Debug for OtpSendResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OtpSendResult {{ password_login_available: {} }}",
            self.password_login_available
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyUserVerification {
    Required,
    Preferred,
    Discouraged,
}
impl PasskeyUserVerification {
    pub fn parse(raw: Option<&str>) -> Option<Self> {
        match raw {
            Some("required") => Some(PasskeyUserVerification::Required),
            Some("preferred") => Some(PasskeyUserVerification::Preferred),
            Some("discouraged") => Some(PasskeyUserVerification::Discouraged),
            _ => None,
        }
    }
}

/// `AuthPasskeyLoginOffer` / security-key options share this shape.
/// Challenge/credential ids are server-issued, shown only as counts in
/// Debug via the wrapper types below where the original redacts.
#[derive(Clone, PartialEq)]
pub struct PasskeyOffer {
    pub challenge: String,
    pub rp_id: String,
    pub user_verification: PasskeyUserVerification,
    pub timeout_ms: i64,
    pub allowed_credential_ids: Vec<String>,
}
impl fmt::Debug for PasskeyOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PasskeyOffer {{ rp_id: {:?}, timeout_ms: {}, credentials: {} }}",
            self.rp_id,
            self.timeout_ms,
            self.allowed_credential_ids.len()
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum LoginOptionsResult {
    PasskeyDiscoverable(PasskeyOffer),
    ContactPointRequired,
}

/// `AuthSavedAccountPasskey` (auth_state internal + redacted).
#[derive(Clone, PartialEq)]
pub struct SavedAccountPasskey {
    pub offer: PasskeyOffer,
    pub auth_state: String,
}
impl fmt::Debug for SavedAccountPasskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SavedAccountPasskey {{ rp_id: {:?} }}", self.offer.rp_id)
    }
}

/// `AuthTwoFactorMethod`.
#[derive(Debug, Clone, PartialEq)]
pub struct TwoFactorMethod {
    pub id: String,
    pub method_type: AuthTwoFactorMethodType,
    pub label: String,
    pub display_contact_point: Option<String>,
    pub code_length: Option<i64>,
}
impl TwoFactorMethod {
    pub fn requires_code_send(&self) -> bool {
        self.method_type == AuthTwoFactorMethodType::Sms
    }
}

/// `AuthTwoFactorChallenge`. The state token is redacted in Debug.
#[derive(Clone, PartialEq)]
pub struct TwoFactorChallenge {
    pub state: String,
    pub methods: Vec<TwoFactorMethod>,
    pub source_app: Option<AuthSsoSourceApp>,
    pub allows_muse_link_selection: bool,
    /// Methods dropped as unrecognized during decode (original warns).
    pub dropped_methods: usize,
}
impl fmt::Debug for TwoFactorChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TwoFactorChallenge {{ methods: {}, source_app: {:?} }}",
            self.methods.len(),
            self.source_app
        )
    }
}
impl TwoFactorChallenge {
    pub fn sole_method(&self) -> Option<&TwoFactorMethod> {
        if self.methods.len() == 1 {
            Some(&self.methods[0])
        } else {
            None
        }
    }
    pub fn without_security_key(&self) -> Option<TwoFactorChallenge> {
        let methods: Vec<TwoFactorMethod> = self
            .methods
            .iter()
            .filter(|m| m.method_type != AuthTwoFactorMethodType::SecurityKey)
            .cloned()
            .collect();
        if methods.is_empty() || self.state.is_empty() {
            return None;
        }
        Some(TwoFactorChallenge {
            methods,
            ..self.clone()
        })
    }
}

/// `AuthLoginOutcomeGates` per login endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginOutcomeGates {
    pub endpoint: &'static str,
    pub allows_account_selection: bool,
    pub allows_birthday: bool,
    pub allows_passkey_offers: bool,
    pub allows_name_completion: bool,
    pub allows_muse_link_selection: bool,
}

impl LoginOutcomeGates {
    pub const CONFIRM_OTP: Self = LoginOutcomeGates {
        endpoint: "confirm_otp",
        allows_account_selection: true,
        allows_birthday: true,
        allows_passkey_offers: false,
        allows_name_completion: false,
        allows_muse_link_selection: false,
    };
    pub const CONFIRM_PASSWORD: Self = LoginOutcomeGates {
        endpoint: "confirm_password",
        ..Self::CONFIRM_OTP
    };
    pub const CONFIRM_PASSKEY: Self = LoginOutcomeGates {
        endpoint: "confirm_passkey",
        allows_account_selection: false,
        allows_birthday: true,
        allows_passkey_offers: true,
        allows_name_completion: false,
        allows_muse_link_selection: false,
    };
    pub const SSO_EXCHANGE: Self = LoginOutcomeGates {
        endpoint: "sso_exchange",
        allows_account_selection: false,
        allows_birthday: true,
        allows_passkey_offers: false,
        allows_name_completion: true,
        allows_muse_link_selection: false,
    };
    pub const SELECT_ACCOUNT: Self = LoginOutcomeGates {
        endpoint: "select_account",
        allows_account_selection: false,
        allows_birthday: false,
        allows_passkey_offers: false,
        allows_name_completion: false,
        allows_muse_link_selection: false,
    };
    pub const TWO_FACTOR: Self = LoginOutcomeGates {
        endpoint: "two_factor",
        allows_account_selection: false,
        allows_birthday: true,
        allows_passkey_offers: false,
        allows_name_completion: false,
        allows_muse_link_selection: false,
    };
    pub const CANCEL_DELETION: Self = LoginOutcomeGates {
        endpoint: "cancel_deletion",
        ..Self::TWO_FACTOR
    };
    pub const DBL_LOGIN: Self = LoginOutcomeGates {
        endpoint: "dbl_login",
        ..Self::TWO_FACTOR
    };
}

/// `AuthLoginOutcome` classification. Deep Tos/NtpUpsell documents are
/// presence flags (named deviation); tokens/states redacted in Debug.
#[derive(Clone, PartialEq)]
pub enum LoginOutcome {
    Session(HatchAuthCredentials),
    NeedsBirthday {
        completion_handle: String,
        tos_present: bool,
        ntp_upsell_present: bool,
        requires_name: bool,
    },
    NeedsName {
        tos_present: bool,
        requires_consent: bool,
    },
    AccountSelection {
        kind: AccountSelectionKind,
        selection_state: String,
        account_refs: Vec<String>,
        /// First profile display name per account, same order as
        /// `account_refs` (the chooser screen's labels; the owner's
        /// own account names, never evidence).
        account_labels: Vec<String>,
        shows_muse_transparency: bool,
        shows_contact_match_choice: bool,
        hides_contact_match_explanations: bool,
        tos_present: bool,
    },
    TwoFactor(TwoFactorChallenge),
    Checkpoint {
        url: Option<String>,
        resume_token_present: bool,
        card_present: bool,
    },
    Reactivation {
        token: String,
        name: Option<String>,
        deletion_date_present: bool,
    },
    ConfirmContactPoint {
        auth_state: String,
        contact_point: String,
        linking_failed: bool,
        notice_title: String,
        notice_body: String,
    },
    PasskeyNtpUpsell {
        contact_point_present: bool,
        shows_contact_match_choice: bool,
        hides_contact_match_explanations: bool,
    },
    LoginRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountSelectionKind {
    Chooser,
    MuseLink,
}
impl AccountSelectionKind {
    pub fn minimum_accounts(self) -> usize {
        match self {
            AccountSelectionKind::MuseLink => 1,
            AccountSelectionKind::Chooser => 2,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            AccountSelectionKind::Chooser => "chooser",
            AccountSelectionKind::MuseLink => "muse_link",
        }
    }
}

impl LoginOutcome {
    pub fn kind_name(&self) -> &'static str {
        match self {
            LoginOutcome::Session(_) => "session",
            LoginOutcome::NeedsBirthday { .. } => "needs_birthday",
            LoginOutcome::NeedsName { .. } => "needs_name",
            LoginOutcome::AccountSelection { .. } => "account_selection",
            LoginOutcome::TwoFactor(_) => "two_factor",
            LoginOutcome::Checkpoint { .. } => "checkpoint",
            LoginOutcome::Reactivation { .. } => "reactivation",
            LoginOutcome::ConfirmContactPoint { .. } => "confirm_contact_point",
            LoginOutcome::PasskeyNtpUpsell { .. } => "passkey_ntp_upsell",
            LoginOutcome::LoginRequired => "login_required",
        }
    }
}
impl fmt::Debug for LoginOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LoginOutcome::{}", self.kind_name())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum LinkedRegistrationOutcome {
    Created(HatchAuthCredentials),
    DisclosureRequired { presentation: String },
    DisclosureUnavailable,
    NeedsName,
}

/// One saved-account card (`AuthSavedAccount` domain validity applied).
#[derive(Debug, Clone, PartialEq)]
pub struct SavedAccount {
    pub saved_account_id: Option<String>,
    pub account_cuid: String,
    pub name: String,
    pub display_label: Option<String>,
    pub email_obfuscated: String,
    pub phone_number_obfuscated: Option<String>,
    pub uses_dbl: bool,
    pub has_hatch_tos: Option<bool>,
    pub passkey_login_available: bool,
}
impl SavedAccount {
    pub fn has_hatch(&self) -> bool {
        self.has_hatch_tos.unwrap_or(true)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandingPresentation {
    Standard,
    Neutral,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SavedAccountsResult {
    pub accounts: Vec<SavedAccount>,
    pub landing_presentation: LandingPresentation,
    pub shows_registration_data_choice: bool,
    pub hides_contact_match_explanations: bool,
}

#[derive(Clone, PartialEq)]
pub struct DblProvisionResult {
    pub nonce: String,
    pub saved_account_id: String,
    pub account_cuid: String,
}
impl fmt::Debug for DblProvisionResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DblProvisionResult(<redacted>)")
    }
}

pub const MAX_SSO_ACCOUNT_INFO_ENTRIES: usize = 10;
pub const MAX_SAVED_ACCOUNTS: usize = 20;

// ------------------------------------------------------------------- API

/// `HatchAuthAPI`. `waterfall_id` / `reg_entry_point` are value
/// snapshots of the original's `Func<string?>` providers; hosts update
/// them between calls as the flow context changes.
pub struct HatchAuthApi<T: AuthHttpTransport, S: AuthEventSink> {
    pub environment: AuthEnvironment,
    pub transport: T,
    pub event_sink: S,
    pub password_encryptor: PasswordEncryptor,
    pub datr_store: AuthDatrStore,
    pub waterfall_id: Option<String>,
    pub reg_entry_point: Option<String>,
}

impl<T: AuthHttpTransport, S: AuthEventSink> fmt::Debug for HatchAuthApi<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "HatchAuthApi {{ base: {:?}, has_datr: {} }}",
            self.environment.hatch_api_base_url,
            self.datr_store.datr().is_some()
        )
    }
}

impl<T: AuthHttpTransport, S: AuthEventSink> HatchAuthApi<T, S> {
    pub fn new(environment: AuthEnvironment, transport: T, event_sink: S) -> Self {
        HatchAuthApi {
            environment,
            transport,
            event_sink,
            password_encryptor: PasswordEncryptor::unavailable(),
            datr_store: AuthDatrStore::default(),
            waterfall_id: None,
            reg_entry_point: None,
        }
    }

    pub fn has_datr(&self) -> bool {
        self.datr_store.datr().is_some()
    }

    // ---- request construction (MakeRequest / AuthWire.MakePost) ----

    fn make_request(
        &self,
        endpoint: HatchAuthEndpoint,
        body: JsonBody,
        bearer: Option<&str>,
        datr: Option<&str>,
    ) -> AuthResult<AuthHttpRequest> {
        // Authorization.None strips the bearer even if one was passed.
        let bearer = if endpoint.authorization() == EndpointAuthorization::None {
            None
        } else {
            non_empty(bearer)
        };
        let base = self
            .environment
            .hatch_api_base_url
            .strip_suffix('/')
            .unwrap_or(&self.environment.hatch_api_base_url);
        let url = format!("{}{}", base, endpoint.path());
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(AuthApiError::invalid_endpoint(endpoint.path()));
        }
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-API-Version".to_string(), self.environment.api_version.clone()),
            ("User-Agent".to_string(), self.environment.user_agent.clone()),
        ];
        if let Some(bearer) = bearer {
            headers.push(("Authorization".to_string(), format!("Bearer {bearer}")));
        }
        let mut request = AuthHttpRequest {
            method: "POST".to_string(),
            url,
            timeout: endpoint.timeout(&self.environment.timeouts),
            headers,
            body: None,
        };
        if let Some(datr) = datr {
            request = request.with_header("Cookie", Some(format!("datr={datr}")));
        }
        // EnvelopedRequestBody.Encode: envelope fields after body fields,
        // in device_id / waterfall_id / caa_reg_entry_point order.
        let envelope = endpoint.envelope();
        let mut body = body;
        if envelope.has(EndpointEnvelope::DEVICE_ID) {
            if let Some(device_id) = non_empty(Some(&self.environment.wire_device_id())) {
                body.string("device_id", device_id);
            }
        }
        if envelope.has(EndpointEnvelope::WATERFALL_ID) {
            if let Some(waterfall) = non_empty(self.waterfall_id.as_deref()) {
                body.string("waterfall_id", waterfall);
            }
        }
        if envelope.has(EndpointEnvelope::REG_ENTRY_POINT) {
            if let Some(reg) = non_empty(self.reg_entry_point.as_deref()) {
                body.string("caa_reg_entry_point", reg);
            }
        }
        request.body = Some(body.build().into_bytes());
        Ok(request)
    }

    fn send(
        &mut self,
        endpoint: HatchAuthEndpoint,
        body: JsonBody,
        bearer: Option<&str>,
        datr: Option<&str>,
    ) -> AuthResult<Vec<u8>> {
        let datr_owned: Option<String> = match datr {
            Some(d) => Some(d.to_string()),
            None => self.datr_store.datr().map(|s| s.to_string()),
        };
        let request = self.make_request(endpoint, body, bearer, datr_owned.as_deref())?;
        let response = self.transport.send(&request)?;
        if !(200..=299).contains(&response.status_code) {
            let problem = AuthProblem::decode(&response.body, Some(response.status_code))
                .unwrap_or_else(|| AuthProblem::new(None));
            self.event_sink.warn(&format!(
                "[Auth] POST {} HTTP {} [{}]",
                endpoint.path(),
                response.status_code,
                problem.problem_type.as_deref().unwrap_or("?")
            ));
            return Err(AuthApiError::api(response.status_code, problem));
        }
        self.event_sink.info(&format!(
            "[Auth] POST {} HTTP {}",
            endpoint.path(),
            response.status_code
        ));
        Ok(response.body)
    }

    fn perform_json(
        &mut self,
        endpoint: HatchAuthEndpoint,
        body: JsonBody,
        bearer: Option<&str>,
        datr: Option<&str>,
    ) -> AuthResult<Value> {
        let data = self.send(endpoint, body, bearer, datr)?;
        parse_json_object(&data).inspect_err(|_| {
            self.event_sink
                .error(&format!("[Auth] POST {} decode failed", endpoint.path()));
        })
    }

    fn perform_login(
        &mut self,
        endpoint: HatchAuthEndpoint,
        body: JsonBody,
        bearer: Option<&str>,
        gates: LoginOutcomeGates,
    ) -> AuthResult<LoginOutcome> {
        let data = self.send(endpoint, body, bearer, None)?;
        let value = parse_json_object(&data).inspect_err(|_| {
            self.event_sink.error(&format!(
                "[Auth] {} login response decode failed",
                gates.endpoint
            ));
        })?;
        decode_login_outcome(&value, gates, &mut self.event_sink)
    }

    // ---- cookie consent ----

    pub fn cookie_consent_status(&mut self) -> AuthResult<AuthCookieConsentStatus> {
        let value = self.perform_json(
            HatchAuthEndpoint::CookieConsentStatus,
            JsonBody::new(),
            None,
            None,
        )?;
        let obj = value.as_object().unwrap();
        let needs = json_bool(obj, "needs_cookie_consent") == Some(true);
        let datr = AuthDatrStore::sanitized(json_string(obj, "datr").as_deref());
        if !needs && self.datr_store.datr().is_none() {
            self.datr_store.update(datr.as_deref(), false);
        }
        Ok(AuthCookieConsentStatus {
            needs_cookie_consent: needs,
            datr_present: datr.is_some(),
        })
    }

    pub fn record_cookie_consent(&mut self, datr: Option<&str>) -> AuthResult<()> {
        let mut body = JsonBody::new();
        body.boolean("accept_only_essential", true);
        body.boolean("consent_to_everything", false);
        let effective = AuthDatrStore::sanitized(datr)
            .or_else(|| self.datr_store.datr().map(|s| s.to_string()));
        let value = self.perform_json(
            HatchAuthEndpoint::CookieConsentRecord,
            body,
            None,
            effective.as_deref(),
        )?;
        if json_bool(value.as_object().unwrap(), "success") != Some(true) {
            return Err(AuthApiError::malformed());
        }
        self.datr_store.update(effective.as_deref(), true);
        Ok(())
    }

    // ---- start / sso info ----

    pub fn start(&mut self, id_for_aymh: Option<&str>) -> AuthResult<AuthStartResult> {
        let mut body = JsonBody::new();
        body.opt_string("id_for_aymh", non_empty(id_for_aymh));
        let value = self.perform_json(HatchAuthEndpoint::Start, body, None, None)?;
        let obj = value.as_object().unwrap();
        let access_token = json_string(obj, "access_token")
            .filter(|s| !s.is_empty())
            .ok_or_else(AuthApiError::malformed)?;
        let password_encryption = obj
            .get("password_encryption")
            .and_then(|v| v.as_object())
            .and_then(|pe| {
                let key_id = pe.get("key_id")?.as_i64()?;
                let public_key = json_string(pe, "public_key")?;
                if public_key.is_empty() || key_id < 0 {
                    return None;
                }
                Some(PasswordEncryptionKey { key_id, public_key })
            });
        Ok(AuthStartResult {
            access_token,
            id_for_aymh: json_string(obj, "id_for_aymh").unwrap_or_default(),
            password_encryption,
            tos_present: tos_present(obj),
        })
    }

    pub fn sso_account_info(
        &mut self,
        accounts: &[SsoTokenInput],
        bearer: Option<&str>,
    ) -> AuthResult<SsoAccountInfoResult> {
        let request_accounts: Vec<&SsoTokenInput> =
            accounts.iter().take(MAX_SSO_ACCOUNT_INFO_ENTRIES).collect();
        if request_accounts.is_empty() {
            // Original returns an empty result without a request.
            return Ok(SsoAccountInfoResult {
                rows: Vec::new(),
                tos_present: false,
                zari_candidate: None,
            });
        }
        let refs: Vec<String> = (0..request_accounts.len())
            .map(|i| format!("a{i}"))
            .collect();
        let accounts_json: Vec<String> = request_accounts
            .iter()
            .zip(&refs)
            .map(|(account, reference)| {
                let mut item = JsonBody::new();
                item.string("source_app", sso_source_wire(account.source_app));
                item.string("access_token", &account.access_token);
                item.string("ref", reference);
                item.build()
            })
            .collect();
        let mut body = JsonBody::new();
        body.raw_json("accounts", format!("[{}]", accounts_json.join(",")));
        let value = self.perform_json(HatchAuthEndpoint::SsoAccountInfo, body, bearer, None)?;
        let obj = value.as_object().unwrap();
        let by_ref: std::collections::HashMap<&str, &SsoTokenInput> = refs
            .iter()
            .map(|r| r.as_str())
            .zip(request_accounts.iter().copied())
            .collect();
        let mut rows = Vec::new();
        if let Some(meta_accounts) = obj.get("meta_accounts").and_then(|v| v.as_array()) {
            for entry in meta_accounts {
                let Some(row) = entry.as_object() else { continue };
                // Required fields (AuthJson.Require): primary_ref,
                // member_refs, display_label, one_tap_login_eligible,
                // has_hatch, has_meta_ai. Lenient list: bad rows drop.
                let (Some(primary_ref), Some(member_refs), Some(display_label)) = (
                    json_string(row, "primary_ref"),
                    row.get("member_refs").and_then(|v| v.as_array()),
                    json_string(row, "display_label"),
                ) else {
                    continue;
                };
                let (Some(one_tap), Some(has_hatch), Some(has_meta_ai)) = (
                    json_bool(row, "one_tap_login_eligible"),
                    json_bool(row, "has_hatch"),
                    json_bool(row, "has_meta_ai"),
                ) else {
                    continue;
                };
                let mut ordered: Vec<String> = member_refs
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
                if ordered.len() != member_refs.len() {
                    continue;
                }
                if let Some(pos) = ordered.iter().position(|r| *r == primary_ref) {
                    ordered.remove(pos);
                    ordered.insert(0, primary_ref.clone());
                } else if !primary_ref.is_empty() {
                    ordered.insert(0, primary_ref.clone());
                }
                let members: Vec<(String, AuthSsoSourceApp)> = ordered
                    .iter()
                    .filter_map(|r| {
                        by_ref
                            .get(r.as_str())
                            .map(|input| (r.clone(), input.source_app))
                    })
                    .collect();
                if members.is_empty() {
                    continue;
                }
                rows.push(SsoAccountRow {
                    display_label,
                    has_hatch,
                    has_meta_ai,
                    one_tap_login_eligible: one_tap,
                    is_f3: json_bool(row, "is_f3") == Some(true),
                    members,
                });
            }
        }
        let zari_candidate = json_string(obj, "zari_candidate_ref").and_then(|reference| {
            let input = by_ref.get(reference.as_str())?;
            // Only Facebook/Instagram candidates are usable (source <= 1).
            match input.source_app {
                AuthSsoSourceApp::Facebook | AuthSsoSourceApp::Instagram => {
                    Some((reference, input.source_app))
                }
                _ => None,
            }
        });
        Ok(SsoAccountInfoResult {
            rows,
            tos_present: tos_present(obj),
            zari_candidate,
        })
    }

    // ---- OTP / login options ----

    #[allow(clippy::too_many_arguments)]
    pub fn send_otp(
        &mut self,
        contact_point: &str,
        region: Option<&str>,
        prior_auth_state: Option<&str>,
        temp_token: &str,
        signs_up_on_web: bool,
        declined_ntp_upsell: bool,
        registration_source_passkey: bool,
    ) -> AuthResult<OtpSendResult> {
        let mut body = JsonBody::new();
        body.string("contact_point", contact_point);
        body.opt_string("region", non_empty(region));
        body.opt_string("auth_state", non_empty(prior_auth_state));
        body.opt_boolean(
            "signs_up_on_web",
            if signs_up_on_web { Some(true) } else { None },
        );
        body.opt_string(
            "registration_source",
            if registration_source_passkey {
                Some("passkey")
            } else {
                None
            },
        );
        body.string_array(
            "supported_landing_presentations",
            upsell_capabilities(!declined_ntp_upsell),
        );
        let value =
            self.perform_json(HatchAuthEndpoint::SendOtp, body, Some(temp_token), None)?;
        otp_send_result(&value)
    }

    pub fn login_options(&mut self, temp_token: &str) -> AuthResult<LoginOptionsResult> {
        let value = self.perform_json(
            HatchAuthEndpoint::LoginOptions,
            JsonBody::new(),
            Some(temp_token),
            None,
        )?;
        let obj = value.as_object().unwrap();
        if json_string(obj, "registration_state").as_deref() != Some("passkey_discoverable") {
            return Ok(LoginOptionsResult::ContactPointRequired);
        }
        let Some(offer) = discoverable_offer(obj) else {
            self.event_sink
                .warn("[Auth] login_options returned an unusable discoverable offer");
            return Ok(LoginOptionsResult::ContactPointRequired);
        };
        if !PASSKEY_LOGIN_PARTIES.contains(&offer.rp_id.as_str()) {
            self.event_sink
                .warn("[Auth] login_options rp_id not associated");
            return Ok(LoginOptionsResult::ContactPointRequired);
        }
        Ok(LoginOptionsResult::PasskeyDiscoverable(offer))
    }

    pub fn saved_account_passkey(
        &mut self,
        account_cuid: &str,
        aymh_device_id: &str,
        temp_token: &str,
    ) -> AuthResult<Option<SavedAccountPasskey>> {
        let mut body = JsonBody::new();
        body.string("account_cuid", account_cuid);
        body.string("aymh_device_id", aymh_device_id);
        let value = self.perform_json(
            HatchAuthEndpoint::LoginOptions,
            body,
            Some(temp_token),
            None,
        )?;
        let obj = value.as_object().unwrap();
        if json_string(obj, "registration_state").as_deref() != Some("passkey_available") {
            return Ok(None);
        }
        let saved = saved_account_passkey_from(obj);
        match saved {
            Some(saved) if PASSKEY_LOGIN_PARTIES.contains(&saved.offer.rp_id.as_str()) => {
                Ok(Some(saved))
            }
            _ => {
                self.event_sink
                    .warn("[Auth] login_options returned an unusable saved-account offer");
                Ok(None)
            }
        }
    }

    // ---- credential confirms (login outcomes) ----

    pub fn confirm_otp(
        &mut self,
        auth_state: &str,
        otp_code: &str,
        temp_token: &str,
        offers_muse_link: bool,
    ) -> AuthResult<LoginOutcome> {
        let mut body = JsonBody::new();
        body.string("auth_state", auth_state);
        body.string("otp_code", otp_code);
        body.boolean("supports_account_selection", true);
        body.boolean("supports_reactivation", true);
        body.boolean("supports_inactive_account_labels", true);
        body.string_array("supported_disclosure_presentations", &DISCLOSURE_PRESENTATIONS);
        body.string_array(
            "supported_ntp_upsell_disclosure_presentations",
            &NTP_DISCLOSURE_PRESENTATIONS,
        );
        if offers_muse_link {
            body.boolean("supports_muse_link_transparency", true);
            body.string_array(
                "supported_landing_presentations",
                &LANDING_MUSE_LINK_CAPABILITIES,
            );
        }
        let mut gates = LoginOutcomeGates::CONFIRM_OTP;
        gates.allows_muse_link_selection = offers_muse_link;
        self.perform_login(HatchAuthEndpoint::ConfirmOtp, body, Some(temp_token), gates)
    }

    pub fn confirm_passkey(
        &mut self,
        passkey_response: &str,
        temp_token: &str,
        auth_state: Option<&str>,
    ) -> AuthResult<LoginOutcome> {
        let mut body = JsonBody::new();
        body.string("passkey_response", passkey_response);
        body.opt_string("auth_state", auth_state);
        body.boolean("supports_reactivation", true);
        body.string_array(
            "supported_ntp_upsell_disclosure_presentations",
            &NTP_DISCLOSURE_PRESENTATIONS,
        );
        body.string_array(
            "supported_landing_presentations",
            upsell_capabilities(true),
        );
        self.perform_login(
            HatchAuthEndpoint::ConfirmPasskey,
            body,
            Some(temp_token),
            LoginOutcomeGates::CONFIRM_PASSKEY,
        )
    }

    pub fn confirm_password(
        &mut self,
        auth_state: &str,
        password: &str,
        encryption_key: Option<&PasswordEncryptionKey>,
        temp_token: &str,
        offers_muse_link: bool,
    ) -> AuthResult<LoginOutcome> {
        let envelope = self
            .password_encryptor
            .envelope(password, encryption_key, None)
            .map_err(|_| AuthApiError::encryption_unavailable())?;
        self.confirm_password_with_envelope(auth_state, &envelope, temp_token, offers_muse_link)
    }

    pub(crate) fn confirm_password_with_envelope(
        &mut self,
        auth_state: &str,
        password_envelope: &str,
        temp_token: &str,
        offers_muse_link: bool,
    ) -> AuthResult<LoginOutcome> {
        let mut body = JsonBody::new();
        body.string("auth_state", auth_state);
        body.string("password", password_envelope);
        body.boolean("supports_account_selection", true);
        body.boolean("supports_reactivation", true);
        if offers_muse_link {
            body.boolean("supports_muse_link_transparency", true);
            body.string_array(
                "supported_landing_presentations",
                &LANDING_MUSE_LINK_CAPABILITIES,
            );
        }
        let mut gates = LoginOutcomeGates::CONFIRM_PASSWORD;
        gates.allows_muse_link_selection = offers_muse_link;
        self.perform_login(
            HatchAuthEndpoint::ConfirmPassword,
            body,
            Some(temp_token),
            gates,
        )
    }

    pub fn select_account(
        &mut self,
        selection_state: &str,
        account_ref: &str,
        tos_content_version: Option<&str>,
        temp_token: &str,
    ) -> AuthResult<LoginOutcome> {
        let mut body = JsonBody::new();
        body.string("selection_state", selection_state);
        body.string("account_ref", account_ref);
        body.opt_string("tos_content_version", tos_content_version);
        body.boolean("supports_reactivation", true);
        self.perform_login(
            HatchAuthEndpoint::SelectAccount,
            body,
            Some(temp_token),
            LoginOutcomeGates::SELECT_ACCOUNT,
        )
    }

    // ---- two-factor ----

    pub fn two_factor_send_code(
        &mut self,
        challenge_state: &str,
        method: &TwoFactorMethod,
        temp_token: &str,
    ) -> AuthResult<Option<i64>> {
        if !method.requires_code_send() {
            return Err(AuthApiError::api(
                400,
                AuthProblem::new(Some("methodDoesNotSupportSend".to_string())),
            ));
        }
        let mut body = JsonBody::new();
        body.string("two_factor_state", challenge_state);
        body.string("method_id", &method.id);
        body.boolean("supports_resend_cooldown", true);
        let data = self.send(
            HatchAuthEndpoint::TwoFactorSendCode,
            body,
            Some(temp_token),
            None,
        )?;
        Ok(decode_resend_cooldown(&data))
    }

    pub fn two_factor(
        &mut self,
        challenge: &TwoFactorChallenge,
        method: &TwoFactorMethod,
        code: &str,
        temp_token: &str,
    ) -> AuthResult<LoginOutcome> {
        let body = two_factor_body(&challenge.state, &method.id, Some(code), None);
        let mut gates = LoginOutcomeGates::TWO_FACTOR;
        gates.allows_muse_link_selection = challenge.allows_muse_link_selection;
        self.perform_login(HatchAuthEndpoint::TwoFactor, body, Some(temp_token), gates)
    }

    pub fn two_factor_security_key_options(
        &mut self,
        challenge_state: &str,
        method: &TwoFactorMethod,
        temp_token: &str,
    ) -> AuthResult<PasskeyOffer> {
        let mut body = JsonBody::new();
        body.string("two_factor_state", challenge_state);
        body.string("method_id", &method.id);
        let value = self.perform_json(
            HatchAuthEndpoint::TwoFactorSecurityKeyOptions,
            body,
            Some(temp_token),
            None,
        )?;
        let obj = value.as_object().unwrap();
        let options = security_key_options_from(obj);
        match options {
            Some(options)
                if PASSKEY_SECURITY_KEY_PARTIES.contains(&options.rp_id.as_str()) =>
            {
                Ok(options)
            }
            _ => {
                self.event_sink.warn(
                    "[Auth] two_factor/security_key_options returned unusable options",
                );
                Err(AuthApiError::malformed())
            }
        }
    }

    pub fn two_factor_security_key(
        &mut self,
        challenge: &TwoFactorChallenge,
        method: &TwoFactorMethod,
        security_key_response: &str,
        temp_token: &str,
    ) -> AuthResult<LoginOutcome> {
        let body = two_factor_body(
            &challenge.state,
            &method.id,
            None,
            Some(security_key_response),
        );
        let mut gates = LoginOutcomeGates::TWO_FACTOR;
        gates.allows_muse_link_selection = challenge.allows_muse_link_selection;
        self.perform_login(HatchAuthEndpoint::TwoFactor, body, Some(temp_token), gates)
    }

    pub fn cancel_deletion(
        &mut self,
        reactivation_token: &str,
        temp_token: &str,
    ) -> AuthResult<LoginOutcome> {
        let mut body = JsonBody::new();
        body.string("reactivation_token", reactivation_token);
        self.perform_login(
            HatchAuthEndpoint::CancelDeletion,
            body,
            Some(temp_token),
            LoginOutcomeGates::CANCEL_DELETION,
        )
    }

    pub fn sso_exchange(
        &mut self,
        credential: &SsoTokenInput,
        first_name: Option<&str>,
        last_name: Option<&str>,
        tos_content_version: Option<&str>,
        temp_token: &str,
    ) -> AuthResult<LoginOutcome> {
        let mut body = JsonBody::new();
        body.string("source_app", sso_source_wire(credential.source_app));
        body.string("access_token", &credential.access_token);
        body.opt_string("first_name", non_empty(first_name));
        body.opt_string("last_name", non_empty(last_name));
        body.opt_string("tos_content_version", non_empty(tos_content_version));
        body.boolean("supports_name_completion", true);
        body.boolean("supports_login_name_completion", true);
        self.perform_login(
            HatchAuthEndpoint::SsoExchange,
            body,
            Some(temp_token),
            LoginOutcomeGates::SSO_EXCHANGE,
        )
    }

    // ---- registration completion ----

    #[allow(clippy::too_many_arguments)]
    pub fn complete_registration(
        &mut self,
        completion_handle: &str,
        contact_point: &str,
        region: Option<&str>,
        date_of_birth: &str,
        password: Option<&str>,
        encryption_key: Option<&PasswordEncryptionKey>,
        first_name: Option<&str>,
        last_name: Option<&str>,
        tos_content_version: Option<&str>,
        temp_token: &str,
    ) -> AuthResult<HatchAuthCredentials> {
        let envelope = match password {
            Some(password) => Some(
                self.password_encryptor
                    .envelope(password, encryption_key, None)
                    .map_err(|_| AuthApiError::encryption_unavailable())?,
            ),
            None => None,
        };
        self.complete_registration_with_envelope(
            completion_handle,
            contact_point,
            region,
            date_of_birth,
            envelope.as_deref(),
            first_name,
            last_name,
            tos_content_version,
            temp_token,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete_registration_with_envelope(
        &mut self,
        completion_handle: &str,
        contact_point: &str,
        region: Option<&str>,
        date_of_birth: &str,
        password_envelope: Option<&str>,
        first_name: Option<&str>,
        last_name: Option<&str>,
        tos_content_version: Option<&str>,
        temp_token: &str,
    ) -> AuthResult<HatchAuthCredentials> {
        let mut body = JsonBody::new();
        body.string("completion_handle", completion_handle);
        body.string("contact_point", contact_point);
        body.opt_string("region", non_empty(region));
        body.string("date_of_birth", date_of_birth);
        body.opt_string("password", password_envelope);
        body.opt_string("first_name", non_empty(first_name));
        body.opt_string("last_name", non_empty(last_name));
        body.opt_string("tos_content_version", non_empty(tos_content_version));
        let value = self.perform_json(
            HatchAuthEndpoint::RegisterCompletion,
            body,
            Some(temp_token),
            None,
        )?;
        credentials_from(value.as_object().unwrap()).ok_or_else(AuthApiError::malformed)
    }

    /// `CompleteRegistrationLinkedAsync`. `upsell_tos_content_version` is
    /// the Tos content version carried by the NtpUpsell; `None` models
    /// the original's missing-Tos malformed refusal.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_registration_linked(
        &mut self,
        link_handle: &str,
        contact_point: &str,
        region: Option<&str>,
        upsell_tos_content_version: Option<&str>,
        suppress_tos_clause: bool,
        linking_disclosure_version: Option<&str>,
        first_name: Option<&str>,
        last_name: Option<&str>,
        temp_token: &str,
    ) -> AuthResult<LinkedRegistrationOutcome> {
        let tos_version = upsell_tos_content_version.ok_or_else(AuthApiError::malformed)?;
        let mut body = JsonBody::new();
        body.string("link_handle", link_handle);
        body.string("contact_point", contact_point);
        body.opt_string("region", non_empty(region));
        body.opt_string(
            "tos_content_version",
            if suppress_tos_clause {
                None
            } else {
                Some(tos_version)
            },
        );
        body.opt_string(
            "linking_disclosure_version",
            non_empty(linking_disclosure_version),
        );
        body.opt_string("first_name", non_empty(first_name));
        body.opt_string("last_name", non_empty(last_name));
        body.boolean("supports_name_completion", true);
        body.string_array(
            "supported_disclosure_presentations",
            &NTP_DISCLOSURE_PRESENTATIONS,
        );
        let value = self.perform_json(
            HatchAuthEndpoint::RegisterCompletionLinked,
            body,
            Some(temp_token),
            None,
        )?;
        let obj = value.as_object().unwrap();
        match json_string(obj, "registration_state").as_deref() {
            Some("name_completion") => {
                if json_bool(obj, "requires_name") != Some(true)
                    || json_bool(obj, "requires_birthday") != Some(false)
                    || json_bool(obj, "requires_consent") != Some(false)
                    || credentials_from(obj).is_some()
                {
                    return Err(AuthApiError::malformed());
                }
                Ok(LinkedRegistrationOutcome::NeedsName)
            }
            Some("linking_disclosure_required") => {
                let presentation = json_string(obj, "disclosure_presentation");
                let drawable = matches!(
                    presentation.as_deref(),
                    Some("dedicated_prose_screen") | Some("itemized_consent_screen")
                ) && tos_present(obj);
                if drawable {
                    Ok(LinkedRegistrationOutcome::DisclosureRequired {
                        presentation: presentation.unwrap(),
                    })
                } else {
                    self.event_sink.warn(
                        "[Auth] register_completion_linked returned an undrawable linking disclosure",
                    );
                    Ok(LinkedRegistrationOutcome::DisclosureUnavailable)
                }
            }
            _ => credentials_from(obj)
                .map(LinkedRegistrationOutcome::Created)
                .ok_or_else(AuthApiError::malformed),
        }
    }

    // ---- saved accounts / DBL ----

    pub fn saved_accounts(
        &mut self,
        id_for_aymh: &str,
        temp_token: &str,
        offers_muse_link: bool,
    ) -> AuthResult<SavedAccountsResult> {
        let mut body = JsonBody::new();
        body.string("id_for_aymh", id_for_aymh);
        body.string_array(
            "supported_landing_presentations",
            if offers_muse_link {
                &LANDING_SAVED_ACCOUNTS_CAPABILITIES
            } else {
                &LANDING_DRAWN
            },
        );
        let value = self.perform_json(
            HatchAuthEndpoint::SavedAccounts,
            body,
            Some(temp_token),
            None,
        )?;
        let obj = value.as_object().unwrap();
        let raw_accounts = obj
            .get("saved_accounts")
            .and_then(|v| v.as_array())
            .ok_or_else(AuthApiError::malformed)?;
        let landing = if json_string(obj, "landing_presentation").as_deref()
            == Some("neutral")
        {
            LandingPresentation::Neutral
        } else {
            LandingPresentation::Standard
        };
        let parsed: Vec<Option<SavedAccount>> =
            raw_accounts.iter().map(saved_account_from).collect();
        if offers_muse_link && json_true(obj.get("show_registration_data_choice")) {
            let valid: Vec<&SavedAccount> = parsed.iter().flatten().collect();
            let no_hatch_tos = raw_accounts
                .iter()
                .filter(|entry| {
                    entry
                        .as_object()
                        .and_then(|o| json_bool(o, "has_hatch_tos"))
                        == Some(false)
                })
                .count();
            let consistent = valid.len() == raw_accounts.len()
                && valid
                    .iter()
                    .take(MAX_SAVED_ACCOUNTS)
                    .filter(|a| !a.has_hatch())
                    .count()
                    == no_hatch_tos;
            let shows_choice = no_hatch_tos > 0 && consistent;
            let accounts: Vec<SavedAccount> = if consistent {
                valid
                    .iter()
                    .take(MAX_SAVED_ACCOUNTS)
                    .map(|a| (*a).clone())
                    .collect()
            } else {
                valid
                    .iter()
                    .filter(|a| a.has_hatch())
                    .take(MAX_SAVED_ACCOUNTS)
                    .map(|a| (*a).clone())
                    .collect()
            };
            return Ok(SavedAccountsResult {
                accounts,
                landing_presentation: landing,
                shows_registration_data_choice: shows_choice,
                hides_contact_match_explanations: shows_choice
                    && json_true(obj.get("hides_contact_match_explanations")),
            });
        }
        Ok(SavedAccountsResult {
            accounts: parsed
                .into_iter()
                .flatten()
                .take(MAX_SAVED_ACCOUNTS)
                .collect(),
            landing_presentation: landing,
            shows_registration_data_choice: false,
            hides_contact_match_explanations: false,
        })
    }

    pub fn send_saved_account_otp(
        &mut self,
        account_cuid: &str,
        aymh_device_id: &str,
        temp_token: &str,
    ) -> AuthResult<OtpSendResult> {
        let mut body = JsonBody::new();
        body.string("account_cuid", account_cuid);
        body.string("aymh_device_id", aymh_device_id);
        let value = self.perform_json(
            HatchAuthEndpoint::SendSavedAccountOtp,
            body,
            Some(temp_token),
            None,
        )?;
        otp_send_result(&value)
    }

    pub fn dbl_login(
        &mut self,
        account_cuid: &str,
        nonce: &str,
        aymh_device_id: &str,
        temp_token: &str,
    ) -> AuthResult<LoginOutcome> {
        let mut body = JsonBody::new();
        body.string("account_cuid", account_cuid);
        body.string("nonce", nonce);
        body.string("aymh_device_id", aymh_device_id);
        self.perform_login(
            HatchAuthEndpoint::DblLogin,
            body,
            Some(temp_token),
            LoginOutcomeGates::DBL_LOGIN,
        )
    }

    pub fn save_account(
        &mut self,
        frl_access_token: Option<&str>,
        aymh_device_id: &str,
        bearer: &str,
    ) -> AuthResult<Option<String>> {
        let mut body = JsonBody::new();
        body.opt_string("frl_access_token", non_empty(frl_access_token));
        body.string("aymh_device_id", aymh_device_id);
        let data = self.send(HatchAuthEndpoint::SaveAccount, body, Some(bearer), None)?;
        // Original: a JSON decode failure here yields null, not an error.
        let Ok(value) = serde_json::from_slice::<Value>(&data) else {
            return Ok(None);
        };
        let Some(obj) = value.as_object() else {
            return Ok(None);
        };
        Ok(non_empty(json_string(obj, "saved_account_id").as_deref())
            .map(|s| s.to_string()))
    }

    pub fn dbl_provision(
        &mut self,
        frl_access_token: &str,
        aymh_device_id: &str,
        bearer: &str,
    ) -> AuthResult<DblProvisionResult> {
        let mut body = JsonBody::new();
        body.string("frl_access_token", frl_access_token);
        body.string("aymh_device_id", aymh_device_id);
        let value = self.perform_json(
            HatchAuthEndpoint::DblProvision,
            body,
            Some(bearer),
            None,
        )?;
        let obj = value.as_object().unwrap();
        let nonce = non_empty(json_string(obj, "nonce").as_deref())
            .map(|s| s.to_string())
            .ok_or_else(AuthApiError::malformed)?;
        let saved_account_id =
            non_empty(json_string(obj, "saved_account_id").as_deref())
                .map(|s| s.to_string())
                .ok_or_else(AuthApiError::malformed)?;
        Ok(DblProvisionResult {
            nonce,
            saved_account_id,
            account_cuid: json_string(obj, "account_cuid").unwrap_or_default(),
        })
    }

    pub fn remove_saved_account(
        &mut self,
        account_cuid: &str,
        aymh_device_id: &str,
        temp_token: &str,
    ) -> AuthResult<()> {
        let mut body = JsonBody::new();
        body.string("account_cuid", account_cuid);
        body.string("aymh_device_id", aymh_device_id);
        self.send(
            HatchAuthEndpoint::RemoveSavedAccount,
            body,
            Some(temp_token),
            None,
        )?;
        Ok(())
    }
}

fn two_factor_body(
    state: &str,
    method_id: &str,
    code: Option<&str>,
    security_key_response: Option<&str>,
) -> JsonBody {
    let mut body = JsonBody::new();
    body.string("two_factor_state", state);
    body.string("method_id", method_id);
    body.opt_string("code", code);
    body.opt_string("security_key_response", security_key_response);
    body.boolean("supports_reactivation", true);
    body.string_array("supported_disclosure_presentations", &DISCLOSURE_PRESENTATIONS);
    body.string_array(
        "supported_ntp_upsell_disclosure_presentations",
        &NTP_DISCLOSURE_PRESENTATIONS,
    );
    body
}

fn parse_json_object(data: &[u8]) -> AuthResult<Value> {
    let value: Value =
        serde_json::from_slice(data).map_err(|_| AuthApiError::malformed())?;
    if value.as_object().is_none() {
        return Err(AuthApiError::malformed());
    }
    Ok(value)
}

/// Presence of a usable-looking `tos` block (deep Tos model deviation).
fn tos_present(obj: &serde_json::Map<String, Value>) -> bool {
    match obj.get("tos") {
        Some(Value::Object(map)) => !map.is_empty(),
        _ => false,
    }
}

fn otp_send_result(value: &Value) -> AuthResult<OtpSendResult> {
    let obj = value.as_object().unwrap();
    if json_string(obj, "registration_state").as_deref() == Some("sign_up_on_web") {
        return Ok(OtpSendResult {
            auth_state: String::new(),
            password_login_available: false,
            flow: Some(AuthOtpFlow::Register),
            ntp_source_app: None,
            has_muse_account: None,
            code_sent: Some(false),
            sign_up_on_web: true,
            remember_device_available: false,
            password_copy_present: false,
        });
    }
    let auth_state = non_empty(json_string(obj, "auth_state").as_deref())
        .map(|s| s.to_string())
        .ok_or_else(AuthApiError::malformed)?;
    Ok(OtpSendResult {
        auth_state,
        password_login_available: json_bool(obj, "password_login_available")
            == Some(true),
        flow: match json_string(obj, "flow").as_deref() {
            Some("login") => Some(AuthOtpFlow::Login),
            Some("register") => Some(AuthOtpFlow::Register),
            _ => None,
        },
        ntp_source_app: match json_string(obj, "ntp_source_app").as_deref() {
            Some("facebook") => Some(AuthSsoSourceApp::Facebook),
            Some("instagram") => Some(AuthSsoSourceApp::Instagram),
            _ => None,
        },
        has_muse_account: json_element_bool(obj.get("has_muse_account")),
        code_sent: json_element_bool(obj.get("code_sent")),
        sign_up_on_web: false,
        remember_device_available: json_element_bool(obj.get("remember_device_available"))
            == Some(true),
        password_copy_present: obj.contains_key("password_copy"),
    })
}

fn passkey_offer_from(
    options: &serde_json::Map<String, Value>,
    credential_ids: Vec<String>,
    timeout_floor: i64,
    timeout_cap: i64,
) -> Option<PasskeyOffer> {
    let challenge = non_empty(json_string(options, "challenge").as_deref())?.to_string();
    let rp_id = non_empty(json_string(options, "rp_id").as_deref())?.to_string();
    let timeout_ms = options
        .get("timeout_ms")
        .and_then(|v| v.as_i64())
        .unwrap_or(60000)
        .clamp(timeout_floor, timeout_cap);
    Some(PasskeyOffer {
        challenge,
        rp_id,
        user_verification: PasskeyUserVerification::parse(
            json_string(options, "user_verification").as_deref(),
        )
        .unwrap_or(PasskeyUserVerification::Preferred),
        timeout_ms,
        allowed_credential_ids: credential_ids,
    })
}

fn discoverable_offer(obj: &serde_json::Map<String, Value>) -> Option<PasskeyOffer> {
    if json_bool(obj, "passkey_login_available") != Some(true) {
        return None;
    }
    let options = obj.get("passkey_request_options")?.as_object()?;
    let credential_ids: Vec<String> = options
        .get("allow_credentials")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|entry| {
                    entry
                        .as_object()
                        .and_then(|o| json_string(o, "id"))
                        .filter(|id| !id.is_empty())
                })
                .collect()
        })
        .unwrap_or_default();
    passkey_offer_from(options, credential_ids, 0, 300000)
}

fn saved_account_passkey_from(
    obj: &serde_json::Map<String, Value>,
) -> Option<SavedAccountPasskey> {
    let auth_state = non_empty(json_string(obj, "auth_state").as_deref())?.to_string();
    let options = obj.get("passkey_request_options")?.as_object()?;
    let allow = options.get("allow_credentials")?.as_array()?;
    if allow.is_empty() {
        return None;
    }
    let mut credential_ids = Vec::new();
    for entry in allow {
        let id = entry.as_object().and_then(|o| json_string(o, "id"))?;
        if id.is_empty() {
            return None;
        }
        // AuthSavedAccountPasskey.Create: every id must base64url-decode
        // to non-empty bytes.
        if decode_base64url(&id).map(|b| b.is_empty()).unwrap_or(true) {
            return None;
        }
        credential_ids.push(id);
    }
    let offer = passkey_offer_from(options, credential_ids, 0, 300000)?;
    Some(SavedAccountPasskey { offer, auth_state })
}

fn security_key_options_from(obj: &serde_json::Map<String, Value>) -> Option<PasskeyOffer> {
    let credential_ids: Vec<String> = obj
        .get("allow_credentials")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|v| v.as_str().filter(|s| !s.is_empty()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if credential_ids.is_empty() {
        return None;
    }
    passkey_offer_from(obj, credential_ids, 10000, 120000)
}

pub fn decode_base64url(text: &str) -> Option<Vec<u8>> {
    let mut normalized: String = text
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    while normalized.len() % 4 != 0 {
        normalized.push('=');
    }
    crate::password_crypto::base64_decode(&normalized)
}

fn saved_account_from(entry: &Value) -> Option<SavedAccount> {
    let obj = entry.as_object()?;
    let account_cuid = json_string(obj, "account_cuid").filter(|s| !s.is_empty())?;
    let name = json_string(obj, "name").unwrap_or_default();
    let email = json_string(obj, "email_obfuscated").unwrap_or_default();
    let phone = non_empty(json_string(obj, "phone_number_obfuscated").as_deref())
        .map(|s| s.to_string());
    let display_label = trimmed(json_string(obj, "display_label").as_deref())
        .map(|s| s.to_string());
    if trimmed(Some(&name)).is_none()
        && trimmed(Some(&email)).is_none()
        && trimmed(phone.as_deref()).is_none()
        && display_label.is_none()
    {
        return None;
    }
    Some(SavedAccount {
        saved_account_id: non_empty(json_string(obj, "saved_account_id").as_deref())
            .map(|s| s.to_string()),
        account_cuid,
        name,
        display_label,
        email_obfuscated: email,
        phone_number_obfuscated: phone,
        uses_dbl: json_bool(obj, "uses_dbl") == Some(true),
        has_hatch_tos: json_bool(obj, "has_hatch_tos"),
        passkey_login_available: json_bool(obj, "passkey_login_available") == Some(true),
    })
}

/// `LoginResponse.ToOutcome` precedence, exactly: confirm-contact-point
/// → checkpoint → reactivation → two-factor (unusable challenge falls
/// through with a warning) → account selection (gate refusal is
/// malformed) → name completion (SSO gate) → passkey offers
/// (ntp-upsell / login-required, passkey gate) → birthday → session.
pub fn decode_login_outcome(
    value: &Value,
    gates: LoginOutcomeGates,
    event_sink: &mut dyn AuthEventSink,
) -> AuthResult<LoginOutcome> {
    let obj = value.as_object().ok_or_else(AuthApiError::malformed)?;
    let endpoint = gates.endpoint;
    let registration_state = json_string(obj, "registration_state");

    if registration_state.as_deref() == Some("confirm_contact_point") {
        let auth_state = json_string(obj, "auth_state")
            .filter(|s| !s.is_empty())
            .ok_or_else(AuthApiError::malformed)?;
        let contact_point = json_string(obj, "contact_point")
            .filter(|s| !s.is_empty())
            .ok_or_else(AuthApiError::malformed)?;
        return Ok(LoginOutcome::ConfirmContactPoint {
            auth_state,
            contact_point,
            linking_failed: json_bool(obj, "linking_failed") == Some(true),
            notice_title: json_string(obj, "notice_title").unwrap_or_default(),
            notice_body: json_string(obj, "notice_body").unwrap_or_default(),
        });
    }

    if json_bool(obj, "checkpoint_required") == Some(true) {
        let url = sanitized_checkpoint_url(json_string(obj, "checkpoint_url").as_deref());
        if url.is_none() {
            event_sink.warn(&format!(
                "[Auth] {endpoint}: checkpoint_required with no usable continuation"
            ));
        }
        // Resume token survives only with a trusted-auth URL.
        let resume_token_present = url
            .as_deref()
            .and_then(|u| https_host_path(u))
            .map(|(host, _)| is_trusted_auth_host(&host))
            .unwrap_or(false)
            && trimmed(json_string(obj, "checkpoint_resume_token").as_deref()).is_some();
        return Ok(LoginOutcome::Checkpoint {
            url,
            resume_token_present,
            card_present: json_string(obj, "account_name").is_some()
                || json_string(obj, "account_email").is_some(),
        });
    }

    if json_bool(obj, "reactivation_required") == Some(true) {
        let token = trimmed(json_string(obj, "reactivation_token").as_deref())
            .map(|s| s.to_string())
            .ok_or_else(AuthApiError::malformed)?;
        return Ok(LoginOutcome::Reactivation {
            token,
            name: non_empty(json_string(obj, "account_name").as_deref())
                .map(|s| s.to_string()),
            deletion_date_present: json_string(obj, "scheduled_deletion_date")
                .map(|d| parse_utc_present(&d))
                .unwrap_or(false),
        });
    }

    if json_bool(obj, "two_factor_required") == Some(true) {
        let raw_methods = obj
            .get("two_factor_methods")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut methods = Vec::new();
        for entry in &raw_methods {
            if let Some(method) = two_factor_method_from(entry) {
                methods.push(method);
            }
        }
        let dropped = raw_methods.len() - methods.len();
        if dropped > 0 {
            event_sink.warn(&format!(
                "[Auth] {endpoint}: dropped {dropped} unrecognized two-factor method type(s)"
            ));
        }
        let state = json_string(obj, "two_factor_state").unwrap_or_default();
        if !state.is_empty() && !methods.is_empty() {
            return Ok(LoginOutcome::TwoFactor(TwoFactorChallenge {
                state,
                methods,
                source_app: match json_string(obj, "two_factor_source_app").as_deref() {
                    Some("facebook") => Some(AuthSsoSourceApp::Facebook),
                    Some("instagram") => Some(AuthSsoSourceApp::Instagram),
                    _ => None,
                },
                allows_muse_link_selection: gates.allows_muse_link_selection,
                dropped_methods: dropped,
            }));
        }
        event_sink.warn(&format!(
            "[Auth] {endpoint}: two_factor_required with no usable challenge"
        ));
        // falls through, as in the original
    }

    if json_bool(obj, "account_selection_required") == Some(true) {
        let muse_link = json_true(obj.get("muse_link_transparency"));
        let kind = if muse_link {
            AccountSelectionKind::MuseLink
        } else {
            AccountSelectionKind::Chooser
        };
        let gate_ok = if muse_link {
            gates.allows_muse_link_selection
        } else {
            gates.allows_account_selection
        };
        let selection_state = json_string(obj, "selection_state")
            .filter(|s| !s.is_empty());
        let accounts = obj.get("accounts").and_then(|v| v.as_array());
        if gate_ok {
            if let (Some(selection_state), Some(accounts)) = (selection_state, accounts) {
                if accounts.len() >= kind.minimum_accounts() {
                    let mut account_refs = Vec::new();
                    let mut account_labels = Vec::new();
                    for account in accounts {
                        let (account_ref, label) = selection_account_ref(account)?;
                        account_refs.push(account_ref);
                        account_labels.push(label);
                    }
                    let shows_choice =
                        muse_link && json_true(obj.get("show_contact_match_choice"));
                    return Ok(LoginOutcome::AccountSelection {
                        kind,
                        selection_state,
                        account_refs,
                        account_labels,
                        shows_muse_transparency: muse_link
                            && json_true(obj.get("show_muse_transparency")),
                        shows_contact_match_choice: shows_choice,
                        hides_contact_match_explanations: shows_choice
                            && json_true(obj.get("hides_contact_match_explanations")),
                        tos_present: tos_present(obj),
                    });
                }
            }
        }
        return Err(AuthApiError::malformed());
    }

    if gates.allows_name_completion
        && registration_state.as_deref() == Some("name_completion")
    {
        let requires_consent = json_bool(obj, "requires_consent").unwrap_or(true);
        if requires_consent && !tos_present(obj) {
            event_sink.warn(&format!(
                "[Auth] {endpoint}: name_completion with no usable tos block"
            ));
            return Err(AuthApiError::malformed());
        }
        return Ok(LoginOutcome::NeedsName {
            tos_present: tos_present(obj),
            requires_consent,
        });
    }

    if gates.allows_passkey_offers {
        if registration_state.as_deref() == Some("ntp_upsell")
            && json_string(obj, "completion_handle")
                .map(|s| s.is_empty())
                .unwrap_or(true)
        {
            let upsell = obj.get("ntp_upsell").and_then(|v| v.as_object());
            let usable = upsell
                .map(|u| {
                    non_empty(json_string(u, "link_handle").as_deref()).is_some()
                        && trimmed(json_string(u, "contact_point").as_deref()).is_some()
                })
                .unwrap_or(false);
            if !usable {
                return Err(AuthApiError::malformed());
            }
            let shows_choice = json_true(obj.get("show_contact_match_choice"));
            return Ok(LoginOutcome::PasskeyNtpUpsell {
                contact_point_present: true,
                shows_contact_match_choice: shows_choice,
                hides_contact_match_explanations: shows_choice
                    && json_true(obj.get("hides_contact_match_explanations")),
            });
        }
        if registration_state.as_deref() == Some("login_required") {
            return Ok(LoginOutcome::LoginRequired);
        }
    }

    if json_bool(obj, "requires_birthday") == Some(true)
        || registration_state.as_deref() == Some("proceed_to_completion")
    {
        let completion_handle = json_string(obj, "completion_handle")
            .filter(|s| !s.is_empty());
        if !gates.allows_birthday || completion_handle.is_none() {
            return Err(AuthApiError::malformed());
        }
        if !tos_present(obj) {
            event_sink.warn(&format!(
                "[Auth] {endpoint}: requires_birthday with no usable tos block"
            ));
            return Err(AuthApiError::malformed());
        }
        return Ok(LoginOutcome::NeedsBirthday {
            completion_handle: completion_handle.unwrap(),
            tos_present: true,
            ntp_upsell_present: obj
                .get("ntp_upsell")
                .and_then(|v| v.as_object())
                .map(|u| non_empty(json_string(u, "link_handle").as_deref()).is_some())
                .unwrap_or(false),
            requires_name: json_bool(obj, "requires_name") == Some(true),
        });
    }

    credentials_from(obj)
        .map(LoginOutcome::Session)
        .ok_or_else(AuthApiError::malformed)
}

fn two_factor_method_from(entry: &Value) -> Option<TwoFactorMethod> {
    let obj = entry.as_object()?;
    let id = json_string(obj, "method_id").filter(|s| !s.is_empty())?;
    let method_type = two_factor_type_parse(json_string(obj, "method_type").as_deref())?;
    Some(TwoFactorMethod {
        id,
        method_type,
        label: json_string(obj, "label").unwrap_or_default(),
        display_contact_point: non_empty(
            json_string(obj, "display_contact_point").as_deref(),
        )
        .map(|s| s.to_string()),
        code_length: obj
            .get("code_length")
            .and_then(|v| v.as_i64())
            .filter(|n| *n > 0),
    })
}

fn selection_account_ref(entry: &Value) -> AuthResult<(String, String)> {
    // AccountSelectionJson.Domain: non-empty ref, at least one profile,
    // every profile display name non-empty — else malformed. The
    // first profile's display name is the chooser label.
    let obj = entry.as_object().ok_or_else(AuthApiError::malformed)?;
    let account_ref = json_string(obj, "account_ref")
        .filter(|s| !s.is_empty())
        .ok_or_else(AuthApiError::malformed)?;
    let profiles = obj
        .get("profiles")
        .and_then(|v| v.as_array())
        .filter(|p| !p.is_empty())
        .ok_or_else(AuthApiError::malformed)?;
    let mut label = String::new();
    for (index, profile) in profiles.iter().enumerate() {
        let name = profile
            .as_object()
            .and_then(|o| json_string(o, "display_name"))
            .filter(|s| !s.is_empty())
            .ok_or_else(AuthApiError::malformed)?;
        if index == 0 {
            label = name;
        }
    }
    Ok((account_ref, label))
}

/// `AuthWire.ParseUtc` shape check (presence only in this model):
/// `yyyy-MM-ddTHH:mm:ss[.fraction](Z|±hh:mm)`.
fn parse_utc_present(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    let digit = |i: usize| bytes.get(i).map(|b| b.is_ascii_digit()).unwrap_or(false);
    let shape = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
        .iter()
        .all(|&i| digit(i))
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':';
    if !shape {
        return false;
    }
    let rest = &raw[19..];
    let rest = if let Some(frac) = rest.strip_prefix('.') {
        let digits: usize = frac.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return false;
        }
        &frac[digits..]
    } else {
        rest
    };
    rest == "Z"
        || rest == "z"
        || (rest.len() == 6
            && (rest.starts_with('+') || rest.starts_with('-'))
            && rest.as_bytes()[3] == b':'
            && rest[1..3].chars().all(|c| c.is_ascii_digit())
            && rest[4..6].chars().all(|c| c.is_ascii_digit()))
}
