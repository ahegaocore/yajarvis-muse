//! Native login driver: the original's contact -> OTP/password ->
//! two-factor -> select-account chain over [`HatchAuthApi`], ending in
//! web-session provisioning (`hatch_sess`) exactly as decompiled 7.19
//! `NativeAuthFlowModel` + `WebSessionProvisioner` do it (owner order
//! 2026-12-25: native login live, replacing the imported cookie).
//!
//! Chain, by the original's names:
//! `POST /hatch/consent` (cookie-consent status, datr capture) ->
//! `POST /hatch/auth/start` (temp token + password-encryption key,
//! 9-minute safe lifetime, `TempTokenProvider`) ->
//! `POST /hatch/auth/send_otp` (contact point; the response decides
//! OTP screen vs password availability, and a problem response can
//! route straight to password: `contactPointRequiresPasswordLogin` /
//! `contactPointIsTwoFactorMethod` / `loginCodeSendFailed` with
//! `password_login_available`) ->
//! `confirm_otp` / `confirm_password` (`#PWD_BROWSER:5` envelope) ->
//! outcome routing (`RouteAsync`): session / two_factor /
//! account_selection / checkpoint / reactivation / needs_birthday /
//! confirm_contact_point / login_required ->
//! `two_factor/send_code` (SMS only) -> `two_factor` ->
//! `select_account` -> session credentials (abra/frl tokens) ->
//! web-session provisioning with the FRL token: graph mint
//! (`GET muse.ai/api/oidc/start?return_to=/` ->
//! `POST meta.graph.meta.com/oidc_callback_uri/` bearer FRL ->
//! `GET muse.ai/oidc/callback?code&state` -> `Set-Cookie: hatch_sess`)
//! with the auth.meta bootstrap fallback the original allows on
//! code-mint failures (`AllowsAuthMetaBootstrap`).
//!
//! Owner-input gate (named deviation from the original's `BeginAsync`,
//! which primes the temp token, checks cookie consent and loads saved
//! accounts on screen appear): this driver makes NO network call
//! until the owner submits the contact point. Saved-accounts/DBL,
//! passkey, SSO and registration completion are not driven here; an
//! outcome that needs them stops by name instead of improvising.
//!
//! Stop conditions (no blind retries): a wrong OTP/password/2FA code
//! stays on its screen for the owner's next explicit submit and is
//! never re-sent by the driver; `tooManyAttempts`, checkpoint,
//! reactivation, needs-birthday/name, confirm-contact-point and
//! login-required are named stops; the one replay the original does
//! (`TempTokenProvider.WithTempTokenAsync`: temp token rejected as
//! `session_invalid` -> re-mint via `start` -> replay the same call
//! once) is kept, because the credential was never evaluated in that
//! case. Provisioning failures stop with the original's failure name;
//! the existing sealed session is the caller's and is only replaced
//! after a provisioned `hatch_sess` exists (host policy, pinned by
//! tests in the app crate).
//!
//! Evidence: [`LoginView`] / [`LoginError`] carry step names, HTTP
//! statuses, problem-type/category names and counts only. Contact
//! point, codes, password, tokens, states and the cookie value never
//! appear in views, errors, `Debug` or event-sink lines. The cookie
//! value leaves this module only inside [`ProvisionedSession`],
//! whose `Debug` is redacted, for the host to seal immediately.

use std::fmt;
use std::time::Duration;

use crate::hatch_auth::{
    AuthApiError, AuthEnvironment, AuthErrorKind, AuthEventSink, AuthHttpRequest,
    AuthHttpResponse, AuthHttpTransport, AuthResult, HatchAuthApi, HatchAuthCredentials,
    LoginOutcome, TwoFactorChallenge, TwoFactorMethod,
};
use crate::password_crypto::PasswordEncryptionKey;
use crate::AuthTwoFactorMethodType;

// ------------------------------------------------------------ categories

/// `AuthErrorCategory` wire names the driver routes on (full table in
/// decompiled `AuthErrorCategoryExtensions.ByProblemType`; the subset
/// below is every category this chain can meet, plus `other`).
pub fn error_category(problem_type: Option<&str>) -> &'static str {
    match problem_type {
        Some("invalidRequest") => "invalidRequest",
        Some("invalidCode") => "invalidCode",
        Some("session_invalid") | Some("authFlowExpired") | Some("csrfFailed") => {
            "sessionExpired"
        }
        Some("pendingConfirmation") => "pendingConfirmation",
        Some("registrationDisabled") => "registrationDisabled",
        Some("invalidPassword") => "invalidPassword",
        Some("invalidSelection") => "invalidSelection",
        Some("accountSelectionRequired") => "accountSelectionRequired",
        Some("invalidTwoFactorState") => "invalidTwoFactorState",
        Some("tooManyAttempts") => "tooManyAttempts",
        Some("checkpointRequired") => "checkpointRequired",
        Some("twoFactorMethodUnsupported")
        | Some("additionalVerificationRequired")
        | Some("securityKeyUnavailable") => "twoFactorUnavailable",
        Some("continueWithSourceApp") => "continueWithSourceApp",
        Some("methodDoesNotSupportSend") => "methodDoesNotSupportSend",
        Some("contactPointIsTwoFactorMethod") => "contactPointIsTwoFactorMethod",
        Some("loginCodeSendFailed") => "loginCodeSendFailed",
        Some("contactPointRequiresPasswordLogin") => {
            "contactPointRequiresPasswordLogin"
        }
        Some("otpSendFailed") => "otpSendFailed",
        Some("twoFactorSendFailed") => "twoFactorSendFailed",
        Some("twoFactorLoginFailed") => "twoFactorLoginFailed",
        Some("confirmationFailed") => "confirmationFailed",
        Some("loginFailed") => "loginFailed",
        Some("loginAuthenticationFailed") => "loginAuthenticationFailed",
        Some("regionNotSupported") => "regionNotSupported",
        Some("platformRegionNotSupported") => "platformRegionNotSupported",
        Some("appUpdateRequired") => "appUpdateRequired",
        Some("accountChoiceUnavailable") => "accountChoiceUnavailable",
        Some("missingContactPoint") => "missingContactPoint",
        // Host-adapter transport failures (no HTTP response at all);
        // the original throws HttpRequestException here, our seam
        // reports it as an Api error with status 0 and this type.
        Some("network") => "network",
        _ => "other",
    }
}

/// Categories that route `send_otp` failure straight to the password
/// screen when the problem carries an `auth_state`
/// (`AuthException.PasswordLoginContinuation`).
fn routes_to_password(category: &str) -> bool {
    matches!(
        category,
        "contactPointIsTwoFactorMethod" | "contactPointRequiresPasswordLogin"
    )
}

// ------------------------------------------------------------------ view

/// One two-factor method as the screen may show it (label and masked
/// contact are server display strings for the owner's own account;
/// the method id stays in the driver, the screen picks by index).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoFactorMethodView {
    pub method_type: &'static str,
    pub label: String,
    pub display_contact_point: Option<String>,
    pub code_length: Option<i64>,
    pub requires_code_send: bool,
}

/// Named stops: the chain cannot continue in this driver and the
/// owner (not a retry) decides what happens next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginStop {
    /// Server demands a checkpoint web sheet (isolated WebView2 in
    /// the original); not driven here.
    Checkpoint,
    /// Account is scheduled for deletion; original offers cancel.
    Reactivation,
    /// Registration completion (birthday/name/consent) required.
    NeedsRegistration,
    /// `send_otp` found no account; original offers web sign-up.
    SignUpOnWeb,
    /// Linking confirm-contact-point required.
    ConfirmContactPoint,
    /// Server says log in again from contact (`login_required`).
    LoginRequired,
    /// `tooManyAttempts`: never retry a credential after this.
    TooManyAttempts,
    /// Only a security key is offered and no authorizer is wired.
    SecurityKeyOnly,
    /// Web-session provisioning failed after credentials succeeded;
    /// the name is the original's failure analytics value.
    ProvisioningFailed(String),
}

impl LoginStop {
    pub fn name(&self) -> &'static str {
        match self {
            LoginStop::Checkpoint => "checkpoint",
            LoginStop::Reactivation => "reactivation",
            LoginStop::NeedsRegistration => "needs_registration",
            LoginStop::SignUpOnWeb => "sign_up_on_web",
            LoginStop::ConfirmContactPoint => "confirm_contact_point",
            LoginStop::LoginRequired => "login_required",
            LoginStop::TooManyAttempts => "too_many_attempts",
            LoginStop::SecurityKeyOnly => "security_key_only",
            LoginStop::ProvisioningFailed(_) => "provisioning_failed",
        }
    }
}

/// What the login screen shows. Names/counts/display labels only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginView {
    Contact,
    Otp {
        password_login_available: bool,
        code_sent: Option<bool>,
    },
    Password,
    TwoFactorSelect {
        methods: Vec<TwoFactorMethodView>,
    },
    TwoFactorCode {
        method_type: &'static str,
        label: String,
        code_length: Option<i64>,
        resend_cooldown_seconds: Option<i64>,
    },
    SelectAccount {
        labels: Vec<String>,
    },
    /// Credentials + `hatch_sess` provisioned and handed to the host
    /// seal callback. Strategy name only.
    Done {
        strategy: &'static str,
    },
    Stopped(LoginStop),
}

impl LoginView {
    pub fn step_name(&self) -> &'static str {
        match self {
            LoginView::Contact => "contact",
            LoginView::Otp { .. } => "otp",
            LoginView::Password => "password",
            LoginView::TwoFactorSelect { .. } => "two_factor_select",
            LoginView::TwoFactorCode { .. } => "two_factor_code",
            LoginView::SelectAccount { .. } => "select_account",
            LoginView::Done { .. } => "done",
            LoginView::Stopped(stop) => stop.name(),
        }
    }
}

/// A failed submit. The view stays where it was (wrong code) or the
/// chain stops; either way the driver sent nothing twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginError {
    /// Driver step that failed (`start`, `send_otp`, `confirm_otp`,
    /// `confirm_password`, `two_factor_send_code`, `two_factor`,
    /// `select_account`, `provision`).
    pub step: &'static str,
    pub status_code: Option<i64>,
    /// Sanitized problem type (name-shaped or length only).
    pub problem_type: Option<String>,
    pub category: &'static str,
    /// True when the owner may correct the input and submit again
    /// explicitly (wrong code/password). Never auto-retried.
    pub retryable_by_owner: bool,
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "login {} failed: category={} status={} problem={}",
            self.step,
            self.category,
            self.status_code
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".to_string()),
            self.problem_type.as_deref().unwrap_or("-")
        )
    }
}
impl std::error::Error for LoginError {}

fn safe_problem_type(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    if !raw.is_empty()
        && raw.len() <= 64
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        Some(raw.to_string())
    } else {
        Some(format!("<redacted-name len={}>", raw.len()))
    }
}

fn login_error(step: &'static str, error: &AuthApiError) -> LoginError {
    let problem_type = error
        .problem
        .as_ref()
        .and_then(|p| p.problem_type.as_deref());
    let category = match error.kind {
        AuthErrorKind::EncryptionUnavailable => "encryptionUnavailable",
        AuthErrorKind::FlowExpired => "flowExpired",
        AuthErrorKind::MalformedResponse => "malformedResponse",
        AuthErrorKind::InvalidEndpoint => "invalidEndpoint",
        AuthErrorKind::Api => error_category(problem_type),
    };
    LoginError {
        step,
        status_code: error.status_code,
        problem_type: safe_problem_type(problem_type),
        category,
        retryable_by_owner: matches!(
            category,
            "invalidCode"
                | "invalidPassword"
                | "confirmationFailed"
                | "twoFactorLoginFailed"
                | "loginFailed"
                | "loginAuthenticationFailed"
        ),
    }
}

fn safe_detail_token(value: &str) -> String {
    let token: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(48)
        .collect();
    if token.is_empty() { "none".to_string() } else { token }
}

// ------------------------------------------------------------- provision

/// Provisioning configuration (`WebSessionProvisionerConfiguration`
/// defaults; destination is the web origin the session is for).
#[derive(Debug, Clone)]
pub struct ProvisionConfig {
    pub destination: String,
    pub graph_mint_url: String,
    pub auth_meta_bootstrap_url: String,
    pub hatch_oidc_app_id: String,
    pub user_agent: Option<String>,
}

impl Default for ProvisionConfig {
    fn default() -> Self {
        ProvisionConfig {
            destination: "https://muse.ai/".to_string(),
            graph_mint_url: "https://meta.graph.meta.com/oidc_callback_uri/"
                .to_string(),
            auth_meta_bootstrap_url:
                "https://auth.meta.com/hatch/session/bootstrap/".to_string(),
            hatch_oidc_app_id: "1302642031697155".to_string(),
            user_agent: None,
        }
    }
}

/// The provisioned web session. The cookie value is for the host to
/// seal immediately; `Debug` never shows it.
pub struct ProvisionedSession {
    pub cookie_name: &'static str,
    pub cookie_value: String,
    pub strategy: &'static str,
    pub cookie_count: usize,
}

impl fmt::Debug for ProvisionedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ProvisionedSession {{ cookie: {}, strategy: {}, cookies: {} }}",
            self.cookie_name, self.strategy, self.cookie_count
        )
    }
}

/// `WebSessionProvisioningFailure` analytics names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvisionFailure {
    MissingCredential,
    StartFailed,
    CodeMintRejected(i64),
    CodeMintFailed,
    CallbackFailed,
    /// Evidence detail: stage/status/error/cookie names only.
    NoSessionCookie(String),
    Transport(&'static str),
    BootstrapRefused,
    BootstrapRejected,
    BootstrapLoginRequired,
    NavigationFailed(&'static str),
}

impl ProvisionFailure {
    pub fn analytics_name(&self) -> &'static str {
        match self {
            ProvisionFailure::MissingCredential => "missing_credential",
            ProvisionFailure::StartFailed => "start_failed",
            ProvisionFailure::CodeMintRejected(_) => "code_mint_http",
            ProvisionFailure::CodeMintFailed => "code_mint_failed",
            ProvisionFailure::CallbackFailed => "callback_failed",
            ProvisionFailure::NoSessionCookie(_) => "no_session_cookie",
            ProvisionFailure::Transport(_) => "transport",
            ProvisionFailure::BootstrapRefused => "bootstrap_refused",
            ProvisionFailure::BootstrapRejected => "bootstrap_rejected",
            ProvisionFailure::BootstrapLoginRequired => "bootstrap_login_required",
            ProvisionFailure::NavigationFailed(_) => "navigation_failed",
        }
    }
    /// `AllowsAuthMetaBootstrap` in the original: only code-mint
    /// failures fall back. Named deviation after the live
    /// `callback_empty_cookie` stop (2026-12-25): a callback that
    /// minted only an empty/clearing `hatch_sess` also falls back —
    /// the credential was accepted, so the auth.meta bootstrap +
    /// silent authorize is the remaining original path to a web
    /// session without asking the owner to re-enter anything.
    fn allows_bootstrap(&self) -> bool {
        matches!(
            self,
            ProvisionFailure::CodeMintRejected(_)
                | ProvisionFailure::CodeMintFailed
                | ProvisionFailure::Transport("code_mint")
                | ProvisionFailure::NoSessionCookie(_)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WebCookie {
    name: String,
    value: String,
    domain: String,
    path: String,
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority)
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn is_meta_domain(domain: &str) -> bool {
    let text = domain.trim_matches('.').to_ascii_lowercase();
    text == "meta.com" || text.ends_with(".meta.com")
}

/// `WebSessionProvisioner.AllowsBearerCredential`: FRL bearer only to
/// https meta.com hosts.
fn allows_bearer(url: &str) -> bool {
    url.to_ascii_lowercase().starts_with("https://")
        && url_host(url).is_some_and(|h| is_meta_domain(&h))
}

fn web_origin(destination: &str) -> &'static str {
    match url_host(destination).as_deref() {
        Some(host) if host == "meta.ai" || host.ends_with(".meta.ai") => {
            "https://agent.meta.ai"
        }
        _ => "https://muse.ai",
    }
}

/// `SessionWire.FormEncode` (ASCII fields; unicode letters are
/// percent-encoded here, a named narrowing — every field this chain
/// sends is a token, URL or JSON with an ASCII destination).
pub fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn form_url_encoded(fields: &[(&str, &str)]) -> String {
    let mut sorted: Vec<(&str, &str)> = fields.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    sorted
        .iter()
        .map(|(k, v)| format!("{}={}", k, form_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) =
                u8::from_str_radix(&value[i + 1..i + 3], 16)
            {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_value(url: &str, name: &str) -> Option<String> {
    let query = url.split('?').nth(1)?.split('#').next()?;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(key) == name {
            return Some(percent_decode(value));
        }
    }
    None
}

/// `SetCookieParser` subset: name=value, Domain (validated against
/// the response host), Path; expiry/secure flags do not change which
/// cookie is the session cookie here.
fn parse_set_cookie(line: &str, response_host: &str) -> Option<WebCookie> {
    let mut parts = line.split(';');
    let first = parts.next()?.trim();
    let (name, value) = first.split_once('=')?;
    let name = name.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let mut domain = response_host.to_string();
    let mut path = "/".to_string();
    for attribute in parts {
        let attribute = attribute.trim();
        let (key, val) = attribute
            .split_once('=')
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim()))
            .unwrap_or_else(|| (attribute.to_ascii_lowercase(), ""));
        match key.as_str() {
            "domain" if !val.is_empty() => {
                let candidate = val.trim_start_matches('.').to_ascii_lowercase();
                if response_host != candidate
                    && !response_host.ends_with(&format!(".{candidate}"))
                {
                    return None;
                }
                domain = format!(".{candidate}");
            }
            "path" if val.starts_with('/') => path = val.to_string(),
            _ => {}
        }
    }
    Some(WebCookie {
        name,
        value: value.trim().to_string(),
        domain,
        path,
    })
}

/// `SetCookieParser.SplitHeader`: a combined header is split at
/// `, name=` boundaries (expires dates contain commas not followed
/// by a cookie name). HTTP/1.1 intermediaries may fold the three
/// hatch cookies into one line; without the split only the first
/// cookie survives.
fn split_set_cookie_header(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b',' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            let name_start = j;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || matches!(bytes[j], b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'))
            {
                j += 1;
            }
            if j > name_start && j < bytes.len() && bytes[j] == b'=' {
                parts.push(&line[start..i]);
                start = name_start;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    parts.push(&line[start..]);
    parts
}

fn cookies_from(response: &AuthHttpResponse, request_url: &str) -> Vec<WebCookie> {
    let host = url_host(request_url).unwrap_or_default();
    response
        .header_values("Set-Cookie")
        .into_iter()
        .flat_map(split_set_cookie_header)
        .filter_map(|line| parse_set_cookie(line, &host))
        .collect()
}

fn cookie_header(cookies: &[WebCookie], host: &str, path: &str) -> Option<String> {
    let pairs: Vec<String> = cookies
        .iter()
        .filter(|cookie| {
            let domain = cookie.domain.trim_start_matches('.');
            (host == domain || host.ends_with(&format!(".{domain}")))
                && path.starts_with(&cookie.path)
        })
        .map(|cookie| format!("{}={}", cookie.name, cookie.value))
        .collect();
    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("; "))
    }
}

fn upsert_cookies(jar: &mut Vec<WebCookie>, fresh: Vec<WebCookie>) {
    for cookie in fresh {
        jar.retain(|old| {
            !(old.name == cookie.name
                && old.domain == cookie.domain
                && old.path == cookie.path)
        });
        jar.push(cookie);
    }
}

struct OidcStart {
    cookies: Vec<WebCookie>,
    state: String,
    challenge: Option<String>,
    method: Option<String>,
    bridge_redirect_uri: String,
    authorize_location: String,
}

const WEB_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const GRAPH_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(20);

fn provision_request(
    method: &str,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> AuthHttpRequest {
    AuthHttpRequest {
        method: method.to_string(),
        url,
        timeout,
        headers,
        body,
    }
}

/// Web-session provisioning over the same transport seam as
/// HatchAuthAPI. Graph mint first; auth.meta bootstrap only on the
/// failures the original allows, driven here as an HTTP form +
/// redirect walk with a cookie jar (the original uses an isolated
/// WebView2 navigation driver — same endpoints, form field and
/// success test: bootstrap host `/oidc/callback` visited, then the
/// silent authorize lands a fresh `hatch_sess`).
pub fn provision_web_session<T: AuthHttpTransport>(
    transport: &mut T,
    frl_access_token: &str,
    config: &ProvisionConfig,
) -> Result<ProvisionedSession, ProvisionFailure> {
    if frl_access_token.is_empty() {
        return Err(ProvisionFailure::MissingCredential);
    }
    let origin = web_origin(&config.destination);
    let start = fetch_oidc_start(transport, origin, config)?;
    match mint_and_redeem(transport, frl_access_token, config, origin, &start) {
        Ok(session) => Ok(session),
        Err(failure) if failure.allows_bootstrap() => {
            match bootstrap_through_auth_meta(
                transport,
                frl_access_token,
                config,
                origin,
                &start,
            ) {
                Ok(session) => Ok(session),
                Err(bootstrap_failure) => Err(match &failure {
                    // Keep both stages in the evidence detail (names
                    // and statuses only) so a repeat stop says where
                    // the cookie was lost on each path.
                    ProvisionFailure::NoSessionCookie(detail) => {
                        ProvisionFailure::NoSessionCookie(format!(
                            "{detail}_bootstrap_{}",
                            bootstrap_failure.analytics_name()
                        ))
                    }
                    _ => bootstrap_failure,
                }),
            }
        }
        Err(failure) => Err(failure),
    }
}

fn fetch_oidc_start<T: AuthHttpTransport>(
    transport: &mut T,
    origin: &str,
    config: &ProvisionConfig,
) -> Result<OidcStart, ProvisionFailure> {
    let url = format!("{origin}/api/oidc/start?return_to=%2F");
    let mut headers = Vec::new();
    if let Some(ua) = &config.user_agent {
        headers.push(("User-Agent".to_string(), ua.clone()));
    }
    let response = transport
        .send(&provision_request(
            "GET",
            url.clone(),
            headers,
            None,
            WEB_REQUEST_TIMEOUT,
        ))
        .map_err(|_| ProvisionFailure::Transport("start"))?;
    let location = response.header("Location");
    let (Some(location), Some(state)) = (
        location.clone(),
        location.as_deref().and_then(|l| query_value(l, "state")),
    ) else {
        return Err(ProvisionFailure::StartFailed);
    };
    let Some(bridge_redirect_uri) = query_value(&location, "redirect_uri") else {
        return Err(ProvisionFailure::StartFailed);
    };
    Ok(OidcStart {
        cookies: cookies_from(&response, &url),
        state,
        challenge: query_value(&location, "code_challenge"),
        method: query_value(&location, "code_challenge_method"),
        bridge_redirect_uri,
        authorize_location: location,
    })
}

fn mint_and_redeem<T: AuthHttpTransport>(
    transport: &mut T,
    frl_access_token: &str,
    config: &ProvisionConfig,
    origin: &str,
    start: &OidcStart,
) -> Result<ProvisionedSession, ProvisionFailure> {
    if !allows_bearer(&config.graph_mint_url) {
        return Err(ProvisionFailure::CodeMintFailed);
    }
    let json_blob = format!("{{\"next_url\":\"{}\"}}", config.destination);
    let mut fields: Vec<(&str, &str)> = vec![
        ("oidc_callback_uri", start.bridge_redirect_uri.as_str()),
        ("app_id", config.hatch_oidc_app_id.as_str()),
        ("json_blob", json_blob.as_str()),
    ];
    let method = start.method.as_deref().unwrap_or("S256");
    if let Some(challenge) = &start.challenge {
        fields.push(("code_challenge", challenge.as_str()));
        fields.push(("code_challenge_method", method));
    }
    let mut headers = vec![
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        (
            "Authorization".to_string(),
            format!("Bearer {frl_access_token}"),
        ),
    ];
    if let Some(ua) = &config.user_agent {
        headers.push(("User-Agent".to_string(), ua.clone()));
    }
    let response = transport
        .send(&provision_request(
            "POST",
            config.graph_mint_url.clone(),
            headers,
            Some(form_url_encoded(&fields).into_bytes()),
            GRAPH_REQUEST_TIMEOUT,
        ))
        .map_err(|_| ProvisionFailure::Transport("code_mint"))?;
    if !(200..300).contains(&response.status_code) {
        return Err(ProvisionFailure::CodeMintRejected(response.status_code));
    }
    let uri = serde_json::from_slice::<serde_json::Value>(&response.body)
        .ok()
        .and_then(|value| {
            value
                .get("uri")
                .and_then(|uri| uri.as_str())
                .map(|uri| uri.to_string())
        });
    let code = uri
        .as_deref()
        .and_then(|uri| query_value(uri, "code"))
        .filter(|code| !code.is_empty())
        .ok_or(ProvisionFailure::CodeMintFailed)?;
    redeem_code(transport, config, origin, &code, start, "graph_mint")
}

fn redeem_code<T: AuthHttpTransport>(
    transport: &mut T,
    config: &ProvisionConfig,
    origin: &str,
    code: &str,
    start: &OidcStart,
    strategy: &'static str,
) -> Result<ProvisionedSession, ProvisionFailure> {
    let url = format!(
        "{origin}/oidc/callback?code={}&state={}",
        form_encode(code),
        form_encode(&start.state)
    );
    let mut headers = Vec::new();
    // Original SendHatchWebAsync sends every start cookie unfiltered;
    // a path/domain filter here can drop the OIDC state cookie and
    // the callback then mints nothing (live no_session_cookie).
    if !start.cookies.is_empty() {
        let cookie = start
            .cookies
            .iter()
            .map(|cookie| format!("{}={}", cookie.name, cookie.value))
            .collect::<Vec<_>>()
            .join("; ");
        headers.push(("Cookie".to_string(), cookie));
    }
    if let Some(ua) = &config.user_agent {
        headers.push(("User-Agent".to_string(), ua.clone()));
    }
    let response = transport
        .send(&provision_request(
            "GET",
            url.clone(),
            headers,
            None,
            WEB_REQUEST_TIMEOUT,
        ))
        .map_err(|_| ProvisionFailure::Transport("callback"))?;
    // The callback may set several `hatch_sess` cookies (a clearing
    // empty one for one domain/path beside the real one — the live
    // `callback_empty_cookie` stop). The original installs all of
    // them in order, so the last non-empty value is the session.
    let mut jar: Vec<WebCookie> = start.cookies.clone();
    let mut seen_names: Vec<String> = Vec::new();
    let mut status = response.status_code;
    let mut location = response.header("Location");
    let mut current_url = url.clone();
    let mut response = response;
    for hop in 0..=5 {
        let cookies = cookies_from(&response, &current_url);
        for cookie in &cookies {
            if !seen_names.contains(&cookie.name) {
                seen_names.push(cookie.name.clone());
            }
        }
        if let Some(cookie) = cookies.iter().rev().find(|cookie| {
            cookie.name.eq_ignore_ascii_case("hatch_sess")
                && !cookie.value.is_empty()
        }) {
            return Ok(ProvisionedSession {
                cookie_name: "hatch_sess",
                cookie_value: cookie.value.clone(),
                strategy,
                cookie_count: cookies
                    .iter()
                    .filter(|cookie| {
                        cookie.name.eq_ignore_ascii_case("hatch_sess")
                    })
                    .count(),
            });
        }
        // No usable session yet: apply cookies to the jar (an empty
        // value is a clearing cookie — delete, as a browser does)
        // and follow a same-origin redirect, at most 5 hops. The
        // original stops at the callback response; following the
        // landing redirect is a named deviation for the live shape
        // where the callback only clears and the landing mints.
        for cookie in cookies {
            if cookie.value.is_empty() {
                jar.retain(|old| {
                    !(old.name.eq_ignore_ascii_case(&cookie.name)
                        && old.domain == cookie.domain
                        && old.path == cookie.path)
                });
            } else {
                upsert_cookies(&mut jar, vec![cookie]);
            }
        }
        if hop == 5 || !(300..400).contains(&status) {
            break;
        }
        let Some(next) = location
            .as_deref()
            .and_then(|location| resolve_location(&current_url, location))
        else {
            break;
        };
        if url_host(&next).as_deref() != url_host(origin).as_deref()
            || !next.to_ascii_lowercase().starts_with("https://")
            || url_path(&next).starts_with("/oidc/callback")
        {
            break;
        }
        let mut headers = Vec::new();
        if let Some(cookie) =
            cookie_header(&jar, &url_host(&next).unwrap_or_default(), &url_path(&next))
        {
            headers.push(("Cookie".to_string(), cookie));
        }
        if let Some(ua) = &config.user_agent {
            headers.push(("User-Agent".to_string(), ua.clone()));
        }
        response = transport
            .send(&provision_request(
                "GET",
                next.clone(),
                headers,
                None,
                WEB_REQUEST_TIMEOUT,
            ))
            .map_err(|_| ProvisionFailure::Transport("callback"))?;
        status = response.status_code;
        location = response.header("Location");
        current_url = next;
    }
    let error = location
        .as_deref()
        .and_then(|location| query_value(location, "error"))
        .unwrap_or_else(|| "none".to_string());
    Err(ProvisionFailure::NoSessionCookie(format!(
        "callback_empty_cookie_http_{}_error_{}_cookies_{}",
        status,
        safe_detail_token(&error),
        if seen_names.is_empty() {
            "none".to_string()
        } else {
            seen_names.join("+")
        }
    )))
}

/// Resolve a possibly-relative redirect Location against its URL.
fn resolve_location(base: &str, location: &str) -> Option<String> {
    if location.starts_with("https://") || location.starts_with("http://") {
        return Some(location.to_string());
    }
    let (scheme, rest) = base.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if let Some(path) = location.strip_prefix("//") {
        return Some(format!("{scheme}://{path}"));
    }
    if location.starts_with('/') {
        return Some(format!("{scheme}://{authority}{location}"));
    }
    let base_path = rest
        .split_once('/')
        .map(|(_, path)| path.split(['?', '#']).next().unwrap_or(""))
        .unwrap_or("");
    let dir = base_path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    Some(format!("{scheme}://{authority}/{dir}/{location}"))
}

fn url_path(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    match rest.split_once('/') {
        Some((_, path)) => format!("/{}", path.split(['?', '#']).next().unwrap_or("")),
        None => "/".to_string(),
    }
}

/// One navigation walk: follow redirects (GET after the first hop)
/// with the jar, at most 10 hops, stopping when `stop` accepts the
/// next URL (the original's driver stop predicate). Returns visited
/// URLs and the final response status.
fn navigate<T: AuthHttpTransport>(
    transport: &mut T,
    config: &ProvisionConfig,
    jar: &mut Vec<WebCookie>,
    first: AuthHttpRequest,
    stop: &dyn Fn(&str) -> bool,
) -> Result<(Vec<String>, i64), ProvisionFailure> {
    let mut visited = Vec::new();
    let mut request = first;
    for _ in 0..10 {
        let host = url_host(&request.url).unwrap_or_default();
        let path = url_path(&request.url);
        if let Some(cookie) = cookie_header(jar, &host, &path) {
            request
                .headers
                .retain(|(name, _)| !name.eq_ignore_ascii_case("Cookie"));
            request.headers.push(("Cookie".to_string(), cookie));
        }
        if let Some(ua) = &config.user_agent {
            if !request
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("User-Agent"))
            {
                request.headers.push(("User-Agent".to_string(), ua.clone()));
            }
        }
        let current_url = request.url.clone();
        let response = transport
            .send(&request)
            .map_err(|_| ProvisionFailure::Transport("bootstrap"))?;
        upsert_cookies(jar, cookies_from(&response, &current_url));
        visited.push(current_url.clone());
        let Some(location) = response.header("Location") else {
            return Ok((visited, response.status_code));
        };
        if !(300..400).contains(&response.status_code) {
            return Ok((visited, response.status_code));
        }
        let Some(next) = resolve_location(&current_url, &location) else {
            return Err(ProvisionFailure::NavigationFailed("bootstrap"));
        };
        if stop(&next) {
            visited.push(next);
            return Ok((visited, response.status_code));
        }
        request = provision_request("GET", next, Vec::new(), None, BOOTSTRAP_TIMEOUT);
    }
    Err(ProvisionFailure::NavigationFailed("bootstrap"))
}

fn bootstrap_through_auth_meta<T: AuthHttpTransport>(
    transport: &mut T,
    frl_access_token: &str,
    config: &ProvisionConfig,
    origin: &str,
    start: &OidcStart,
) -> Result<ProvisionedSession, ProvisionFailure> {
    if !allows_bearer(&config.auth_meta_bootstrap_url) {
        return Err(ProvisionFailure::BootstrapRefused);
    }
    let origin_host = url_host(origin).unwrap_or_default();
    let bootstrap_host =
        url_host(&config.auth_meta_bootstrap_url).unwrap_or_default();
    // Silent authorize URL: the start Location minus prompt=.
    let authorize_url = strip_prompt(&start.authorize_location)
        .ok_or(ProvisionFailure::StartFailed)?;
    let mut jar: Vec<WebCookie> = Vec::new();
    let form = form_url_encoded(&[("frl_access_token", frl_access_token)]);
    let first = provision_request(
        "POST",
        config.auth_meta_bootstrap_url.clone(),
        vec![(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )],
        Some(form.into_bytes()),
        BOOTSTRAP_TIMEOUT,
    );
    let (visited, _) = navigate(transport, config, &mut jar, first, &|url| {
        url_host(url).as_deref() == Some(origin_host.as_str())
    })?;
    let reached_callback = visited.iter().any(|url| {
        url_host(url).as_deref() == Some(bootstrap_host.as_str())
            && url_path(url).starts_with("/oidc/callback")
    });
    if !reached_callback {
        return Err(ProvisionFailure::BootstrapRejected);
    }
    // Install the start cookies, then silent authorize; success is a
    // fresh hatch_sess for the destination in the jar.
    let stale: Vec<String> = jar
        .iter()
        .filter(|cookie| cookie.name.eq_ignore_ascii_case("hatch_sess"))
        .map(|cookie| cookie.value.clone())
        .collect();
    upsert_cookies(&mut jar, start.cookies.clone());
    let authorize = provision_request(
        "GET",
        authorize_url,
        Vec::new(),
        None,
        BOOTSTRAP_TIMEOUT,
    );
    let (visited, _) = navigate(transport, config, &mut jar, authorize, &|url| {
        url_host(url).as_deref() == Some(origin_host.as_str())
            && !url_path(url).starts_with("/oidc/callback")
            && !url_path(url).starts_with("/api/oidc/start")
    })?;
    let fresh: Vec<&WebCookie> = jar
        .iter()
        .filter(|cookie| {
            cookie.name.eq_ignore_ascii_case("hatch_sess")
                && !cookie.value.is_empty()
                && !stale.contains(&cookie.value)
        })
        .collect();
    if let Some(cookie) = fresh.first() {
        return Ok(ProvisionedSession {
            cookie_name: "hatch_sess",
            cookie_value: cookie.value.clone(),
            strategy: "auth_meta_bootstrap",
            cookie_count: fresh.len(),
        });
    }
    let final_host = visited.last().and_then(|url| url_host(url));
    if final_host.as_deref() != Some(origin_host.as_str()) {
        return Err(ProvisionFailure::BootstrapLoginRequired);
    }
    Err(ProvisionFailure::NoSessionCookie(format!(
        "authorize_cookies_{}",
        jar.iter()
            .map(|cookie| cookie.name.as_str())
            .collect::<Vec<_>>()
            .join("+")
    )))
}

fn strip_prompt(location: &str) -> Option<String> {
    if !location.to_ascii_lowercase().starts_with("https://") {
        return None;
    }
    let (base, query) = match location.split_once('?') {
        Some((base, query)) => (base, Some(query)),
        None => (location, None),
    };
    let Some(query) = query else {
        return Some(location.to_string());
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let key = pair.split('=').next().unwrap_or("");
            percent_decode(key) != "prompt"
        })
        .collect();
    if kept.is_empty() {
        Some(base.to_string())
    } else {
        Some(format!("{base}?{}", kept.join("&")))
    }
}

// ---------------------------------------------------------------- driver

/// Host callbacks the driver needs. All values stay on the owner's
/// machine; the seal callback receives the provisioned cookie and
/// must persist it (DPAPI) before returning Ok — the driver reports
/// `Done` only after it succeeds, and the previous sealed session
/// must not be touched before that point (host policy).
pub struct LoginHost {
    /// Persist the provisioned `hatch_sess` (seal + atomic replace).
    /// Error text is a name/kind only, never the value.
    pub seal_session: Box<dyn FnMut(&ProvisionedSession) -> Result<(), String> + Send>,
    /// Persist native credentials (abra/frl) if the host vaults
    /// them; default host may drop them after provisioning.
    pub store_credentials: Box<dyn FnMut(&HatchAuthCredentials) -> Result<(), String> + Send>,
    /// Fresh GUID-shaped id (waterfall / device id minting is the
    /// host's; the driver asks once per attempt).
    pub new_guid: Box<dyn FnMut() -> String + Send>,
    /// Unix milliseconds now (temp-token lifetime, envelope time is
    /// the encryptor's own source).
    pub now_ms: Box<dyn FnMut() -> i64 + Send>,
}

const TEMP_TOKEN_SAFE_LIFETIME_MS: i64 = 9 * 60 * 1000;

struct TempLease {
    token: String,
    password_encryption: Option<PasswordEncryptionKey>,
    minted_at_ms: i64,
}

enum DriverState {
    Contact,
    Otp {
        auth_state: String,
        password_login_available: bool,
        code_sent: Option<bool>,
    },
    Password {
        auth_state: String,
    },
    TwoFactorSelect {
        challenge: TwoFactorChallenge,
    },
    TwoFactorCode {
        challenge: TwoFactorChallenge,
        method_index: usize,
        resend_cooldown_seconds: Option<i64>,
    },
    SelectAccount {
        selection_state: String,
        account_refs: Vec<String>,
        labels: Vec<String>,
    },
    Done {
        strategy: &'static str,
    },
    Stopped(LoginStop),
}

/// The native-login driver. One attempt per instance; construct a
/// fresh one to start over (the original begins a new waterfall).
pub struct NativeLogin<T: AuthHttpTransport, S: AuthEventSink> {
    api: HatchAuthApi<T, S>,
    host: LoginHost,
    provision_config: ProvisionConfig,
    region_hint: Option<String>,
    contact_point: Option<String>,
    lease: Option<TempLease>,
    consent_checked: bool,
    state: DriverState,
    /// Step names visited, oldest first (evidence; names only).
    steps: Vec<&'static str>,
}

impl<T: AuthHttpTransport, S: AuthEventSink> fmt::Debug for NativeLogin<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NativeLogin {{ step: {}, steps: {} }}",
            self.view().step_name(),
            self.steps.len()
        )
    }
}

impl<T: AuthHttpTransport, S: AuthEventSink> NativeLogin<T, S> {
    pub fn new(
        mut api: HatchAuthApi<T, S>,
        host: LoginHost,
        provision_config: ProvisionConfig,
        region_hint: Option<String>,
    ) -> Self {
        // BeginAttempt: fresh waterfall, registration entry login_home.
        let mut host = host;
        api.waterfall_id = Some((host.new_guid)());
        api.reg_entry_point = Some("login_home".to_string());
        NativeLogin {
            api,
            host,
            provision_config,
            region_hint: region_hint.and_then(|region| {
                let region = region.trim().to_ascii_uppercase();
                if region.len() == 2
                    && region.chars().all(|c| c.is_ascii_alphabetic())
                {
                    Some(region)
                } else {
                    None
                }
            }),
            contact_point: None,
            lease: None,
            consent_checked: false,
            state: DriverState::Contact,
            steps: vec!["contact"],
        }
    }

    pub fn view(&self) -> LoginView {
        match &self.state {
            DriverState::Contact => LoginView::Contact,
            DriverState::Otp {
                password_login_available,
                code_sent,
                ..
            } => LoginView::Otp {
                password_login_available: *password_login_available,
                code_sent: *code_sent,
            },
            DriverState::Password { .. } => LoginView::Password,
            DriverState::TwoFactorSelect { challenge } => {
                LoginView::TwoFactorSelect {
                    methods: challenge.methods.iter().map(method_view).collect(),
                }
            }
            DriverState::TwoFactorCode {
                challenge,
                method_index,
                resend_cooldown_seconds,
            } => {
                let method = &challenge.methods[*method_index];
                LoginView::TwoFactorCode {
                    method_type: method.method_type.name(),
                    label: method.label.clone(),
                    code_length: method.code_length,
                    resend_cooldown_seconds: *resend_cooldown_seconds,
                }
            }
            DriverState::SelectAccount { labels, .. } => LoginView::SelectAccount {
                labels: labels.clone(),
            },
            DriverState::Done { strategy } => LoginView::Done {
                strategy,
            },
            DriverState::Stopped(stop) => LoginView::Stopped(stop.clone()),
        }
    }

    /// Step names visited (evidence only).
    pub fn steps(&self) -> &[&'static str] {
        &self.steps
    }

    fn go(&mut self, state: DriverState) -> LoginView {
        self.state = state;
        let view = self.view();
        self.steps.push(view.step_name());
        view
    }

    fn stop(&mut self, stop: LoginStop) -> LoginView {
        self.go(DriverState::Stopped(stop))
    }

    /// Cookie-consent status once, before the first credential call
    /// (the original runs it at Begin; here it waits for the owner's
    /// contact submit). Failure continues without datr, as original.
    fn check_consent_once(&mut self) {
        if self.consent_checked {
            return;
        }
        self.consent_checked = true;
        // Needs-consent dialog is not driven: datr from a
        // no-consent-needed status is captured by the API layer;
        // when consent is needed the chain proceeds without datr
        // (named gap; the original shows the dialog).
        let _ = self.api.cookie_consent_status();
    }

    fn fresh_lease(&mut self) -> Result<(), LoginError> {
        let now = (self.host.now_ms)();
        let fresh = self
            .lease
            .as_ref()
            .is_some_and(|lease| now - lease.minted_at_ms < TEMP_TOKEN_SAFE_LIFETIME_MS);
        if fresh {
            return Ok(());
        }
        let start = self
            .api
            .start(None)
            .map_err(|error| login_error("start", &error))?;
        self.lease = Some(TempLease {
            token: start.access_token,
            password_encryption: start.password_encryption,
            minted_at_ms: now,
        });
        Ok(())
    }

    /// `WithTempTokenAsync`: run `call` with the lease token; on
    /// `session_invalid` re-mint once and replay the same call once.
    /// Any other failure surfaces immediately — credentials are
    /// never re-sent after an evaluated failure.
    fn with_temp_token<R>(
        &mut self,
        step: &'static str,
        mut call: impl FnMut(
            &mut HatchAuthApi<T, S>,
            &str,
            Option<&PasswordEncryptionKey>,
        ) -> AuthResult<R>,
    ) -> Result<R, LoginError> {
        self.fresh_lease()?;
        let (token, key) = {
            let lease = self.lease.as_ref().expect("lease minted above");
            (lease.token.clone(), lease.password_encryption.clone())
        };
        match call(&mut self.api, &token, key.as_ref()) {
            Ok(value) => Ok(value),
            Err(error) if error.is_session_invalid() => {
                self.lease = None;
                self.fresh_lease()?;
                let (token, key) = {
                    let lease = self.lease.as_ref().expect("lease re-minted");
                    (lease.token.clone(), lease.password_encryption.clone())
                };
                call(&mut self.api, &token, key.as_ref())
                    .map_err(|error| login_error(step, &error))
            }
            Err(error) => Err(login_error(step, &error)),
        }
    }

    /// Contact submit: consent check + start + send_otp. Routes to
    /// OTP, password (problem continuation), or a named stop.
    pub fn submit_contact(&mut self, contact_point: &str) -> Result<LoginView, LoginError> {
        if !matches!(self.state, DriverState::Contact) {
            return Err(wrong_step("send_otp"));
        }
        let contact = contact_point.trim().to_string();
        if contact.is_empty() {
            return Err(LoginError {
                step: "send_otp",
                status_code: None,
                problem_type: Some("missingContactPoint".to_string()),
                category: "missingContactPoint",
                retryable_by_owner: true,
            });
        }
        self.contact_point = Some(contact.clone());
        self.check_consent_once();
        let region = self.region_hint.clone();
        // Raw send so the problem continuation (auth_state) survives;
        // with_temp_token's error mapping would drop it.
        self.fresh_lease()?;
        let token = self.lease.as_ref().expect("lease").token.clone();
        let first = self.api.send_otp(
            &contact,
            region.as_deref(),
            None,
            &token,
            true,
            false,
            false,
        );
        let result = match first {
            Err(error) if error.is_session_invalid() => {
                self.lease = None;
                self.fresh_lease()?;
                let token = self.lease.as_ref().expect("lease").token.clone();
                self.api.send_otp(
                    &contact,
                    region.as_deref(),
                    None,
                    &token,
                    true,
                    false,
                    false,
                )
            }
            other => other,
        };
        match result {
            Ok(sent) if sent.sign_up_on_web => {
                Ok(self.stop(LoginStop::SignUpOnWeb))
            }
            Ok(sent) => Ok(self.go(DriverState::Otp {
                auth_state: sent.auth_state,
                password_login_available: sent.password_login_available,
                code_sent: sent.code_sent,
            })),
            Err(error) => {
                if let Some(auth_state) = password_continuation(&error) {
                    return Ok(self.go(DriverState::Password { auth_state }));
                }
                let mapped = login_error("send_otp", &error);
                if mapped.category == "tooManyAttempts" {
                    self.stop(LoginStop::TooManyAttempts);
                }
                Err(mapped)
            }
        }
    }

    /// Resend the OTP (owner action only; original resend echoes
    /// the held auth_state).
    pub fn resend_otp(&mut self) -> Result<LoginView, LoginError> {
        let (auth_state, password_login_available) = match &self.state {
            DriverState::Otp {
                auth_state,
                password_login_available,
                ..
            } => (auth_state.clone(), *password_login_available),
            _ => return Err(wrong_step("send_otp")),
        };
        let contact = self.contact_point.clone().unwrap_or_default();
        let region = self.region_hint.clone();
        let sent = self.with_temp_token("send_otp", |api, token, _| {
            api.send_otp(
                &contact,
                region.as_deref(),
                Some(&auth_state),
                token,
                false,
                false,
                false,
            )
        })?;
        Ok(self.go(DriverState::Otp {
            auth_state: sent.auth_state,
            password_login_available: sent.password_login_available
                || password_login_available,
            code_sent: sent.code_sent,
        }))
    }

    /// "Use password instead" from the OTP screen (same auth_state).
    pub fn use_password_instead(&mut self) -> Result<LoginView, LoginError> {
        match &self.state {
            DriverState::Otp {
                auth_state,
                password_login_available: true,
                ..
            } => {
                let auth_state = auth_state.clone();
                Ok(self.go(DriverState::Password { auth_state }))
            }
            _ => Err(wrong_step("confirm_password")),
        }
    }

    pub fn submit_otp(&mut self, code: &str) -> Result<LoginView, LoginError> {
        let auth_state = match &self.state {
            DriverState::Otp { auth_state, .. } => auth_state.clone(),
            _ => return Err(wrong_step("confirm_otp")),
        };
        let code = code.trim().to_string();
        let outcome = self.with_temp_token("confirm_otp", |api, token, _| {
            api.confirm_otp(&auth_state, &code, token, false)
        });
        self.route_outcome(outcome)
    }

    pub fn submit_password(
        &mut self,
        password: &str,
    ) -> Result<LoginView, LoginError> {
        let auth_state = match &self.state {
            DriverState::Password { auth_state } => auth_state.clone(),
            _ => return Err(wrong_step("confirm_password")),
        };
        if password.is_empty() {
            return Err(LoginError {
                step: "confirm_password",
                status_code: None,
                problem_type: Some("passwordRequired".to_string()),
                category: "other",
                retryable_by_owner: true,
            });
        }
        let password = password.to_string();
        let outcome = self.with_temp_token("confirm_password", |api, token, key| {
            api.confirm_password(&auth_state, &password, key, token, false)
        });
        self.route_outcome(outcome)
    }

    /// Pick a two-factor method by index; SMS sends its code first
    /// (original `ContinueTwoFactorAsync`).
    pub fn choose_two_factor_method(
        &mut self,
        index: usize,
    ) -> Result<LoginView, LoginError> {
        let challenge = match &self.state {
            DriverState::TwoFactorSelect { challenge } => challenge.clone(),
            _ => return Err(wrong_step("two_factor")),
        };
        let Some(method) = challenge.methods.get(index).cloned() else {
            return Err(wrong_step("two_factor"));
        };
        if method.method_type == AuthTwoFactorMethodType::SecurityKey {
            // No webauthn authorizer wired in this driver.
            return Ok(self.stop(LoginStop::SecurityKeyOnly));
        }
        let mut cooldown = None;
        if method.requires_code_send() {
            cooldown = self.with_temp_token(
                "two_factor_send_code",
                |api, token, _| {
                    api.two_factor_send_code(&challenge.state, &method, token)
                },
            )?;
        }
        Ok(self.go(DriverState::TwoFactorCode {
            challenge,
            method_index: index,
            resend_cooldown_seconds: cooldown,
        }))
    }

    pub fn resend_two_factor_code(&mut self) -> Result<LoginView, LoginError> {
        let (challenge, method_index) = match &self.state {
            DriverState::TwoFactorCode {
                challenge,
                method_index,
                ..
            } => (challenge.clone(), *method_index),
            _ => return Err(wrong_step("two_factor_send_code")),
        };
        let method = challenge.methods[method_index].clone();
        if !method.requires_code_send() {
            return Err(LoginError {
                step: "two_factor_send_code",
                status_code: Some(400),
                problem_type: Some("methodDoesNotSupportSend".to_string()),
                category: "methodDoesNotSupportSend",
                retryable_by_owner: false,
            });
        }
        let cooldown = self.with_temp_token("two_factor_send_code", |api, token, _| {
            api.two_factor_send_code(&challenge.state, &method, token)
        })?;
        Ok(self.go(DriverState::TwoFactorCode {
            challenge,
            method_index,
            resend_cooldown_seconds: cooldown,
        }))
    }

    pub fn submit_two_factor_code(
        &mut self,
        code: &str,
    ) -> Result<LoginView, LoginError> {
        let (challenge, method_index) = match &self.state {
            DriverState::TwoFactorCode {
                challenge,
                method_index,
                ..
            } => (challenge.clone(), *method_index),
            _ => return Err(wrong_step("two_factor")),
        };
        let method = challenge.methods[method_index].clone();
        // Recovery codes: whitespace stripped (original
        // NormalizedTwoFactorCode).
        let code: String = if method.method_type
            == AuthTwoFactorMethodType::RecoveryCodes
        {
            code.chars().filter(|c| !c.is_whitespace()).collect()
        } else {
            code.trim().to_string()
        };
        let outcome = self.with_temp_token("two_factor", |api, token, _| {
            api.two_factor(&challenge, &method, &code, token)
        });
        self.route_outcome(outcome)
    }

    pub fn choose_account(&mut self, index: usize) -> Result<LoginView, LoginError> {
        let (selection_state, account_refs) = match &self.state {
            DriverState::SelectAccount {
                selection_state,
                account_refs,
                ..
            } => (selection_state.clone(), account_refs.clone()),
            _ => return Err(wrong_step("select_account")),
        };
        let Some(account_ref) = account_refs.get(index).cloned() else {
            return Err(wrong_step("select_account"));
        };
        let outcome = self.with_temp_token("select_account", |api, token, _| {
            api.select_account(&selection_state, &account_ref, None, token)
        });
        self.route_outcome(outcome)
    }

    fn route_outcome(
        &mut self,
        outcome: Result<LoginOutcome, LoginError>,
    ) -> Result<LoginView, LoginError> {
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                if error.category == "tooManyAttempts" {
                    self.stop(LoginStop::TooManyAttempts);
                }
                return Err(error);
            }
        };
        match outcome {
            LoginOutcome::Session(credentials) => self.complete(credentials),
            LoginOutcome::TwoFactor(challenge) => {
                // Security-key-only without an authorizer stops by
                // name; otherwise the key method is hidden, exactly
                // like UsableTwoFactorChallenge with no authorizer.
                match challenge.without_security_key() {
                    Some(usable) => {
                        Ok(self.go(DriverState::TwoFactorSelect { challenge: usable }))
                    }
                    None => Ok(self.stop(LoginStop::SecurityKeyOnly)),
                }
            }
            LoginOutcome::AccountSelection {
                selection_state,
                account_refs,
                account_labels,
                ..
            } => Ok(self.go(DriverState::SelectAccount {
                selection_state,
                account_refs,
                labels: account_labels,
            })),
            LoginOutcome::Checkpoint { .. } => Ok(self.stop(LoginStop::Checkpoint)),
            LoginOutcome::Reactivation { .. } => {
                Ok(self.stop(LoginStop::Reactivation))
            }
            LoginOutcome::NeedsBirthday { .. } | LoginOutcome::NeedsName { .. } => {
                Ok(self.stop(LoginStop::NeedsRegistration))
            }
            LoginOutcome::ConfirmContactPoint { .. } => {
                Ok(self.stop(LoginStop::ConfirmContactPoint))
            }
            LoginOutcome::PasskeyNtpUpsell { .. } => {
                Ok(self.stop(LoginStop::NeedsRegistration))
            }
            LoginOutcome::LoginRequired => Ok(self.stop(LoginStop::LoginRequired)),
        }
    }

    /// Session credentials -> provision `hatch_sess` -> host seal.
    /// The previous sealed session is untouched until the seal
    /// callback runs with a provisioned cookie.
    fn complete(
        &mut self,
        credentials: HatchAuthCredentials,
    ) -> Result<LoginView, LoginError> {
        self.steps.push("session");
        if let Err(name) = (self.host.store_credentials)(&credentials) {
            return Err(LoginError {
                step: "provision",
                status_code: None,
                problem_type: Some(safe_problem_type(Some(&name)).unwrap_or_default()),
                category: "other",
                retryable_by_owner: false,
            });
        }
        let provisioned = provision_web_session(
            &mut self.api.transport,
            &credentials.frl_access_token,
            &self.provision_config,
        );
        let provisioned = match provisioned {
            Ok(provisioned) => provisioned,
            Err(failure) => {
                let detail = match &failure {
                    ProvisionFailure::NoSessionCookie(detail) => {
                        format!("no_session_cookie:{detail}")
                    }
                    other => other.analytics_name().to_string(),
                };
                let view = self.stop(LoginStop::ProvisioningFailed(detail));
                return Ok(view);
            }
        };
        self.steps.push("provisioned");
        if let Err(name) = (self.host.seal_session)(&provisioned) {
            return Err(LoginError {
                step: "provision",
                status_code: None,
                problem_type: Some(safe_problem_type(Some(&name)).unwrap_or_default()),
                category: "other",
                retryable_by_owner: false,
            });
        }
        self.steps.push("sealed");
        Ok(self.go(DriverState::Done {
            strategy: provisioned.strategy,
        }))
    }
}

impl<S: AuthEventSink> NativeLogin<ScriptedTransport, S> {
    /// Recorded mock request lines (`METHOD host/path`, evidence).
    pub fn mock_requests(&self) -> &[String] {
        &self.api.transport.requests
    }
}

fn method_view(method: &TwoFactorMethod) -> TwoFactorMethodView {
    TwoFactorMethodView {
        method_type: method.method_type.name(),
        label: method.label.clone(),
        display_contact_point: method.display_contact_point.clone(),
        code_length: method.code_length,
        requires_code_send: method.requires_code_send(),
    }
}

fn wrong_step(step: &'static str) -> LoginError {
    LoginError {
        step,
        status_code: None,
        problem_type: Some("wrong_step".to_string()),
        category: "other",
        retryable_by_owner: false,
    }
}

/// `AuthException.PasswordLoginContinuation` +
/// `FailedSendPasswordContinuation`.
fn password_continuation(error: &AuthApiError) -> Option<String> {
    let problem = error.problem.as_ref()?;
    let category = error_category(problem.problem_type.as_deref());
    let auth_state = problem
        .auth_state
        .as_deref()
        .filter(|state| !state.is_empty())?;
    if routes_to_password(category) {
        return Some(auth_state.to_string());
    }
    if category == "loginCodeSendFailed"
        && problem.password_login_available == Some(true)
    {
        return Some(auth_state.to_string());
    }
    None
}

/// Environment for the live driver: original UA composition
/// (`HatchWindows/<version> (Windows NT <major>.<minor>; Win64; x64)
/// [FBAN/EndoForWindows;...]`, `AuthEnvironmentDefaults` +
/// `MobileConfigUserAgent`) with host-supplied version/OS/locale.
/// App version is the ported client's `7.19.0.0`.
pub fn live_environment(
    device_id: String,
    os_major: u32,
    os_minor: u32,
    os_build: u32,
    locale: &str,
) -> AuthEnvironment {
    let user_agent = format!(
        "HatchWindows/7.19.0.0 (Windows NT {os_major}.{os_minor}; Win64; x64) \
         [FBAN/EndoForWindows;FBAV/7.19.0.0;FBBV/0;FBDV/PC;FBMD/PC;FBSN/Windows;\
         FBSV/{os_major}.{os_minor}.{os_build};FBSS/1;FBCR/;FBID/desktop;\
         FBLC/{locale};FBOP/0]"
    );
    AuthEnvironment::new(user_agent, device_id)
}

// ------------------------------------------------------------ mock (tests)

/// Scripted transport for offline tests and the app's mock dry-run:
/// responses matched by method + URL path (query ignored), requests
/// recorded as `METHOD host/path` lines only — never query, headers
/// or bodies, so evidence cannot carry a secret. Unmatched requests
/// get a 404 problem and are recorded with a `!` prefix.
pub struct ScriptedTransport {
    routes: std::collections::VecDeque<(String, String, AuthHttpResponse)>,
    pub requests: Vec<String>,
}

impl ScriptedTransport {
    pub fn new() -> Self {
        ScriptedTransport {
            routes: std::collections::VecDeque::new(),
            requests: Vec::new(),
        }
    }

    pub fn route(
        mut self,
        method: &str,
        path: &str,
        status: i64,
        body: &str,
    ) -> Self {
        self.routes.push_back((
            method.to_string(),
            path.to_string(),
            AuthHttpResponse::new(status, body.as_bytes().to_vec()),
        ));
        self
    }

    pub fn route_headers(
        mut self,
        method: &str,
        path: &str,
        status: i64,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Self {
        let mut response =
            AuthHttpResponse::new(status, body.as_bytes().to_vec());
        response.headers = headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        self.routes
            .push_back((method.to_string(), path.to_string(), response));
        self
    }
}

impl Default for ScriptedTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthHttpTransport for ScriptedTransport {
    fn send(
        &mut self,
        request: &AuthHttpRequest,
    ) -> AuthResult<AuthHttpResponse> {
        let host = url_host(&request.url).unwrap_or_default();
        let path = url_path(&request.url);
        let position = self
            .routes
            .iter()
            .position(|(method, route_path, _)| {
                method == &request.method && route_path == &path
            });
        match position {
            Some(index) => {
                self.requests
                    .push(format!("{} {}{}", request.method, host, path));
                Ok(self.routes.remove(index).expect("route").2)
            }
            None => {
                self.requests
                    .push(format!("!{} {}{}", request.method, host, path));
                Ok(AuthHttpResponse::new(
                    404,
                    br#"{"type":"invalidRequest","title":"unscripted"}"#
                        .to_vec(),
                ))
            }
        }
    }
}

const SYNTHETIC_START: &str = r#"{"access_token":"synthetic-temp-token","id_for_aymh":"synthetic-aymh","password_encryption":{"key_id":7,"public_key":"e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"},"tos":{"version":"synthetic"}}"#;
const SYNTHETIC_SESSION: &str = r#"{"abra_access_token":"synthetic-abra","abra_user_id":"synthetic-abra-id","frl_access_token":"synthetic-frl","frl_account_id":"synthetic-frl-id","refresh_token":"synthetic-refresh"}"#;
const SYNTHETIC_SEND_OTP: &str = r#"{"auth_state":"synthetic-auth-state","password_login_available":true,"flow":"login","code_sent":true,"has_muse_account":true}"#;

fn synthetic_prefix() -> ScriptedTransport {
    ScriptedTransport::new()
        .route(
            "POST",
            "/hatch/consent",
            200,
            r#"{"needs_cookie_consent":false,"datr":"synthetic_datr-1"}"#,
        )
        .route("POST", "/hatch/auth/start", 200, SYNTHETIC_START)
}

fn synthetic_provision(transport: ScriptedTransport) -> ScriptedTransport {
    transport
        .route_headers(
            "GET",
            "/api/oidc/start",
            302,
            &[
                (
                    "Location",
                    "https://auth.muse.ai/oidc/muse/authorize?state=synthetic-state&redirect_uri=https%3A%2F%2Fmeta.graph.meta.com%2Foidc_callback_uri%2F&code_challenge=synthetic-challenge&code_challenge_method=S256",
                ),
                ("Set-Cookie", "oidc_state=synthetic; Path=/; Secure; HttpOnly"),
            ],
            "",
        )
        .route(
            "POST",
            "/oidc_callback_uri/",
            200,
            r#"{"uri":"https://muse.ai/oidc/callback?code=synthetic-code"}"#,
        )
        .route_headers(
            "GET",
            "/oidc/callback",
            302,
            &[
                ("Location", "https://muse.ai/"),
                (
                    "Set-Cookie",
                    "hatch_sess=synthetic-session-cookie-value; Domain=.muse.ai; Path=/; Secure; HttpOnly; SameSite=Lax",
                ),
            ],
            "",
        )
}

/// Full synthetic chain: contact -> OTP -> session -> graph-mint
/// provisioning. Used by tests and the app's `--login-mock` dry-run.
pub fn synthetic_happy_otp() -> ScriptedTransport {
    synthetic_provision(
        synthetic_prefix()
            .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
            .route("POST", "/hatch/auth/confirm_otp", 200, SYNTHETIC_SESSION),
    )
}

/// Live no_session_cookie shape: start state cookie scoped to
/// /api and callback folding hatch_gw+hatch_sess into one
/// Set-Cookie line with an Expires comma.
pub fn synthetic_combined_cookies() -> ScriptedTransport {
    synthetic_prefix()
        .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
        .route("POST", "/hatch/auth/confirm_otp", 200, SYNTHETIC_SESSION)
        .route_headers(
            "GET",
            "/api/oidc/start",
            302,
            &[
                (
                    "Location",
                    "https://auth.muse.ai/oidc/muse/authorize?state=synthetic-state&redirect_uri=https%3A%2F%2Fmeta.graph.meta.com%2Foidc_callback_uri%2F",
                ),
                ("Set-Cookie", "oidc_state=synthetic; Path=/api; Secure; HttpOnly"),
            ],
            "",
        )
        .route(
            "POST",
            "/oidc_callback_uri/",
            200,
            r#"{"uri":"https://muse.ai/oidc/callback?code=synthetic-code"}"#,
        )
        .route_headers(
            "GET",
            "/oidc/callback",
            302,
            &[
                ("Location", "https://muse.ai/"),
                (
                    "Set-Cookie",
                    "hatch_gw=synthetic-gw; Domain=.muse.ai; Path=/; Expires=Wed, 21 Oct 2027 07:28:00 GMT; Secure, hatch_sess=synthetic-combined; Domain=.muse.ai; Path=/; Secure; HttpOnly",
                ),
            ],
            "",
        )
}


/// Live `callback_empty_cookie` shape, variant A: the callback sets
/// a clearing empty `hatch_sess` beside the real one.
pub fn synthetic_callback_clearing_then_real() -> ScriptedTransport {
    synthetic_prefix()
        .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
        .route("POST", "/hatch/auth/confirm_otp", 200, SYNTHETIC_SESSION)
        .route_headers(
            "GET",
            "/api/oidc/start",
            302,
            &[
                (
                    "Location",
                    "https://auth.muse.ai/oidc/muse/authorize?state=synthetic-state&redirect_uri=https%3A%2F%2Fmeta.graph.meta.com%2Foidc_callback_uri%2F",
                ),
                ("Set-Cookie", "oidc_state=synthetic; Path=/; Secure; HttpOnly"),
            ],
            "",
        )
        .route(
            "POST",
            "/oidc_callback_uri/",
            200,
            r#"{"uri":"https://muse.ai/oidc/callback?code=synthetic-code"}"#,
        )
        .route_headers(
            "GET",
            "/oidc/callback",
            302,
            &[
                ("Location", "https://muse.ai/"),
                (
                    "Set-Cookie",
                    "hatch_sess=; Domain=.muse.ai; Path=/; Max-Age=0; Secure; HttpOnly",
                ),
                (
                    "Set-Cookie",
                    "hatch_sess=synthetic-real-after-clearing; Domain=.muse.ai; Path=/; Secure; HttpOnly",
                ),
            ],
            "",
        )
}

/// Live `callback_empty_cookie` shape, variant B: the callback only
/// clears, the landing mints nothing, and provisioning falls back
/// to the auth.meta bootstrap + silent authorize.
pub fn synthetic_callback_empty_then_bootstrap() -> ScriptedTransport {
    synthetic_prefix()
        .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
        .route("POST", "/hatch/auth/confirm_otp", 200, SYNTHETIC_SESSION)
        .route_headers(
            "GET",
            "/api/oidc/start",
            302,
            &[
                (
                    "Location",
                    "https://auth.muse.ai/oidc/muse/authorize?state=synthetic-state&redirect_uri=https%3A%2F%2Fmeta.graph.meta.com%2Foidc_callback_uri%2F&prompt=login",
                ),
                ("Set-Cookie", "oidc_state=synthetic; Path=/; Secure"),
            ],
            "",
        )
        .route(
            "POST",
            "/oidc_callback_uri/",
            200,
            r#"{"uri":"https://muse.ai/oidc/callback?code=synthetic-code"}"#,
        )
        .route_headers(
            "GET",
            "/oidc/callback",
            302,
            &[
                ("Location", "https://muse.ai/"),
                (
                    "Set-Cookie",
                    "hatch_sess=; Domain=.muse.ai; Path=/; Max-Age=0; Secure; HttpOnly",
                ),
            ],
            "",
        )
        .route("GET", "/", 200, "<html>landing</html>")
        .route_headers(
            "POST",
            "/hatch/session/bootstrap/",
            302,
            &[
                (
                    "Location",
                    "https://auth.meta.com/oidc/callback?code=synthetic",
                ),
                (
                    "Set-Cookie",
                    "auth_meta=synthetic; Domain=.meta.com; Path=/; Secure",
                ),
            ],
            "",
        )
        .route_headers(
            "GET",
            "/oidc/callback",
            302,
            &[("Location", "https://muse.ai/")],
            "",
        )
        .route_headers(
            "GET",
            "/oidc/muse/authorize",
            302,
            &[(
                "Location",
                "https://muse.ai/oidc/callback?code=synthetic2&state=synthetic-state",
            )],
            "",
        )
        .route_headers(
            "GET",
            "/oidc/callback",
            302,
            &[
                ("Location", "https://muse.ai/"),
                (
                    "Set-Cookie",
                    "hatch_sess=synthetic-bootstrap-cookie; Domain=.muse.ai; Path=/; Secure; HttpOnly",
                ),
            ],
            "",
        )
}

/// Synthetic chain with SMS two-factor after the OTP confirm.
pub fn synthetic_two_factor() -> ScriptedTransport {
    synthetic_provision(
        synthetic_prefix()
            .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
            .route(
                "POST",
                "/hatch/auth/confirm_otp",
                200,
                r#"{"two_factor_required":true,"two_factor_state":"synthetic-2fa-state","two_factor_methods":[{"method_id":"synthetic-sms","method_type":"SMS","label":"SMS","display_contact_point":"+380•••1234","code_length":6},{"method_id":"synthetic-totp","method_type":"TOTP","label":"Authenticator","code_length":6}]}"#,
            )
            .route(
                "POST",
                "/hatch/auth/two_factor/send_code",
                200,
                r#"{"resend_cooldown_seconds":30}"#,
            )
            .route("POST", "/hatch/auth/two_factor", 200, SYNTHETIC_SESSION),
    )
}

/// Named synthetic scenarios for `cases/native-login.jsonl` replay
/// and the app's mock dry-run. All values synthetic.
pub fn synthetic_scenario(name: &str) -> Option<ScriptedTransport> {
    let transport = match name {
        "happy_otp_graph_mint" | "no_network_before_contact" => {
            synthetic_happy_otp()
        }
        "combined_set_cookie_unfiltered_start" => synthetic_combined_cookies(),
        "callback_clearing_then_real" => {
            synthetic_callback_clearing_then_real()
        }
        "callback_empty_then_bootstrap" => {
            synthetic_callback_empty_then_bootstrap()
        }
        "two_factor_sms" => synthetic_two_factor(),
        "wrong_otp_then_owner_retry" => synthetic_provision(
            synthetic_prefix()
                .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
                .route(
                    "POST",
                    "/hatch/auth/confirm_otp",
                    400,
                    r#"{"type":"invalidCode","title":"Invalid Code"}"#,
                )
                .route("POST", "/hatch/auth/confirm_otp", 200, SYNTHETIC_SESSION),
        ),
        "too_many_attempts_stop" => synthetic_prefix()
            .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
            .route(
                "POST",
                "/hatch/auth/confirm_otp",
                429,
                r#"{"type":"tooManyAttempts","title":"Too many"}"#,
            ),
        "send_otp_routes_to_password" => synthetic_provision(
            synthetic_prefix()
                .route(
                    "POST",
                    "/hatch/auth/send_otp",
                    400,
                    r#"{"type":"contactPointRequiresPasswordLogin","auth_state":"synthetic-pw-state"}"#,
                )
                .route(
                    "POST",
                    "/hatch/auth/confirm_password",
                    200,
                    SYNTHETIC_SESSION,
                ),
        ),
        "password_instead_from_otp" => synthetic_provision(
            synthetic_prefix()
                .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
                .route(
                    "POST",
                    "/hatch/auth/confirm_password",
                    200,
                    SYNTHETIC_SESSION,
                ),
        ),
        "session_invalid_replay_once" => synthetic_provision(
            synthetic_prefix()
                .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
                .route(
                    "POST",
                    "/hatch/auth/confirm_otp",
                    401,
                    r#"{"type":"session_invalid"}"#,
                )
                .route("POST", "/hatch/auth/start", 200, SYNTHETIC_START)
                .route("POST", "/hatch/auth/confirm_otp", 200, SYNTHETIC_SESSION),
        ),
        "checkpoint_stop" => synthetic_prefix()
            .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
            .route(
                "POST",
                "/hatch/auth/confirm_otp",
                200,
                r#"{"checkpoint_required":true,"checkpoint_url":"https://auth.meta.com/checkpoint/synthetic"}"#,
            ),
        "account_selection" => synthetic_provision(
            synthetic_prefix()
                .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
                .route(
                    "POST",
                    "/hatch/auth/confirm_otp",
                    200,
                    r#"{"account_selection_required":true,"selection_state":"synthetic-selection","accounts":[{"account_ref":"a0","profiles":[{"display_name":"Synthetic One"}]},{"account_ref":"a1","profiles":[{"display_name":"Synthetic Two"}]}]}"#,
                )
                .route(
                    "POST",
                    "/hatch/auth/select_account",
                    200,
                    SYNTHETIC_SESSION,
                ),
        ),
        "provisioning_failure_no_seal" => synthetic_prefix()
            .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
            .route("POST", "/hatch/auth/confirm_otp", 200, SYNTHETIC_SESSION)
            .route_headers(
                "GET",
                "/api/oidc/start",
                302,
                &[(
                    "Location",
                    "https://auth.muse.ai/oidc/muse/authorize?state=synthetic-state&redirect_uri=https%3A%2F%2Fmeta.graph.meta.com%2Foidc_callback_uri%2F",
                )],
                "",
            )
            .route("POST", "/oidc_callback_uri/", 403, "{}")
            .route_headers(
                "POST",
                "/hatch/session/bootstrap/",
                302,
                &[("Location", "https://auth.meta.com/login")],
                "",
            )
            .route("GET", "/login", 200, "<html>login</html>"),
        "bootstrap_fallback" => synthetic_prefix()
            .route("POST", "/hatch/auth/send_otp", 200, SYNTHETIC_SEND_OTP)
            .route("POST", "/hatch/auth/confirm_otp", 200, SYNTHETIC_SESSION)
            .route_headers(
                "GET",
                "/api/oidc/start",
                302,
                &[
                    (
                        "Location",
                        "https://auth.muse.ai/oidc/muse/authorize?state=synthetic-state&redirect_uri=https%3A%2F%2Fmeta.graph.meta.com%2Foidc_callback_uri%2F&prompt=login",
                    ),
                    ("Set-Cookie", "oidc_state=synthetic; Path=/; Secure"),
                ],
                "",
            )
            .route("POST", "/oidc_callback_uri/", 500, "{}")
            .route_headers(
                "POST",
                "/hatch/session/bootstrap/",
                302,
                &[
                    (
                        "Location",
                        "https://auth.meta.com/oidc/callback?code=synthetic",
                    ),
                    (
                        "Set-Cookie",
                        "auth_meta=synthetic; Domain=.meta.com; Path=/; Secure",
                    ),
                ],
                "",
            )
            .route_headers(
                "GET",
                "/oidc/callback",
                302,
                &[("Location", "https://muse.ai/")],
                "",
            )
            .route_headers(
                "GET",
                "/oidc/muse/authorize",
                302,
                &[(
                    "Location",
                    "https://muse.ai/oidc/callback?code=synthetic2&state=synthetic-state",
                )],
                "",
            )
            .route_headers(
                "GET",
                "/oidc/callback",
                302,
                &[
                    ("Location", "https://muse.ai/"),
                    (
                        "Set-Cookie",
                        "hatch_sess=synthetic-bootstrap-cookie; Domain=.muse.ai; Path=/; Secure; HttpOnly",
                    ),
                ],
                "",
            ),
        "sign_up_on_web_stop" => synthetic_prefix().route(
            "POST",
            "/hatch/auth/send_otp",
            200,
            r#"{"registration_state":"sign_up_on_web"}"#,
        ),
        _ => return None,
    };
    Some(transport)
}
