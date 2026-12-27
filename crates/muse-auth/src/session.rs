//! Post-login session layer: activation onboarding, web-session
//! provisioning, ABRA refresh budget, OIDC, DPAPI vault inventory and
//! logout sequence.
//!
//! Source: docs/INVENTORY-NATIVE.md §3.3 (SSO/ABRA/OIDC, provisioning,
//! AuthLoginPhase, logout), §3.4 (Activation), §9 (DPAPI vault).
//! Names and rules only — no token, cookie or credential value ever
//! enters this crate; the vault model lists service/key *names*.

use crate::AuthLoginPhase;

/// Activation (post-login onboarding) screens by name (inventory §3.4;
/// `Activation*` in Auth ~90 types + Auth.UI). ⚠ Exact enum member names
/// are not recorded — these are the recorded screen topics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationScreen {
    Age,
    AgeBlocked,
    Name,
    Disclosure,
    Nda,
    InviteCode,
    Waitlist,
    /// Subscription card checkout (3DS).
    CardCheckout,
    ConfidentialVmChoice,
    ConfidentialVmOffer,
    Verification,
    WebAgeCheck,
    WebHandoff,
    LoadFailure,
    Unavailable,
    Confetti,
    Toast,
}

impl ActivationScreen {
    pub const ALL: [ActivationScreen; 17] = [
        ActivationScreen::Age,
        ActivationScreen::AgeBlocked,
        ActivationScreen::Name,
        ActivationScreen::Disclosure,
        ActivationScreen::Nda,
        ActivationScreen::InviteCode,
        ActivationScreen::Waitlist,
        ActivationScreen::CardCheckout,
        ActivationScreen::ConfidentialVmChoice,
        ActivationScreen::ConfidentialVmOffer,
        ActivationScreen::Verification,
        ActivationScreen::WebAgeCheck,
        ActivationScreen::WebHandoff,
        ActivationScreen::LoadFailure,
        ActivationScreen::Unavailable,
        ActivationScreen::Confetti,
        ActivationScreen::Toast,
    ];
}

/// Admission surface names (inventory §3.4).
pub const ADMISSION_METHOD_PREFIX: &str = "hatch.onboarding.access.";
pub const ADMISSION_ACCESS_PATH: &str = "muse.ai/access";
pub const ADMISSION_VERIFICATION_PATH: &str = "muse.ai/access/verification";

/// Web-session provisioning strategies (inventory §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisioningStrategy {
    /// Graph mint via `meta.graph.meta.com/webview_tokens_query`.
    GraphMint,
    /// Bootstrap via `auth.meta.com/hatch/session/bootstrap/`.
    Bootstrap,
    /// OIDC code redeem.
    OidcCodeRedeem,
}

impl ProvisioningStrategy {
    pub const ALL: [ProvisioningStrategy; 3] = [
        ProvisioningStrategy::GraphMint,
        ProvisioningStrategy::Bootstrap,
        ProvisioningStrategy::OidcCodeRedeem,
    ];

    pub fn endpoint(self) -> &'static str {
        match self {
            ProvisioningStrategy::GraphMint => {
                "meta.graph.meta.com/webview_tokens_query"
            }
            ProvisioningStrategy::Bootstrap => {
                "auth.meta.com/hatch/session/bootstrap/"
            }
            ProvisioningStrategy::OidcCodeRedeem => "auth.muse.ai/oidc/muse/",
        }
    }
}

/// Session cookies by name; attributes Secure/HttpOnly/SameSite=Lax,
/// mirrored muse.ai <-> agent.meta.ai, hard validation (inventory §3.3).
pub const SESSION_COOKIES: [&str; 3] = ["hatch_sess", "hatch_gw", "hatch_vml"];
pub const SESSION_COOKIE_ATTRIBUTES: [&str; 3] = ["Secure", "HttpOnly", "SameSite=Lax"];
pub const SESSION_COOKIE_MIRROR_HOSTS: [&str; 2] = ["muse.ai", "agent.meta.ai"];

/// SSO/ABRA/OIDC endpoints by name (inventory §3.3). Hosts/paths only.
pub mod endpoints {
    pub const NATIVE_SSO_CONFIRM: &str = "auth.meta.com/native_sso/confirm/";
    pub const WEBVIEW_BLOBS_DECRYPT: &str =
        "meta.graph.meta.com/webview_blobs_decrypt";
    pub const ABRA_EXCHANGE: &str = "api.meta.ai/proton/login";
    pub const OIDC_ISSUER: &str = "auth.muse.ai/oidc/muse/";
    pub const OIDC_CALLBACK: &str = "muse.ai/oidc/callback";
    /// OIDC silent authorize uses PKCE.
    pub const OIDC_PKCE: bool = true;
    /// Auth transport carries a `datr` cookie, waterfallId, regEntryPoint.
    pub const TRANSPORT_FIELDS: [&str; 3] = ["datr", "waterfallId", "regEntryPoint"];
}

/// ABRA refresh-token mint budget: background mints at most 6 per hour;
/// rotation returns both new tokens; 401/403 wipes the stored token
/// (inventory §3.3). Timestamps are caller-supplied milliseconds.
pub const ABRA_BACKGROUND_MINTS_PER_HOUR: usize = 6;

#[derive(Debug, Clone, Default)]
pub struct AbraMintBudget {
    background_mints_ms: Vec<i64>,
    pub token_wiped: bool,
}

impl AbraMintBudget {
    pub fn new() -> Self {
        Self::default()
    }

    /// Foreground mints are not budgeted; background mints are capped.
    pub fn try_mint(&mut self, now_ms: i64, background: bool) -> bool {
        if self.token_wiped {
            return false;
        }
        if !background {
            return true;
        }
        self.background_mints_ms
            .retain(|t| now_ms - *t < 3_600_000);
        if self.background_mints_ms.len() >= ABRA_BACKGROUND_MINTS_PER_HOUR {
            return false;
        }
        self.background_mints_ms.push(now_ms);
        true
    }

    /// 401/403 on refresh erases the token; other statuses do not.
    pub fn on_refresh_status(&mut self, status: u16) {
        if status == 401 || status == 403 {
            self.token_wiped = true;
        }
    }
}

/// `AuthLoginPhase` transition rule (inventory §3.3): Idle ->
/// RequestingTokens -> Exchanging -> AccountAction, failure from any
/// active phase, reset to Idle only from Failed/AccountAction.
/// ⚠ Edges inferred from phase names; the machine in lib.rs drives
/// Idle/RequestingTokens/Failed today.
pub fn login_phase_transition(from: AuthLoginPhase, to: AuthLoginPhase) -> bool {
    use AuthLoginPhase as P;
    matches!(
        (from, to),
        (P::Idle, P::RequestingTokens)
            | (P::RequestingTokens, P::Exchanging)
            | (P::Exchanging, P::AccountAction)
            | (P::RequestingTokens | P::Exchanging | P::AccountAction, P::Failed)
            | (P::Failed | P::AccountAction, P::Idle)
    )
}

// ---- DPAPI vault inventory (inventory §9) ----

/// Vault services by name (15). Values are never modelled.
pub const VAULT_SERVICES: [&str; 15] = [
    "muse.auth.tokens",
    "muse.auth.remembered-device",
    "muse.auth.saved-account-nonces",
    "muse.cvm.secret",
    "muse.cvm.claim",
    "muse.cvm.downgrade",
    "muse.cvm.eligibility",
    "muse.cvm.migration",
    "muse.cvm.migration-notice",
    "muse.cvm.switch",
    "muse.cvm.vm-classifications",
    "muse.cvm.provisioning-pins",
    "muse.cvm.pin-handoff",
    "muse.cvm.chip-selection-budget",
    "muse.cvm.cold-lease",
];

/// Keys inside `muse.auth.tokens`, by name (inventory §9).
pub const AUTH_TOKEN_KEYS: [&str; 7] = [
    "frl_token",
    "abra_token",
    "hatch_vm_sessions",
    "vaulted_cookies",
    "native_credentials_v1",
    "renewed_cookie_session_v1",
    "revocation_tombstones",
];
// ⚠ Inventory wording: "frl/abra токены и id, hatch_vm_sessions,
// vaulted_cookies, native_credentials_v1, renewed_cookie_session_v1,
// revocation/logout-owed tombstones" — exact key strings for the frl/abra
// pair and the tombstones are not recorded; the last three above are.

/// Vault layout names: files under `<LocalFolder>\auth\`, staging
/// `.staging-*`, quarantine `.quarantine`, `transaction.lock`.
pub const VAULT_DIR: &str = "auth";
pub const VAULT_STAGING_PREFIX: &str = ".staging-";
pub const VAULT_QUARANTINE: &str = ".quarantine";
pub const VAULT_TRANSACTION_LOCK: &str = "transaction.lock";
/// Original mechanism: WinRT `DataProtectionProvider("LOCAL=user")`, no
/// entropy, no app binding — any process of the same user can decrypt.
/// For the port this is a floor, not a model (inventory §9).
pub const VAULT_PROTECTION_DESCRIPTOR: &str = "LOCAL=user";

// ---- Passkey platform surface (inventory §3.3) ----

/// Direct `webauthn.dll` P/Invoke surface: 8 imports in Root; the named
/// operations are MakeCredential / GetAssertion / platform credential
/// list / IsUserVerifyingPlatformAuthenticatorAvailable. Enrollment and
/// upsell happen after login.
pub const WEBAUTHN_PINVOKE_COUNT: usize = 8;
pub const WEBAUTHN_OPERATIONS: [&str; 4] = [
    "MakeCredential",
    "GetAssertion",
    "platform credential list",
    "IsUserVerifyingPlatformAuthenticatorAvailable",
];

// ---- Logout sequence (inventory §3.3) ----

/// Logout steps in recorded order: revocation, purge owed, sign-out
/// survivors, clear WebView2 website data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutStep {
    Revocation,
    PurgeOwed,
    SignOutSurvivors,
    ClearWebViewData,
}

impl LogoutStep {
    pub const ALL: [LogoutStep; 4] = [
        LogoutStep::Revocation,
        LogoutStep::PurgeOwed,
        LogoutStep::SignOutSurvivors,
        LogoutStep::ClearWebViewData,
    ];

    pub fn name(self) -> &'static str {
        match self {
            LogoutStep::Revocation => "revocation",
            LogoutStep::PurgeOwed => "purge_owed",
            LogoutStep::SignOutSurvivors => "sign_out_survivors",
            LogoutStep::ClearWebViewData => "clear_webview_data",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }
}

/// Logout progress: steps must complete in order; skipping ahead is
/// refused (a half-logout that clears cookies before revocation would
/// strand the revocation owed tombstone).
#[derive(Debug, Clone, Default)]
pub struct LogoutSequence {
    done: usize,
}

impl LogoutSequence {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next(&self) -> Option<LogoutStep> {
        LogoutStep::ALL.get(self.done).copied()
    }

    pub fn complete(&mut self, step: LogoutStep) -> bool {
        if self.next() == Some(step) {
            self.done += 1;
            true
        } else {
            false
        }
    }

    pub fn is_done(&self) -> bool {
        self.done == LogoutStep::ALL.len()
    }
}

/// Age-gate attempt counter (registration keeps an underage attempt
/// count, inventory §3.3). No limit is recorded — none invented; the
/// counter only counts.
#[derive(Debug, Clone, Default)]
pub struct AgeGateAttempts {
    pub underage_attempts: u32,
}

impl AgeGateAttempts {
    pub fn record_underage(&mut self) -> u32 {
        self.underage_attempts += 1;
        self.underage_attempts
    }
}
