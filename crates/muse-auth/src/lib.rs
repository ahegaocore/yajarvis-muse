//! Native login of the original as a finite-state machine.
//!
//! Source: docs/INVENTORY-NATIVE.md §3 — `NativeAuthStep` (18 steps),
//! `NativeAuthScreenKind` (17 screens), `NativeAuthDialogKind` (10 dialogs),
//! `HatchAuthAPI` (25 methods), OTP / password / passkey / 2FA / SSO
//! branches by name. Outcomes are gated by endpoint: the client will not
//! accept an unexpected next step from the server (§3.2), which is exactly
//! what [`AuthMachine::apply_server_outcome`] enforces.
//!
//! No secrets: events carry no credential values (no password, OTP code,
//! token or cookie ever enters this crate). Credential material belongs to
//! the DPAPI vault / webauthn.dll layer on Windows, not to the state machine.
//!
//! Transition edges between named steps are inferred from step/method names
//! and the recorded chain start -> login_options -> otp/password/passkey ->
//! two_factor -> select_account; they are UNVERIFIED against a live login
//! (no account sign-in was performed for this port).

use std::fmt;

pub mod hatch_auth;
pub mod native_login;
pub mod password_crypto;
pub mod session;

/// The 18 `NativeAuthStep` values, in the inventory's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NativeAuthStep {
    Landing,
    SavedAccounts,
    SavedAccountPasskey,
    Contact,
    Otp,
    Password,
    TwoFactorSelect,
    TwoFactorCode,
    SelectAccount,
    NtpUpsell,
    LinkingDisclosure,
    LinkingConsent,
    Birthday,
    NameRegistration,
    ItemizedConsent,
    CreatePassword,
    Checkpoint,
    Reactivation,
}

impl NativeAuthStep {
    pub const ALL: [NativeAuthStep; 18] = [
        NativeAuthStep::Landing,
        NativeAuthStep::SavedAccounts,
        NativeAuthStep::SavedAccountPasskey,
        NativeAuthStep::Contact,
        NativeAuthStep::Otp,
        NativeAuthStep::Password,
        NativeAuthStep::TwoFactorSelect,
        NativeAuthStep::TwoFactorCode,
        NativeAuthStep::SelectAccount,
        NativeAuthStep::NtpUpsell,
        NativeAuthStep::LinkingDisclosure,
        NativeAuthStep::LinkingConsent,
        NativeAuthStep::Birthday,
        NativeAuthStep::NameRegistration,
        NativeAuthStep::ItemizedConsent,
        NativeAuthStep::CreatePassword,
        NativeAuthStep::Checkpoint,
        NativeAuthStep::Reactivation,
    ];

    /// Exact original enum member name.
    pub fn name(self) -> &'static str {
        match self {
            NativeAuthStep::Landing => "Landing",
            NativeAuthStep::SavedAccounts => "SavedAccounts",
            NativeAuthStep::SavedAccountPasskey => "SavedAccountPasskey",
            NativeAuthStep::Contact => "Contact",
            NativeAuthStep::Otp => "Otp",
            NativeAuthStep::Password => "Password",
            NativeAuthStep::TwoFactorSelect => "TwoFactorSelect",
            NativeAuthStep::TwoFactorCode => "TwoFactorCode",
            NativeAuthStep::SelectAccount => "SelectAccount",
            NativeAuthStep::NtpUpsell => "NtpUpsell",
            NativeAuthStep::LinkingDisclosure => "LinkingDisclosure",
            NativeAuthStep::LinkingConsent => "LinkingConsent",
            NativeAuthStep::Birthday => "Birthday",
            NativeAuthStep::NameRegistration => "NameRegistration",
            NativeAuthStep::ItemizedConsent => "ItemizedConsent",
            NativeAuthStep::CreatePassword => "CreatePassword",
            NativeAuthStep::Checkpoint => "Checkpoint",
            NativeAuthStep::Reactivation => "Reactivation",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    /// Screen this step renders on. Birthday/NameRegistration/CreatePassword
    /// are registration sub-steps inside the Registration screen; the lists
    /// do not map 1:1 (inventory §3.1).
    pub fn screen(self) -> NativeAuthScreenKind {
        match self {
            NativeAuthStep::Landing => NativeAuthScreenKind::LoadingAccounts,
            NativeAuthStep::SavedAccounts => NativeAuthScreenKind::SavedAccounts,
            NativeAuthStep::SavedAccountPasskey => NativeAuthScreenKind::SavedAccountPasskey,
            NativeAuthStep::Contact => NativeAuthScreenKind::Contact,
            NativeAuthStep::Otp => NativeAuthScreenKind::Otp,
            NativeAuthStep::Password => NativeAuthScreenKind::Password,
            NativeAuthStep::TwoFactorSelect => NativeAuthScreenKind::TwoFactorSelect,
            NativeAuthStep::TwoFactorCode => NativeAuthScreenKind::TwoFactorCode,
            NativeAuthStep::SelectAccount => NativeAuthScreenKind::SelectAccount,
            NativeAuthStep::NtpUpsell => NativeAuthScreenKind::NtpUpsell,
            NativeAuthStep::LinkingDisclosure => NativeAuthScreenKind::LinkingDisclosure,
            NativeAuthStep::LinkingConsent => NativeAuthScreenKind::LinkingConsent,
            NativeAuthStep::Birthday
            | NativeAuthStep::NameRegistration
            | NativeAuthStep::CreatePassword => NativeAuthScreenKind::Registration,
            NativeAuthStep::ItemizedConsent => NativeAuthScreenKind::ItemizedConsent,
            NativeAuthStep::Checkpoint => NativeAuthScreenKind::Checkpoint,
            NativeAuthStep::Reactivation => NativeAuthScreenKind::Reactivation,
        }
    }
}

/// Landing has two modes: LoadingAccounts / Contact (inventory §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandingMode {
    LoadingAccounts,
    Contact,
}

/// The 17 `NativeAuthScreenKind` values. MuseLink is a screen without its
/// own step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NativeAuthScreenKind {
    LoadingAccounts,
    Contact,
    SavedAccounts,
    SavedAccountPasskey,
    Otp,
    Password,
    TwoFactorSelect,
    TwoFactorCode,
    SelectAccount,
    MuseLink,
    NtpUpsell,
    LinkingDisclosure,
    LinkingConsent,
    Registration,
    ItemizedConsent,
    Checkpoint,
    Reactivation,
}

impl NativeAuthScreenKind {
    pub const ALL: [NativeAuthScreenKind; 17] = [
        NativeAuthScreenKind::LoadingAccounts,
        NativeAuthScreenKind::Contact,
        NativeAuthScreenKind::SavedAccounts,
        NativeAuthScreenKind::SavedAccountPasskey,
        NativeAuthScreenKind::Otp,
        NativeAuthScreenKind::Password,
        NativeAuthScreenKind::TwoFactorSelect,
        NativeAuthScreenKind::TwoFactorCode,
        NativeAuthScreenKind::SelectAccount,
        NativeAuthScreenKind::MuseLink,
        NativeAuthScreenKind::NtpUpsell,
        NativeAuthScreenKind::LinkingDisclosure,
        NativeAuthScreenKind::LinkingConsent,
        NativeAuthScreenKind::Registration,
        NativeAuthScreenKind::ItemizedConsent,
        NativeAuthScreenKind::Checkpoint,
        NativeAuthScreenKind::Reactivation,
    ];

    /// Exact original enum member name.
    pub fn name(self) -> &'static str {
        match self {
            NativeAuthScreenKind::LoadingAccounts => "LoadingAccounts",
            NativeAuthScreenKind::Contact => "Contact",
            NativeAuthScreenKind::SavedAccounts => "SavedAccounts",
            NativeAuthScreenKind::SavedAccountPasskey => "SavedAccountPasskey",
            NativeAuthScreenKind::Otp => "Otp",
            NativeAuthScreenKind::Password => "Password",
            NativeAuthScreenKind::TwoFactorSelect => "TwoFactorSelect",
            NativeAuthScreenKind::TwoFactorCode => "TwoFactorCode",
            NativeAuthScreenKind::SelectAccount => "SelectAccount",
            NativeAuthScreenKind::MuseLink => "MuseLink",
            NativeAuthScreenKind::NtpUpsell => "NtpUpsell",
            NativeAuthScreenKind::LinkingDisclosure => "LinkingDisclosure",
            NativeAuthScreenKind::LinkingConsent => "LinkingConsent",
            NativeAuthScreenKind::Registration => "Registration",
            NativeAuthScreenKind::ItemizedConsent => "ItemizedConsent",
            NativeAuthScreenKind::Checkpoint => "Checkpoint",
            NativeAuthScreenKind::Reactivation => "Reactivation",
        }
    }
}

/// The 10 `NativeAuthDialogKind` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NativeAuthDialogKind {
    RegistrationRejected,
    CrossAppRecovery,
    Terms,
    RemoveSavedAccount,
    LinkingFailed,
    CookieConsent,
    SignUpRequired,
    PlatformRegionNotSupported,
    MuseTransparency,
    Error,
}

impl NativeAuthDialogKind {
    pub const ALL: [NativeAuthDialogKind; 10] = [
        NativeAuthDialogKind::RegistrationRejected,
        NativeAuthDialogKind::CrossAppRecovery,
        NativeAuthDialogKind::Terms,
        NativeAuthDialogKind::RemoveSavedAccount,
        NativeAuthDialogKind::LinkingFailed,
        NativeAuthDialogKind::CookieConsent,
        NativeAuthDialogKind::SignUpRequired,
        NativeAuthDialogKind::PlatformRegionNotSupported,
        NativeAuthDialogKind::MuseTransparency,
        NativeAuthDialogKind::Error,
    ];

    /// Exact original enum member name.
    pub fn name(self) -> &'static str {
        match self {
            NativeAuthDialogKind::RegistrationRejected => "RegistrationRejected",
            NativeAuthDialogKind::CrossAppRecovery => "CrossAppRecovery",
            NativeAuthDialogKind::Terms => "Terms",
            NativeAuthDialogKind::RemoveSavedAccount => "RemoveSavedAccount",
            NativeAuthDialogKind::LinkingFailed => "LinkingFailed",
            NativeAuthDialogKind::CookieConsent => "CookieConsent",
            NativeAuthDialogKind::SignUpRequired => "SignUpRequired",
            NativeAuthDialogKind::PlatformRegionNotSupported => {
                "PlatformRegionNotSupported"
            }
            NativeAuthDialogKind::MuseTransparency => "MuseTransparency",
            NativeAuthDialogKind::Error => "Error",
        }
    }
}

/// The 25 `HatchAuthAPI` methods, in the inventory's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HatchAuthApiMethod {
    Start,
    SsoAccountInfo,
    SendOtp,
    LoginOptions,
    ConfirmOtp,
    SavedAccountPasskey,
    ConfirmPasskey,
    ConfirmPassword,
    SelectAccount,
    TwoFactorSendCode,
    TwoFactor,
    TwoFactorSecurityKeyOptions,
    TwoFactorSecurityKey,
    CancelDeletion,
    SsoExchange,
    CompleteRegistration,
    CompleteRegistrationLinked,
    SavedAccounts,
    SendSavedAccountOtp,
    DblLogin,
    SaveAccount,
    DblProvision,
    RemoveSavedAccount,
    CookieConsentStatus,
    RecordCookieConsent,
}

impl HatchAuthApiMethod {
    pub const ALL: [HatchAuthApiMethod; 25] = [
        HatchAuthApiMethod::Start,
        HatchAuthApiMethod::SsoAccountInfo,
        HatchAuthApiMethod::SendOtp,
        HatchAuthApiMethod::LoginOptions,
        HatchAuthApiMethod::ConfirmOtp,
        HatchAuthApiMethod::SavedAccountPasskey,
        HatchAuthApiMethod::ConfirmPasskey,
        HatchAuthApiMethod::ConfirmPassword,
        HatchAuthApiMethod::SelectAccount,
        HatchAuthApiMethod::TwoFactorSendCode,
        HatchAuthApiMethod::TwoFactor,
        HatchAuthApiMethod::TwoFactorSecurityKeyOptions,
        HatchAuthApiMethod::TwoFactorSecurityKey,
        HatchAuthApiMethod::CancelDeletion,
        HatchAuthApiMethod::SsoExchange,
        HatchAuthApiMethod::CompleteRegistration,
        HatchAuthApiMethod::CompleteRegistrationLinked,
        HatchAuthApiMethod::SavedAccounts,
        HatchAuthApiMethod::SendSavedAccountOtp,
        HatchAuthApiMethod::DblLogin,
        HatchAuthApiMethod::SaveAccount,
        HatchAuthApiMethod::DblProvision,
        HatchAuthApiMethod::RemoveSavedAccount,
        HatchAuthApiMethod::CookieConsentStatus,
        HatchAuthApiMethod::RecordCookieConsent,
    ];

    pub fn name(self) -> &'static str {
        match self {
            HatchAuthApiMethod::Start => "StartAsync",
            HatchAuthApiMethod::SsoAccountInfo => "SsoAccountInfoAsync",
            HatchAuthApiMethod::SendOtp => "SendOtpAsync",
            HatchAuthApiMethod::LoginOptions => "LoginOptionsAsync",
            HatchAuthApiMethod::ConfirmOtp => "ConfirmOtpAsync",
            HatchAuthApiMethod::SavedAccountPasskey => "SavedAccountPasskeyAsync",
            HatchAuthApiMethod::ConfirmPasskey => "ConfirmPasskeyAsync",
            HatchAuthApiMethod::ConfirmPassword => "ConfirmPasswordAsync",
            HatchAuthApiMethod::SelectAccount => "SelectAccountAsync",
            HatchAuthApiMethod::TwoFactorSendCode => "TwoFactorSendCodeAsync",
            HatchAuthApiMethod::TwoFactor => "TwoFactorAsync",
            HatchAuthApiMethod::TwoFactorSecurityKeyOptions => {
                "TwoFactorSecurityKeyOptionsAsync"
            }
            HatchAuthApiMethod::TwoFactorSecurityKey => "TwoFactorSecurityKeyAsync",
            HatchAuthApiMethod::CancelDeletion => "CancelDeletionAsync",
            HatchAuthApiMethod::SsoExchange => "SsoExchangeAsync",
            HatchAuthApiMethod::CompleteRegistration => "CompleteRegistrationAsync",
            HatchAuthApiMethod::CompleteRegistrationLinked => {
                "CompleteRegistrationLinkedAsync"
            }
            HatchAuthApiMethod::SavedAccounts => "SavedAccountsAsync",
            HatchAuthApiMethod::SendSavedAccountOtp => "SendSavedAccountOtpAsync",
            HatchAuthApiMethod::DblLogin => "DblLoginAsync",
            HatchAuthApiMethod::SaveAccount => "SaveAccountAsync",
            HatchAuthApiMethod::DblProvision => "DblProvisionAsync",
            HatchAuthApiMethod::RemoveSavedAccount => "RemoveSavedAccountAsync",
            HatchAuthApiMethod::CookieConsentStatus => "CookieConsentStatusAsync",
            HatchAuthApiMethod::RecordCookieConsent => "RecordCookieConsentAsync",
        }
    }
}

// ---- Branches by name (inventory §3.3) ----

/// `AuthContactPointType`: OTP goes to SMS or email.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthContactPointType {
    Email,
    Phone,
}

/// `AuthOtpFlow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOtpFlow {
    Login,
    Register,
}

/// `AuthTwoFactorMethodType` (5). SecurityKey goes through a separate
/// options/confirm path, not a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthTwoFactorMethodType {
    Sms,
    Totp,
    RecoveryCodes,
    AdminCodes,
    SecurityKey,
}

impl AuthTwoFactorMethodType {
    pub const ALL: [AuthTwoFactorMethodType; 5] = [
        AuthTwoFactorMethodType::Sms,
        AuthTwoFactorMethodType::Totp,
        AuthTwoFactorMethodType::RecoveryCodes,
        AuthTwoFactorMethodType::AdminCodes,
        AuthTwoFactorMethodType::SecurityKey,
    ];
    pub fn name(self) -> &'static str {
        match self {
            AuthTwoFactorMethodType::Sms => "Sms",
            AuthTwoFactorMethodType::Totp => "Totp",
            AuthTwoFactorMethodType::RecoveryCodes => "RecoveryCodes",
            AuthTwoFactorMethodType::AdminCodes => "AdminCodes",
            AuthTwoFactorMethodType::SecurityKey => "SecurityKey",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }
    pub fn is_code_based(self) -> bool {
        self != AuthTwoFactorMethodType::SecurityKey
    }
    /// `AuthTwoFactorMethod.RequiresCodeSend` (7.19 decompiled):
    /// SMS only — TOTP/recovery/admin codes are entered, not sent.
    pub fn requires_code_send(self) -> bool {
        self == AuthTwoFactorMethodType::Sms
    }
}

/// `AuthSsoSourceApp` (4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthSsoSourceApp {
    Facebook,
    Instagram,
    Frl,
    Google,
}

impl AuthSsoSourceApp {
    pub const ALL: [AuthSsoSourceApp; 4] = [
        AuthSsoSourceApp::Facebook,
        AuthSsoSourceApp::Instagram,
        AuthSsoSourceApp::Frl,
        AuthSsoSourceApp::Google,
    ];
}

/// `AuthLoginPhase`: token-request phases after credentials succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthLoginPhase {
    Idle,
    RequestingTokens,
    Exchanging,
    AccountAction,
    Failed,
}

/// Password envelope descriptor. The password itself never enters this crate:
/// the original encrypts client-side as `#PWD_BROWSER:5` with a server key
/// from `POST /hatch/auth/start` (not pinned), one-time AES-256-GCM key
/// sealed with the libsodium `crypto_box_seal` equivalent (ephemeral X25519,
/// BLAKE2b-192 nonce, HSalsa20+XSalsa20-Poly1305). No server key = refusal;
/// there is no plaintext fallback.
pub mod password_envelope {
    pub const FORMAT: &str = "#PWD_BROWSER:5";
    pub const PLAINTEXT_FALLBACK: bool = false;
    pub const SERVER_KEY_REQUIRED: bool = true;
}

/// Passkey (WebAuthn via webauthn.dll) constants. RP allowlists as recorded;
/// the inventory notes a discrepancy between sources for both lists, so both
/// variants are kept visible.
pub mod passkey {
    /// Login RP allowlist.
    pub const LOGIN_RP_ALLOWLIST: [&str; 3] = ["agent.meta.ai", "muse.ai", "meta.com"];
    /// Second recorded login list adds www.muse.ai.
    pub const LOGIN_RP_ALLOWLIST_ALT: [&str; 3] = ["agent.meta.ai", "muse.ai", "www.muse.ai"];
    /// Security-key RP allowlist.
    pub const SECURITY_KEY_RP_ALLOWLIST: [&str; 1] = ["facebook.com"];
    /// Second recorded security-key list adds accounts.meta.com, meta.com.
    pub const SECURITY_KEY_RP_ALLOWLIST_ALT: [&str; 3] =
        ["facebook.com", "accounts.meta.com", "meta.com"];
    pub const COSE_ALG: &str = "ES256";
    /// Passkey login is behind a device metaconfig, default off.
    pub const DEFAULT_ENABLED: bool = false;
    pub const FRESHNESS_SECS: u64 = 300;
}

/// Checkpoint runs in an isolated WebView2 profile `auth-checkpoint-*`.
pub const CHECKPOINT_PROFILE_PREFIX: &str = "auth-checkpoint-";

// ---- State machine ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthState {
    Step(NativeAuthStep),
    Authenticated,
    Failed,
    Cancelled,
}

impl AuthState {
    pub fn name(self) -> &'static str {
        match self {
            AuthState::Step(s) => s.name(),
            AuthState::Authenticated => "Authenticated",
            AuthState::Failed => "Failed",
            AuthState::Cancelled => "Cancelled",
        }
    }
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            AuthState::Authenticated | AuthState::Failed | AuthState::Cancelled
        )
    }
}

/// Which overall flow the machine is in; ItemizedConsent resolves differently
/// for registration vs linking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFlow {
    Login,
    Register,
    Linking,
}

/// Events carry no credential values by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthEvent {
    AccountsLoadedWithSaved,
    AccountsLoadedNone,
    ChooseSavedAccountOtp,
    ChooseSavedAccountPasskey,
    UseAnotherAccount,
    RemoveSavedAccountConfirmed,
    DblLoginSucceeded,
    ContactSubmittedOtp,
    ContactSubmittedPassword,
    RegisterChosen,
    SsoChosen,
    ResendOtp,
    WrongCode,
    Back,
    Cancel,
    // Server outcomes after a credential step:
    ServerAuthenticated,
    ServerRequiresTwoFactor,
    ServerRequiresSelectAccount,
    ServerRequiresCheckpoint,
    ServerRequiresReactivation,
    ServerRequiresLinkingDisclosure,
    ServerRequiresNtpUpsell,
    ServerRequiresRegistration,
    TwoFactorMethodChosen(AuthTwoFactorMethodType),
    TwoFactorResendCode,
    TwoFactorChooseAnotherMethod,
    AccountSelected,
    NtpUpsellAccepted,
    NtpUpsellSkipped,
    LinkingDisclosureContinue,
    LinkingConsented,
    LinkingDeclined,
    BirthdaySubmitted,
    AgeGateRejected,
    NameSubmitted,
    ItemizedConsented,
    PasswordCreated,
    CheckpointPassed,
    CheckpointFailed,
    CheckpointPollAgain,
    ReactivationConfirmed,
    DeletionCancelled,
    ReactivationDeclined,
}

impl AuthEvent {
    pub fn name(self) -> &'static str {
        match self {
            AuthEvent::AccountsLoadedWithSaved => "accounts_loaded_with_saved",
            AuthEvent::AccountsLoadedNone => "accounts_loaded_none",
            AuthEvent::ChooseSavedAccountOtp => "choose_saved_account_otp",
            AuthEvent::ChooseSavedAccountPasskey => "choose_saved_account_passkey",
            AuthEvent::UseAnotherAccount => "use_another_account",
            AuthEvent::RemoveSavedAccountConfirmed => "remove_saved_account_confirmed",
            AuthEvent::DblLoginSucceeded => "dbl_login_succeeded",
            AuthEvent::ContactSubmittedOtp => "contact_submitted_otp",
            AuthEvent::ContactSubmittedPassword => "contact_submitted_password",
            AuthEvent::RegisterChosen => "register_chosen",
            AuthEvent::SsoChosen => "sso_chosen",
            AuthEvent::ResendOtp => "resend_otp",
            AuthEvent::WrongCode => "wrong_code",
            AuthEvent::Back => "back",
            AuthEvent::Cancel => "cancel",
            AuthEvent::ServerAuthenticated => "server_authenticated",
            AuthEvent::ServerRequiresTwoFactor => "server_requires_two_factor",
            AuthEvent::ServerRequiresSelectAccount => "server_requires_select_account",
            AuthEvent::ServerRequiresCheckpoint => "server_requires_checkpoint",
            AuthEvent::ServerRequiresReactivation => "server_requires_reactivation",
            AuthEvent::ServerRequiresLinkingDisclosure => {
                "server_requires_linking_disclosure"
            }
            AuthEvent::ServerRequiresNtpUpsell => "server_requires_ntp_upsell",
            AuthEvent::ServerRequiresRegistration => "server_requires_registration",
            AuthEvent::TwoFactorMethodChosen(_) => "two_factor_method_chosen",
            AuthEvent::TwoFactorResendCode => "two_factor_resend_code",
            AuthEvent::TwoFactorChooseAnotherMethod => "two_factor_choose_another_method",
            AuthEvent::AccountSelected => "account_selected",
            AuthEvent::NtpUpsellAccepted => "ntp_upsell_accepted",
            AuthEvent::NtpUpsellSkipped => "ntp_upsell_skipped",
            AuthEvent::LinkingDisclosureContinue => "linking_disclosure_continue",
            AuthEvent::LinkingConsented => "linking_consented",
            AuthEvent::LinkingDeclined => "linking_declined",
            AuthEvent::BirthdaySubmitted => "birthday_submitted",
            AuthEvent::AgeGateRejected => "age_gate_rejected",
            AuthEvent::NameSubmitted => "name_submitted",
            AuthEvent::ItemizedConsented => "itemized_consented",
            AuthEvent::PasswordCreated => "password_created",
            AuthEvent::CheckpointPassed => "checkpoint_passed",
            AuthEvent::CheckpointFailed => "checkpoint_failed",
            AuthEvent::CheckpointPollAgain => "checkpoint_poll_again",
            AuthEvent::ReactivationConfirmed => "reactivation_confirmed",
            AuthEvent::DeletionCancelled => "deletion_cancelled",
            AuthEvent::ReactivationDeclined => "reactivation_declined",
        }
    }

    /// Replay-case parser: `name` or `two_factor_method_chosen:Totp`.
    pub fn from_case_str(s: &str) -> Option<Self> {
        if let Some(method) = s.strip_prefix("two_factor_method_chosen:") {
            return AuthTwoFactorMethodType::from_name(method)
                .map(AuthEvent::TwoFactorMethodChosen);
        }
        use AuthEvent::*;
        Some(match s {
            "accounts_loaded_with_saved" => AccountsLoadedWithSaved,
            "accounts_loaded_none" => AccountsLoadedNone,
            "choose_saved_account_otp" => ChooseSavedAccountOtp,
            "choose_saved_account_passkey" => ChooseSavedAccountPasskey,
            "use_another_account" => UseAnotherAccount,
            "remove_saved_account_confirmed" => RemoveSavedAccountConfirmed,
            "dbl_login_succeeded" => DblLoginSucceeded,
            "contact_submitted_otp" => ContactSubmittedOtp,
            "contact_submitted_password" => ContactSubmittedPassword,
            "register_chosen" => RegisterChosen,
            "sso_chosen" => SsoChosen,
            "resend_otp" => ResendOtp,
            "wrong_code" => WrongCode,
            "back" => Back,
            "cancel" => Cancel,
            "server_authenticated" => ServerAuthenticated,
            "server_requires_two_factor" => ServerRequiresTwoFactor,
            "server_requires_select_account" => ServerRequiresSelectAccount,
            "server_requires_checkpoint" => ServerRequiresCheckpoint,
            "server_requires_reactivation" => ServerRequiresReactivation,
            "server_requires_linking_disclosure" => ServerRequiresLinkingDisclosure,
            "server_requires_ntp_upsell" => ServerRequiresNtpUpsell,
            "server_requires_registration" => ServerRequiresRegistration,
            "two_factor_resend_code" => TwoFactorResendCode,
            "two_factor_choose_another_method" => TwoFactorChooseAnotherMethod,
            "account_selected" => AccountSelected,
            "ntp_upsell_accepted" => NtpUpsellAccepted,
            "ntp_upsell_skipped" => NtpUpsellSkipped,
            "linking_disclosure_continue" => LinkingDisclosureContinue,
            "linking_consented" => LinkingConsented,
            "linking_declined" => LinkingDeclined,
            "birthday_submitted" => BirthdaySubmitted,
            "age_gate_rejected" => AgeGateRejected,
            "name_submitted" => NameSubmitted,
            "itemized_consented" => ItemizedConsented,
            "password_created" => PasswordCreated,
            "checkpoint_passed" => CheckpointPassed,
            "checkpoint_failed" => CheckpointFailed,
            "checkpoint_poll_again" => CheckpointPollAgain,
            "reactivation_confirmed" => ReactivationConfirmed,
            "deletion_cancelled" => DeletionCancelled,
            "reactivation_declined" => ReactivationDeclined,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    InvalidTransition { from: AuthState, event: &'static str },
    /// Endpoint gating: server asked for a step this endpoint may not yield.
    UnexpectedServerStep {
        method: &'static str,
        from: AuthState,
        next: AuthState,
    },
    MethodNotAllowedFromStep {
        method: &'static str,
        from: AuthState,
    },
    AlreadyTerminal { state: AuthState },
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::InvalidTransition { from, event } => {
                write!(f, "event {event} is not valid from {}", from.name())
            }
            AuthError::UnexpectedServerStep { method, from, next } => write!(
                f,
                "{method} from {} may not yield {} (endpoint gating)",
                from.name(),
                next.name()
            ),
            AuthError::MethodNotAllowedFromStep { method, from } => {
                write!(f, "{method} is not callable from {}", from.name())
            }
            AuthError::AlreadyTerminal { state } => {
                write!(f, "auth flow already finished: {}", state.name())
            }
        }
    }
}
impl std::error::Error for AuthError {}

use NativeAuthStep as Step;

pub struct AuthMachine {
    state: AuthState,
    flow: AuthFlow,
    phase: AuthLoginPhase,
    contact_point: Option<AuthContactPointType>,
    otp_flow: AuthOtpFlow,
    two_factor_method: Option<AuthTwoFactorMethodType>,
    wrong_code_attempts: u32,
    checkpoint_return: Option<NativeAuthStep>,
    history: Vec<AuthState>,
}

impl Default for AuthMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthMachine {
    pub fn new() -> Self {
        AuthMachine {
            state: AuthState::Step(Step::Landing),
            flow: AuthFlow::Login,
            phase: AuthLoginPhase::Idle,
            contact_point: None,
            otp_flow: AuthOtpFlow::Login,
            two_factor_method: None,
            wrong_code_attempts: 0,
            checkpoint_return: None,
            history: vec![AuthState::Step(Step::Landing)],
        }
    }

    pub fn state(&self) -> AuthState {
        self.state
    }
    pub fn flow(&self) -> AuthFlow {
        self.flow
    }
    pub fn phase(&self) -> AuthLoginPhase {
        self.phase
    }
    pub fn two_factor_method(&self) -> Option<AuthTwoFactorMethodType> {
        self.two_factor_method
    }
    pub fn wrong_code_attempts(&self) -> u32 {
        self.wrong_code_attempts
    }
    /// Step names visited, oldest first. Names only — never credential data.
    pub fn history(&self) -> &[AuthState] {
        &self.history
    }

    pub fn set_contact_point(&mut self, kind: AuthContactPointType) {
        self.contact_point = Some(kind);
    }
    pub fn contact_point(&self) -> Option<AuthContactPointType> {
        self.contact_point
    }
    pub fn otp_flow(&self) -> AuthOtpFlow {
        self.otp_flow
    }

    fn go(&mut self, next: AuthState) -> AuthState {
        self.state = next;
        self.history.push(next);
        if next == AuthState::Authenticated {
            self.phase = AuthLoginPhase::RequestingTokens;
        }
        if next == AuthState::Failed {
            self.phase = AuthLoginPhase::Failed;
        }
        next
    }

    fn invalid(&self, event: AuthEvent) -> AuthError {
        AuthError::InvalidTransition {
            from: self.state,
            event: event.name(),
        }
    }

    /// Credential steps from which a server outcome may legitimately arrive.
    fn is_credential_step(step: NativeAuthStep) -> bool {
        matches!(
            step,
            Step::Otp
                | Step::Password
                | Step::SavedAccountPasskey
                | Step::TwoFactorCode
                | Step::SelectAccount
        )
    }

    pub fn apply(&mut self, event: AuthEvent) -> Result<AuthState, AuthError> {
        if self.state.is_terminal() {
            return Err(AuthError::AlreadyTerminal { state: self.state });
        }
        let step = match self.state {
            AuthState::Step(s) => s,
            _ => unreachable!(),
        };
        use AuthEvent as E;

        // Server outcomes are accepted only from credential steps.
        let server_target = match event {
            E::ServerAuthenticated => Some(AuthState::Authenticated),
            E::ServerRequiresTwoFactor => Some(AuthState::Step(Step::TwoFactorSelect)),
            E::ServerRequiresSelectAccount => Some(AuthState::Step(Step::SelectAccount)),
            E::ServerRequiresCheckpoint => Some(AuthState::Step(Step::Checkpoint)),
            E::ServerRequiresReactivation => Some(AuthState::Step(Step::Reactivation)),
            E::ServerRequiresLinkingDisclosure => {
                Some(AuthState::Step(Step::LinkingDisclosure))
            }
            E::ServerRequiresNtpUpsell => Some(AuthState::Step(Step::NtpUpsell)),
            E::ServerRequiresRegistration => Some(AuthState::Step(Step::Birthday)),
            _ => None,
        };
        if let Some(target) = server_target {
            if !Self::is_credential_step(step) {
                return Err(self.invalid(event));
            }
            if target == AuthState::Step(Step::Checkpoint) {
                self.checkpoint_return = Some(step);
            }
            if target == AuthState::Step(Step::LinkingDisclosure) {
                self.flow = AuthFlow::Linking;
            }
            if target == AuthState::Step(Step::Birthday) {
                self.flow = AuthFlow::Register;
            }
            return Ok(self.go(target));
        }

        let next = match (step, event) {
            (Step::Landing, E::AccountsLoadedWithSaved) => AuthState::Step(Step::SavedAccounts),
            (Step::Landing, E::AccountsLoadedNone) => AuthState::Step(Step::Contact),
            (Step::Landing, E::SsoChosen) => AuthState::Step(Step::SelectAccount),
            (Step::Landing, E::DblLoginSucceeded) => AuthState::Authenticated,

            (Step::SavedAccounts, E::ChooseSavedAccountOtp) => AuthState::Step(Step::Otp),
            (Step::SavedAccounts, E::ChooseSavedAccountPasskey) => {
                AuthState::Step(Step::SavedAccountPasskey)
            }
            (Step::SavedAccounts, E::UseAnotherAccount) => AuthState::Step(Step::Contact),
            (Step::SavedAccounts, E::RemoveSavedAccountConfirmed) => {
                AuthState::Step(Step::SavedAccounts)
            }
            (Step::SavedAccounts, E::DblLoginSucceeded) => AuthState::Authenticated,
            (Step::SavedAccounts, E::SsoChosen) => AuthState::Step(Step::SelectAccount),

            (Step::SavedAccountPasskey, E::Back) => AuthState::Step(Step::SavedAccounts),
            (Step::SavedAccountPasskey, E::ChooseSavedAccountOtp) => AuthState::Step(Step::Otp),

            (Step::Contact, E::ContactSubmittedOtp) => AuthState::Step(Step::Otp),
            (Step::Contact, E::ContactSubmittedPassword) => AuthState::Step(Step::Password),
            (Step::Contact, E::RegisterChosen) => {
                self.flow = AuthFlow::Register;
                self.otp_flow = AuthOtpFlow::Register;
                AuthState::Step(Step::Birthday)
            }
            (Step::Contact, E::SsoChosen) => AuthState::Step(Step::SelectAccount),
            (Step::Contact, E::Back) => AuthState::Step(Step::SavedAccounts),

            (Step::Otp, E::ResendOtp) => AuthState::Step(Step::Otp),
            (Step::Otp, E::WrongCode) => {
                self.wrong_code_attempts += 1;
                AuthState::Step(Step::Otp)
            }
            (Step::Otp, E::Back) => AuthState::Step(Step::Contact),

            (Step::Password, E::WrongCode) => {
                self.wrong_code_attempts += 1;
                AuthState::Step(Step::Password)
            }
            (Step::Password, E::Back) => AuthState::Step(Step::Contact),

            (Step::TwoFactorSelect, E::TwoFactorMethodChosen(method)) => {
                self.two_factor_method = Some(method);
                AuthState::Step(Step::TwoFactorCode)
            }
            (Step::TwoFactorCode, E::TwoFactorResendCode) => {
                // ResendTwoFactorCodeAsync: only a method that
                // RequiresCodeSend (SMS) can resend; TOTP/recovery/
                // admin/security-key have nothing to send.
                match self.two_factor_method {
                    Some(m) if m.requires_code_send() => {
                        AuthState::Step(Step::TwoFactorCode)
                    }
                    _ => return Err(self.invalid(event)),
                }
            }
            (Step::TwoFactorCode, E::WrongCode) => {
                self.wrong_code_attempts += 1;
                AuthState::Step(Step::TwoFactorCode)
            }
            (Step::TwoFactorCode, E::TwoFactorChooseAnotherMethod) => {
                AuthState::Step(Step::TwoFactorSelect)
            }

            (Step::SelectAccount, E::AccountSelected) => AuthState::Authenticated,
            (Step::SelectAccount, E::Back) => AuthState::Step(Step::SavedAccounts),

            (Step::NtpUpsell, E::NtpUpsellAccepted) => AuthState::Authenticated,
            (Step::NtpUpsell, E::NtpUpsellSkipped) => AuthState::Authenticated,

            (Step::LinkingDisclosure, E::LinkingDisclosureContinue) => {
                AuthState::Step(Step::LinkingConsent)
            }
            (Step::LinkingDisclosure, E::LinkingDeclined) => AuthState::Cancelled,
            (Step::LinkingConsent, E::LinkingConsented) => {
                AuthState::Step(Step::ItemizedConsent)
            }
            (Step::LinkingConsent, E::LinkingDeclined) => AuthState::Cancelled,

            (Step::Birthday, E::BirthdaySubmitted) => AuthState::Step(Step::NameRegistration),
            (Step::Birthday, E::AgeGateRejected) => AuthState::Failed,
            (Step::NameRegistration, E::NameSubmitted) => {
                AuthState::Step(Step::ItemizedConsent)
            }
            (Step::ItemizedConsent, E::ItemizedConsented) => match self.flow {
                AuthFlow::Register => AuthState::Step(Step::CreatePassword),
                _ => AuthState::Authenticated,
            },
            (Step::CreatePassword, E::PasswordCreated) => AuthState::Authenticated,

            (Step::Checkpoint, E::CheckpointPollAgain) => AuthState::Step(Step::Checkpoint),
            (Step::Checkpoint, E::CheckpointPassed) => match self.checkpoint_return.take() {
                Some(return_step) => AuthState::Step(return_step),
                None => AuthState::Authenticated,
            },
            (Step::Checkpoint, E::CheckpointFailed) => AuthState::Failed,

            (Step::Reactivation, E::ReactivationConfirmed) => AuthState::Authenticated,
            (Step::Reactivation, E::DeletionCancelled) => AuthState::Authenticated,
            (Step::Reactivation, E::ReactivationDeclined) => AuthState::Cancelled,

            (_, E::Cancel) => AuthState::Cancelled,
            _ => return Err(self.invalid(event)),
        };
        Ok(self.go(next))
    }

    /// Steps a HatchAuthAPI method may be called from.
    fn method_allowed_from(method: HatchAuthApiMethod, state: AuthState) -> bool {
        use HatchAuthApiMethod as M;
        let step = match state {
            AuthState::Step(s) => s,
            AuthState::Authenticated => {
                return matches!(method, M::SaveAccount | M::DblProvision)
            }
            _ => return false,
        };
        match method {
            M::Start | M::SavedAccounts => step == Step::Landing,
            M::SsoAccountInfo | M::SsoExchange => {
                matches!(step, Step::Landing | Step::SavedAccounts | Step::Contact)
            }
            M::SendOtp | M::LoginOptions => step == Step::Contact,
            M::ConfirmOtp => step == Step::Otp,
            M::SavedAccountPasskey | M::SendSavedAccountOtp | M::RemoveSavedAccount => {
                step == Step::SavedAccounts
            }
            M::ConfirmPasskey => {
                matches!(step, Step::SavedAccountPasskey | Step::Contact)
            }
            M::ConfirmPassword => step == Step::Password,
            M::SelectAccount => step == Step::SelectAccount,
            M::TwoFactorSendCode => {
                matches!(step, Step::TwoFactorSelect | Step::TwoFactorCode)
            }
            M::TwoFactor | M::TwoFactorSecurityKey => step == Step::TwoFactorCode,
            M::TwoFactorSecurityKeyOptions => step == Step::TwoFactorSelect,
            M::CancelDeletion => step == Step::Reactivation,
            M::CompleteRegistration => {
                matches!(step, Step::CreatePassword | Step::ItemizedConsent)
            }
            M::CompleteRegistrationLinked => {
                matches!(step, Step::LinkingConsent | Step::ItemizedConsent)
            }
            M::DblLogin => matches!(step, Step::Landing | Step::SavedAccounts),
            M::SaveAccount | M::DblProvision => false, // post-login only
            M::CookieConsentStatus | M::RecordCookieConsent => true,
        }
    }

    /// Next states a method's server outcome may legitimately yield.
    fn method_allowed_outcomes(method: HatchAuthApiMethod) -> &'static [AuthState] {
        use HatchAuthApiMethod as M;
        const CREDENTIAL_OUTCOMES: &[AuthState] = &[
            AuthState::Authenticated,
            AuthState::Step(Step::TwoFactorSelect),
            AuthState::Step(Step::SelectAccount),
            AuthState::Step(Step::Checkpoint),
            AuthState::Step(Step::Reactivation),
            AuthState::Step(Step::LinkingDisclosure),
            AuthState::Step(Step::NtpUpsell),
            AuthState::Step(Step::Birthday),
        ];
        match method {
            M::ConfirmOtp
            | M::ConfirmPassword
            | M::ConfirmPasskey
            | M::SavedAccountPasskey
            | M::TwoFactor
            | M::TwoFactorSecurityKey => CREDENTIAL_OUTCOMES,
            M::SelectAccount => &[
                AuthState::Authenticated,
                AuthState::Step(Step::LinkingDisclosure),
                AuthState::Step(Step::NtpUpsell),
                AuthState::Step(Step::Checkpoint),
            ],
            M::SsoExchange | M::DblLogin => &[
                AuthState::Authenticated,
                AuthState::Step(Step::SelectAccount),
                AuthState::Step(Step::Checkpoint),
                AuthState::Step(Step::Reactivation),
            ],
            M::CompleteRegistration | M::CompleteRegistrationLinked => &[
                AuthState::Authenticated,
                AuthState::Step(Step::Checkpoint),
                AuthState::Step(Step::NtpUpsell),
            ],
            M::CancelDeletion => &[AuthState::Authenticated],
            M::Start | M::SavedAccounts => &[
                AuthState::Step(Step::SavedAccounts),
                AuthState::Step(Step::Contact),
            ],
            M::LoginOptions => &[
                AuthState::Step(Step::Otp),
                AuthState::Step(Step::Password),
                AuthState::Step(Step::SavedAccountPasskey),
            ],
            M::SendOtp | M::SendSavedAccountOtp => &[AuthState::Step(Step::Otp)],
            _ => &[],
        }
    }

    /// Apply a server outcome with endpoint gating: the method must be
    /// callable from the current step and the requested next state must be
    /// one that endpoint may yield. Anything else is refused, exactly as
    /// the original refuses an unexpected next step.
    pub fn apply_server_outcome(
        &mut self,
        method: HatchAuthApiMethod,
        next: AuthState,
    ) -> Result<AuthState, AuthError> {
        if matches!(self.state, AuthState::Failed | AuthState::Cancelled) {
            return Err(AuthError::AlreadyTerminal { state: self.state });
        }
        if !Self::method_allowed_from(method, self.state) {
            return Err(AuthError::MethodNotAllowedFromStep {
                method: method.name(),
                from: self.state,
            });
        }
        let outcomes = Self::method_allowed_outcomes(method);
        if !outcomes.is_empty() && !outcomes.contains(&next) {
            return Err(AuthError::UnexpectedServerStep {
                method: method.name(),
                from: self.state,
                next,
            });
        }
        if next == AuthState::Step(Step::Checkpoint) {
            if let AuthState::Step(s) = self.state {
                self.checkpoint_return = Some(s);
            }
        }
        if next == AuthState::Step(Step::LinkingDisclosure) {
            self.flow = AuthFlow::Linking;
        }
        if next == AuthState::Step(Step::Birthday) {
            self.flow = AuthFlow::Register;
        }
        Ok(self.go(next))
    }
}

/// Stefi chain step names from the recorded login chain
/// (start -> login_options -> otp/password/passkey -> two_factor ->
/// select_account), kept for the API layer.
pub const LOGIN_CHAIN: [&str; 7] = [
    "start",
    "login_options",
    "otp",
    "password",
    "passkey",
    "two_factor",
    "select_account",
];
