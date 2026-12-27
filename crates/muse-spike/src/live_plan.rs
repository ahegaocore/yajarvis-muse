//! Live-spike plan model (cycle 15, blockers 1-4 closed offline in
//! cycle 16): preparation only, NO live login.
//!
//! Everything here is a deterministic model of the phase-1 gate run on
//! the owner's PC (docs/LIVE-SPIKE-PLAN.md): ordered steps, stop
//! conditions, the owner-local DPAPI session-import shape, the gate
//! checklist and the counts-only report rule. No network, no secret
//! value is stored anywhere in this module — the import model keeps
//! length metadata only, sealing goes through the
//! [`crate::platform::SecretSealer`] trait (DPAPI on Windows,
//! refusal elsewhere), and the live guard refuses until the owner
//! gives the word AND the remaining blockers are cleared.

use crate::platform::{SealError, SecretSealer};
use std::fmt;

// ---- Plan steps ----------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    Owner,
    Binary,
}

#[derive(Debug, Clone, Copy)]
pub struct PlanStep {
    pub id: &'static str,
    pub actor: Actor,
    /// True only for steps that would touch Meta in the live run.
    pub network: bool,
    pub action: &'static str,
    /// What counts as evidence (counts/names/structure only).
    pub evidence: &'static str,
}

/// The exact live-run order. Steps 1-4 happen before any network call;
/// the first network step is `auth.check` and only after the owner word.
pub const PLAN: &[PlanStep] = &[
    PlanStep { id: "owner.word", actor: Actor::Owner, network: false,
        action: "owner explicitly authorizes ONE live attempt",
        evidence: "owner word recorded in chat; no standing authorization" },
    PlanStep { id: "dry.run", actor: Actor::Binary, network: false,
        action: "dry-run against local mock (cargo run -p muse-spike -- --dry-run)",
        evidence: "mock chain ok, mock errors empty, upgrades [503,101]" },
    PlanStep { id: "identity.pin", actor: Actor::Owner, network: false,
        action: "pin ONE identity: web (app_id=hatch-web, app_version=2, PrimaryWeb dial) — no automatic fallback to Windows identity",
        evidence: "identity named before the run; mixing identities is a stop" },
    PlanStep { id: "session.import", actor: Actor::Owner, network: false,
        action: "owner pastes hatch_sess value locally on own PC; sealed via DPAPI CurrentUser (LOCAL=user floor), never into chat/log/repo",
        evidence: "sealed file exists; only value length bucket reported" },
    PlanStep { id: "auth.check", actor: Actor::Binary, network: true,
        action: "POST muse.ai/api/auth/check with Sec-Fetch headers, imported cookie",
        evidence: "status + outcome name; access_token/viewer presence booleans only" },
    PlanStep { id: "session.vm", actor: Actor::Binary, network: true,
        action: "GET /api/session -> vm_id",
        evidence: "vm_id present boolean + key names of the response" },
    PlanStep { id: "hatch.token", actor: Actor::Binary, network: true,
        action: "POST /api/hatch/token -> gateway auth_token (+notary if present)",
        evidence: "token present boolean; value never printed" },
    PlanStep { id: "noise.connect", actor: Actor::Binary, network: true,
        action: "WS upgrade to wss hatch.metaaivm.com/v1/noise; 502/503/504 -> wake 2/3/5s budget, one force-refresh, then stop",
        evidence: "upgrade status sequence only" },
    PlanStep { id: "noise.handshake", actor: Actor::Binary, network: true,
        action: "Noise XX msg1 client_nonce 32B; msg2 attestation gate before msg3",
        evidence: "msg byte lengths, attestation verdict name, remote_static boolean" },
    PlanStep { id: "zstd.probe", actor: Actor::Binary, network: true,
        action: "fs.stat identity -> zstd probe",
        evidence: "probe encodings + zstd enabled boolean" },
    PlanStep { id: "register", actor: Actor::Binary, network: true,
        action: "client.register_capabilities (web body) before subscribe",
        evidence: "platform name + daemon capability count" },
    PlanStep { id: "subscribe", actor: Actor::Binary, network: true,
        action: "chat.subscribe, 7 capabilities, idle_timeout=300; ack + first events",
        evidence: "ack boolean, event names+seq, duplicate count, cursor" },
    PlanStep { id: "sessions.list", actor: Actor::Binary, network: true,
        action: "sessions.list on the same connection (multiplexed)",
        evidence: "sessions COUNT + sorted key names of first row ONLY; no ids/titles/content" },
    PlanStep { id: "report", actor: Actor::Binary, network: false,
        action: "counts-only report to owner; close connection; no retry of the whole chain",
        evidence: "report passes validate_counts_only" },
];

pub fn plan_lines() -> Vec<String> {
    PLAN.iter()
        .enumerate()
        .map(|(i, s)| {
            format!(
                "{:2}. [{}] {}{} — evidence: {}",
                i + 1,
                match s.actor { Actor::Owner => "owner", Actor::Binary => "binary" },
                s.id,
                if s.network { " (network)" } else { "" },
                s.evidence
            )
        })
        .collect()
}

// ---- Stop conditions -----------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionAction {
    /// Honest stop: report to owner, no retry, no workaround attempt.
    StopReport,
    /// Sleeping VM: wake within the 2/3/5s budget (planner-owned).
    WakeWithinBudget,
    /// Session dead: wipe sealed cookie, owner re-imports by hand.
    WipeAndReimport,
    Proceed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub code: &'static str,
    pub action: DecisionAction,
    pub retry_allowed: bool,
    pub owner_decision_required: bool,
}

const fn stop(code: &'static str, owner: bool) -> Decision {
    Decision { code, action: DecisionAction::StopReport, retry_allowed: false, owner_decision_required: owner }
}

/// Classify one observation. `kind` is a machine name from the chain
/// (e.g. "checkpoint_required", "attestation_demanded", "rv_challenge",
/// "downgrade_refused", "token_missing", "reset_received"); `status` is
/// the HTTP/upgrade status when there is one. Unknown observations stop:
/// the live spike never improvises.
pub fn classify(stage: &str, status: Option<u16>, kind: &str) -> Decision {
    match kind {
        // Client attestation demanded by the server: honest stop of the
        // project in this form (ROADMAP phase 1). No bypass attempt.
        "attestation_demanded" | "client_attestation_required" => {
            stop("attestation_wall", true)
        }
        // RV/SEV-SNP challenge in msg2: do not fake verification, msg3
        // is not sent (spike already refuses); owner decides next step.
        "rv_challenge" | "attestation_unverified" => stop("rv_unverified_stop", true),
        "downgrade_refused" => stop("downgrade_stop", true),
        "checkpoint_required" => stop("checkpoint_stop", true),
        "token_missing" => stop("token_missing_stop", false),
        "reset_received" => stop("reset_report_not_gate", false),
        "capabilities_not_registered" => stop("register_gate_bug", false),
        _ => match (stage, status) {
            // 403 on muse.ai BFF: TLS fingerprint / Sec-Fetch wall.
            // No retry, no impersonation library without owner decision.
            ("auth.check" | "session.vm" | "hatch.token" | "hatch.wake", Some(403)) => {
                stop("tls_or_secfetch_403", true)
            }
            ("auth.check", Some(401)) => Decision {
                code: "session_expired_wipe_reimport",
                action: DecisionAction::WipeAndReimport,
                retry_allowed: false,
                owner_decision_required: false,
            },
            // Gateway credential rejection: never retry (planner rule).
            ("noise.connect", Some(401) | Some(403)) => {
                stop("gateway_credential_rejected", false)
            }
            ("noise.connect", Some(502) | Some(503) | Some(504)) => Decision {
                code: "sleeping_vm_wake_budget",
                action: DecisionAction::WakeWithinBudget,
                retry_allowed: true,
                owner_decision_required: false,
            },
            (_, Some(200) | Some(101)) if kind.is_empty() || kind == "ok" => Decision {
                code: "proceed",
                action: DecisionAction::Proceed,
                retry_allowed: false,
                owner_decision_required: false,
            },
            _ => stop("unknown_observation_stop", true),
        },
    }
}

// ---- Owner-local DPAPI import model --------------------------------------

/// Model bounds for the pasted cookie value (NOT recorded facts about
/// Meta's cookie; a sanity shape gate for the import prompt only).
pub const COOKIE_MIN_LEN: usize = 16;
pub const COOKIE_MAX_LEN: usize = 8192;
pub const SEALED_PATH_TEMPLATE: &str = r"%LOCALAPPDATA%\MuseRust\auth\session.dpapi";
/// Original vault floor (muse-auth session): WinRT
/// DataProtectionProvider("LOCAL=user"), no entropy, no app binding —
/// any process of the same user can decrypt. Floor, not a model to copy
/// blindly; strengthening (entropy/app binding) is an owner decision.
pub const DPAPI_DESCRIPTOR: &str = "LOCAL=user";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportError {
    Empty,
    TooShort,
    TooLong,
    /// Whitespace/control/CRLF: almost certainly a bad paste.
    BadCharacters,
    /// `hatch_sess=...` or `a=b; c=d`: owner must paste the value only.
    NameOrMultipleCookies,
    Quoted,
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "import shape refused: {self:?} (paste the hatch_sess value only, locally)")
    }
}
impl std::error::Error for ImportError {}

/// Metadata of a validated paste. The value itself is never retained.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CookieMeta {
    pub value_len: usize,
}

impl fmt::Debug for CookieMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CookieMeta {{ value_len: {}, value: <redacted> }}", self.value_len)
    }
}

pub fn validate_cookie_shape(value: &str) -> Result<CookieMeta, ImportError> {
    if value.is_empty() {
        return Err(ImportError::Empty);
    }
    if value.len() < COOKIE_MIN_LEN {
        return Err(ImportError::TooShort);
    }
    if value.len() > COOKIE_MAX_LEN {
        return Err(ImportError::TooLong);
    }
    if value.starts_with('"') || value.ends_with('"') {
        return Err(ImportError::Quoted);
    }
    if value.contains('=') && value.split('=').next().is_some_and(|n| {
        !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            && value.contains("hatch_")
    }) || value.contains(';') {
        return Err(ImportError::NameOrMultipleCookies);
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ImportError::BadCharacters);
    }
    Ok(CookieMeta { value_len: value.len() })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportState {
    Empty,
    /// Owner pasted locally, shape validated, not yet sealed.
    Validated,
    /// Sealed with DPAPI on the owner's PC; only metadata lives here.
    Sealed,
    /// Wiped (401 on auth/check, logout, or owner order).
    Wiped,
}

#[derive(Debug, Clone)]
pub struct SessionImport {
    pub state: ImportState,
    pub meta: Option<CookieMeta>,
    pub descriptor: &'static str,
    pub path_template: &'static str,
}

impl SessionImport {
    pub fn new() -> Self {
        SessionImport {
            state: ImportState::Empty,
            meta: None,
            descriptor: DPAPI_DESCRIPTOR,
            path_template: SEALED_PATH_TEMPLATE,
        }
    }
    /// Owner-local paste -> shape gate. Value is consumed by reference
    /// and dropped; the caller seals it with DPAPI immediately.
    pub fn validate_paste(&mut self, value: &str) -> Result<CookieMeta, ImportError> {
        let meta = validate_cookie_shape(value)?;
        self.meta = Some(meta);
        self.state = ImportState::Validated;
        Ok(meta)
    }
    pub fn mark_sealed(&mut self) -> Result<(), &'static str> {
        if self.state != ImportState::Validated {
            return Err("seal only after a validated owner-local paste");
        }
        self.state = ImportState::Sealed;
        Ok(())
    }
    /// Owner-local paste -> shape gate -> seal via the platform
    /// trait (DPAPI on Windows). Returns the sealed blob for the
    /// caller to persist at `path_template`; the plaintext value is
    /// never retained here. On any refusal the state does not
    /// advance to Sealed.
    pub fn import_and_seal(
        &mut self,
        value: &str,
        sealer: &dyn SecretSealer,
    ) -> Result<Vec<u8>, ImportSealError> {
        self.validate_paste(value).map_err(ImportSealError::Shape)?;
        let sealed = sealer.seal(value.as_bytes()).map_err(ImportSealError::Seal)?;
        self.mark_sealed().map_err(ImportSealError::State)?;
        Ok(sealed)
    }
    pub fn wipe(&mut self) {
        self.state = ImportState::Wiped;
        self.meta = None;
    }
    pub fn ready_for_live(&self) -> bool {
        self.state == ImportState::Sealed
    }
}

impl Default for SessionImport {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub enum ImportSealError {
    Shape(ImportError),
    Seal(SealError),
    State(&'static str),
}

impl fmt::Display for ImportSealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportSealError::Shape(e) => write!(f, "{e}"),
            ImportSealError::Seal(e) => write!(f, "{e}"),
            ImportSealError::State(m) => write!(f, "import state: {m}"),
        }
    }
}
impl std::error::Error for ImportSealError {}

// ---- Live guard + implementation blockers --------------------------------

/// What still stands between this code and a live attempt.
/// Blockers 1-4 of cycle 15 closed offline in cycle 16: HTTPS BFF
/// client on rustls with Sec-Fetch headers (`bff.rs`), DPAPI seal
/// behind the `SecretSealer` trait (`platform.rs`, Windows impl
/// cross-checked, not yet run on Windows), pinned hatch-web
/// identity end-to-end (mock enforces it), CNG randomness behind
/// the `RandomSource` trait (xorshift fallback deleted). The two
/// remaining entries are not code gaps but live-shape unknowns:
/// they close only as evidence of the gate run itself, printed
/// counts/keys-only per the plan.
pub const LIVE_BLOCKERS: &[&str] = &[
    "vm_address_shape_unverified: /api/session response shape is a mock invention (vm_address); live field names unknown until the gate run prints key names",
    "sessions_shape_unverified: sessions.list result shape is a mock invention; live keys unknown until the gate run",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveRefusal {
    pub reasons: Vec<String>,
}

impl fmt::Display for LiveRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "live spike refused: {}", self.reasons.join("; "))
    }
}
impl std::error::Error for LiveRefusal {}

/// The live run needs ALL of: the owner's explicit word for this one
/// attempt, a green mock dry-run in the same session, a sealed import,
/// and every implementation blocker cleared. Anything missing refuses.
pub fn authorize_live(
    owner_word: bool,
    dry_run_green: bool,
    import: &SessionImport,
    blockers_cleared: bool,
) -> Result<(), LiveRefusal> {
    let mut reasons = Vec::new();
    if !owner_word {
        reasons.push("no explicit owner word for this attempt".into());
    }
    if !dry_run_green {
        reasons.push("mock dry-run not green in this session".into());
    }
    if !import.ready_for_live() {
        reasons.push("session not sealed via owner-local DPAPI import".into());
    }
    if !blockers_cleared {
        reasons.push(format!("{} implementation blockers open (see LIVE_BLOCKERS)", LIVE_BLOCKERS.len()));
    }
    if reasons.is_empty() {
        Ok(())
    } else {
        Err(LiveRefusal { reasons })
    }
}

/// Authorization for the one owner-worded live attempt as actually
/// implemented (`--live --owner-word`, 2026-12-25): owner word,
/// green mock dry-run in the same session, and a sealed import are
/// all required, exactly as [`authorize_live`]. The difference is
/// the blockers: implementation blockers 1-4 are closed, and the
/// two remaining [`LIVE_BLOCKERS`] are live-shape unknowns that
/// cannot clear before the run — the live path answers them with
/// tolerant parsing + keys-only evidence and stops by name when a
/// shape is unusable, instead of refusing the attempt forever.
pub fn authorize_live_attempt(
    owner_word: bool,
    dry_run_green: bool,
    import: &SessionImport,
) -> Result<(), LiveRefusal> {
    let mut reasons = Vec::new();
    if !owner_word {
        reasons.push("no explicit owner word for this attempt (--owner-word)".into());
    }
    if !dry_run_green {
        reasons.push("mock dry-run not green in this session".into());
    }
    if !import.ready_for_live() {
        reasons.push("session not sealed via owner-local DPAPI import".into());
    }
    if reasons.is_empty() {
        Ok(())
    } else {
        Err(LiveRefusal { reasons })
    }
}

// ---- Phase-1 gate checklist ----------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct GateItem {
    pub id: &'static str,
    pub evidence: &'static str,
}

pub const GATE_CHECKLIST: &[GateItem] = &[
    GateItem { id: "owner_word", evidence: "explicit owner authorization for one attempt" },
    GateItem { id: "dry_run_green", evidence: "mock dry-run green, mock errors empty" },
    GateItem { id: "identity_pinned", evidence: "one identity (web) named, no auto-fallback" },
    GateItem { id: "session_sealed_dpapi", evidence: "owner-local import sealed; value nowhere in logs/chat" },
    GateItem { id: "auth_check_validated", evidence: "auth/check 200 outcome=validated, token/viewer booleans" },
    GateItem { id: "vm_and_gateway_token", evidence: "/api/session vm_id present, hatch/token present (booleans)" },
    GateItem { id: "noise_handshake", evidence: "upgrade 101 (after wake budget if needed), msg lengths, attestation verdict name" },
    GateItem { id: "register_before_subscribe", evidence: "register ok, subscribe ack, event names+seq, dedup count" },
    GateItem { id: "sessions_count_and_keys", evidence: "sessions.list count + sorted key names ONLY (gate of phase 1)" },
    GateItem { id: "report_counts_only", evidence: "report passes validate_counts_only; no ids/titles/tokens" },
    GateItem { id: "no_stop_triggered", evidence: "no stop condition fired, or the stop is the reported result" },
];

pub fn checklist_lines() -> Vec<String> {
    GATE_CHECKLIST
        .iter()
        .map(|g| format!("[ ] {} — {}", g.id, g.evidence))
        .collect()
}

/// Gate passes only with every item evidenced. Returns missing ids.
pub fn evaluate_gate(evidenced: &[&str]) -> Vec<&'static str> {
    GATE_CHECKLIST
        .iter()
        .filter(|g| !evidenced.contains(&g.id))
        .map(|g| g.id)
        .collect()
}

// ---- Counts-only report rule ---------------------------------------------

/// Reject report text carrying anything secret/content-shaped: cookie
/// or bearer material, token-like runs (>=40 chars of [A-Za-z0-9_-]),
/// or explicit title/id fields. Counts, names, key structure pass.
pub fn validate_counts_only(report: &str) -> Result<(), String> {
    for needle in ["hatch_sess=", "hatch_gw=", "hatch_vml=", "Bearer ", "auth_token=", "notary_token=", "\"title\""] {
        if report.contains(needle) {
            return Err(format!("report contains forbidden marker {needle:?}"));
        }
    }
    let mut run = 0usize;
    for c in report.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            run += 1;
            if run >= 40 {
                return Err("report contains a token-like run >= 40 chars".into());
            }
        } else {
            run = 0;
        }
    }
    Ok(())
}
