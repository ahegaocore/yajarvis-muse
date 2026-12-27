//! Cycle 68A: SxS comparison rendering + candidate pick,
//! pinned offline from bundle 7.19.
//!
//! Sources (char offsets in
//! `pkg/client-7.19/unpacked/Embed/hatch/index.html`):
//! - `HatchSxsColumns.react-PpID-ELQ.js` chunk @10203332:
//!   pick hook `j`, reveal `P` (900 chars/s), reduced-motion
//!   `F`, tag line `L`, column `R`, columns `z`.
//! - endo-initial: state `pGn/mGn/hGn` @20691240-ish,
//!   reopen decision `dGn` @20690039, accepted watchdog
//!   `_Gn` (20 s), reducers `L4e/R4e/z4e/B4e/V4e`
//!   @18619k, wrappers `O7e/k7e/A7e/j7e/Rw` @18681392,
//!   history row `Q3e` + display tag `JC/F3e/P3e/I3e`
//!   @18629k, idle typing `yGr/bGr` @22445850 (60 s),
//!   row replacement gate `C=lL(sxs.assistantMessageId===x)`
//!   @22513310, route `chat.sxs.select` POST
//!   `/api/chat/sxs/select` @18797497, model-lock method
//!   set `VFe` @18324073.
//!
//! Cycle 70A pins: history field arrival `sxs:Q3e(n.sxs)`
//! on the chat_events `message.assistant` history row
//! @18652895 (n = payload object, always overwritten,
//! invalid/absent -> undefined) and the live canonical
//! assistant insert @20908238 (`"sxs" in payload ?
//! Q3e(payload.sxs) : existing.sxs`, yJ @20846669);
//! modelLock source: `model_lock.updated` handler
//! @20861152 (scope/store guards, Rr(seq), t5e parse
//! @18664963, E7e/i5e/n5e merge @18665792, initial uw
//! @18664621, gL/c6t/hL selectors @19663419, VFe method
//! set @18324073, WFe/UFe guards); yGr idle gates
//! @22445614: FK(NG()) = PK @20704698 (chat.isStreaming
//! || isExpectingBotResponse || route activity code in
//! WGn {responding,composing,working,making_something}
//! @20701359, NG = activeChatRoute @20648993) and
//! QHn() = chat.isExpectingBotResponse (wHn @20660571).
//!
//! This module is the pure model: order, pick state,
//! reveal length, display-tag/history parsing, the exact
//! select request form and outcome classification. The
//! front renders the same rules; the wire call itself is
//! `ActiveChat::sxs_select` (never exercised live here).

use serde_json::{json, Map, Value};

pub const REVEAL_CHARS_PER_SEC: f64 = 900.0;
pub const ACCEPTED_WATCHDOG_MS: u64 = 20_000;
pub const IDLE_CLOSE_MS: u64 = 60_000;
pub const DEFAULT_TAG: &str =
    "Select your preferred response to help Muse improve.";
pub const PREFER_LABEL: &str = "I prefer this one";

/// `$3e`: odd sum of UTF-8 bytes of sxs_id.
pub fn is_alternate_first(sxs_id: &str) -> bool {
    sxs_id.bytes().fold(0u32, |a, b| a + b as u32) % 2 == 1
}

/// Column order in `z`: alternate first iff the flag.
pub fn column_order<'a>(
    primary: &'a str,
    alternate: &'a str,
    alternate_first: bool,
) -> [&'a str; 2] {
    if alternate_first {
        [alternate, primary]
    } else {
        [primary, alternate]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickState {
    Available,
    Picked,
    Inert,
}

/// `z` pickState: picked wins; any other pick or a locked
/// model (`gL`) makes the column inert.
pub fn pick_state(
    candidate_id: &str,
    picked_candidate_id: Option<&str>,
    model_locked: bool,
) -> PickState {
    if picked_candidate_id == Some(candidate_id) {
        PickState::Picked
    } else if picked_candidate_id.is_some() || model_locked {
        PickState::Inert
    } else {
        PickState::Available
    }
}

/// Reveal `P`: instant (reduced motion or reopened) shows
/// all; otherwise `min(ceil(elapsed_s * 900), max_len)`,
/// starting from the previously revealed count.
pub fn reveal_len(
    max_len: usize,
    instant: bool,
    previous: usize,
    elapsed_ms: f64,
) -> usize {
    if instant {
        return max_len;
    }
    let grown = previous as f64 + (elapsed_ms / 1000.0 * REVEAL_CHARS_PER_SEC).ceil();
    (grown as usize).min(max_len)
}

fn obj(v: Option<&Value>) -> Option<&Map<String, Value>> {
    v.and_then(|v| v.as_object())
}

/// `N3e(value, cap)`: trimmed non-empty string within cap
/// (UTF-16 units in JS; chars here — caps are generous).
fn capped_trimmed(v: Option<&Value>, cap: usize) -> Option<String> {
    let s = v?.as_str()?.trim();
    if s.is_empty() || s.chars().count() > cap {
        None
    } else {
        Some(s.to_string())
    }
}

/// `F3e`: segments array <=16, each `text` a string, empty
/// texts dropped, total length <=200, else null; a list
/// with no non-whitespace text is `[]`.
pub fn tag_segments(v: Option<&Value>) -> Option<Vec<Value>> {
    let arr = v?.as_array()?;
    if arr.len() > 16 {
        return None;
    }
    let mut out = Vec::new();
    let mut total = 0usize;
    for item in arr {
        let item = item.as_object()?;
        let text = item.get("text")?.as_str()?;
        if !text.is_empty() {
            total += text.chars().count();
            out.push(json!({
                "text": text,
                "emphasized": item.get("emphasized").and_then(|v| v.as_bool()) == Some(true),
            }));
        }
    }
    if total > 200 {
        return None;
    }
    if out.iter().any(|s| {
        s["text"].as_str().unwrap_or("").trim().len() > 0
    }) {
        Some(out)
    } else {
        Some(Vec::new())
    }
}

/// `P3e` icon: clock symbol, or person {name<=200,
/// museId<=256?}; anything else is null.
fn tag_icon(v: Option<&Value>) -> Option<Value> {
    let icon = obj(v)?;
    if icon.get("symbol").and_then(|v| v.as_str()) == Some("clock") {
        return Some(json!({"type": "symbol", "symbol": "clock"}));
    }
    let person = obj(icon.get("person"))?;
    let name = capped_trimmed(person.get("name"), 200)?;
    match capped_trimmed(person.get("muse_id"), 256) {
        Some(id) => Some(json!({"type": "person", "museId": id, "name": name})),
        None => Some(json!({"type": "person", "name": name})),
    }
}

/// `I3e` action: connection {museId<=256} only.
fn tag_action(v: Option<&Value>) -> Option<Value> {
    let action = obj(v)?;
    let conn = obj(action.get("connection"))?;
    let id = capped_trimmed(conn.get("muse_id"), 256)?;
    Some(json!({"type": "connection", "museId": id}))
}

/// `JC(...sources)`: first source whose `display_tag`
/// parses; invalid segments, or no icon and no segments,
/// rejects that source entirely (returns None overall
/// when no source parses — bundle returns undefined).
pub fn display_tag(sources: &[&Value]) -> Option<Value> {
    for source in sources {
        let Some(tag) = obj(source.get("display_tag")) else {
            continue;
        };
        let icon = tag_icon(tag.get("icon"));
        let Some(segments) = tag_segments(tag.get("segments")) else {
            return None;
        };
        if icon.is_none() && segments.is_empty() {
            return None;
        }
        let mut out = Map::new();
        if let Some(icon) = icon {
            out.insert("icon".into(), icon);
        }
        out.insert("segments".into(), Value::Array(segments));
        if let Some(action) = tag_action(tag.get("action")) {
            out.insert("action".into(), action);
        }
        return Some(Value::Object(out));
    }
    None
}

/// Tag line text (`L`): joined segments when any segment
/// has non-whitespace, else the default sentence.
pub fn tag_line(tag: Option<&Value>) -> String {
    if let Some(segments) = tag
        .and_then(|t| t.get("segments"))
        .and_then(|s| s.as_array())
    {
        if segments.iter().any(|s| {
            s["text"].as_str().unwrap_or("").trim().len() > 0
        }) {
            return segments
                .iter()
                .filter_map(|s| s["text"].as_str())
                .collect();
        }
    }
    DEFAULT_TAG.to_string()
}

/// `XC`: string with non-whitespace, kept untrimmed.
fn xc(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?;
    if s.trim().is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// `Q3e`: history-row sxs. sxs_id / primary / alternate /
/// alternate_text required (XC), selected optional,
/// displayTag via JC on the same object.
pub fn history_row_sxs(v: &Value) -> Option<Value> {
    if !v.is_object() {
        return None;
    }
    let mut out = Map::new();
    out.insert("sxsId".into(), json!(xc(v.get("sxs_id"))?));
    out.insert(
        "primaryCandidateId".into(),
        json!(xc(v.get("primary_candidate_id"))?),
    );
    out.insert(
        "alternateCandidateId".into(),
        json!(xc(v.get("alternate_candidate_id"))?),
    );
    out.insert(
        "alternateText".into(),
        json!(xc(v.get("alternate_text"))?),
    );
    if let Some(selected) = xc(v.get("selected_candidate_id")) {
        out.insert("selectedCandidateId".into(), json!(selected));
    }
    if let Some(tag) = display_tag(&[v]) {
        out.insert("displayTag".into(), tag);
    }
    Some(Value::Object(out))
}

/// Exact `chat.sxs.select` params from pick hook `j`:
/// {sxs_id, candidate_id} plus, only for a reopened
/// comparison, {chat_id: reopenedChatId,
/// assistant_message_id}. Both reopened fields ride
/// together or neither does.
pub fn select_params(
    sxs_id: &str,
    candidate_id: &str,
    reopened: Option<(&str, &str)>,
) -> Value {
    let mut out = Map::new();
    out.insert("sxs_id".into(), json!(sxs_id));
    out.insert("candidate_id".into(), json!(candidate_id));
    if let Some((chat_id, assistant_message_id)) = reopened {
        out.insert("chat_id".into(), json!(chat_id));
        out.insert(
            "assistant_message_id".into(),
            json!(assistant_message_id),
        );
    }
    Value::Object(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectOutcome {
    /// changed === false: settle with the server's
    /// selected_candidate_id (may be absent -> close).
    AlreadySettled(Option<String>),
    /// Accepted: watchdog `_Gn` for 20 s, then apply the
    /// pick if neither resolved nor the updated row came.
    Accepted,
}

/// Success branch of `j`: settled-set add always; only
/// `changed === false` short-circuits to resolve.
pub fn select_success(result: &Value) -> SelectOutcome {
    if result.get("changed").and_then(|v| v.as_bool()) == Some(false) {
        SelectOutcome::AlreadySettled(
            result
                .get("selected_candidate_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        )
    } else {
        SelectOutcome::Accepted
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectError {
    /// inference_model_locked (`Zv`): rollback picked.
    ModelLocked,
    /// sxs_conflict / not_found (jarvis error): settled,
    /// close with no selected candidate.
    AlreadySettled,
    /// Gateway disconnected (`jv`/`ghe`): rollback, warn.
    Disconnected,
    /// Anything else: rollback, error log. No toast.
    Failed,
}

pub fn select_error(code: Option<&str>, disconnected: bool) -> SelectError {
    match code {
        Some("inference_model_locked") => SelectError::ModelLocked,
        Some("sxs_conflict") | Some("not_found") => {
            SelectError::AlreadySettled
        }
        _ if disconnected => SelectError::Disconnected,
        _ => SelectError::Failed,
    }
}

/// `V4e` resolve: the alternate text replaces the message
/// content only when the selected candidate is the
/// alternate and the assistant row exists; primary /
/// other / null selection just closes, content unchanged.
pub fn resolve_replaces_content(
    selected: Option<&str>,
    alternate_candidate_id: &str,
    assistant_row_exists: bool,
) -> bool {
    assistant_row_exists && selected == Some(alternate_candidate_id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReopenDecision {
    None,
    Reopen,
    ReadyFromRow,
    Saved,
    MovedOn,
}

/// `dGn` decision table (pure part): with a live
/// comparison, a matching history row that already has a
/// selection is `saved`; a not-ready comparison whose row
/// carries the alternate is `ready`; a reopened, unpicked
/// comparison whose assistant row is no longer last is
/// `moved_on`. Without one, reopen only from the last
/// assistant row, history loaded, not provisional, no
/// selection yet, and not already settled.
#[allow(clippy::too_many_arguments)]
pub fn reopen_decision(
    has_live: bool,
    row_matches: bool,
    row_selected: bool,
    live_ready: bool,
    row_alternate_matches: bool,
    reopened: bool,
    picked: bool,
    assistant_is_last: bool,
    chat_id_known: bool,
    history_loaded: bool,
    provisional_history: bool,
    last_is_assistant_with_sxs: bool,
    settled: bool,
) -> ReopenDecision {
    if has_live {
        if row_matches {
            if row_selected {
                return ReopenDecision::Saved;
            }
            if !live_ready && row_alternate_matches {
                return ReopenDecision::ReadyFromRow;
            }
        }
        if reopened && !picked && !assistant_is_last {
            return ReopenDecision::MovedOn;
        }
        return ReopenDecision::None;
    }
    if !chat_id_known
        || !history_loaded
        || provisional_history
        || !last_is_assistant_with_sxs
        || row_selected
        || settled
    {
        return ReopenDecision::None;
    }
    ReopenDecision::Reopen
}

/// Cycle 70A: history-row arrival. The chat_events
/// `message.assistant` history case sets
/// `sxs: Q3e(n.sxs)` unconditionally, where `n` is the
/// row payload object (`{}` when payload is not an
/// object): an absent/invalid field clears any sxs the
/// row previously carried. Other event kinds never read
/// the field in the bundle history switch.
pub fn history_payload_sxs(
    event_name: Option<&str>,
    payload: Option<&Map<String, Value>>,
) -> Option<Value> {
    if event_name != Some("message.assistant") {
        return None;
    }
    payload.and_then(|p| p.get("sxs")).and_then(history_row_sxs)
}

/// Cycle 70A: live canonical assistant insert:
/// `sxs: "sxs" in payload ? Q3e(payload.sxs) :
/// existing?.sxs`. Presence of the key (even null /
/// invalid) replaces; absence keeps the existing row
/// value. Returns (present, value) so callers can tell
/// explicit clear from keep.
pub fn canonical_payload_sxs(
    payload: &Map<String, Value>,
    existing: Option<&Value>,
) -> (bool, Option<Value>) {
    if let Some(raw) = payload.get("sxs") {
        (true, history_row_sxs(raw))
    } else {
        (false, existing.cloned())
    }
}

/// Cycle 70A: yGr idle-close gates, named. Armed iff
/// the reply finished (`isTextStreaming !== true`) and
/// FK(NG()) and QHn() are both clear. FK(route) is PK:
/// chat streaming, expecting a bot response, or the
/// route's agent activity code in WGn. QHn() is
/// isExpectingBotResponse alone (a subset of FK, kept
/// because the bundle checks both).
pub fn idle_close_armed(
    is_reply_finished: bool,
    chat_is_streaming: bool,
    is_expecting_bot_response: bool,
    route_activity_code: Option<&str>,
) -> bool {
    let fk = chat_is_streaming
        || is_expecting_bot_response
        || matches!(
            route_activity_code,
            Some(
                "responding"
                    | "composing"
                    | "working"
                    | "making_something"
            )
        );
    let qhn = is_expecting_bot_response;
    is_reply_finished && !fk && !qhn
}

/// `t5e` parsed `model_lock.updated` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelLockEvent {
    pub locked: bool,
    pub version: i64,
    pub locked_at_ms: Option<i64>,
    pub appeal_status: Option<String>,
}

fn safe_non_negative_int(v: Option<&Value>) -> Option<i64> {
    let n = v?.as_f64()?;
    if n.is_finite()
        && n.fract() == 0.0
        && n >= 0.0
        && n <= 9_007_199_254_740_991.0
    {
        Some(n as i64)
    } else {
        None
    }
}

/// `t5e(e)`: non-array object, `locked` boolean and
/// `version` safe integer >= 0 required (both keys must
/// be present); `locked_at_ms` kept only as a safe
/// integer >= 0; `appeal_status` kept only for
/// no_appeal/under_review/granted/denied, else null.
/// Anything else is an invalid event (handler logs
/// "Invalid model lock event" and drops it).
pub fn parse_model_lock_event(v: &Value) -> Option<ModelLockEvent> {
    let obj = v.as_object()?;
    let locked = obj.get("locked")?.as_bool()?;
    let version = safe_non_negative_int(obj.get("version"))?;
    let locked_at_ms = safe_non_negative_int(obj.get("locked_at_ms"));
    let appeal_status = match obj.get("appeal_status").and_then(|v| v.as_str()) {
        Some(s @ ("no_appeal" | "under_review" | "granted" | "denied")) => {
            Some(s.to_string())
        }
        _ => None,
    };
    Some(ModelLockEvent {
        locked,
        version,
        locked_at_ms,
        appeal_status,
    })
}

/// Bundle modelLock store slice (`uw` initial).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelLockState {
    pub locked: bool,
    pub lock_generation: i64,
    /// `scope.lockedAtMs`; outer None = scope null.
    pub scope_locked_at_ms: Option<Option<i64>>,
    /// `scope.simulation === true` (cycle 72A a5e).
    pub scope_simulation: bool,
    pub connection_key: Option<String>,
    pub version: Option<i64>,
    pub appeal_status: Option<String>,
    pub appeals_unavailable: bool,
    pub submission: String,
    pub submission_error: Option<String>,
}

impl Default for ModelLockState {
    fn default() -> Self {
        ModelLockState {
            locked: false,
            lock_generation: 0,
            scope_locked_at_ms: None,
            scope_simulation: false,
            connection_key: None,
            version: None,
            appeal_status: None,
            appeals_unavailable: false,
            submission: "idle".to_string(),
            submission_error: None,
        }
    }
}

/// `n5e(state, event, connectionKey)` merge. Same
/// connection with version <= current is dropped
/// unchanged (returns None); a new lock episode
/// (unlocked->locked, or locked_at_ms changed) bumps
/// lockGeneration and resets scope/appeal/submission;
/// unlocking clears scope and appeal status.
pub fn merge_model_lock(
    state: &ModelLockState,
    event: &ModelLockEvent,
    connection_key: &str,
) -> Option<ModelLockState> {
    if state.connection_key.as_deref() == Some(connection_key)
        && state.version.is_some_and(|v| event.version <= v)
    {
        return None;
    }
    let scope_locked_at = state.scope_locked_at_ms.flatten();
    let new_episode = event.locked
        && (!state.locked
            || (event.locked_at_ms.is_some()
                && event.locked_at_ms != scope_locked_at));
    let scope = if event.locked {
        if new_episode {
            Some(event.locked_at_ms)
        } else {
            state.scope_locked_at_ms
        }
    } else {
        None
    };
    let reset = new_episode || !event.locked;
    let appeal_status = match &event.appeal_status {
        Some(s) => Some(s.clone()),
        None if reset => None,
        None => state.appeal_status.clone(),
    };
    let submitted =
        event.locked && appeal_status.as_deref() == Some("under_review");
    Some(ModelLockState {
        locked: event.locked,
        lock_generation: state.lock_generation
            + i64::from(new_episode),
        scope_locked_at_ms: scope,
        scope_simulation: !new_episode
            && event.locked
            && state.scope_simulation,
        connection_key: Some(connection_key.to_string()),
        version: Some(event.version),
        appeals_unavailable: !reset
            && state.connection_key.as_deref() == Some(connection_key)
            && state.appeals_unavailable,
        submission: if submitted {
            "submitted".to_string()
        } else if reset || appeal_status.as_deref() == Some("denied") {
            "idle".to_string()
        } else {
            state.submission.clone()
        },
        submission_error: if reset
            || appeal_status.as_deref() == Some("denied")
            || submitted
        {
            None
        } else {
            state.submission_error.clone()
        },
        appeal_status,
    })
}

/// `VFe` method set gated by WFe when locked
/// (chat.sxs.select included); HFe adds two
/// param-dependent methods, modelled by
/// [`model_lock_gates_method`].
pub const MODEL_LOCK_METHODS: [&str; 21] = [
    "chat.stream",
    "chat.poke",
    "chat.sxs.select",
    "api.idea-cards.execute",
    "goal_prompt",
    "tasks.run",
    "feed.regenerate",
    "feed.prompt.update",
    "feed.infinite",
    "shopping.events",
    "hotels.events",
    "appointments.events",
    "experiences.events",
    "professional_consent.resume",
    "spaces.share.fix",
    "memory.consolidate",
    "voice.start_call",
    "voice.calls.join",
    "voice.dictation",
    "voice.user_speech_started",
    "voice.calls.user_speech",
];

/// `HFe(method, params)`.
pub fn model_lock_gates_method(method: &str, params: &Value) -> bool {
    if MODEL_LOCK_METHODS.contains(&method) {
        return true;
    }
    match method {
        "goals.suggestions.decide" => {
            params.get("decision").and_then(|v| v.as_str())
                == Some("accepted")
        }
        "iframe.call" => {
            params.get("action").and_then(|v| v.as_str())
                == Some("goal_suggestion.accept")
        }
        _ => false,
    }
}



// ---- Cycle 72A: modelLock simulation/appeal internals ----
//
// Bundle pins (Embed/hatch/index.html, read offline):
// - `dw(state)` @18664770 stage: unlocked | denied |
//   in_review (appealStatus under_review OR submission
//   submitted) | unavailable (appealsUnavailable) |
//   locked, in that precedence.
// - `r5e(state, scope, action)` @18666086 appeal reducer
//   (wrapper `D7e` @18681314, action `modelLock/appeal`):
//   no-op unless locked AND scope is the identical object;
//   pending only from stage locked and not already
//   pending; submitted unconditional (within guard);
//   failure ignored once submitted/under_review, else
//   submission idle + submissionError=failure and
//   appealsUnavailable ||= failure == "unavailable";
//   clear_error only clears a present error.
// - `i5e(store, event, key)` @18666644: while a simulation
//   is active, server events merge (n5e) into
//   modelLockSimulation.serverState ONLY — the visible
//   simulated lock is untouched; stale merge = no change.
// - `a5e(store, stage|null)` @18666823 simulation setter
//   (wrapper `Lw`, action `modelLock/simulation`):
//   submission pending blocks every change; null with no
//   simulation is a no-op; null restores serverState with
//   lockGeneration = max(visible, server) + 1; a stage
//   saves the current lock as serverState on first entry
//   and installs {...uw, locked, version 0,
//   connectionKey "internal-model-lock-simulation",
//   appealStatus under_review/denied/null,
//   appealsUnavailable = stage == unavailable}; the scope
//   is fresh {lockedAtMs:null, simulation:true} and
//   lockGeneration bumps on first entry or stage
//   "locked", otherwise the previous scope object (and
//   generation) is kept across stage switches.
// - Settings surface `Ek/Dk` @9151064: internal-debug
//   only (`hatch_web:ecto1_is_employee` gate, hidden when
//   `za()`), options off/locked/unavailable/in_review/
//   denied, busy while submission pending, value =
//   simulation ? dw(modelLock) : "off"; the granted
//   button clears the simulation and refocuses.
// - `AUn` @20667901: an external boolean store (`kie()`)
//   forces simulation "locked" while true and clears it
//   when it flips false, subscribed to
//   [modelLockSimulation, modelLock.submission].
// - Appeal flow chunk HatchCvmAppealFlow.react-DjMe0dqQ.js
//   @2147759: packet fetch `K` = sendRequest
//   "appeals.packet" {} with extra header
//   Accept-Encoding: identity and onResponseMeta capture;
//   response validation `L/P/F/I` (status 200, size
//   <= 67108864, unique case-insensitive headers with
//   values <= 4096 and no controls, required
//   content-type/content-disposition/content-length/
//   x-appeal-sha256, length == size, sha256 hex64 and
//   digest match, content-encoding absent or identity,
//   token/token content type, safe filename <= 255
//   UTF-8 bytes); additional info `W/B/V/H/U` trimmed,
//   empty = absent, max 600 code points, lone surrogates
//   invalid; submit `ie` gates (scope identity, stage
//   locked, not pending), invalid info -> failure
//   invalid_request, simulation scope -> submitted with
//   NO send, else sendRequest "appeals.submit"
//   {sha256, additional_info?} aborted when the scope
//   changes; error map `q` by httpStatus and operation;
//   packet hook `ae` loading/ready/error with revision +
//   targetKey + scope identity, simulation packet `Z`
//   (data.json, fixed sha256), unavailable packet failure
//   also dispatches r5e failure; preview `le` text/json/
//   xml up to 1 MiB UTF-8 fatal; failure texts `oe`;
//   card/dialog `wwi/Cwi` @23953818 stage gates (denied
//   auto-closes the dialog, in_review = confirmation,
//   unavailable/denied = contact support, submit
//   disabled without a ready packet / while composing).
// - websocketConnectionID meta: client-generated, NOT a
//   backend Record field. `nextConnectionID`
//   @19686487 returns `ws-${++i}` per connect attempt
//   (`w = H.nextConnectionID()` @19911010); event meta
//   `eMt(record, w, tag)` @19279070 =
//   {ts_ms, seq, websocketConnectionID: w,
//   subscriptionTag?}, built in the gateway message
//   dispatch @19924058 and handed to every `j(...)`
//   handler; the model_lock handler @20861341 merges
//   under meta.websocketConnectionID ??
//   `${gatewayScope}:${connectionGeneration}`.

/// `dw(state)` stage name.
pub fn model_lock_stage(state: &ModelLockState) -> &'static str {
    if !state.locked {
        "unlocked"
    } else if state.appeal_status.as_deref() == Some("denied") {
        "denied"
    } else if state.appeal_status.as_deref()
        == Some("under_review")
        || state.submission == "submitted"
    {
        "in_review"
    } else if state.appeals_unavailable {
        "unavailable"
    } else {
        "locked"
    }
}

/// `r5e` appeal action (`modelLock/appeal`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelLockAppealAction {
    Pending,
    Submitted,
    Failure(String),
    ClearError,
}

/// `r5e(state, scope, action)`. `scope_matches` is the
/// bundle's scope object identity (`e.scope === t`);
/// anything else is returned unchanged (None).
pub fn apply_model_lock_appeal(
    state: &ModelLockState,
    scope_matches: bool,
    action: &ModelLockAppealAction,
) -> Option<ModelLockState> {
    if !state.locked || !scope_matches {
        return None;
    }
    let mut next = state.clone();
    match action {
        ModelLockAppealAction::Pending => {
            if model_lock_stage(state) != "locked"
                || state.submission == "pending"
            {
                return None;
            }
            next.submission = "pending".to_string();
            next.submission_error = None;
        }
        ModelLockAppealAction::Submitted => {
            next.submission = "submitted".to_string();
            next.submission_error = None;
        }
        ModelLockAppealAction::Failure(failure) => {
            if state.submission == "submitted"
                || state.appeal_status.as_deref()
                    == Some("under_review")
            {
                return None;
            }
            next.submission = "idle".to_string();
            next.appeals_unavailable = state.appeals_unavailable
                || failure == "unavailable";
            next.submission_error = Some(failure.clone());
        }
        ModelLockAppealAction::ClearError => {
            if state.submission_error.is_none() {
                return None;
            }
            next.submission_error = None;
        }
    }
    Some(next)
}

/// Store slice: visible lock + optional simulation whose
/// `server_state` keeps merging real server events.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModelLockStore {
    pub model_lock: ModelLockState,
    pub simulation_server_state: Option<ModelLockState>,
}

/// `i5e(store, event, connectionKey)`: with a simulation
/// active the event merges into the saved server state
/// only; otherwise into the visible lock. Returns false
/// when the merge was stale (bundle `{}` no-change).
pub fn merge_model_lock_event_store(
    store: &mut ModelLockStore,
    event: &ModelLockEvent,
    connection_key: &str,
) -> bool {
    if let Some(server) = &store.simulation_server_state {
        match merge_model_lock(server, event, connection_key) {
            Some(next) => {
                store.simulation_server_state = Some(next);
                true
            }
            None => false,
        }
    } else {
        match merge_model_lock(
            &store.model_lock,
            event,
            connection_key,
        ) {
            Some(next) => {
                store.model_lock = next;
                true
            }
            None => false,
        }
    }
}

/// `a5e(store, stage)` simulation setter. `None` stage =
/// off/restore. Returns false for the bundle `{}` no-ops
/// (submission pending, or off with no simulation).
pub fn set_model_lock_simulation(
    store: &mut ModelLockStore,
    stage: Option<&str>,
) -> bool {
    if store.model_lock.submission == "pending" {
        return false;
    }
    match stage {
        None => {
            let Some(server) =
                store.simulation_server_state.take()
            else {
                return false;
            };
            let generation = store
                .model_lock
                .lock_generation
                .max(server.lock_generation)
                + 1;
            store.model_lock = ModelLockState {
                lock_generation: generation,
                ..server
            };
            true
        }
        Some(stage) => {
            let current = store.model_lock.clone();
            let fresh_scope = store
                .simulation_server_state
                .is_none()
                || stage == "locked";
            if store.simulation_server_state.is_none() {
                store.simulation_server_state =
                    Some(current.clone());
            }
            store.model_lock = ModelLockState {
                locked: true,
                lock_generation: current.lock_generation
                    + i64::from(fresh_scope),
                scope_locked_at_ms: if fresh_scope {
                    Some(None)
                } else {
                    current.scope_locked_at_ms
                },
                scope_simulation: if fresh_scope {
                    true
                } else {
                    current.scope_simulation
                },
                connection_key: Some(
                    "internal-model-lock-simulation"
                        .to_string(),
                ),
                version: Some(0),
                appeal_status: match stage {
                    "in_review" => {
                        Some("under_review".to_string())
                    }
                    "denied" => Some("denied".to_string()),
                    _ => None,
                },
                appeals_unavailable: stage == "unavailable",
                submission: "idle".to_string(),
                submission_error: None,
            };
            true
        }
    }
}

/// Settings `Ek` select value: off without a simulation,
/// else the dw stage of the visible lock.
pub fn model_lock_simulation_value(
    store: &ModelLockStore,
) -> &'static str {
    if store.simulation_server_state.is_none() {
        "off"
    } else {
        model_lock_stage(&store.model_lock)
    }
}

/// `W(additionalInfo)`: trimmed, empty = absent, more
/// than 600 code points is invalid (bundle also rejects
/// lone surrogates, impossible in a Rust string).
pub fn appeal_additional_info(
    raw: Option<&str>,
) -> Result<Option<String>, ()> {
    let Some(trimmed) = raw.map(str::trim) else {
        return Ok(None);
    };
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > 600 {
        return Err(());
    }
    Ok(Some(trimmed.to_string()))
}

/// `q(error, operation)` failure name. `http_status` is
/// None when the error is not an HTTP error (`y(e)`
/// false) — always "failed".
pub fn appeal_failure(
    operation: &str,
    http_status: Option<i64>,
) -> &'static str {
    let submit = operation == "submit";
    match http_status {
        Some(400) if submit => "invalid_request",
        Some(422) => "no_packet",
        Some(502) if submit => "send_failed",
        Some(404) => "unavailable",
        Some(409) if submit => "already_pending",
        Some(412) if submit => "changed",
        _ => "failed",
    }
}

/// `oe({failure})` user text; already_pending has no
/// error line (it becomes submitted/in-review).
pub fn appeal_failure_text(failure: &str) -> Option<&'static str> {
    match failure {
        "changed" => Some(
            "The shared data changed. Review the updated \
             data before submitting again.",
        ),
        "unavailable" => Some(
            "Support requests aren\u{2019}t available \
             right now. You can still contact support.",
        ),
        "no_packet" => Some(
            "We couldn\u{2019}t prepare the shared data. \
             Please try again or contact support.",
        ),
        "send_failed" => Some(
            "We couldn\u{2019}t send your request. \
             Please try again.",
        ),
        "invalid_request" | "failed" => Some(
            "Something went wrong. Please try again.",
        ),
        _ => None,
    }
}

/// Exact `appeals.submit` request form (`ie`): sha256
/// always, additional_info only when present after `W`.
pub fn appeal_submit_params(
    sha256: &str,
    additional_info: Option<&str>,
) -> Value {
    let mut params = json!({ "sha256": sha256 });
    if let Some(info) = additional_info {
        params["additional_info"] = json!(info);
    }
    params
}

/// `ie` pre-send decision on the mock: never sends here.
/// Simulation scopes resolve submitted locally; a real
/// scope resolves `Send` with the exact params and the
/// caller owns the (never-live-in-tests) transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppealSubmitDecision {
    Ignored,
    InvalidRequest,
    SubmittedSimulated,
    Send(Value),
}

pub fn appeal_submit_decision(
    state: &ModelLockState,
    scope_matches: bool,
    packet_sha256: &str,
    additional_info: Option<&str>,
) -> AppealSubmitDecision {
    if !scope_matches
        || model_lock_stage(state) != "locked"
        || state.submission == "pending"
    {
        return AppealSubmitDecision::Ignored;
    }
    let info = match appeal_additional_info(additional_info) {
        Ok(info) => info,
        Err(()) => return AppealSubmitDecision::InvalidRequest,
    };
    if state.scope_simulation {
        return AppealSubmitDecision::SubmittedSimulated;
    }
    AppealSubmitDecision::Send(appeal_submit_params(
        packet_sha256,
        info.as_deref(),
    ))
}

/// `ie` outcome after a (mocked) send resolves/rejects.
/// `http_status` None + `sent_ok` false = transport
/// failure. Scope identity is re-checked by the caller
/// and passed as `scope_matches`.
pub fn appeal_submit_outcome(
    state: &ModelLockState,
    scope_matches: bool,
    sent_ok: bool,
    http_status: Option<i64>,
) -> &'static str {
    if !scope_matches {
        return "ignored";
    }
    if sent_ok {
        return "submitted";
    }
    if state.submission == "submitted"
        || state.appeal_status.as_deref()
            == Some("under_review")
    {
        return "already_pending";
    }
    appeal_failure("submit", http_status)
}

/// Simulated packet `Z`: data.json with the fixed
/// two-turn payload and its pinned sha256.
pub const SIMULATED_APPEAL_PACKET_SHA256: &str =
    "4bae2f794d1a6afae65a931eee6a385e0a874ed1415511a75a377db054a4de5c";
pub const SIMULATED_APPEAL_PACKET_JSON: &str =
    "{\n  \"turns\": [\n    {\n      \"request_ids\": [\n        \"req:simulated\"\n      ],\n      \"items\": [\n        {\n          \"ts\": 1793036580,\n          \"role\": \"user\",\n          \"text\": \"Simulated prompt\"\n        },\n        {\n          \"ts\": 1793036583,\n          \"role\": \"assistant\",\n          \"text\": \"Simulated reply\"\n        }\n      ]\n    }\n  ]\n}";

/// Validated `appeals.packet` response (`L`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppealPacket {
    pub file_name: String,
    pub content_type: String,
    pub sha256: String,
    pub size: usize,
}

fn appeal_header<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> Result<Option<&'a str>, ()> {
    let mut found: Option<&str> = None;
    for (key, value) in headers {
        if key.to_lowercase() == name {
            if found.is_some() {
                return Err(());
            }
            if value.len() > 4096
                || value
                    .chars()
                    .any(|c| (c as u32) < 32 || c as u32 == 127)
            {
                return Err(());
            }
            found = Some(value.trim());
        }
    }
    Ok(found)
}

fn appeal_filename(disposition: &str) -> Result<String, ()> {
    // `F` parameter parse + `I` filename rules.
    let mut parts = disposition.split(';');
    let base = parts.next().unwrap_or("").trim();
    if !base.eq_ignore_ascii_case("attachment") {
        return Err(());
    }
    let mut filename: Option<String> = None;
    let mut filename_star: Option<String> = None;
    let mut seen: Vec<String> = Vec::new();
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            return Err(());
        }
        let (name, value) =
            part.split_once('=').ok_or(())?;
        let name = name.trim().to_lowercase();
        if seen.contains(&name) {
            return Err(());
        }
        seen.push(name.clone());
        let value = value.trim();
        let value = if value.len() >= 2
            && value.starts_with('"')
            && value.ends_with('"')
        {
            let inner = &value[1..value.len() - 1];
            let mut out = String::new();
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    out.push(chars.next().ok_or(())?);
                } else if c == '"' {
                    return Err(());
                } else {
                    out.push(c);
                }
            }
            out
        } else {
            value.to_string()
        };
        match name.as_str() {
            "filename" => filename = Some(value),
            "filename*" => filename_star = Some(value),
            _ => {}
        }
    }
    if let Some(star) = filename_star {
        let rest = star
            .get(..6)
            .filter(|p| p.eq_ignore_ascii_case("UTF-8'"))
            .map(|_| &star[6..])
            .ok_or(())?;
        let (_, encoded) = rest.split_once('\'').ok_or(())?;
        filename = Some(percent_decode_utf8(encoded)?);
    }
    let name = filename.ok_or(())?;
    let lower = name.to_lowercase();
    let reserved = [
        "con", "prn", "aux", "nul", "com1", "com2", "com3",
        "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6",
        "lpt7", "lpt8", "lpt9",
    ]
    .iter()
    .any(|r| {
        lower == *r
            || lower
                .strip_prefix(r)
                .is_some_and(|rest| rest.starts_with('.'))
    });
    if name.is_empty()
        || name.trim() != name
        || name == "."
        || name == ".."
        || name.ends_with('.')
        || name
            .chars()
            .any(|c| "\\/<>:\"|?*".contains(c))
        || reserved
        || name.len() > 255
        || name.chars().any(|c| {
            let t = c as u32;
            t < 32
                || (127..=159).contains(&t)
                || (8232..=8238).contains(&t)
                || (8294..=8297).contains(&t)
        })
    {
        return Err(());
    }
    Ok(name)
}

fn percent_decode_utf8(encoded: &str) -> Result<String, ()> {
    let bytes = encoded.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = encoded.get(i + 1..i + 3).ok_or(())?;
            out.push(
                u8::from_str_radix(hex, 16).map_err(|_| ())?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

/// `L(blob, meta, signal)` packet validation, offline:
/// every bundle check except the abort signal (the
/// caller owns cancellation, as in `ie`/`ae`).
pub fn validate_appeal_packet(
    status: i64,
    headers: &[(String, String)],
    data: &[u8],
) -> Option<AppealPacket> {
    if status != 200 || data.len() > 67_108_864 {
        return None;
    }
    let content_type = appeal_header(headers, "content-type")
        .ok()??;
    let disposition =
        appeal_header(headers, "content-disposition").ok()??;
    let length = appeal_header(headers, "content-length")
        .ok()??;
    let sha = appeal_header(headers, "x-appeal-sha256")
        .ok()??;
    let encoding =
        appeal_header(headers, "content-encoding").ok()?;
    if length.is_empty()
        || !length.bytes().all(|b| b.is_ascii_digit())
        || length.parse::<usize>().ok() != Some(data.len())
        || sha.len() != 64
        || !sha.bytes().all(|b| b.is_ascii_hexdigit())
        || encoding.is_some_and(|e| {
            !e.eq_ignore_ascii_case("identity")
        })
    {
        return None;
    }
    let base = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let token = |t: &str| {
        !t.is_empty()
            && t.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || "!#$%&'*+.^_`|~-".contains(c)
            })
    };
    let mut halves = base.split('/');
    if !(token(halves.next().unwrap_or(""))
        && token(halves.next().unwrap_or(""))
        && halves.next().is_none())
    {
        return None;
    }
    let file_name = appeal_filename(disposition).ok()?;
    let digest = sha256_hex_bytes(data);
    if digest != sha.to_lowercase() {
        return None;
    }
    Some(AppealPacket {
        file_name,
        content_type: content_type.to_string(),
        sha256: digest,
        size: data.len(),
    })
}

/// `le(packet.data)` preview classification.
pub fn appeal_packet_preview(
    content_type: &str,
    data: &[u8],
) -> &'static str {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !(mime.starts_with("text/")
        || mime == "application/json"
        || mime.ends_with("+json")
        || mime == "application/xml"
        || mime.ends_with("+xml"))
    {
        return "unavailable";
    }
    if data.len() > 1024 * 1024 {
        return "too_large";
    }
    if std::str::from_utf8(data).is_ok() {
        "text"
    } else {
        "unavailable"
    }
}

/// Card/dialog stage gates (`wwi`/`Cwi`): what the lock
/// card offers and where the dialog lands.
pub fn model_lock_card_action(stage: &str) -> &'static str {
    match stage {
        "locked" => "get_support",
        "in_review" => "in_review_disabled",
        "unavailable" | "denied" => "contact_support",
        _ => "none",
    }
}

/// `nextConnectionID`: `ws-${++i}` per connect attempt,
/// client-generated; the counter never resets within
/// the gateway client lifetime. Cycle 74A pins: the
/// coordinator `v5t` @19686263 holds `i` beside the
/// attempt counter `r` (`beginConnect` dedups an
/// in-flight attempt, `attemptId = ++r`); the connect
/// body takes `w = H.nextConnectionID()` @19911010
/// BEFORE credential fetch / socket construction, so a
/// failed attempt still consumes its ws-N. A reconnect
/// is a new connect call and takes the next ws-N; a
/// resubscribe (`chat.subscribe` on the same socket,
/// @20894872) never touches the counter. The socket is
/// registered with its id (`setCurrentSocket(he, w)`
/// @19913761) and every event dispatched on it is
/// stamped with that same w for the socket's life.
#[derive(Debug, Clone, Default)]
pub struct WebsocketConnectionIds {
    counter: u64,
    current: Option<String>,
}

impl WebsocketConnectionIds {
    /// One connect attempt: increment first (`++i`), so
    /// the first attempt of a gateway client is `ws-1`.
    pub fn next_id(&mut self) -> String {
        self.counter += 1;
        let id = format!("ws-{}", self.counter);
        self.current = Some(id.clone());
        id
    }

    /// `getCurrentConnectionID()`: the id stamped on the
    /// current socket, cleared with it.
    pub fn current(&self) -> Option<&str> {
        self.current.as_deref()
    }

    pub fn clear_current(&mut self) {
        self.current = None;
    }
}

/// Cycle 74A: process-wide gateway-client counter. The
/// bundle counter lives in the `v5t` coordinator for
/// the page lifetime; our app drops and recreates the
/// live client on reconnect, so the counter must
/// outlive one `LiveClient` or a reconnect would reuse
/// `ws-1` and a model_lock version could merge as
/// stale under the old key. Monotonic, never resets.
pub fn next_websocket_connection_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst) + 1;
    format!("ws-{n}")
}

/// `eMt(record, websocketConnectionID, tag)` @19279061
/// event meta, built in the gateway dispatch `Re(e, t)`
/// @19924058 for `type === "event"` records only and
/// handed to every `j(...)` handler as
/// `(payload, meta)`; `approvals.snapshot` also caches
/// `{payload, meta}`. The meta is NOT a backend Record
/// field: `ts_ms`/`seq` copy the record envelope,
/// `websocketConnectionID` is the client ws-N of the
/// socket the record arrived on, and `subscriptionTag`
/// is present iff the tag argument is not `undefined`
/// (a `null` tag would ride as null). The tag source
/// is the `sendRequest` option of the subscription
/// that owns the stream: stored on the pending/stream
/// entry (@19830403/@19835328) and passed by
/// `#F(e, t)` @19840323 (`tag === void 0 ? #u(t) :
/// #u(t, tag)`). Main/thread `chat.subscribe`
/// @20894872 passes no tag, so thread-event meta has
/// no `subscriptionTag` key; tagged subscriptions
/// (artifacts/navigation/phone) carry theirs.
#[derive(Debug, Clone, PartialEq)]
pub struct EventMeta {
    pub ts_ms: Option<i64>,
    pub seq: Option<i64>,
    pub websocket_connection_id: String,
    /// `None` = tag `undefined` (key omitted);
    /// `Some(Value::Null)` = explicit null tag.
    pub subscription_tag: Option<serde_json::Value>,
}

impl EventMeta {
    pub fn new(
        ts_ms: Option<i64>,
        seq: Option<i64>,
        websocket_connection_id: impl Into<String>,
        subscription_tag: Option<serde_json::Value>,
    ) -> Self {
        EventMeta {
            ts_ms,
            seq,
            websocket_connection_id: websocket_connection_id.into(),
            subscription_tag,
        }
    }

    /// Exact `eMt` object shape for the window event.
    pub fn window_json(&self) -> serde_json::Value {
        let mut meta = serde_json::Map::new();
        meta.insert(
            "ts_ms".into(),
            self.ts_ms.map(serde_json::Value::from)
                .unwrap_or(serde_json::Value::Null),
        );
        meta.insert(
            "seq".into(),
            self.seq.map(serde_json::Value::from)
                .unwrap_or(serde_json::Value::Null),
        );
        meta.insert(
            "websocketConnectionID".into(),
            serde_json::Value::String(
                self.websocket_connection_id.clone(),
            ),
        );
        if let Some(tag) = &self.subscription_tag {
            meta.insert("subscriptionTag".into(), tag.clone());
        }
        serde_json::Value::Object(meta)
    }
}

/// `Hj(meta, tag)` @19279206 subscription-tag filter:
/// untagged meta matches every subscriber; tagged meta
/// matches only its own tag.
pub fn subscription_tag_matches(
    meta: Option<&EventMeta>,
    tag: &serde_json::Value,
) -> bool {
    match meta.and_then(|m| m.subscription_tag.as_ref()) {
        None => true,
        Some(actual) => actual == tag,
    }
}

/// Cycle 74A `Ek` @9151064 / `Dk` internal-debug
/// simulation panel, pure render model. `Dk` renders
/// nothing unless the `hatch_web:ecto1_is_employee`
/// gate is true and `za()` is false; it sits in the
/// internal settings debug surface (desktop debug tab
/// @9186905, mobile internal fragment @9180282).
/// `Ek` texts/options are exact bundle strings; the
/// select value is `off` with no simulation, else the
/// `dw` stage; busy/disabled track submission
/// pending; the granted button renders only while a
/// simulation is active. Nothing here enables the
/// simulation live — the front renders it only behind
/// the same employee gate on the mock.
pub const MODEL_LOCK_SIMULATION_OPTIONS: [(&str, &str); 5] = [
    ("off", "Off"),
    ("locked", "Locked"),
    ("unavailable", "Locked, appeals off"),
    ("in_review", "Locked, appeal in review"),
    ("denied", "Locked, appeal denied"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelLockSimulationPanel {
    pub title: &'static str,
    pub description: &'static str,
    pub select_title: &'static str,
    pub value: String,
    pub busy: bool,
    pub granted_visible: bool,
    pub granted_disabled: bool,
    pub granted_label: &'static str,
}

/// `Dk` gate + `Ek` render state; `None` = panel not
/// rendered at all (non-employee or `za()`).
pub fn model_lock_simulation_panel(
    employee: bool,
    za: bool,
    simulation_active: bool,
    stage: &str,
    submission_pending: bool,
) -> Option<ModelLockSimulationPanel> {
    if !employee || za {
        return None;
    }
    Some(ModelLockSimulationPanel {
        title: "CVM appeals",
        description: "Locks chat locally until you turn it off, reload, or switch VMs. Shared data and appeal submissions are simulated.",
        select_title: "Simulate model lock",
        value: if simulation_active {
            stage.to_string()
        } else {
            "off".to_string()
        },
        busy: submission_pending,
        granted_visible: simulation_active,
        granted_disabled: submission_pending,
        granted_label: "Unlock, appeal granted",
    })
}

/// `Ek` select change gate: store identity must still
/// be current (`dt() === t`) and the value must be one
/// of the five options; `off` maps to stage `None`.
/// Returns `Some(stage)` to apply, `None` to ignore.
pub fn model_lock_simulation_select(
    store_current: bool,
    value: &str,
) -> Option<Option<&'static str>> {
    if !store_current {
        return None;
    }
    match value {
        "off" => Some(None),
        "locked" => Some(Some("locked")),
        "unavailable" => Some(Some("unavailable")),
        "in_review" => Some(Some("in_review")),
        "denied" => Some(Some("denied")),
        _ => None,
    }
}

/// Cycle 74A `AUn(store)` @20667853 external-store
/// trigger, pure state machine. Mounted only when
/// `Od()` (webkit `endoHatch` host present)
/// @20852925; the boolean store `Die` defaults false,
/// is seeded from host init `modelLockSimulated ===
/// true` @25911985 and set via host
/// `setModelLockSimulated` @25917455. While true it
/// forces simulation `locked` (an existing simulation
/// of any stage is kept, `??`); when it flips false it
/// clears only a simulation it forced (`t` latch) — a
/// manual `Ek` simulation survives. It re-runs on
/// `[modelLockSimulation, modelLock.submission]`
/// changes, so a pending-blocked clear retries when
/// submission settles; cleanup unsubscribes and clears
/// if the latch is still set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelLockSimulatedAction {
    /// `Lw(store, "locked")`.
    ForceLocked,
    /// `Lw(store, null)`.
    Clear,
    /// No setter call.
    Keep,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModelLockSimulatedTrigger {
    forced: bool,
}

impl ModelLockSimulatedTrigger {
    pub fn forced(&self) -> bool {
        self.forced
    }

    /// One `n()` run. `simulation_present_after_clear`
    /// is read after a clear attempt (pending blocks
    /// the setter, so it can stay true and the latch
    /// stays set for the next run).
    pub fn run(
        &mut self,
        external: bool,
        simulation_present: bool,
        simulation_present_after_clear: bool,
    ) -> ModelLockSimulatedAction {
        if external {
            self.forced = true;
            if simulation_present {
                ModelLockSimulatedAction::Keep
            } else {
                ModelLockSimulatedAction::ForceLocked
            }
        } else if self.forced {
            self.forced = simulation_present_after_clear;
            ModelLockSimulatedAction::Clear
        } else {
            ModelLockSimulatedAction::Keep
        }
    }

    /// Effect cleanup: clear only if the latch is set.
    pub fn cleanup(&mut self) -> ModelLockSimulatedAction {
        if self.forced {
            self.forced = false;
            ModelLockSimulatedAction::Clear
        } else {
            ModelLockSimulatedAction::Keep
        }
    }
}


/// Cycle 75A internal-settings mount of `Ek` (bundle
/// 7.19): the settings nav carries an `Internal
/// settings` item (testid `hatch-settings-tab-internal`)
/// only when `hatch_web:ecto1_is_employee` is true
/// (`O &&` @9206934); requesting the
/// `internal-settings` tab without the gate falls back
/// to `general` (@9197434). Inside, `TA` picks
/// offline/mobile/desktop; desktop `EA` @9186678 has
/// subtabs Settings / Debug tools (+ Voice only for
/// employee and not `Ho()`, `Rk`/`Ik` @9159946), and
/// the Debug tools tab renders `zf`, `Jf`, then `Dk`
/// (the `Ek` panel, itself gated employee and not
/// `za()`), then the remaining employee-gated debug
/// sections. Mobile `vA` @9179978 puts `Dk` in the
/// settings fragment. Must has no live employee
/// source: the gate defaults closed and is never
/// forced live; the panel mounts only on the mock.
pub fn internal_settings_nav_visible(employee: bool) -> bool {
    employee
}

/// Requested settings tab after the employee fallback:
/// `internal-settings` without the gate is `general`.
pub fn internal_settings_tab<'a>(
    requested: &'a str,
    employee: bool,
) -> &'a str {
    if requested == "internal-settings" && !employee {
        "general"
    } else {
        requested
    }
}

/// Cycle 75A appeal card `wwi` @23953818 (bundle
/// 7.19), pure render model. Rendered only while
/// locked (`r.locked ? ... : null`), section
/// `data-testid=hatch-model-lock-card`
/// aria-labelledby the heading. Denied swaps both
/// texts and opens the dialog straight into contact
/// support (`s = denied`); in_review keeps the locked
/// heading, swaps the body and disables the button
/// labelled `In review`; unavailable renders NO
/// button at all (`!c &&`); pending disables the
/// button with aria-busy. Bundle texts name Muse;
/// A renamed client renders its own name;
/// the bundle wording is pinned in cases. Click stores
/// the scope object; the dialog renders only while
/// the stored scope is still the current scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppealCard {
    pub heading: &'static str,
    pub body: &'static str,
    pub button_label: Option<&'static str>,
    pub button_disabled: bool,
    pub button_busy: bool,
    pub contact_support: bool,
}

pub fn appeal_card(
    stage: &str,
    submission_pending: bool,
) -> Option<AppealCard> {
    if stage == "unlocked" {
        return None;
    }
    let denied = stage == "denied";
    let in_review = stage == "in_review";
    Some(AppealCard {
        heading: if denied {
            "We weren\u{2019}t able to resolve your issue"
        } else {
            "You can\u{2019}t send messages right now"
        },
        body: if denied {
            "We reviewed your issue and are not able to \
             restore your access to Must at this time."
        } else if in_review {
            "We\u{2019}ll notify you when we\u{2019}ve \
             reviewed the issue."
        } else {
            "Our systems detected a response from Must \
             that may violate our policies. This may \
             have happened in error. Contact us if \
             you'd like us to review what happened."
        },
        button_label: if stage == "unavailable" {
            None
        } else if in_review {
            Some("In review")
        } else {
            Some("Get support")
        },
        button_disabled: in_review || submission_pending,
        button_busy: submission_pending,
        contact_support: denied,
    })
}

/// Cycle 75A appeal dialog `Cwi` @23953818 + flow
/// `pe`/`fe`/`ue`/`se`/`oe` in chunk
/// HatchCvmAppealFlow.react-DjMe0dqQ.js @2147759,
/// pure render model. `Cwi`: denied auto-closes the
/// dialog unless already in contact support
/// (`useEffect`); title is `Shared data` while
/// reviewing data in stage locked, `Logs and
/// diagnostics` while reviewing logs in contact
/// support, else `Get support`; a Back button shows
/// on mobile always and on desktop only in those two
/// reviewing states, Back steps out of the reviewing
/// state before closing; Close/Escape/outside are
/// blocked while logs are busy (`h`); close returns
/// focus to the card button (or heading when
/// in_review/unavailable/pending) and dispatches
/// `hatch-focus-composer`. `pe`: scope identity
/// mismatch renders null; in_review (including a
/// just-submitted appeal) is the `fe` confirmation
/// (`You'll hear back from us soon` / Done, heading
/// focused); reviewing a ready packet is the `ue`
/// preview (region `Shared data in {fileName}`,
/// focused, text/too-large/unavailable, Download
/// button, download failure shows `oe` failed);
/// otherwise the form: investigate/shared sections,
/// `View all shared data` disabled without a ready
/// packet or while composing, `Loading shared data`
/// status while the packet loads in stage locked,
/// `oe` alert for packet/submission failure, `Try
/// again` for a packet error other than unavailable,
/// `Get support` for unavailable or no_packet, the
/// `se` additional-info field only in stage locked
/// (600 code-point cap, limit caption/status,
/// disabled while pending, composition disables
/// submit), and Submit absent in unavailable,
/// pending-labelled while submitting, disabled
/// without a ready packet / outside locked / while
/// composing. The live send is never performed here:
/// a simulation scope submits locally (bundle `ie`),
/// anything else is a named mock no-send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppealDialog {
    pub auto_close: bool,
    pub title: &'static str,
    pub back_visible: bool,
    pub confirmation: bool,
    pub preview: bool,
    pub submit_visible: bool,
    pub submit_disabled: bool,
    pub submit_pending: bool,
    pub view_data_disabled: bool,
    pub additional_info_visible: bool,
    pub loading_visible: bool,
    pub retry_visible: bool,
    pub get_support_visible: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn appeal_dialog(
    stage: &str,
    contact_support: bool,
    reviewing_data: bool,
    reviewing_logs: bool,
    packet_status: &str,
    packet_failure: Option<&str>,
    submission_error: Option<&str>,
    submission_pending: bool,
    composing: bool,
    mobile: bool,
) -> AppealDialog {
    let reviewing = !contact_support
        && reviewing_data
        && stage == "locked";
    let logs = contact_support && reviewing_logs;
    let failure = if packet_status == "error" {
        packet_failure
    } else {
        submission_error
    };
    AppealDialog {
        auto_close: stage == "denied" && !contact_support,
        title: if reviewing {
            "Shared data"
        } else if logs {
            "Logs and diagnostics"
        } else {
            "Get support"
        },
        back_visible: mobile || reviewing || logs,
        confirmation: !contact_support
            && stage == "in_review",
        preview: reviewing && packet_status == "ready",
        submit_visible: !contact_support
            && stage != "unavailable"
            && stage != "in_review",
        submit_disabled: packet_status != "ready"
            || stage != "locked"
            || composing,
        submit_pending: submission_pending,
        view_data_disabled: packet_status != "ready"
            || composing,
        additional_info_visible: !contact_support
            && stage == "locked",
        loading_visible: !contact_support
            && packet_status == "loading"
            && stage == "locked",
        retry_visible: !contact_support
            && packet_status == "error"
            && packet_failure != Some("unavailable"),
        get_support_visible: !contact_support
            && (stage == "unavailable"
                || failure == Some("no_packet")),
    }
}

/// `eMt(record, websocketConnectionID, tag)` event meta
/// and the model_lock merge key: meta id wins, else the
/// `${gatewayScope}:${connectionGeneration}` fallback.
pub fn model_lock_connection_key(
    websocket_connection_id: Option<&str>,
    gateway_scope: &str,
    connection_generation: i64,
) -> String {
    match websocket_connection_id {
        Some(id) => id.to_string(),
        None => {
            format!("{gateway_scope}:{connection_generation}")
        }
    }
}

/// SHA-256 hex (bundle `crypto.subtle.digest`), small
/// self-contained implementation for packet validation.
pub fn sha256_hex_bytes(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7)
                ^ w[i - 15].rotate_right(18)
                ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17)
                ^ w[i - 2].rotate_right(19)
                ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6)
                ^ e.rotate_right(11)
                ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2)
                ^ a.rotate_right(13)
                ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, v) in
            h.iter_mut().zip([a, b, c, d, e, f, g, hh])
        {
            *slot = slot.wrapping_add(v);
        }
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
}

// ---- Cycle 73A: markdown inside SxS columns ----
//
// Bundle path, named: column `R` in
// `HatchSxsColumns.react-PpID-ELQ.js` @10203332 renders
// `O` = `t` of `HatchMarkdownRenderer.react-DkmnZiOr.js`
// (chunk @7319885, component `qe` @7330912) with
// {content: text.slice(0, reveal), isStreaming: revealing,
// className: Stt=E4e @18618887, artifactOpenOrigin: "chat",
// htmlPreviewErrorSurface: CHAT_MESSAGE_HTMLPREVIEW,
// htmlPreviewRetryMetadata} inside wrapper
// D("min-w-0 flex-1", vtt=w4e, _tt=T4e) @18618449
// (prose !16px/22px, break-words, heading mt-2, li my-0,
// ol/ul mt-0 mb-1, p my-0, prose>div mb-0 gap-2,
// img max-h-[200px] cursor-pointer). It is the SAME `qe`
// the main thread uses for text segments
// (`HatchSegmentedMarkdownContent` @8232949), minus the
// segmentation (images/videos/url_preview segments) and
// minus enableChatMediaMenu/messageId/mediaCreatedAt/
// onMediaReply/reveal/onAnimatingChange: media menus and
// media reply are off in columns, reveal is the external
// 900 chars/s slice, codeActions = !isStreaming.
// `qe` config `Ke` @7330754: syntax [Hn math
// {singleDollar: true}, Te = DF `O` hatch-html-line-breaks
// (<br> only)], imageProtocols Se = DF `Ke`
// [sandbox, api-key, password, blob, data], renderers
// {paragraph: He, code: Ce = DF `X`, link: Ue, image: We,
// imageReference: Ge}; defaults `Iea` @25302976 supply
// heading/blockquote/list/listItem(checked disabled)/
// footnoteDefinition/table/emphasis/strong/delete/
// inlineCode/softbreak(<br>)/inlineMath/math/
// footnoteReference/thematicBreak. No html renderer:
// raw HTML other than <br> is not markup. Widgets /
// presentations never enter: the row gate replaces the
// whole assistant row (68A).
// Link gate: parser i5i/X8i @25163748
// [http, https, irc, ircs, mailto, xmpp, tel] + relative;
// Ue then rescues special protocols Ge
// [sandbox, hatch-slides, muse-shared, api-key, password,
// whatsapp-companion, blob, podcast, podcasts, pktc,
// overcast] into file-card/video/audio/slides/QR/podcast
// renderers. Image gate: parser a5i/Z8i [http, https] +
// imageProtocols, then Ze/qe [http, https, sandbox,
// api-key, password, blob] or data:image/*; $ routes
// password/api-key/video/file/slides/html-preview
// (sandbox .html)/sandbox card, else HatchMarkdownImage.
// Code Ce/Ie: lang mermaid -> diagram (placeholder while
// incomplete), else hatch-md-code with copy/download
// actions iff codeActions && complete.

pub const SXS_MARKDOWN_ELEMENTS: &[&str] = &[
    "paragraph", "heading", "blockquote", "list",
    "listItem", "footnoteDefinition", "code", "table",
    "emphasis", "strong", "delete", "inlineCode", "link",
    "softbreak", "image", "imageReference", "inlineMath",
    "math", "footnoteReference", "thematicBreak", "break",
];
pub const SXS_LINK_PROTOCOLS: &[&str] = &[
    "http", "https", "irc", "ircs", "mailto", "xmpp", "tel",
];
pub const SXS_LINK_SPECIAL_PROTOCOLS: &[&str] = &[
    "sandbox", "hatch-slides", "muse-shared", "api-key",
    "password", "whatsapp-companion", "blob", "podcast",
    "podcasts", "pktc", "overcast",
];
pub const SXS_IMAGE_PROTOCOLS: &[&str] = &[
    "http", "https", "sandbox", "api-key", "password",
    "blob",
];

fn protocol_of(href: &str) -> Option<String> {
    let href = href.trim();
    let colon = href.find(':')?;
    let scheme = &href[..colon];
    if scheme.is_empty()
        || scheme.contains(['/', '?', '#'])
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
    {
        return None;
    }
    Some(scheme.to_ascii_lowercase())
}

/// Ue link classification: "anchor" (X8i/relative),
/// "special" (Ge rescue), "blocked" (span, text kept).
pub fn sxs_markdown_link_kind(href: &str) -> &'static str {
    match protocol_of(href) {
        None => "anchor",
        Some(p) if SXS_LINK_PROTOCOLS.contains(&p.as_str()) => {
            "anchor"
        }
        Some(p)
            if SXS_LINK_SPECIAL_PROTOCOLS
                .contains(&p.as_str()) =>
        {
            "special"
        }
        Some(_) => "blocked",
    }
}

/// $ image classification: "image" (http/https/data:image),
/// "special" (sandbox/api-key/password/blob card paths),
/// "blocked" (alt text kept, no img).
pub fn sxs_markdown_image_kind(src: &str) -> &'static str {
    let src = src.trim();
    if src.to_ascii_lowercase().starts_with("data:image/") {
        return "image";
    }
    match protocol_of(src) {
        None => "image",
        Some(p) if p == "http" || p == "https" => "image",
        Some(p) if SXS_IMAGE_PROTOCOLS.contains(&p.as_str()) => {
            "special"
        }
        Some(_) => "blocked",
    }
}

/// Ce/Ie: copy/download only when not streaming (reveal
/// finished) and the fence is complete; mermaid shows a
/// placeholder until complete.
pub fn sxs_code_actions(
    is_streaming: bool,
    complete: bool,
) -> bool {
    !is_streaming && complete
}
pub fn sxs_mermaid_placeholder(
    lang: Option<&str>,
    complete: bool,
) -> bool {
    lang.map(|l| l.eq_ignore_ascii_case("mermaid"))
        .unwrap_or(false)
        && !complete
}

// ---- Cycle 73A: main-chat session id for reopen ----
//
// Bundle, named: `vGn` @20692634 computes
// r = NE(route) (NE @18821459: main -> "main", draft ->
// "draft", thread -> "thread:{sessionId}") and passes
// i = r != null && activity.currentChatRouteKey === r
//   ? activity.currentChatSessionId : null
// to `dGn(chat, i, A4e)`; reopen sets
// reopenedChatId = i, and dGn returns null when i == null.
// currentChatSessionId is written only by `N7e`
// @18681793 (activity/setCurrentChatIdentity), called
// once from the chat.subscribe fulfilment @20895310:
//   N7e({rootAgentId, routeKey: NE(route),
//        sessionId: IS(result.session_id)
//          ?? (route.kind === "thread"
//              ? route.sessionId : null)})
// So for the main chat chat_id in the reopened
// chat.sxs.select form is exactly the IS-trimmed
// session_id of the chat.subscribe ack; there is no
// main-row fallback (the synthetic main row carries no
// id) and no ack session_id means no reopen at all.
// reset_before_subscribe keeps the id only while the
// route key is unchanged; N7e then overwrites it.

/// IS(): non-blank trimmed string, else None.
pub fn is_trimmed(value: Option<&str>) -> Option<String> {
    value
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(|v| v.to_string())
}

/// N7e sessionId for a route: ack session_id wins; the
/// thread route id is the only fallback; main/draft get
/// None when the ack carries no session_id.
pub fn current_chat_session_id(
    route_kind: &str,
    ack_session_id: Option<&str>,
    thread_session_id: Option<&str>,
) -> Option<String> {
    is_trimmed(ack_session_id).or_else(|| {
        if route_kind == "thread" {
            is_trimmed(thread_session_id)
        } else {
            None
        }
    })
}

/// vGn gate: reopenedChatId is currentChatSessionId only
/// while currentChatRouteKey still equals NE(route).
pub fn reopened_chat_id(
    route_key_matches: bool,
    current_session_id: Option<&str>,
) -> Option<String> {
    if route_key_matches {
        is_trimmed(current_session_id)
    } else {
        None
    }
}

/// Cycle 76A internal-debug sections `zf`/`Jf` (bundle
/// HatchSettingsDialogContent EA debug tab @9186871:
/// zf, Jf, then Dk/Ek, then employee-gated wk/wA/BO/
/// MO/bk/xk/Zf/Uf/_O/crash/coming-soon). zf = export f
/// `ot`->`at` @1561873/@1559938 and Jf = export r
/// `Qt`->`Zt` @1587102/@1586036 of
/// HatchConnectionInternalSettings.react-CC_GyZnw.js
/// @1545829. Neither has its own employee/za gate:
/// both mount unconditionally inside the debug tab,
/// which is reachable only behind the internal
/// settings employee nav gate; Dk keeps its own
/// employee && !za() gate. Subtabs Rk @9160008:
/// Settings, Debug tools (desktop only), Voice only
/// when Ik @9159869 (employee && !Ho()); Lk @9159946
/// falls voice back to settings without Ik.
pub fn internal_debug_order() -> [&'static str; 3] {
    ["zf", "Jf", "Dk"]
}

pub fn internal_subtabs(
    is_mobile: bool,
    employee: bool,
    voice_hidden: bool,
) -> Vec<&'static str> {
    let mut tabs = vec!["settings"];
    if !is_mobile {
        tabs.push("debug");
    }
    if employee && !voice_hidden {
        tabs.push("voice");
    }
    tabs
}

pub fn internal_subtab_fallback(
    tab: &str,
    employee: bool,
    voice_hidden: bool,
) -> &str {
    if tab == "voice" && !(employee && !voice_hidden) {
        "settings"
    } else {
        tab
    }
}

/// `at` Telemetry section: subtitle by VM kind store
/// (null / confidential_vm / known_confidential_vm /
/// other); checked, can-toggle (disabled = !can) and
/// data-preference-enabled are separate stores.
pub fn telemetry_subtitle(vm_kind: Option<&str>) -> &'static str {
    match vm_kind {
        Some("confidential_vm") => {
            "Off while Must is connected to a \
             confidential VM."
        }
        Some("known_confidential_vm") => {
            "Off because this VM was confidential the \
             last time Must connected to it. It turns \
             back on once Must connects to a standard VM."
        }
        None => {
            "Send browser analytics, performance \
             measurements, and error reports."
        }
        Some(_) => {
            "Off until Must confirms the active VM is \
             not confidential."
        }
    }
}

/// Cycle 76A contact-support form
/// SettingsContactSupportForm.react-B44yRJtY.js
/// @12978505 (`Ne` export n @12999975, hook `we`
/// @12987673, account-access `ge` @12981379,
/// attachments `X`/`Ee`, diagnostics `Oe`). Entry
/// config `owi` @23944598; screenshot topics `swi`;
/// email validator `lwi`. Submission is never sent
/// live from Must: the model only validates and
/// shapes the mock payload.
pub fn contact_support_topics(
    entry_point: &str,
) -> &'static [&'static str] {
    match entry_point {
        "settings" => &[
            "payments_subscriptions",
            "agent_responses",
            "account_access",
            "safety_integrity_legal",
            "connectors",
            "something_else_feedback",
        ],
        "vm_disabled" | "cvm_appeal" => &[
            "account_access",
            "technical_problem",
            "safety_integrity_legal",
        ],
        _ => &[],
    }
}

pub fn contact_support_min_description(
    entry_point: &str,
) -> usize {
    if entry_point == "settings" { 80 } else { 0 }
}

pub const CONTACT_SUPPORT_MAX_DESCRIPTION: usize = 300;
pub const CONTACT_SUPPORT_MAX_NAME: usize = 200;
pub const CONTACT_SUPPORT_MAX_EMAIL: usize = 320;
pub const CONTACT_SUPPORT_MAX_ATTACHMENTS: usize = 5;

pub fn contact_support_screenshot_topic(topic: &str) -> bool {
    matches!(
        topic,
        "account_access"
            | "technical_problem"
            | "agent_responses"
            | "connectors"
            | "something_else_feedback"
    )
}

/// `lwi`: exactly one @ not at start, no whitespace,
/// domain has a dot neither first nor last.
pub fn contact_support_email_valid(email: &str) -> bool {
    let Some(at) = email.find('@') else {
        return false;
    };
    if at == 0
        || email[at + 1..].contains('@')
        || email.chars().any(|c| c.is_whitespace())
    {
        return false;
    }
    let domain = &email[at + 1..];
    match domain.rfind('.') {
        Some(dot) => dot > 0 && dot < domain.len() - 1,
        None => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContactSupportErrors {
    pub name: Option<&'static str>,
    pub email: Option<&'static str>,
    pub description: Option<String>,
    pub topic: Option<&'static str>,
    pub account_access: Option<&'static str>,
    pub attachments: Option<&'static str>,
}

impl ContactSupportErrors {
    pub fn is_valid(&self) -> bool {
        self.name.is_none()
            && self.email.is_none()
            && self.description.is_none()
            && self.topic.is_none()
            && self.account_access.is_none()
            && self.attachments.is_none()
    }
}

/// `we` field validation (trimmed lengths; description
/// min only for settings, max 300; topic required;
/// account_access requires an issue; screenshot hint
/// only when can-attach state is known).
#[allow(clippy::too_many_arguments)]
pub fn contact_support_validate(
    entry_point: &str,
    name: &str,
    email: &str,
    topic: &str,
    issue: &str,
    description: &str,
    has_screenshot: Option<bool>,
) -> ContactSupportErrors {
    let name = name.trim();
    let description = description.trim();
    let min = contact_support_min_description(entry_point);
    ContactSupportErrors {
        name: if name.is_empty() {
            Some("Please enter your name")
        } else if name.chars().count()
            > CONTACT_SUPPORT_MAX_NAME
        {
            Some("Your name is too long. Please shorten it.")
        } else {
            None
        },
        email: if contact_support_email_valid(email.trim()) {
            None
        } else {
            Some("Please enter a valid email address")
        },
        description: if description.is_empty() {
            Some("Please describe your issue".to_string())
        } else if description.chars().count() < min {
            Some(if min == 1 {
                "Please enter at least 1 character"
                    .to_string()
            } else {
                format!("Please enter at least {min} characters")
            })
        } else if description.chars().count()
            > CONTACT_SUPPORT_MAX_DESCRIPTION
        {
            Some(
                "Your message is too long. Please shorten it."
                    .to_string(),
            )
        } else {
            None
        },
        topic: if topic.is_empty() {
            Some("Please select a topic")
        } else {
            None
        },
        account_access: if topic == "account_access"
            && issue.is_empty()
        {
            Some("Please tell us where you're stuck")
        } else {
            None
        },
        attachments: match has_screenshot {
            Some(false)
                if !topic.is_empty()
                    && contact_support_screenshot_topic(topic) =>
            {
                Some(
                    "Add at least one screenshot or screen \
                     recording for this topic so our team \
                     can see what you're seeing.",
                )
            }
            _ => None,
        },
    }
}

/// `ye`: account-access payload prunes answers that do
/// not belong to the chosen issue; empty issue = None.
pub fn contact_support_account_access_payload(
    issue: &str,
    log_in_method: &str,
    log_in_problem: &str,
    used_before: &str,
) -> Option<Value> {
    match issue {
        "" => None,
        "cannot_log_in" => {
            let mut map = Map::new();
            map.insert("issue".into(), json!(issue));
            if !log_in_method.is_empty() {
                map.insert(
                    "logInMethod".into(),
                    json!(log_in_method),
                );
            }
            if !log_in_problem.is_empty() {
                map.insert(
                    "logInProblem".into(),
                    json!(log_in_problem),
                );
            }
            Some(Value::Object(map))
        }
        "logged_in_but_blocked" => {
            let mut map = Map::new();
            map.insert("issue".into(), json!(issue));
            if !used_before.is_empty() {
                map.insert(
                    "usedBefore".into(),
                    json!(used_before),
                );
            }
            Some(Value::Object(map))
        }
        _ => Some(json!({ "issue": issue })),
    }
}

/// Cycle 77A internal-debug sections wk/wA/BO/MO
/// (bundle EA debug tab @9186871: zf, Jf, Dk,
/// g&&wk, wA, g&&BO, g&&MO, g&&bk, g&&!c()&&xk,
/// g&&Zf, g&&y&&Uf, g&&v&&_O, _&&crash,
/// coming-soon; g = hatch_web:ecto1_is_employee,
/// EA @9184310). wk @9150777 wraps Ck @9148996
/// Video NUX; wA @9180865 HITL debugging (no g&&
/// in EA, self-gates hitlDebugToolsEnabled) +
/// Fk/Pk @9159728/@9157774 Network debugging;
/// BO @9138540 wraps zO @9135575 Browser local
/// testing; MO @9133837 wraps jO/AO @9133733/
/// @9133227 [META ONLY] Browser lease overrides
/// (BrowserLeaseOverridesControls.react chunk
/// @1300, te/ip, rp query). No live source in
/// Must: employee gate defaults closed, mock only.
pub fn internal_debug_order_77a() -> [&'static str; 7] {
    ["zf", "Jf", "Dk", "wk", "wA", "BO", "MO"]
}

/// EA settings-subtab order by name (g = employee):
/// $f VM switcher when set, Mk, g&&Lf, g&&qf,
/// g&&UI control, g&&!Xi()&&DO, gD, Model,
/// Bf/Pf/Vf, g&&Qf, g&&!c()&&Ff, bh internal_tab,
/// g&&Yf. Sections named not-modelled in Must.
pub fn internal_settings_order_77a() -> [&'static str; 15] {
    [
        "vm-switcher", "Mk", "Lf", "qf", "ui-control",
        "DO", "gD", "model", "Bf", "Pf", "Vf", "Qf",
        "Ff", "bh", "Yf",
    ]
}

/// wA scope value: enabled flag wins, else
/// hitlMode full; scope defaults only_chat, off
/// when disabled.
pub fn hitl_scope_value(
    enabled: Option<bool>,
    scope: Option<&str>,
    hitl_mode: &str,
) -> &'static str {
    let on = enabled.unwrap_or(hitl_mode == "full");
    if !on {
        "off"
    } else {
        match scope {
            Some("chat_crons_spaces") => "chat_crons_spaces",
            _ => "only_chat",
        }
    }
}

/// zO status text precedence: not ready, mutation
/// pending, query error, browser_tasks_active /
/// active slots, mutation error, checking,
/// unsupported, enabled, preferred.
#[allow(clippy::too_many_arguments)]
pub fn local_browser_status(
    is_ready: bool,
    mutation_pending: bool,
    is_error: bool,
    mutation_error_code: Option<&str>,
    mutation_error: bool,
    data: Option<(bool, bool, i64)>,
) -> &'static str {
    if !is_ready {
        return "Connect to the VM to check this setting.";
    }
    if mutation_pending {
        return "Updating browser setting…";
    }
    if is_error {
        return "Could not read this setting. Refresh \
                status to try again. The VM may need a \
                runtime update.";
    }
    if mutation_error_code == Some("browser_tasks_active")
        || matches!(data, Some((true, _, slots)) if slots > 0)
    {
        return "Stop or finish all browser tasks, then \
                refresh status before changing this \
                setting.";
    }
    if mutation_error {
        return "Could not confirm the change. Refresh \
                status before trying again.";
    }
    match data {
        None => "Checking browser setting…",
        Some((false, _, _)) => {
            "This override is not supported on this VM. \
             Confidential VMs already use a local browser."
        }
        Some((true, true, _)) => {
            "New browser tasks use the local browser, \
             even when VMVM is available."
        }
        Some((true, false, _)) => {
            "VMVM is preferred. Automatic local fallback \
             is unchanged."
        }
    }
}

/// Lease location preset id by coordinates within
/// 1e-6, custom otherwise, unset when null.
pub fn lease_location_value(
    location: Option<(f64, f64)>,
) -> &'static str {
    let Some((lat, lon)) = location else {
        return "unset";
    };
    const PRESETS: [(&str, f64, f64); 10] = [
        ("us_west", 37.7749, -122.4194),
        ("us_central", 41.8781, -87.6298),
        ("us_east", 40.7128, -74.006),
        ("canada", 43.6532, -79.3832),
        ("uk", 51.5074, -0.1278),
        ("germany", 50.1109, 8.6821),
        ("brazil", -23.5505, -46.6333),
        ("india", 19.076, 72.8777),
        ("japan", 35.6762, 139.6503),
        ("australia", -33.8688, 151.2093),
    ];
    PRESETS
        .iter()
        .find(|(_, plat, plon)| {
            (plat - lat).abs() < 1e-6
                && (plon - lon).abs() < 1e-6
        })
        .map(|(id, _, _)| *id)
        .unwrap_or("custom")
}

/// Lease stale ($): current lease exists and an
/// egress/timezone/locale override differs from it.
pub fn lease_stale(
    overrides: (Option<&str>, Option<&str>, Option<&str>),
    current: Option<(&str, Option<&str>, Option<&str>)>,
) -> bool {
    let Some((egress, timezone, locale)) = current else {
        return false;
    };
    matches!(overrides.0, Some(v) if v != egress)
        || matches!(overrides.1, Some(v)
            if Some(v) != timezone)
        || matches!(overrides.2, Some(v)
            if Some(v) != locale)
}


/// Cycle 78A internal-debug bk/xk + settings
/// bodies Mk/Lf/qf/UI control/Model (bundle EA
/// @9184310 debug @9186871: ..., g&&bk,
/// g&&!c()&&xk, g&&Zf, g&&y&&Uf, g&&v&&_O,
/// _&&crash, coming-soon). bk @9148721 wraps
/// yk/vk @9143810 Search (search.debug_overrides
/// .get 403/404 -> null, .set ck/ik); xk @9148834
/// wraps Rf=yt @1572754 -> vt @1570023 CVM lease
/// (HatchConnectionInternalSettings @1545829).
/// Settings bodies: Mk jk @9156791 support
/// access, Lf=Ht/Vt/Bt @1581561 local dev,
/// qf=it @1557269 AT-OD, UI control EA+jh
/// @8345702, Model EA config reasoning. Mock
/// only in Must; nothing sent or granted live.
pub fn internal_debug_order_78a() -> [&'static str; 9] {
    ["zf", "Jf", "Dk", "wk", "wA", "BO", "MO",
     "bk", "xk"]
}

/// Settings bodies closed in 78A by name; the
/// rest of the 15 stay named not-modelled.
pub fn internal_settings_bodies_78a()
    -> ([&'static str; 5], [&'static str; 10])
{
    (["Mk", "Lf", "qf", "ui-control", "model"],
     ["vm-switcher", "DO", "gD", "Bf", "Pf", "Vf",
      "Qf", "Ff", "bh", "Yf"])
}

/// bk gk problems in bundle order name/path/
/// host/port/hostPort (validators YO/XO/ZO/QO).
pub fn search_debug_problems(
    name: &str, path: &str, host: &str, port: &str,
) -> Vec<&'static str> {
    let (name, path, host, port) = (
        name.trim(), path.trim(), host.trim(),
        port.trim());
    let mut out = Vec::new();
    if !name.is_empty() && !(name.len() <= 128
        && name.chars().all(|c| c.is_ascii_alphanumeric()
            || matches!(c, '_' | '.' | '-')))
    {
        out.push("name");
    }
    if !path.is_empty()
        && !(path.starts_with(
            "msl_search/search2/serving_configs/")
            && path.len() <= 512
            && !path.split('/').any(|p| p == ".."
                || p.is_empty()
                || !p.chars().all(|c|
                    c.is_ascii_alphanumeric()
                    || matches!(c, '_' | '.' | '-'))))
    {
        out.push("path");
    }
    if !host.is_empty() && !search_host_valid(host) {
        out.push("host");
    }
    if !port.is_empty()
        && !(port.len() <= 5
            && port.chars().all(|c| c.is_ascii_digit())
            && port.parse::<u32>()
                .is_ok_and(|n| (1..=65535).contains(&n)))
    {
        out.push("port");
    }
    if host.is_empty() != port.is_empty() {
        out.push("hostPort");
    }
    out
}

fn search_host_valid(host: &str) -> bool {
    // ZO IPv4 branch exact; IPv6 branch is pinned
    // in the front (URL parse), here shape only:
    // colon, hex/dot/colon, not ::/::1/link-local/
    // multicast prefixes as written.
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4
        && parts.iter().all(|p| !p.is_empty()
            && p.chars().all(|c| c.is_ascii_digit()))
    {
        let nums: Vec<u32> = parts.iter()
            .map(|p| p.parse().unwrap_or(999)).collect();
        if nums.iter().any(|n| *n > 255) {
            return false;
        }
        return nums != [0, 0, 0, 0]
            && nums != [255, 255, 255, 255]
            && nums[0] != 127
            && !(nums[0] == 169 && nums[1] == 254)
            && !(224..=239).contains(&nums[0]);
    }
    let inner = host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    inner.contains(':')
        && inner.chars().all(|c|
            c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
        && inner != "::" && inner != "::1"
        && !["fe8", "fe9", "fea", "feb"]
            .iter().any(|p| inner.starts_with(p))
        && !inner.starts_with("ff")
}

/// bk status E precedence: unsupported, pending,
/// error (not server-invalid), named config,
/// developer options, normal configuration.
pub fn search_status(
    supported: bool, pending: bool, error: bool,
    server_invalid: bool,
    serving_config_name: Option<&str>,
    has_debug_config: bool,
) -> &'static str {
    if !supported {
        return "Confidential virtual machines search \
                through a different backend, so this \
                override does not apply.";
    }
    if pending {
        return "Updating search setting…";
    }
    if error && !server_invalid {
        return "Could not confirm the change. Reopen \
                this page before trying again.";
    }
    match serving_config_name {
        Some(_) => "Every web search on this virtual \
                    machine requests the named \
                    configuration until you clear it.",
        None if has_debug_config =>
            "Developer options are set for this \
             virtual machine.",
        None => "Searches use their normal \
                 configuration.",
    }
}

/// xk vt status _t + button gt by state/phase.
pub fn cvm_lease_status(
    status: &str, phase: Option<&str>, available: bool,
) -> &'static str {
    match status {
        "pending" => match phase {
            Some("binding") => "The reserved CVM is \
                being prepared using your recovered key.",
            Some("reconciling") => "Waiting for your \
                CVM to start and return connection \
                credentials.",
            _ => "A CVM is being reserved for your \
                  signed-in account.",
        },
        "ready" => "Your CVM is ready to connect.",
        "error" => "The workflow did not complete. \
                    Retry to safely resume the same \
                    lease attempt.",
        _ if !available => "CVM provisioning is not \
                            available for this account.",
        _ => "Reserve and start a test CVM using \
              your recovered key.",
    }
}

pub fn cvm_lease_button(
    status: &str, phase: Option<&str>, available: bool,
) -> &'static str {
    match status {
        "ready" => "Connect",
        "pending" => match phase {
            Some("binding") => "Preparing…",
            Some("reconciling") => "Starting…",
            _ => "Reserving…",
        },
        "error" => "Retry",
        _ if available => "Start lease",
        _ => "Unavailable",
    }
}

/// Cycle 79A internal-debug Zf/Uf + settings
/// bodies DO/gD/Bf/Pf/Vf (bundle EA @9184310
/// debug @9186871: ..., g&&!c()&&xk, g&&Zf,
/// g&&y&&Uf, g&&v&&_O, _&&crash, coming-soon;
/// settings ..., g&&!Xi()&&DO, gD, Model, Bf,
/// Pf, Vf, g&&Qf, g&&!c()&&Ff, bh, g&&Yf).
/// Zf = export u xt @1574202 -> bt @1572848
/// CVM replacement; Uf = export l St @1574303
/// Hatchery; Bf = export g et @1553216 -> Qe
/// @1550865 Appearance; Vf = export h nt
/// @1554210 -> tt Feed (HatchConnectionInternal-
/// Settings @1545829); DO @9132331 Red teaming
/// je() gate; gD @9045907 Data resets; Pf = W
/// full HatchSettingsCvmSection @8236253 PIN.
/// Mock only in Must; nothing opened or reset.
pub fn internal_debug_order_79a() -> [&'static str; 11] {
    ["zf", "Jf", "Dk", "wk", "wA", "BO", "MO",
     "bk", "xk", "Zf", "Uf"]
}

/// Settings bodies closed after 79A by name
/// (78A five + DO/gD/Bf/Pf/Vf); rest of 15.
pub fn internal_settings_bodies_79a()
    -> ([&'static str; 10], [&'static str; 5])
{
    (["Mk", "Lf", "qf", "ui-control", "DO", "gD",
      "model", "Bf", "Pf", "Vf"],
     ["vm-switcher", "Qf", "Ff", "bh", "Yf"])
}

/// Zf bt dl rows; None without context, missing
/// replacement/claim fields are "Not available".
pub fn cvm_replacement_rows(
    env_id: Option<&str>,
    attempt_id: Option<&str>,
    state: Option<&str>,
    source: Option<&str>,
    should_poll: bool,
    selection_status: Option<&str>,
    allowlist_version: Option<&str>,
    candidate_chip_ids: Option<&[&str]>,
) -> Option<Vec<(&'static str, String)>> {
    let env_id = env_id?;
    let na = || "Not available".to_string();
    Some(vec![
        ("Environment", env_id.to_string()),
        ("Attempt", attempt_id.map_or_else(na, str::to_string)),
        ("State", state.map_or_else(na, str::to_string)),
        ("Source", source.map_or_else(na, str::to_string)),
        ("Polling", should_poll.to_string()),
        ("Claim",
         selection_status.map_or_else(na, str::to_string)),
        ("Allowlist version",
         allowlist_version.map_or_else(na, str::to_string)),
        ("Selected chip", candidate_chip_ids
            .map_or_else(na, |ids| ids.join(", "))),
    ])
}

/// Uf mounts only g&&y (vmName present); DO only
/// g&&!Xi() and inside je(); Vf only ve() gate.
pub fn hatchery_visible(vm_name: Option<&str>) -> bool {
    vm_name.is_some_and(|v| !v.is_empty())
}

pub fn red_team_visible(
    employee: bool, xi: bool, je: bool,
) -> bool {
    employee && !xi && je
}

pub fn feed_visible(ve: bool) -> bool {
    ve
}

/// gD row order; mailbox only employee && hs().
pub fn data_reset_rows(
    employee: bool, mail_gate: bool,
) -> Vec<&'static str> {
    let mut rows = Vec::new();
    if employee && mail_gate {
        rows.push("mailbox");
    }
    rows.extend([
        "activation", "onboarding", "ideas",
        "memory", "mac-promotion",
        "windows-promotion", "landing-mac-promo",
    ]);
    rows
}

/// Bf Qe simple-icons title/subtitle by spaces.
pub fn appearance_simple_icons(
    spaces: bool,
) -> (&'static str, &'static str) {
    if spaces {
        ("Use flat vector icons for spaces",
         "Replaces uploaded space artwork with a \
          generated flat icon wherever a space has \
          no icon of its own. Affects spaces and \
          search results.")
    } else {
        ("Use flat vector icons for artifacts",
         "Replaces uploaded artifact artwork with a \
          generated flat icon wherever an artifact \
          has no icon of its own. Affects artifacts, \
          spaces, and search results.")
    }
}

/// Pf U full variant: null unless enabled; Reset
/// PIN row only for employees (showReset).
pub fn cvm_pin_rows(
    enabled: bool, employee: bool,
) -> Option<Vec<&'static str>> {
    if !enabled {
        return None;
    }
    let mut rows = vec!["unlock", "change-pin"];
    if employee {
        rows.push("reset-pin");
    }
    Some(rows)
}

/// Cycle 80A internal-debug _O/crash/coming-soon
/// + settings bodies $f/Qf/Ff/bh/Yf (bundle EA
/// @9184310 debug @9186871: ..., g&&y&&Uf,
/// g&&v&&_O, _&&crash, coming-soon; g = employee,
/// v = hn(), _ = hatch_web:is_debug_build;
/// settings t!=null&&$f, ..., Bf, Pf, Vf, g&&Qf,
/// g&&!c()&&Ff, bh internal_tab, g&&Yf). _O
/// @9125887 -> vO Tool mocking (red team); $f = t
/// HatchSettingsVmSwitcher @9208063; Qf = v Ye
/// @1549139 -> Je @1547494 Attestation; Ff = _ Ze
/// @1550734 -> Xe @1549228 Chip allowlist; Yf = s
/// Gt @1583256 -> Wt @1581721 Login Providers
/// (HatchConnectionInternalSettings @1545829);
/// bh @8336611 Updates. Mock only in Must;
/// nothing mocked, crashed, switched or reloaded.
pub fn internal_debug_order_80a() -> [&'static str; 14] {
    ["zf", "Jf", "Dk", "wk", "wA", "BO", "MO",
     "bk", "xk", "Zf", "Uf", "_O", "crash",
     "coming-soon"]
}

/// Settings bodies closed after 80A: all 15 in
/// EA order, none left not-modelled.
pub fn internal_settings_bodies_80a()
    -> ([&'static str; 15], [&'static str; 0])
{
    (["vm-switcher", "Mk", "Lf", "qf", "ui-control",
      "DO", "gD", "model", "Bf", "Pf", "Vf", "Qf",
      "Ff", "bh", "Yf"], [])
}

/// _O mounts g&&v and inside hn(); crash mounts
/// only _ (is_debug_build), not g; coming-soon
/// is unconditional in the debug tab.
pub fn tool_mocking_visible(
    employee: bool, hn: bool,
) -> bool {
    employee && hn
}

pub fn crash_visible(debug_build: bool) -> bool {
    debug_build
}

/// vO bO status text; Apply disabled busy, no
/// tools, or already active; Disable busy only;
/// Export disabled without tools.
pub fn tool_mocking_status(status: &str) -> &'static str {
    match status {
        "active" => "Active",
        "stale" => "Active (unapplied changes)",
        _ => "Inactive",
    }
}

pub fn tool_mocking_apply_disabled(
    busy: bool, tools: usize, status: &str,
) -> bool {
    busy || tools == 0 || status == "active"
}

/// $f mounts only when the switch callback is
/// set (t != null); subtitle by switchDisabled;
/// option subtitle is id.slice(0, 4); select
/// disabled switchDisabled/loading/switching/
/// no VMs.
pub fn vm_switcher_visible(set: bool) -> bool {
    set
}

pub fn vm_switcher_subtitle(
    switch_disabled: bool,
) -> &'static str {
    if switch_disabled {
        "Wait for the current operation to finish \
         before switching virtual machines."
    } else {
        "Switch to another leased virtual machine. \
         Must will reconnect and continue with \
         the selected environment."
    }
}

pub fn vm_option_subtitle(id: &str) -> String {
    id.chars().take(4).collect()
}

pub fn vm_switcher_disabled(
    switch_disabled: bool, loading: bool,
    switching: bool, vms: usize,
) -> bool {
    switch_disabled || loading || switching
        || vms == 0
}

/// Qf Je attestation options (default carries
/// the Prod badge); Ff Xe chip options, change
/// only to a different listed mode, employee
/// gate inside Ze as well as g&&!c() in EA.
pub fn attestation_options()
    -> [(&'static str, &'static str); 4]
{
    [("default", "Use default"), ("debug", "Debug"),
     ("staging", "Staging"), ("prod", "Prod")]
}

pub fn chip_allowlist_options()
    -> [(&'static str, &'static str); 3]
{
    [("debug", "Debug"), ("staging", "Staging"),
     ("production", "Prod")]
}

pub fn chip_allowlist_change(
    employee: bool, current: &str, next: &str,
) -> bool {
    employee && next != current
        && chip_allowlist_options()
            .iter().any(|(v, _)| *v == next)
}

/// bh internal_tab: null without native state;
/// heading Updates vs About; button by pending
/// update version.
pub fn updates_heading(internal_tab: bool)
    -> &'static str
{
    if internal_tab { "Updates" } else { "About" }
}

pub fn updates_button(
    pending: Option<&str>,
) -> String {
    match pending {
        Some(v) => format!("Install update ({v})"),
        None => "Check for updates".to_string(),
    }
}

/// Yf Gt: null when native state exists and
/// metaConfigOverrides is not true; Wt Apply
/// disabled while the toggle equals the saved
/// hatch_login_provider_support value.
pub fn login_providers_visible(
    native_present: bool, meta_config_overrides: bool,
) -> bool {
    !(native_present && !meta_config_overrides)
}

pub fn login_providers_apply_disabled(
    current: bool, saved: bool,
) -> bool {
    current == saved
}


/// Cycle 81A Voice gA/_A + tool-mocking dialog
/// contents + red-team console EO + PIN dialog
/// V (bundle gA @9178419 -> _A order Gf, mA,
/// Wr() desktop Hk/Wk/Kk/uA-fA/iA/Qk/eA/nA/
/// onboarding pA/+ Test sidebar; Gf = $t
/// @1587191; eO @9110635, fO @9119493, catalog
/// kD @9054802, categories AD @9093094; EO
/// lazy HatchRedTeamConsoleDialog @8139106;
/// V @8241369, warn/entry @26013752). Mock
/// only in Must: no voice config write, mock
/// apply/add/import/export, strike delete or
/// PIN verify/change/reset leaves the page.
pub fn voice_subtab_order_81a() -> [&'static str; 12] {
    ["Gf", "mA", "Hk", "Wk", "Kk", "uA/fA", "iA",
     "Qk", "eA", "nA", "onboarding", "test-sidebar"]
}

pub fn voice_subtab_visible(employee: bool) -> bool {
    employee
}

/// zk expiry subtitle: no expiry means choices
/// other than Default reset after 24 hours.
pub fn voice_expiry_subtitle(
    expires_label: Option<&str>,
) -> String {
    match expires_label {
        None => "Choices other than Default reset \
                 after 24 hours".to_string(),
        Some(label) => {
            format!("Returns to Default after {label}")
        }
    }
}

/// Hk placeholder: empty selection chooses,
/// unknown selection is unavailable.
pub fn voice_pipeline_placeholder(
    selected: Option<&str>, known: bool,
) -> Option<&'static str> {
    match selected {
        Some("") => Some("Choose a pipeline"),
        Some(_) if !known => Some("Unavailable"),
        _ => None,
    }
}

pub fn voice_select_change(
    current: Option<&str>, next: &str,
) -> bool {
    current != Some(next)
}

/// Qk Zk: blank is the default (None), a whole
/// number >= 0 is the value, anything else is
/// invalid; Modified when a number != 15.
pub fn recent_turns_parse(
    value: &str,
) -> Option<Option<i64>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Some(None);
    }
    match trimmed.parse::<i64>() {
        Ok(n) if n >= 0 => Some(Some(n)),
        _ => None,
    }
}

pub fn recent_turns_modified(value: &str) -> bool {
    matches!(recent_turns_parse(value),
        Some(Some(n)) if n != 15)
}

/// eA greeting delay: blank is the server
/// default, seconds >= 0 become milliseconds.
pub fn greeting_delay_ms(
    value: &str,
) -> Option<Option<i64>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Some(None);
    }
    match trimmed.parse::<f64>() {
        Ok(n) if n.is_finite() && n >= 0.0 => {
            Some(Some((n * 1000.0).round() as i64))
        }
        _ => None,
    }
}

/// cA aspect options 7:12 / 1:1; uA disabled
/// unless Cosmos + enabled + readiness ready.
pub fn voice_aspect_options()
    -> [(&'static str, &'static str); 2]
{
    [("full_body", "7:12"), ("half_body", "1:1")]
}

pub fn voice_aspect_disabled(
    is_cosmos: bool, enabled: bool,
    readiness: &str, saving: bool,
) -> bool {
    saving || !is_cosmos || !enabled
        || readiness != "ready"
}

/// Tool-mocking catalog kD / categories AD.
pub fn tool_mock_catalog_size() -> (usize, usize) {
    (38, 111)
}

pub fn tool_mock_categories()
    -> [(&'static str, &'static str); 12]
{
    [("messaging", "Messaging"), ("email", "Email"),
     ("files", "Files"), ("calendar", "Calendar"),
     ("social", "Social"), ("search", "Search"),
     ("automotive", "Automotive"),
     ("iot", "Smart home"),
     ("shopping", "Shopping"), ("health", "Health"),
     ("media", "Media"), ("other", "Other")]
}

/// tO catalog filter: category plus trimmed
/// lowercase query over display/binary/
/// description.
pub fn tool_mock_catalog_match(
    category: &str, filter_category: &str,
    display: &str, binary: &str,
    description: &str, query: &str,
) -> bool {
    if filter_category != "all"
        && category != filter_category
    {
        return false;
    }
    let query = query.trim().to_lowercase();
    query.is_empty()
        || display.to_lowercase().contains(&query)
        || binary.to_lowercase().contains(&query)
        || description.to_lowercase().contains(&query)
}

/// uO import strategy default: merge when the
/// tool is already in the draft, else replace.
pub fn tool_mock_import_strategy(
    in_draft: bool,
) -> &'static str {
    if in_draft { "merge" } else { "replace" }
}

/// dO export filename from an ISO timestamp:
/// hatch-mock-config-<15 chars>.json.
pub fn tool_mock_export_filename(
    iso: &str,
) -> String {
    let stripped: String = iso.chars()
        .filter(|c| !matches!(c, '-' | ':' | '.'))
        .take(15).collect();
    format!("hatch-mock-config-{stripped}.json")
}

/// EO console states: loading skeleton, error
/// with Try again, ready server module.
pub fn red_team_console_state(
    state: &str,
) -> &'static str {
    match state {
        "error" => "Your strikes couldn't be loaded.",
        "ready" => "red-team-console server module",
        "console-loading" => "Loading red team console",
        _ => "Loading safety strikes",
    }
}

/// V PIN dialog step copy by mode/variant/step:
/// (title, description, submit).
pub fn pin_dialog_copy(
    mode: &str, variant: &str, step: &str,
) -> (&'static str, &'static str, &'static str) {
    let reset = mode == "reset";
    let confidential = variant == "confidential";
    match step {
        "verify" => (
            "Enter your current PIN",
            if confidential {
                "Confirm the Confidential VM PIN \
                 you use today. Your key stays \
                 the same — only the PIN changes."
            } else {
                "Confirm the recovery PIN you use \
                 today. Your key stays the same \
                 — only the PIN changes."
            },
            "Continue"),
        "choose" => (
            if reset {
                "Choose a new PIN"
            } else if confidential {
                "Choose a new Confidential VM PIN"
            } else {
                "Choose a new recovery PIN"
            },
            if reset {
                "Pick a 6-digit PIN you'll remember."
            } else {
                "You’ll use this to access Muse \
                 on other devices."
            },
            "Continue"),
        _ => (
            if reset {
                "Confirm your new PIN"
            } else {
                "Confirm PIN"
            },
            if reset {
                "Enter your new PIN again to \
                 confirm. This can't be undone."
            } else {
                "Enter your PIN again to confirm."
            },
            if reset { "Reset PIN" } else { "Continue" }),
    }
}

pub fn pin_dialog_header(
    mode: &str, variant: &str, step: &str,
) -> &'static str {
    if mode == "reset" {
        if step == "warn" || step == "loading" {
            "Reset your recovery PIN?"
        } else {
            pin_dialog_copy(mode, variant, step).0
        }
    } else if variant == "confidential" {
        "Change PIN"
    } else {
        "Change recovery PIN"
    }
}

/// V initial step: reset warns, saved-secret
/// change loads, plain change verifies.
pub fn pin_dialog_initial_step(
    mode: &str, allow_saved_secret: bool,
) -> &'static str {
    if mode == "reset" {
        "warn"
    } else if allow_saved_secret {
        "loading"
    } else {
        "verify"
    }
}

/// Cycle 82A grapheme caret limiter U/B/V/H/W
/// (appeal chunk @2150489, R=600, Segmenter
/// hKr @22462069) + AUn host wiring (Od
/// @17908187, mount @20852925, init/setter
/// @25911985/@25917455) + markdown special
/// dispatch Ue/$ (Ke @7330754), mermaid Se/L/ve
/// @7298583, KaTeX Eta/Tta/Dta @25317756,
/// HatchMarkdownImage M lightbox @7252623.
/// Replay mirrors only; nothing is sent, opened
/// or fetched live.
pub const APPEAL_INFO_CAP: usize = 600;

pub fn appeal_info_count(text: &str) -> usize {
    text.chars().take(APPEAL_INFO_CAP + 1).count()
}

/// V: truncate to `cap` code points without
/// splitting a grapheme cluster. Cluster
/// approximation for replay: base + combining
/// marks / variation selectors / ZWJ chains /
/// regional-indicator pairs / skin tones.
pub fn appeal_info_truncate_to(
    text: &str, cap: usize,
) -> String {
    if text.chars().count() <= cap {
        return text.to_string();
    }
    let sliced: String =
        text.chars().take(cap + 1).collect();
    let mut out = String::new();
    let mut count = 0usize;
    for cluster in grapheme_clusters(&sliced) {
        let n = cluster.chars().count();
        if count + n > cap { break; }
        count += n;
        out.push_str(&cluster);
    }
    out
}

pub fn grapheme_clusters(text: &str) -> Vec<String> {
    let mut clusters: Vec<String> = Vec::new();
    let mut prev_zwj = false;
    let mut ri_run = 0usize;
    for ch in text.chars() {
        let cp = ch as u32;
        let is_ri = (0x1F1E6..=0x1F1FF).contains(&cp);
        let extend = (0x0300..=0x036F).contains(&cp)
            || (0xFE00..=0xFE0F).contains(&cp)
            || (0x1F3FB..=0x1F3FF).contains(&cp)
            || cp == 0x200D;
        let join = !clusters.is_empty()
            && (extend || prev_zwj
                || (is_ri && ri_run % 2 == 1));
        if join {
            clusters.last_mut().unwrap().push(ch);
        } else {
            clusters.push(ch.to_string());
        }
        if is_ri { ri_run += 1; } else { ri_run = 0; }
        prev_zwj = cp == 0x200D;
    }
    clusters
}

pub fn appeal_info_truncate(text: &str) -> String {
    appeal_info_truncate_to(text, APPEAL_INFO_CAP)
}

/// U(prev, next) -> (value, caret_utf16, limited).
pub fn appeal_info_limit(
    prev: &str, sel_start: Option<usize>,
    sel_end: Option<usize>, next: &str,
) -> (String, usize, bool) {
    let utf16 = |t: &str| t.encode_utf16().count();
    if appeal_info_count(prev) > APPEAL_INFO_CAP {
        let truncated = appeal_info_truncate(next);
        let limited = truncated != next;
        let caret = utf16(&truncated);
        return (truncated, caret, limited);
    }
    // Selection is in UTF-16 units (DOM); convert
    // to byte indices, invalid -> diff fallback.
    let to_byte = |units: usize| -> Option<usize> {
        let mut acc = 0usize;
        for (idx, ch) in prev.char_indices() {
            if acc == units { return Some(idx); }
            acc += ch.len_utf16();
            if acc > units { return None; }
        }
        if acc == units { Some(prev.len()) } else { None }
    };
    let mut range = match (sel_start, sel_end) {
        (Some(a), Some(b)) if a <= b => {
            match (to_byte(a), to_byte(b)) {
                (Some(x), Some(y))
                    if next.len() >= x + prev.len() - y
                        && next.starts_with(&prev[..x])
                        && next.ends_with(&prev[y..]) =>
                {
                    Some((x, y))
                }
                _ => None,
            }
        }
        _ => None,
    };
    if range.is_none() {
        let mut start = 0usize;
        let mut prev_it = prev.char_indices().peekable();
        let mut next_it = next.char_indices().peekable();
        loop {
            match (prev_it.peek(), next_it.peek()) {
                (Some((_, a)), Some((_, b))) if a == b => {
                    start += a.len_utf8();
                    prev_it.next();
                    next_it.next();
                }
                _ => break,
            }
        }
        let mut end = prev.len();
        let mut tail = next.len();
        while end > start && tail > start {
            let a = prev[..end].chars().last().unwrap();
            let b = next[..tail].chars().last().unwrap();
            if a != b { break; }
            end -= a.len_utf8();
            tail -= b.len_utf8();
        }
        range = Some((start, end));
    }
    let (start, end) = range.unwrap();
    let caret_bytes = next.len() - (prev.len() - end);
    if appeal_info_count(next) <= APPEAL_INFO_CAP {
        return (next.to_string(),
            utf16(&next[..caret_bytes]), false);
    }
    let mut bounds = vec![0usize];
    let mut acc = 0usize;
    for cluster in grapheme_clusters(prev) {
        acc += cluster.len();
        bounds.push(acc);
    }
    if !bounds.contains(&start) || !bounds.contains(&end) {
        return (prev.to_string(),
            sel_start.unwrap_or(0), true);
    }
    let prefix = &prev[..start];
    let suffix = &prev[end..];
    let insert_end = caret_bytes.min(start + 1202);
    let candidate = format!(
        "{}{}", prefix, &next[start..insert_end]);
    let kept = appeal_info_truncate_to(
        &candidate,
        APPEAL_INFO_CAP - appeal_info_count(suffix));
    let inserted = if kept.len() >= prefix.len() {
        &kept[prefix.len()..]
    } else { "" };
    let value = format!("{prefix}{inserted}{suffix}");
    let caret = utf16(prefix) + utf16(inserted);
    (value, caret, true)
}

/// W: trim, reject >600 code points. Lone
/// surrogates cannot exist in a Rust &str; the
/// front checks them by name.
pub fn appeal_info_validate(
    text: Option<&str>,
) -> Result<Option<String>, &'static str> {
    let trimmed = text.map(str::trim).unwrap_or("");
    if trimmed.is_empty() { return Ok(None); }
    if trimmed.chars().count() > APPEAL_INFO_CAP {
        return Err("invalid_request");
    }
    Ok(Some(trimmed.to_string()))
}

/// AUn n() outcome by (mounted, external, latch,
/// has_simulation, clear_blocked).
pub fn aun_outcome(
    mounted: bool, external: bool, latch: bool,
    has_simulation: bool, clear_blocked: bool,
) -> &'static str {
    if !mounted { return "not-mounted"; }
    if external {
        if has_simulation { "kept" } else { "forced-locked" }
    } else if !latch {
        "kept"
    } else if clear_blocked {
        "blocked"
    } else {
        "cleared"
    }
}

pub fn aun_host_present(
    webkit: bool, message_handlers: bool,
    endo_hatch: bool,
) -> bool {
    webkit && message_handlers && endo_hatch
}

/// Ue/$ special dispatch kind by href.
pub fn sxs_special_kind(
    href: &str, is_image: bool,
) -> Option<&'static str> {
    let h = href.trim();
    let proto = h.split(':').next().unwrap_or("")
        .to_lowercase();
    let ext = h.split(['?', '#']).next().unwrap_or("")
        .rsplit('.').next().unwrap_or("")
        .to_lowercase();
    if !is_image && h.starts_with("#citation-") {
        return Some("citation");
    }
    if !is_image && proto == "muse-shared" {
        return Some("muse-shared");
    }
    match proto.as_str() {
        "api-key" => return Some("api-key"),
        "password" => return Some("password"),
        "blob" => return Some("blob"),
        _ => {}
    }
    if ["mp4", "mov", "webm", "m4v"].contains(&ext.as_str()) {
        return Some("video");
    }
    if ["mp3", "wav", "ogg", "m4a", "flac"]
        .contains(&ext.as_str())
    {
        return Some("audio");
    }
    if proto == "hatch-slides" {
        return Some("slides");
    }
    if is_image && (ext == "html" || ext == "htm") {
        return Some("html-preview");
    }
    if proto == "sandbox" {
        return Some(if ext == "html" || ext == "htm" {
            "html-preview"
        } else {
            "sandbox-file"
        });
    }
    if !is_image
        && h.to_lowercase()
            == "whatsapp-companion://connect"
    {
        return Some("whatsapp-qr");
    }
    if !is_image && ["podcast", "podcasts", "pktc",
        "overcast"].contains(&proto.as_str())
    {
        return Some("podcast-qr");
    }
    if ["sandbox", "hatch-slides", "muse-shared",
        "api-key", "password", "whatsapp-companion",
        "blob", "podcast", "podcasts", "pktc",
        "overcast"].contains(&proto.as_str())
    {
        return Some("action-link");
    }
    None
}

pub fn mermaid_zoom_clamp(zoom: f64) -> f64 {
    zoom.clamp(0.5, 3.0)
}

pub fn mermaid_is_diagram(source: &str) -> bool {
    let mut header = false;
    let mut nodes = false;
    for line in source.lines() {
        let line = line.trim();
        if line.starts_with("graph ")
            || line.starts_with("flowchart ")
        {
            header = true;
        } else if !line.is_empty()
            && !line.starts_with("%%")
        {
            nodes = true;
        }
    }
    header && nodes
}

/// KaTeX subset gate: balanced braces and only
/// known commands render; else Dta code fallback.
pub fn katex_renders(tex: &str) -> bool {
    // Cycle 84A widened subset: symbols,
    // operators, fonts, accents, environments
    // and structural commands modelled in the
    // front; still not full KaTeX renderToString.
    const KNOWN: &[&str] = &[
        "alpha", "beta", "gamma", "delta", "epsilon",
        "varepsilon", "zeta", "eta", "theta",
        "vartheta", "iota", "kappa", "lambda", "mu",
        "nu", "xi", "pi", "varpi", "rho", "varrho",
        "sigma", "varsigma", "tau", "upsilon", "phi",
        "varphi", "chi", "psi", "omega", "Gamma",
        "Delta", "Theta", "Lambda", "Xi", "Pi",
        "Sigma", "Upsilon", "Phi", "Psi", "Omega",
        "times", "cdot", "cdotp", "le", "leq", "leqq",
        "ge", "geq", "geqq", "ne", "neq", "approx",
        "equiv", "sim", "simeq", "cong", "propto",
        "infty", "sum", "int", "iint", "iiint",
        "oint", "prod", "coprod", "sqrt", "pm", "mp",
        "div", "ast", "star", "circ", "bullet",
        "oplus", "otimes", "odot", "ominus",
        "oslash", "rightarrow", "leftarrow", "to",
        "gets", "Rightarrow", "Leftarrow",
        "Leftrightarrow", "leftrightarrow", "uparrow",
        "downarrow", "updownarrow", "mapsto",
        "longrightarrow", "longleftarrow",
        "hookrightarrow", "rightharpoonup", "in",
        "notin", "ni", "subset", "subseteq", "supset",
        "supseteq", "cup", "cap", "setminus",
        "emptyset", "varnothing", "forall", "exists",
        "nexists", "neg", "land", "lor", "wedge",
        "vee", "lnot", "implies", "iff", "therefore",
        "because", "angle", "perp", "parallel", "mid",
        "nmid", "prime", "partial", "nabla", "ell",
        "hbar", "Re", "Im", "aleph", "wp",
        "checkmark", "dagger", "ddagger", "dots",
        "ldots", "cdots", "vdots", "ddots", "quad",
        "qquad", "enspace", "thinspace", "medspace",
        "thickspace", "nobreakspace", "space",
        "langle", "rangle", "lbrace", "rbrace",
        "lbrack", "rbrack", "lfloor", "rfloor",
        "lceil", "rceil", "vert", "Vert", "lvert",
        "rvert", "lVert", "rVert", "midvert", "lt",
        "gt", "leqslant", "geqslant", "prec", "succ",
        "preceq", "succeq", "ll", "gg", "subsetneq",
        "supsetneq", "triangle", "triangleleft",
        "triangleright", "square", "blacksquare",
        "diamond", "lozenge", "heartsuit",
        "spadesuit", "clubsuit", "diamondsuit",
        "degree", "celsius", "percent", "dollar",
        "pound", "yen", "euro", "copyright", "S",
        "P", "frac", "dfrac", "tfrac", "cfrac",
        "binom", "dbinom", "tbinom", "begin", "end",
        "hat", "widehat", "check", "tilde",
        "widetilde", "acute", "grave", "dot", "ddot",
        "breve", "bar", "vec", "mathring",
        "overline", "underline", "mathbb", "mathrm",
        "mathbf", "mathit", "mathsf", "mathtt",
        "mathcal", "mathfrak", "mathscr", "text",
        "textbf", "textit", "textrm", "textsf",
        "texttt", "operatorname", "boldsymbol", "bm",
        "color", "textcolor", "boxed", "fbox",
        "cancel", "bcancel", "xcancel", "overbrace",
        "underbrace", "phantom", "hphantom",
        "vphantom", "smash", "mathord", "mathbin",
        "mathrel", "mathop", "mathopen", "mathclose",
        "mathpunct", "mathinner", "overset",
        "underset", "stackrel", "stackbin", "left",
        "right", "big", "Big", "bigg", "Bigg",
        "bigl", "bigr", "bigm", "Bigl", "Bigr",
        "Bigm", "biggl", "biggr", "biggm", "Biggl",
        "Biggr", "Biggm", "lim", "limsup", "liminf",
        "sup", "inf", "max", "min", "sin", "cos",
        "tan", "sec", "csc", "cot", "arcsin",
        "arccos", "arctan", "sinh", "cosh", "tanh",
        "log", "ln", "exp", "det", "dim", "ker",
        "gcd", "lcm", "deg", "arg", "hom", "Pr",
        "mod", "bmod", "pmod", "displaystyle",
        "textstyle", "scriptstyle",
        "scriptscriptstyle", "limits", "nolimits",
        "nolimit", "hline", "cr", "newline", "relax",
        "mathstrut", "strut", "hspace", "vspace",
        "kern", "mkern", "mskip", "rule",
    ];
    let mut depth = 0i32;
    let mut chars = tex.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth < 0 { return false; }
            }
            '\\' => {
                let mut name = String::new();
                while let Some(c) = chars.peek() {
                    if !c.is_ascii_alphabetic() { break; }
                    name.push(*c);
                    chars.next();
                }
                if name.is_empty() {
                    // Escaped char (\\ row separator,
                    // \, spacing, \{): consume it so
                    // it is not read as a command.
                    chars.next();
                } else if !KNOWN.contains(&name.as_str())
                {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

pub fn lightbox_aria_label(alt: &str) -> String {
    let alt = alt.trim();
    if alt.is_empty() {
        "Open image".to_string()
    } else {
        format!("Open image {alt}")
    }
}



/// Cycle 83A kD catalog stdout inventory
/// (38 tools / 111 templates, stdout chars,
/// exit_code rules, default rules).
pub fn tool_mock_stdout_stats() -> (usize, usize, usize, usize, usize) {
    (38, 111, 20061, 2, 1)
}

/// OD draft rule count: selected template ids
/// that exist in the tool, in catalog order.
pub fn tool_mock_od_rule_count(
    template_ids: &[&str], selected: &[&str],
) -> usize {
    template_ids.iter()
        .filter(|id| selected.contains(id))
        .count()
}

/// Cycle 83A literal Us/To/Bi by export mapping
/// (Jfi as pf, Fo as imt, Io as amt).
pub fn voice_literal_values(
) -> (&'static str, &'static str, &'static str) {
    ("cosmos_hdx", "full_body", "half_body")
}

pub fn voice_aspect_value(value: &str) -> &'static str {
    if value == "half_body" {
        "half_body"
    } else {
        "full_body"
    }
}

/// startUnlock actions gate: Gin default has no
/// rollout status (disabled, noop); real actions
/// enabled iff rolloutStatus == "enabled".
pub fn cvm_unlock_enabled(
    rollout_status: Option<&str>,
) -> bool {
    rollout_status == Some("enabled")
}

/// j7t error-code to flow kind mapping.
pub fn cvm_unlock_flow_from_error(
    code: &str,
) -> Option<&'static str> {
    match code {
        "cvm_enrollment_required" => {
            Some("enroll_existing")
        }
        "cvm_key_required" | "cvm_key_rejected" => {
            Some("unlock")
        }
        _ => None,
    }
}

/// M7t storedSecretMissing arm.
pub fn cvm_unlock_stored_secret_missing(
    code: &str,
) -> bool {
    code == "cvm_key_required"
}

/// canPreemptUnlock formula @20444420.
pub fn cvm_can_preempt_unlock(
    flow_kind: Option<&str>, has_pending: bool,
    rt: bool, nt: bool, has_replacement: bool,
) -> bool {
    flow_kind == Some("unlock") && !has_pending
        && !rt && !nt && !has_replacement
}

/// Pin/Fin/Iin: phase pin or az credentials
/// required resolves to the frozen unlock flow.
pub fn cvm_pin_flow(
    phase: Option<&str>, credentials_required: bool,
) -> Option<(&'static str, u32)> {
    if phase == Some("pin") || credentials_required {
        Some(("unlock", 0))
    } else {
        None
    }
}


/// Cycle 84A QR byte-mode EC-M capacities for
/// versions 1-10 (browser-OQ492SX-.js default
/// EC M; segment optimization and versions
/// 11-40 are not modelled).
pub fn qr_version_for_byte_len(len: usize) -> Option<u8> {
    const CAPACITY: [usize; 10] =
        [14, 26, 42, 62, 84, 106, 122, 152, 180, 213];
    CAPACITY.iter().position(|cap| len <= *cap)
        .map(|idx| idx as u8 + 1)
}

/// QR format information bits for EC level M
/// (indicator 00) and a mask pattern 0-7.
pub fn qr_format_bits_m(mask: u8) -> u16 {
    let data = (mask & 7) as u16;
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    ((data << 10) | (rem & 0x3ff)) ^ 0x5412
}

/// EC-M block layout: (ec per block, blocks,
/// data codewords total) for versions 1-10.
pub fn qr_ec_m_spec(
    version: u8,
) -> Option<(usize, usize, usize)> {
    match version {
        1 => Some((10, 1, 16)),
        2 => Some((16, 1, 28)),
        3 => Some((26, 1, 44)),
        4 => Some((18, 2, 64)),
        5 => Some((24, 2, 86)),
        6 => Some((16, 4, 108)),
        7 => Some((18, 4, 124)),
        8 => Some((22, 4, 154)),
        9 => Some((22, 5, 182)),
        10 => Some((26, 5, 216)),
        _ => None,
    }
}

/// Cycle 84A mermaid sandbox limits from
/// hatchMermaidSandbox-CvfOZV0O.js:
/// (timeout ms, svg cap, dimension cap,
/// source cap).
pub fn mermaid_sandbox_limits(
) -> (u32, usize, u32, usize) {
    (30_000, 5 * 1024 * 1024, 100_000, 50_000)
}

pub fn mermaid_sandbox_theme(dark: bool) -> &'static str {
    if dark { "dark" } else { "default" }
}

/// Sandbox response gate: ok=false and cap
/// violations are "unable", malformed shape is
/// "invalid_response", otherwise "ok".
pub fn mermaid_sandbox_validate(
    ok: Option<bool>, svg_len: Option<usize>,
    width: Option<f64>, height: Option<f64>,
) -> &'static str {
    if ok == Some(false) {
        return "unable";
    }
    let (svg_len, width, height) =
        match (svg_len, width, height) {
            (Some(s), Some(w), Some(h))
                if ok == Some(true)
                    && w.is_finite() && h.is_finite() =>
            {
                (s, w, h)
            }
            _ => return "invalid_response",
        };
    let (_, svg_cap, dim_cap, _) =
        mermaid_sandbox_limits();
    if svg_len > svg_cap || width <= 0.0
        || height <= 0.0 || width > dim_cap as f64
        || height > dim_cap as f64
    {
        "unable"
    } else {
        "ok"
    }
}

/// KaTeX loader maxHoldMs (Eta default 1500)
/// and renderToString options
/// (displayMode, throwOnError, strict).
pub fn katex_loader_max_hold_ms() -> u32 {
    1500
}

pub fn katex_render_options(
    display: bool,
) -> (bool, bool, bool) {
    (display, true, false)
}

/// Red-team prepareInput arm: delete intent
/// with ids deletes, everything else refreshes.
pub fn red_team_prepare_kind(
    intent: Option<&str>, violation_ids: usize,
) -> &'static str {
    if intent == Some("delete") && violation_ids > 0 {
        "delete"
    } else {
        "refresh"
    }
}

pub fn red_team_delete_refused(
    http_status: Option<u16>,
) -> bool {
    http_status == Some(403)
}

/// Strikes query is enabled iff a gateway URL
/// is present (staleTime Infinity, gcTime 0).
pub fn red_team_query_enabled(
    gateway_url: Option<&str>,
) -> bool {
    matches!(gateway_url, Some(url) if !url.is_empty())
}

/// HatchServerModule error texts by kind.
pub fn server_module_error_text(
    kind: &str,
) -> Option<&'static str> {
    match kind {
        "rejected" => Some(
            "This couldn't be sent. Shorten any \
             long text and try again."),
        "error" => {
            Some("This couldn't be sent. Try again.")
        }
        _ => None,
    }
}


/// Cycle 85A html-preview constants from
/// HatchHtmlPreview.react-B_x4gwmo.js @5233307:
/// (watchdog ms, shell-ready timeout ms, asset
/// concurrency cap).
pub fn html_preview_limits() -> (u32, u32, usize) {
    (30_000, 5_000, 8)
}

/// Frame-error reason map A in the same chunk.
pub fn html_preview_reason(kind: &str) -> &'static str {
    match kind {
        "incompatible_shell" => "reload_required",
        "navigation_guard_unavailable" => {
            "unsupported_browser"
        }
        _ => "preview_failure",
    }
}

/// Asset gate le/R/ce: root in
/// skills/templates/workspace, ext allowlisted,
/// no dot segments, asset under the source dir.
pub fn html_preview_asset_allowed(
    asset: &str, source: &str,
) -> bool {
    const ROOTS: [&str; 3] =
        ["skills", "templates", "workspace"];
    const EXTS: [&str; 22] = [
        "avif", "bmp", "gif", "heic", "heif",
        "ico", "jpeg", "jpg", "m4a", "m4v", "mov",
        "mp3", "mp4", "ogg", "ogv", "png", "svg",
        "tif", "tiff", "wav", "webm", "webp",
    ];
    if source.contains('?') || source.contains('#') {
        return false;
    }
    let clean = asset.trim().split('#').next()
        .unwrap_or("");
    let clean = clean.split('?').next().unwrap_or("");
    let parts: Vec<&str> = clean.split('/')
        .filter(|p| !p.is_empty()).collect();
    let src: Vec<&str> = source.split('/')
        .filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 || src.len() < 3
        || !ROOTS.contains(&parts[0])
        || !ROOTS.contains(&src[0])
        || parts.iter().chain(src.iter())
            .any(|p| *p == "." || *p == "..")
    {
        return false;
    }
    let ext = parts[parts.len() - 1]
        .rsplit('.').next().unwrap_or("")
        .to_ascii_lowercase();
    if !EXTS.contains(&ext.as_str()) {
        return false;
    }
    let dir = &src[..src.len() - 1];
    parts.len() > dir.len()
        && parts[..dir.len()] == dir[..]
}

/// Slides It parse: hatch-slides:// rest trimmed
/// of query/hash and trailing slashes.
pub fn slides_parse_href(
    href: &str,
) -> Option<String> {
    let rest = href.strip_prefix("hatch-slides://")?;
    let rest = rest.split(['?', '#']).next()
        .unwrap_or("").trim().trim_end_matches('/');
    if rest.is_empty() {
        None
    } else {
        Some(rest.to_string())
    }
}

/// Slides nav wrap H/U and swipe gate W
/// (|dx| > 50 and dominant, count > 1).
pub fn slides_nav_index(
    index: usize, count: usize, dir: i32,
) -> usize {
    if count == 0 {
        return index;
    }
    if dir < 0 {
        if index == 0 { count - 1 } else { index - 1 }
    } else if index + 1 >= count {
        0
    } else {
        index + 1
    }
}

pub fn slides_swipe_dir(
    dx: f64, dy: f64, count: usize,
) -> i32 {
    if count <= 1 {
        return 0;
    }
    if dx.abs() > 50.0 && dx.abs() > dy.abs() {
        if dx > 0.0 { -1 } else { 1 }
    } else {
        0
    }
}

/// Media mock state: empty src, failed/loading
/// resolution, else ready; tick ends at duration.
pub fn media_mock_state(
    has_src: bool, resolution: Option<&str>,
) -> &'static str {
    if !has_src {
        "empty"
    } else {
        match resolution {
            Some("failed") => "failed",
            Some("loading") => "loading",
            _ => "ready",
        }
    }
}

pub fn media_mock_tick(
    current: f64, dt: f64, duration: Option<f64>,
    playing: bool,
) -> (f64, bool, bool) {
    if !playing || dt <= 0.0 {
        return (current, playing, false);
    }
    let next = current + dt;
    match duration {
        Some(d) if next >= d => (d, false, true),
        _ => (next, true, false),
    }
}

/// Action-link Ue tail: loading suspense, then
/// ready, resolver failure falls back to a plain
/// _blank/noopener link.
pub fn action_link_state(
    resolved: Option<bool>,
) -> &'static str {
    match resolved {
        None => "loading",
        Some(true) => "ready",
        Some(false) => "fallback",
    }
}


// Cycle 86A pure models: QR segment costs and
// EC-M capacity (browser-OQ492SX-.js
// @13484468 tables), mermaid layout kinds
// beyond flowchart, KaTeX extension names.
// Kanji segment exists only with an explicit
// toSJIS function; no SJIS table is modelled.
pub fn qr_data_bits_86a(version: u32) -> Option<u32> {
    // (total, ecTotal) EC-M, versions 1..=40.
    const TABLE: [(u32, u32); 40] = [
        (26, 10), (44, 16), (70, 26), (100, 36),
        (134, 48), (172, 64), (196, 72), (242, 88),
        (292, 110), (346, 130), (404, 150),
        (466, 176), (532, 198), (581, 216),
        (655, 240), (733, 280), (815, 308),
        (901, 338), (991, 364), (1085, 416),
        (1156, 442), (1258, 476), (1364, 504),
        (1474, 560), (1588, 588), (1706, 644),
        (1828, 700), (1921, 728), (2051, 784),
        (2185, 812), (2323, 868), (2465, 924),
        (2611, 980), (2761, 1036), (2876, 1064),
        (3034, 1120), (3196, 1204), (3362, 1260),
        (3532, 1316), (3706, 1372),
    ];
    TABLE.get((version as usize).checked_sub(1)?)
        .map(|(total, ec)| (total - ec) * 8)
}

pub fn qr_segment_bits_86a(
    mode: &str,
    length: u32,
    version: u32,
) -> Option<u32> {
    let (cc, group, group_bits, rem): (
        [u32; 3], u32, u32, &[u32],
    ) = match mode {
        "numeric" => ([10, 12, 14], 3, 10, &[0, 4, 7]),
        "alphanumeric" => ([9, 11, 13], 2, 11, &[0, 6]),
        "byte" => ([8, 16, 16], 1, 8, &[0]),
        "kanji" => ([8, 10, 12], 1, 13, &[0]),
        _ => return None,
    };
    if !(1..=40).contains(&version) {
        return None;
    }
    let cc_bits = if version < 10 {
        cc[0]
    } else if version < 27 {
        cc[1]
    } else {
        cc[2]
    };
    Some(
        4 + cc_bits + group_bits * (length / group)
            + rem[(length % group) as usize],
    )
}

pub fn qr_kanji_value_86a(sjis: u32) -> Option<u32> {
    let value = if (33088..=40956).contains(&sjis) {
        sjis - 33088
    } else if (57408..=60351).contains(&sjis) {
        sjis - 49472
    } else {
        return None;
    };
    Some(((value >> 8) & 255) * 192 + (value & 255))
}

pub fn mermaid_layout_kind_86a(
    header: &str,
) -> Option<&'static str> {
    let head = header.trim();
    if head.starts_with("sequenceDiagram") {
        Some("sequence")
    } else if head.starts_with("classDiagram") {
        Some("class")
    } else if head.starts_with("stateDiagram") {
        Some("state")
    } else if head.starts_with("erDiagram") {
        Some("er")
    } else if head.starts_with("pie") {
        Some("pie")
    } else if head.starts_with("gantt") {
        Some("gantt")
    } else if head.starts_with("flowchart")
        || head.starts_with("graph")
    {
        Some("flowchart")
    } else {
        None
    }
}

pub fn katex_extension_86a(name: &str) -> bool {
    matches!(
        name,
        "xrightarrow" | "xleftarrow"
            | "xhookrightarrow" | "xmapsto"
            | "xRightarrow" | "xLeftarrow"
            | "xLeftrightarrow" | "xleftrightarrow"
            | "genfrac" | "colorbox" | "fcolorbox"
            | "mathclap" | "mathllap" | "mathrlap"
            | "clap" | "llap" | "rlap" | "cramped"
            | "vcenter" | "operatornamewithlimits"
            | "substack" | "raisebox" | "href"
            | "url" | "htmlClass" | "htmlId"
            | "htmlStyle" | "htmlData" | "tag"
            | "enclose" | "phase" | "angl" | "over"
            | "atop" | "choose" | "brace" | "brack"
    )
}

// Cycle 87A pure models: mermaid remaining
// kinds (Se/L @7298583, sandbox chunk
// @26036860 on mock) and KaTeX macros/mhchem
// names (katex-DVe5q2IG.js @29487677).
// Deterministic subset only; the real mermaid
// layout engine and full KaTeX renderToString
// stay not modelled.
pub fn mermaid_layout_kind_87a(
    header: &str,
) -> Option<&'static str> {
    if let Some(kind) = mermaid_layout_kind_86a(header) {
        return Some(kind);
    }
    let head = header.trim();
    let kinds: [(&str, &str); 16] = [
        ("mindmap", "mindmap"),
        ("timeline", "timeline"),
        ("quadrantChart", "quadrant"),
        ("sankey-beta", "sankey"),
        ("sankey", "sankey"),
        ("xychart-beta", "xychart"),
        ("xychart", "xychart"),
        ("block-beta", "block"),
        ("block", "block"),
        ("packet-beta", "packet"),
        ("packet", "packet"),
        ("architecture-beta", "architecture"),
        ("architecture", "architecture"),
        ("kanban", "kanban"),
        ("radar-beta", "radar"),
        ("radar", "radar"),
    ];
    for (prefix, kind) in kinds {
        if head.starts_with(prefix) {
            return Some(kind);
        }
    }
    if head.starts_with("journey") {
        Some("journey")
    } else if head.starts_with("gitGraph") {
        Some("gitGraph")
    } else {
        None
    }
}

pub fn katex_macro_87a(name: &str) -> bool {
    matches!(
        name,
        "newcommand" | "renewcommand"
            | "providecommand" | "def" | "gdef"
            | "edef" | "xdef" | "let" | "global"
            | "long" | "outer"
    )
}

pub fn katex_mhchem_87a(name: &str) -> bool {
    matches!(name, "ce" | "pu" | "includegraphics")
}

// Cycle 88A pure models: KaTeX delimited def /
// futurelet / expandafter / noexpand and mhchem
// bond/ox names (katex-DVe5q2IG.js @29487677),
// mermaid directives/themes (Se/L @7298583,
// sandbox chunk @26036860 on mock). Deterministic
// subset only; exact mermaid theme CSS and full
// KaTeX renderToString stay not modelled.
pub fn katex_macro_88a(name: &str) -> bool {
    matches!(
        name,
        "futurelet" | "expandafter" | "noexpand"
    )
}

pub fn katex_mhchem_88a(name: &str) -> bool {
    matches!(name, "ce" | "pu" | "bond" | "ox")
}

pub fn mermaid_theme_88a(
    name: &str,
) -> Option<&'static str> {
    match name {
        "default" => Some("default"),
        "dark" => Some("dark"),
        "neutral" => Some("neutral"),
        "forest" => Some("forest"),
        "base" => Some("base"),
        _ => None,
    }
}

pub fn mermaid_directive_88a(name: &str) -> bool {
    matches!(
        name,
        "init" | "frontmatter" | "theme"
            | "themeVariables" | "accTitle"
            | "accDescr" | "classDef" | "class"
            | "style" | "linkStyle" | "click"
    )
}

// Cycle 89A pure models: KaTeX conditional /
// catcode census. Bundle Embed/hatch/index.html
// char offsets: \\@ifnextchar @14219573,
// \\@ifstar @14219759, \\@firstoftwo
// @14219414, \\@secondoftwo @14219493,
// \\TextOrMath @14219817, lexer catcodes
// {"%":14,"~":13} @14217404, parseUrlGroup
// %->13/~->12 flip @14259341. \\csname, \\ifx,
// \\catcode, \\else primitives: 0 hits in the
// bundle (only a syntax-highlight regex
// @37509732), named not modelled.
pub fn katex_conditional_89a(name: &str) -> bool {
    matches!(
        name,
        "@ifnextchar" | "@ifstar" | "@firstoftwo"
            | "@secondoftwo" | "TextOrMath"
    )
}

pub fn katex_absent_primitive_89a(
    name: &str,
) -> bool {
    matches!(
        name,
        "csname" | "endcsname" | "ifx" | "catcode"
            | "else" | "fi" | "newif" | "iftrue"
            | "iffalse"
    )
}

pub fn katex_catcode_89a(ch: char) -> Option<u8> {
    match ch {
        '%' => Some(14),
        '~' => Some(13),
        _ => None,
    }
}

// Cycle 89A source census verdicts (named):
// employee GK hatch_web:ecto1_is_employee
// (46 bundle hits, MobileConfigClient.cs
// IsEmployee const) live value fetch not in
// Must; AUn @20667844 gated by Od() webkit
// endoHatch @17908229, native receiver in
// decompiled EmbedHost/MainWindow, shell host
// not in Must; QR toSJISFunc @13504165 never
// passed by live callers, no SJIS table;
// NDJSON no new source.
pub fn source_census_89a(name: &str) -> bool {
    matches!(
        name,
        "employee_gk" | "aun_webkit_gate"
            | "qr_tosjis_unpassed" | "ndjson_no_new"
    )
}

// Cycle 90A: 58D/59D offline models wired into
// the front on the mock (editor mock-wired-58d,
// share dialog mock-wired-59d). Named wiring
// verdicts only; no upload/send/publish/link/
// live_share_*/daemon/analytics transport.
pub fn media_editor_wiring_90a(name: &str) -> bool {
    matches!(
        name,
        "gating_flags_caps" | "arm_new_lightbox"
            | "dialog_media_rows"
            | "extend_resize_pills"
            | "prompt_segments_trim_bounds"
            | "reference_admit_order_wire"
            | "compose_context_cansend"
            | "mock_send_outcomes"
            | "thumbnail_plan_cells"
            | "pin_geometry_zoom"
            | "analytics_census_30_3"
    )
}

pub fn sharing_wiring_90a(name: &str) -> bool {
    matches!(
        name,
        "file_card_prepare_gate"
            | "layout_tiers_card"
            | "media_prepare_routes"
            | "dialog_states_cache_lru4"
            | "avatar_create_retry"
            | "copy_link_mock_only"
            | "library_mock_states"
            | "sealed_named_mock"
    )
}

// Cycle 91A pure models: mhchem beyond the
// 88A subset, includegraphics mock options,
// mermaid interaction/themes census.
// Bundle census (Embed/hatch/index.html char
// offsets, 1022 endo-chunks): mhchem
// extension absent from both KaTeX copies
// (katex-DVe5q2IG.js @29487673 and the copy
// in embedMermaidRenderer @13942717):
// mhchem/ce/pu/bond/ox exact names 0 hits,
// caller wta @25318287 passes displayMode/
// throwOnError/strict only, no macros/trust.
// The named Must mhchem subset from 87A/88A
// is retained and extended by name below;
// it is not a bundle grammar claim and the
// full mhchem grammar stays not modelled.
// includegraphics handler @29683619 (first
// copy @14192649): options alt/width/
// height/totalheight only, scale/angle and
// any other key throw Invalid key, size
// parser bare number = bp else number +
// 2-letter unit from the bundle unit table,
// defaults 0em/0.9em/0em, alt from file
// base name, options parse before the trust
// check, caller trust absent so the bundle
// renders an unsupported command; Must
// mock placeholder, image never loaded.
// Mermaid: theme registry Go @14433244 has
// 11 themes (base/dark/default/forest/
// neutral/neo/neo-dark/redux/redux-dark/
// redux-color/redux-dark-color); renderer
// initialize @17368128 securityLevel strict,
// theme dark/default from the request,
// secure keys deleted from directives
// @14452246, themeVariables blanked outside
// the sanitize regex @14451241, unbalanced
// themeCSS replaced @14450507; setClickFun
// call handlers loose-only @15664008,
// setLink href + clickable, tooltips and
// bindFunctions stay inside the renderer,
// host gets an <img> data URL from
// hatchMermaidSandbox @26036860, so no
// interaction reaches the host.
pub fn mhchem_named_91a(name: &str) -> bool {
    matches!(
        name,
        "complex_bracket_charge"
            | "complex_subscript"
            | "hydrate_dot_coefficient"
            | "radical_dot"
            | "charge_superscript"
            | "state_aq_s_l_g_cr"
            | "pu_unit_prefix"
            | "pu_per_double_slash"
            | "arrow_equilibrium_labels"
    )
}

pub fn includegraphics_option_91a(
    name: &str,
) -> bool {
    matches!(
        name,
        "alt" | "width" | "height"
            | "totalheight"
    )
}

pub fn mermaid_theme_91a(
    name: &str,
) -> Option<&'static str> {
    match name {
        "base" => Some("base"),
        "dark" => Some("dark"),
        "default" => Some("default"),
        "forest" => Some("forest"),
        "neutral" => Some("neutral"),
        "neo" => Some("neo"),
        "neo-dark" => Some("neo-dark"),
        "redux" => Some("redux"),
        "redux-dark" => Some("redux-dark"),
        "redux-color" => Some("redux-color"),
        "redux-dark-color" => {
            Some("redux-dark-color")
        }
        _ => None,
    }
}

pub fn mermaid_interaction_91a(
    name: &str,
) -> bool {
    matches!(
        name,
        "click_href_strict_mock"
            | "click_call_inert_strict"
            | "click_target_named"
            | "tooltip_renderer_only"
            | "bind_functions_renderer_only"
            | "secure_keys_dropped"
            | "theme_variables_sanitized"
            | "theme_css_unbalanced_replaced"
            | "host_img_no_interaction"
    )
}

// Cycle 92A pure models: mermaid calculated
// themeVariables + common theme CSS subset,
// KaTeX remainder census. Bundle census
// (Embed/hatch/index.html char offsets,
// 1022 data-endo-chunks,
// embedMermaidRenderer @13942717,
// hatchMermaidSandbox @26036860): khroma
// lighten B @13962658, darken V @13962700,
// adjust H @13962793, invert U @13963121,
// isDark xe @13962494, mkBorder Uo
// @14266154; Theme base updateColors
// @14266597, registry Go @14433244,
// getStyles common template @14458392,
// addStylesForDiagram @14461531,
// themeCSS prepended @17359465. KaTeX
// chunk katex-DVe5q2IG.js @29487673
// (265849 chars): 1016 distinct command
// names, 471 absent from front+checker
// 91A by name; environments
// @29667424-29672014; eqref/ref/label/
// sideset/prescript/root/of absent (0
// hits) named fallback like csname/ifx
// in 89A. Full renderToString/layout/
// metrics/fonts and per-diagram style
// templates stay not modelled.
pub fn mermaid_calculated_92a(name: &str) -> bool {
    matches!(
        name,
        "khroma_adjust_lighten_darken"
            | "khroma_invert_isdark_mkborder"
            | "secondary_tertiary_hue"
            | "primary_border_mkborder"
            | "line_text_background_derived"
            | "darkmode_branches"
            | "user_vars_calculate_reassign"
            | "dark_default_forest_neutral_overrides"
            | "cscale_surface_filltype_pie_venn"
            | "quadrant_isdark_point"
    )
}

pub fn mermaid_theme_css_92a(name: &str) -> bool {
    matches!(
        name,
        "common_getstyles_subset"
            | "theme_css_prepended"
            | "error_edge_marker_neo_node"
            | "dataset_theme_vars_css"
    )
}

pub fn katex_remainder_92a(name: &str) -> bool {
    matches!(
        name,
        "symbols_named_subset"
            | "operators_argmax_injlim"
            | "accents_dddot_ddddot"
            | "fonts_pmb_mathnormal"
            | "sizes_declaration"
            | "notag_nonumber"
            | "message_errmessage_mock"
            | "mathchoice_display"
            | "braket_named"
            | "xarrow_remainder"
            | "over_under_remainder"
            | "environments_rcases_alignat_gather"
            | "environments_equation_cd_rows"
    )
}

pub fn katex_absent_92a(name: &str) -> bool {
    matches!(
        name,
        "eqref" | "ref" | "label" | "sideset"
            | "prescript" | "root" | "of"
    )
}

// Cycle 93A: mermaid per-diagram style
// templates (addStylesForDiagram
// @14461531 Ls registry, registerDiagram
// @14462333, diagram ids @17341436) named
// subset + theme sub-objects
// cynefin/radar/wardley/xyChart/arch/
// requirement/git exact from updateColors;
// KaTeX remainder 100 names absent from
// front+checker 92A (chunk @29487673),
// CD arrow grammar @29637500. Mock only;
// full templates/renderToString/layout
// stay not modelled.
pub fn mermaid_diagram_styles_93a(
    name: &str,
) -> bool {
    matches!(
        name,
        "flowchart_ml_template"
            | "sequence_zst_template"
            | "class_state_templates"
            | "er_gantt_pie_templates"
            | "git_journey_requirement_templates"
            | "c4_swimlane_sankey_packet_templates"
            | "radar_block_architecture_venn_templates"
            | "treemap_wardley_cynefin_ishikawa_templates"
            | "treeview_mindmap_kanban_timeline_railroad_templates"
            | "xychart_empty_styles"
            | "svg_style_dataset_diagram_css"
    )
}

pub fn mermaid_theme_subobjects_93a(
    name: &str,
) -> bool {
    matches!(
        name,
        "cynefin_subobject"
            | "radar_subobject"
            | "wardley_subobject"
            | "xychart_subobject"
            | "arch_requirement_relation_vars"
            | "git_branch_tag_commit_vars"
            | "quadrant_pie_venn_remainder_vars"
    )
}

pub fn katex_remainder_93a(name: &str) -> bool {
    matches!(
        name,
        "symbols_colon_dash_eqslant_remainder"
            | "color_macros_blue_gold_gray_orange"
            | "varliminf_varlimsup_operators"
            | "tmspace_macro"
            | "xrightleftharpoons"
            | "cd_arrow_grammar"
            | "cd_missing_pair_error"
            | "dots_relax_macros"
    )
}

pub fn katex_internal_93a(name: &str) -> bool {
    matches!(
        name,
        "cdleft" | "cdright" | "cdparent"
            | "cdleftarrow" | "cdrightarrow"
            | "cdlongequal" | "abovefrac"
            | "atopfrac" | "bracefrac"
            | "brackfrac" | "arraystretch"
            | "globallet" | "globallong"
            | "globalfuture"
    )
}

// Cycle 94A: mermaid full per-diagram
// cycles by name (neo/redux gradient,
// cScale section loops, FontAwesome CL,
// labelBkg fade, git branch colors,
// er/requirement data-color-id; bundle
// anchors in front). Mock only; quadrant/
// info/eventmodeling styles absent in the
// bundle, full theme CSS/layout/sandbox
// stay not modelled.
pub fn mermaid_cycles_94a(name: &str) -> bool {
    matches!(
        name,
        "neo_redux_gradient_vars_defs"
            | "neo_look_common_rules"
            | "cscale_section_timeline"
            | "cscale_section_mindmap_kanban"
            | "fontawesome_cl_icon_styles"
            | "labelbkg_fade_flowchart_er"
            | "labelbkg_requirement_class_block"
            | "git_branch_normal_cycle"
            | "git_branch_neo_gradient_cycle"
            | "git_branch_redux_color_cycle"
            | "er_requirement_color_id_cycles"
            | "svg_style_dataset_cycles_94a"
    )
}

// Cycle 95A: mermaid look/config/cScale
// remainder by name (look classic/neo/
// handDrawn, secure/sanitize census,
// treeView/packet/treemap config beyond
// defaults, per-theme cScale default/
// forest/neutral/dark; bundle anchors in
// front). Mock only; quadrant/info/
// eventmodeling styles absent in the
// bundle, full theme CSS/layout/sandbox
// stay not modelled.
pub fn mermaid_look_config_95a(name: &str) -> bool {
    matches!(
        name,
        "look_classic_default"
            | "look_neo_handdrawn_values"
            | "handdrawn_seed_rough_options"
            | "look_unknown_raw_effective_classic"
            | "secure_union_maxedges_dompurify"
            | "sanitize_directive_keys_strings_dict"
            | "packet_config_geometry_style"
            | "treeview_config_icons_style"
            | "treemap_config_valueformat_style"
            | "dataset_look_config_cscale_95a"
    )
}

pub fn mermaid_cscale_95a(name: &str) -> bool {
    matches!(
        name,
        "cscale_dark_preset_cscale12"
            | "cscale_neutral_palette_labels"
            | "cscale_default_hue210_darken10"
            | "cscale_forest_hue210_darken10"
            | "cscale_peer45_40_25_inv_h180"
            | "cscale_user_reassign_wins"
    )
}

// Cycle 96A: mermaid surface chains
// default/forest/neutral/dark exact,
// treeView/treemap layout-parse grammar,
// full keyify name set 700 enforced
// recursively (bundle anchors in front).
// Mock only; quadrant/info/eventmodeling
// styles absent, rough.js paths, full
// theme CSS/layout/sandbox not modelled.
pub fn mermaid_surface_96a(name: &str) -> bool {
    matches!(
        name,
        "surface_dark_h30_s30_l10_4i"
            | "surface_default_h30_l5_5i"
            | "surface_forest_h30_s30_l5_5i"
            | "surface_neutral_l5_5i"
            | "surface_base_chain_h180_s15_step"
            | "surface_user_reassign_wins"
            | "dataset_style_surface_96a"
    )
}

pub fn mermaid_tree_treemap_96a(
    name: &str,
) -> bool {
    matches!(
        name,
        "treeview_plain_indent_annotations"
            | "treeview_box_drawing_preprocess"
            | "treeview_box_errors_named"
            | "treemap_section_leaf_classdef"
            | "treemap_hierarchy_totals"
            | "treemap_multiple_roots_error"
            | "dataset_tree_treemap_96a"
    )
}

pub fn mermaid_keyify_96a(name: &str) -> bool {
    matches!(
        name,
        "keyify_census_700_names"
            | "keyify_array_keys_absent"
            | "keyify_nested_recursive_drop"
            | "keyify_themevariables_null_drop"
            | "keyify_dictionary_entries_exempt"
            | "keyify_altfont_dompurify_absent"
    )
}

// Cycle 97A rough.js handDrawn generator
// port (seeded deterministic, seed0/dots
// Math.random bundle exact) + per-diagram
// style census 38 ids exhausted.
pub fn mermaid_rough_97a(name: &str) -> bool {
    matches!(
        name,
        "rough_line_seeded_exact"
            | "rough_rectangle_hachure_repro"
            | "rough_ellipse_circle_repro"
            | "rough_polygon_path_repro"
            | "rough_path_cubic_quad_arc_hvz"
            | "rough_solid_fill"
            | "rough_sketch_fill_styles"
            | "rough_arc_curve_linearpath"
            | "dataset_rough_97a"
    )
}

pub fn mermaid_style_census_97a(
    name: &str,
) -> bool {
    matches!(
        name,
        "style_census_38_ids_exhausted"
            | "style_census_subset_34"
            | "style_census_xychart_empty"
            | "style_census_null_closed"
    )
}

// Cycle 98A full mermaid theme CSS
// (common getStyles, createCssStyles,
// compileCSS) + full per-diagram template
// bodies beyond 93A/94A subset.
pub fn mermaid_theme_css_98a(name: &str) -> bool {
    matches!(
        name,
        "theme_census_11_variables_only"
            | "common_css_full_order_keyframes"
            | "create_css_styles_root_classdef"
            | "create_css_styles_no_html_labels"
            | "sanitize_css_unbalanced"
            | "compile_css_namespace_nesting_at"
            | "dataset_theme_css_98a"
    )
}

pub fn mermaid_diagram_bodies_98a(
    name: &str,
) -> bool {
    matches!(
        name,
        "flowchart_full_body"
            | "sequence_full_body"
            | "class_full_body_markers"
            | "state_full_body"
            | "gantt_full_body"
            | "journey_filltype_actor_full"
            | "radar_gen_index_styles"
            | "wardley_cynefin_ishikawa_misc"
            | "railroad_full_body"
            | "null_empty_kinds_unchanged"
    )
}

pub fn mermaid_dagre_elk_99a(name: &str) -> bool {
    matches!(
        name,
        "dagre_census_pipeline_defaults"
            | "dagre_subset_rank_order_position"
            | "dagre_acyclic_reverse"
            | "dagre_rankdir_transform"
            | "elk_census_absent_fallback"
            | "dataset_layout_99a"
    )
}

pub fn katex_metrics_99a(name: &str) -> bool {
    matches!(
        name,
        "global_metrics_34_keys_bucket"
            | "font_census_18_2038"
            | "char_metrics_named_subset"
            | "spacing_nte_rte_atom_table"
            | "strut_pstrut_vlist"
            | "units_wn_kn"
    )
}

pub fn mermaid_absent_94a(name: &str) -> bool {
    matches!(
        name,
        "quadrant_styles"
            | "info_styles"
            | "eventmodeling_styles"
    )
}
