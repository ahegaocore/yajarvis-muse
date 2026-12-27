//! NDJSON subscriptions with seq cursors and capabilities.
//!
//! Inventory (docs/INVENTORY-BUNDLE-PROTOCOL.md §5.3): `subscription` mode is
//! NDJSON; the first line is an ack `{ok:true,result:{subscribed:true,
//! agent_id,conn_id}}` or an event right away (implicit ack); `records` mode
//! is NDJSON without ack semantics. Live records look like `{event|
//! event_name, payload, seq, ts_ms, message_id?}`; cursors are
//! `after_stream_seq` / `after_chat_event_seq`, `idle_timeout=300` s. Dedup
//! primary+thread by seq/message_id (1 h) and by shape without id (2 s);
//! replay older than start minus 10 s is dropped except
//! `approvals.snapshot`. One subscription record <= 8_389_632 bytes.
//!
//! VERIFIED 2026-12-25 against the 7.19.0.0 bundle and decompiled
//! Muse.Core: the string capability list rides in the `chat.subscribe`
//! body (`capabilities: [...]`, see [`SUBSCRIPTION_CAPABILITIES`]), NOT in
//! register-capabilities. `client.register_capabilities`
//! (POST `/client/register-capabilities`, noiseOnly) registers a client
//! identity plus command/rendering capability OBJECTS; there are two
//! recorded bodies, web UI (bundle) and native node
//! (`Muse.Core.Node.NodeProtocol.BuildRegisterParams`) — see
//! [`web_register_capabilities_request`] and
//! [`node_register_capabilities_request`]. The previously recorded live
//! set (`status_narration`, `voice_realtime_event_opt_out`,
//! `session_identity_ack`) does not occur in the 7.19 bundle at all.

use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fmt;

pub const IDLE_TIMEOUT_SECS: u64 = 300;
pub const MAX_SUBSCRIPTION_RECORD_BYTES: usize = 8_389_632;
pub const DEDUP_ID_WINDOW_MS: i64 = 60 * 60 * 1000;
pub const DEDUP_SHAPE_WINDOW_MS: i64 = 2_000;
pub const REPLAY_CUTOFF_MS: i64 = 10_000;

/// `chat.subscribe` body capabilities in the 7.19 bundle, exact order:
/// `[hotel_results, chat_cancel, delta_stream, custom_reactions,
/// custom_reactions_facebook_thumbs_up_v1]` plus
/// `[voice_reply_captions, voice_user_live_transcript]`. The first entry
/// is the presentation-kind constant the bundle reuses here
/// (`Vy = "hotel_results"` in the initial chunk).
pub const SUBSCRIPTION_CAPABILITIES: [&str; 7] = [
    "hotel_results",
    "chat_cancel",
    "delta_stream",
    "custom_reactions",
    "custom_reactions_facebook_thumbs_up_v1",
    "voice_reply_captions",
    "voice_user_live_transcript",
];

/// Event type names recorded from the bundle (inventory §5.3). Unknown event
/// names are still delivered — this list is for classification, not gating.
pub const KNOWN_EVENTS: &[&str] = &[
    "activity.updated",
    "agent.status",
    "approvals.snapshot",
    "channels.status",
    "chat.seen",
    "client.invoke",
    "computer.updated",
    "connectors.updated",
    "connectors.webhooks.updated",
    "delta.message_done",
    "delta.message_removed",
    "delta.presentation",
    "delta.text_append",
    "feed.updated",
    "files.updated",
    "fs.updated",
    "goal.updated",
    "identity.updated",
    "model.updated",
    "navigation.items.updated",
    "navigation.items.updated.snapshot",
    "navigation.items.updated.removed",
    "navigation.tab_order.updated",
    "node.connected",
    "node.disconnected",
    "node.unpaired",
    "pin.updated",
    "reactions.updated",
    "sessions.updated",
    "shared_agents.remote.message",
    "shared_agents.remote.closed",
    "spaces.updated",
    "spaces.data_invalidated",
    "ssh.operator.updated",
    "task.status",
    "tasks.updated",
    "theme.updated",
    "wallet.devices.updated",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorKind {
    Stream,
    ChatEvent,
}

impl CursorKind {
    pub fn param_name(self) -> &'static str {
        match self {
            CursorKind::Stream => "after_stream_seq",
            CursorKind::ChatEvent => "after_chat_event_seq",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub event: String,
    pub payload: Value,
    pub seq: Option<i64>,
    pub ts_ms: Option<i64>,
    pub message_id: Option<String>,
}

impl Record {
    pub fn is_known_event(&self) -> bool {
        KNOWN_EVENTS.contains(&self.event.as_str())
    }

    /// Typed `chat.seen` payload (cycle 19D), `None` for any
    /// other event or an unusable payload.
    pub fn chat_seen(&self) -> Option<ChatSeen> {
        parse_chat_seen(self)
    }

    /// Typed `feed.updated` payload (cycle 19D).
    pub fn feed_updated(&self) -> Option<FeedUpdated> {
        parse_feed_updated(self)
    }
}

/// `chat.seen` read receipt, bundle-pinned offline (cycle 19D):
/// the 7.19 handler reads exactly `thread_id` (compared with the
/// open thread; the main chat rides as `"main"`, a side chat as
/// its session id — the same values `chat.mark_seen` sends) and
/// `seen_at_ms` (fed to `new Date(...)` as the last-seen stamp).
/// No other payload field is read. A payload without a non-empty
/// string `thread_id` or a finite numeric `seen_at_ms` is not a
/// usable receipt (`None`, never invented values); fractional
/// milliseconds truncate toward zero like the JS Date coercion
/// of a finite number, negatives clamp to 0 (a receipt before
/// the epoch carries no ordering information).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatSeen {
    pub thread_id: String,
    pub seen_at_ms: i64,
}

pub fn parse_chat_seen(record: &Record) -> Option<ChatSeen> {
    if record.event != "chat.seen" {
        return None;
    }
    let thread_id = record
        .payload
        .get("thread_id")?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let seen_at_ms = record
        .payload
        .get("seen_at_ms")?
        .as_f64()
        .filter(|n| n.is_finite())?;
    Some(ChatSeen {
        thread_id,
        seen_at_ms: (seen_at_ms as i64).max(0),
    })
}

/// JS `Date` range edge (cycle 21D): the bundle handler feeds
/// `seen_at_ms` to `new Date(...).toISOString()`, which throws
/// outside ±8.64e15 ms. `parse_chat_seen` keeps the saturating
/// count; this returns the stamp only when it is a real Date
/// instant (negatives already clamp to 0 there).
pub const JS_DATE_MAX_MS: i64 = 8_640_000_000_000_000;

pub fn chat_seen_date_ms(seen: &ChatSeen) -> Option<i64> {
    (seen.seen_at_ms <= JS_DATE_MAX_MS).then_some(seen.seen_at_ms)
}

/// `feed.updated` payload, bundle-pinned offline (cycle 19D):
/// the handler reads only `prompt_id`, coercing a non-string to
/// the empty string (`typeof e.prompt_id == "string" ? ... :
/// ""`), which scopes the invalidation to the default prompt.
/// An empty/absent/non-string id is therefore `None` here (the
/// default-prompt scope), never a shape failure; other events
/// are `None` outright via the outer `Option` of
/// [`parse_feed_updated`] returning a struct only for
/// `feed.updated`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedUpdated {
    pub prompt_id: Option<String>,
}

pub fn parse_feed_updated(record: &Record) -> Option<FeedUpdated> {
    if record.event != "feed.updated" {
        return None;
    }
    Some(FeedUpdated {
        prompt_id: record
            .payload
            .get("prompt_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    })
}

#[derive(Debug, Clone, PartialEq)]
pub enum FeedOutcome {
    /// Explicit `{ok:true,result:{subscribed:true,...}}` ack line.
    Ack { agent_id: Option<String>, conn_id: Option<String> },
    Event(Record),
    /// Same seq/message_id (1 h window) or same shape without id (2 s).
    Duplicate,
    /// Replay older than subscription start minus 10 s.
    StaleReplay,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionError {
    RecordTooLarge { len: usize },
    InvalidJson(String),
    MissingEvent,
    /// Subscribe attempted before register_capabilities.
    CapabilitiesNotRegistered,
    NotAcked,
}

impl fmt::Display for SubscriptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SubscriptionError::RecordTooLarge { len } => {
                write!(f, "subscription record of {len} bytes exceeds limit")
            }
            SubscriptionError::InvalidJson(e) => write!(f, "invalid NDJSON record: {e}"),
            SubscriptionError::MissingEvent => write!(f, "record has no event/event_name"),
            SubscriptionError::CapabilitiesNotRegistered => {
                write!(f, "client.register_capabilities must precede subscribe")
            }
            SubscriptionError::NotAcked => write!(f, "subscription not acked yet"),
        }
    }
}
impl std::error::Error for SubscriptionError {}

/// Which chat a `chat.subscribe` body targets (bundle `w3e`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscribeTarget {
    /// Draft: capabilities only, no cursors.
    Draft,
    /// Main subscription: cursors + capabilities, no session_id.
    Main,
    /// One thread: cursors + capabilities + session_id.
    Thread(String),
}

/// Exact `chat.subscribe` JSON body (bundle `C3e`/`w3e`): cursors are
/// clamped to non-negative integers, capabilities are
/// [`SUBSCRIPTION_CAPABILITIES`].
pub fn subscribe_body(
    target: &SubscribeTarget,
    after_stream_seq: i64,
    after_chat_event_seq: i64,
) -> Value {
    let caps: Vec<&str> = SUBSCRIPTION_CAPABILITIES.to_vec();
    match target {
        SubscribeTarget::Draft => serde_json::json!({ "capabilities": caps }),
        SubscribeTarget::Main => serde_json::json!({
            "after_stream_seq": after_stream_seq.max(0),
            "after_chat_event_seq": after_chat_event_seq.max(0),
            "capabilities": caps,
        }),
        SubscribeTarget::Thread(session_id) => serde_json::json!({
            "after_stream_seq": after_stream_seq.max(0),
            "after_chat_event_seq": after_chat_event_seq.max(0),
            "capabilities": caps,
            "session_id": session_id,
        }),
    }
}

/// Web UI register-capabilities body fields (bundle builder `Nzn`).
/// `hatch_app_commands` (ui.* command descriptors) and `rendering`
/// (`{supported_presentations, supported_inline_presentations,
/// supported_text_entities}`) are supplied by the UI layer; this layer
/// pins the envelope shape around them.
#[derive(Debug, Clone, Default)]
pub struct WebRegisterCapabilities {
    /// Trimmed; empty falls back to `"hatch-web"` (bundle).
    pub client_id: String,
    /// Bundle: `"<shortName> Web"`.
    pub display_name: String,
    pub hatch_app_commands: Value,
    pub rendering: Value,
    /// `(node_id, link_nonce)` -> `linked_nodes: [{node_id, link_nonce}]`.
    pub linked_node: Option<(String, String)>,
    pub browser_extension_status: Option<Value>,
    pub browser_extension_node_id: Option<String>,
    pub app_download_introduction_at_ms: Option<i64>,
    pub device_browser_lease: bool,
}

/// POST `/client/register-capabilities` as the web UI sends it:
/// `{client_id, platform:"web", display_name, version:"0.0.0",
/// capabilities:{data_sources:{}, device_commands:{},
/// hatch_app_commands, rendering}, ...optionals}`. Note
/// `data_sources`/`device_commands` are empty OBJECTS, not arrays.
pub fn web_register_capabilities_request(
    reg: &WebRegisterCapabilities,
) -> (&'static str, &'static str, Value) {
    let client_id = {
        let trimmed = reg.client_id.trim();
        if trimmed.is_empty() { "hatch-web" } else { trimmed }
    };
    let mut body = serde_json::json!({
        "client_id": client_id,
        "platform": "web",
        "display_name": reg.display_name,
        "version": "0.0.0",
        "capabilities": {
            "data_sources": {},
            "device_commands": {},
            "hatch_app_commands": reg.hatch_app_commands,
            "rendering": reg.rendering,
        },
    });
    let obj = body.as_object_mut().expect("json object");
    if let Some((node_id, link_nonce)) = &reg.linked_node {
        obj.insert(
            "linked_nodes".into(),
            serde_json::json!([{ "node_id": node_id, "link_nonce": link_nonce }]),
        );
    }
    if let Some(status) = &reg.browser_extension_status {
        obj.insert("browser_extension_status".into(), status.clone());
    }
    if let Some(node_id) = &reg.browser_extension_node_id {
        obj.insert("browser_extension_node_id".into(), node_id.clone().into());
    }
    if let Some(at_ms) = reg.app_download_introduction_at_ms {
        obj.insert("app_download_introduction_at_ms".into(), at_ms.into());
    }
    if reg.device_browser_lease {
        obj.insert("device_browser_lease".into(), true.into());
    }
    ("POST", "/client/register-capabilities", body)
}

/// Native node register-capabilities body fields
/// (`NodeProtocol.BuildRegisterParams` / `BaseRegisterParams`).
#[derive(Debug, Clone, Default)]
pub struct NodeRegisterCapabilities {
    /// Node id (also the client_id).
    pub client_id: String,
    pub platform: String,
    pub display_name: String,
    pub version: String,
    /// Distinct, ordinal-sorted by the builder (C# Distinct+Order).
    pub enabled_permissions: Vec<String>,
    /// command name -> `{description?, required, optional, permissions,
    /// timeout_ms?, supports_background_execution?}`.
    pub device_commands: Value,
    pub browser_extension_status: Option<String>,
    pub browser_extension_node_id: Option<String>,
    /// Browser-node advert: `(link_nonce, metadata object)`; only sent
    /// when the `browser.endpoint.v1` command is registered (caller
    /// gate, as in C#).
    pub browser_link: Option<(String, Value)>,
}

/// POST `/client/register-capabilities` as the Windows native node
/// sends it. Unlike the web body it carries `device_metadata` and
/// `enabled_permissions`, and `hatch_app_commands` is an empty object.
pub fn node_register_capabilities_request(
    reg: &NodeRegisterCapabilities,
) -> (&'static str, &'static str, Value) {
    let mut permissions: Vec<&str> =
        reg.enabled_permissions.iter().map(|s| s.as_str()).collect();
    permissions.sort_unstable();
    permissions.dedup();
    let mut device_metadata = serde_json::json!({
        "device_family": "PC",
        "model_id": "PC",
        "is_wakeup_supported": false,
        "delivery_app": "hatch",
    });
    if let Some((_, metadata)) = &reg.browser_link {
        device_metadata
            .as_object_mut()
            .expect("json object")
            .insert("metadata".into(), metadata.clone());
    }
    let mut body = serde_json::json!({
        "client_id": reg.client_id,
        "platform": reg.platform,
        "display_name": reg.display_name,
        "version": reg.version,
        "device_metadata": device_metadata,
        "enabled_permissions": permissions,
        "capabilities": {
            "data_sources": {},
            "device_commands": reg.device_commands,
            "hatch_app_commands": {},
        },
    });
    let obj = body.as_object_mut().expect("json object");
    if let Some(status) = &reg.browser_extension_status {
        obj.insert("browser_extension_status".into(), status.clone().into());
    }
    if let Some(node_id) = &reg.browser_extension_node_id {
        obj.insert("browser_extension_node_id".into(), node_id.clone().into());
    }
    if let Some((link_nonce, _)) = &reg.browser_link {
        obj.insert("link_nonce".into(), link_nonce.clone().into());
    }
    ("POST", "/client/register-capabilities", body)
}

/// Register-capabilities answer fields both recorded callers read:
/// `accepted_hatch_app_commands`, `accepted_device_commands`,
/// `rejected_ids`, `capabilities` (daemon capability names).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegisterCapabilitiesResponse {
    pub accepted_hatch_app_commands: i64,
    pub accepted_device_commands: i64,
    pub rejected_ids: Vec<String>,
    /// Non-empty, distinct, first-seen order (C# `DaemonCapabilities`).
    pub capabilities: Vec<String>,
}

pub fn parse_register_capabilities_response(answer: &Value) -> RegisterCapabilitiesResponse {
    let strings = |key: &str| -> Vec<String> {
        answer
            .get(key)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut capabilities: Vec<String> = Vec::new();
    for name in strings("capabilities") {
        if !name.is_empty() && !capabilities.contains(&name) {
            capabilities.push(name);
        }
    }
    RegisterCapabilitiesResponse {
        accepted_hatch_app_commands: answer
            .get("accepted_hatch_app_commands")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
        accepted_device_commands: answer
            .get("accepted_device_commands")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
        rejected_ids: strings("rejected_ids"),
        capabilities,
    }
}

pub struct SubscriptionState {
    kind: CursorKind,
    /// `records` mode: no ack semantics.
    records_mode: bool,
    capabilities_registered: bool,
    acked: bool,
    implicit_ack: bool,
    cursor: Option<i64>,
    started_ms: i64,
    seen_seq: HashMap<i64, i64>,        // seq -> first seen ms
    seen_message_id: HashMap<String, i64>,
    seen_shape: HashMap<u64, i64>,       // fnv(line) -> first seen ms
    delivered: u64,
}

impl SubscriptionState {
    pub fn new(kind: CursorKind, started_ms: i64) -> Self {
        Self::with_mode(kind, started_ms, false)
    }

    pub fn records(kind: CursorKind, started_ms: i64) -> Self {
        Self::with_mode(kind, started_ms, true)
    }

    fn with_mode(kind: CursorKind, started_ms: i64, records_mode: bool) -> Self {
        SubscriptionState {
            kind,
            records_mode,
            capabilities_registered: false,
            acked: records_mode,
            implicit_ack: false,
            cursor: None,
            started_ms,
            seen_seq: HashMap::new(),
            seen_message_id: HashMap::new(),
            seen_shape: HashMap::new(),
            delivered: 0,
        }
    }

    pub fn mark_capabilities_registered(&mut self) {
        self.capabilities_registered = true;
    }

    /// Gate the subscribe call itself. Recorded live behaviour: the
    /// gateway does not route deltas to a client that skipped
    /// register_capabilities (inventory §5.3; the 7.19 bundle registers
    /// from a separate effect and the native node subscribes first, so
    /// the strict order is a live-path rule, not a bundle one).
    pub fn ensure_can_subscribe(&self) -> Result<(), SubscriptionError> {
        if self.capabilities_registered {
            Ok(())
        } else {
            Err(SubscriptionError::CapabilitiesNotRegistered)
        }
    }

    pub fn is_acked(&self) -> bool {
        self.acked
    }
    pub fn was_implicit_ack(&self) -> bool {
        self.implicit_ack
    }
    pub fn cursor(&self) -> Option<i64> {
        self.cursor
    }
    pub fn delivered(&self) -> u64 {
        self.delivered
    }

    /// Resume parameters for a resubscribe after reconnect.
    pub fn resume_params(&self) -> Vec<(&'static str, String)> {
        let mut params = vec![("idle_timeout", IDLE_TIMEOUT_SECS.to_string())];
        if let Some(seq) = self.cursor {
            params.push((self.kind.param_name(), seq.to_string()));
        }
        params
    }

    fn prune(&mut self, now_ms: i64) {
        // Saturating: a backwards/extreme injected clock must not
        // panic (debug) or wrap-prune live dedup entries (14D).
        self.seen_seq
            .retain(|_, seen| now_ms.saturating_sub(*seen) <= DEDUP_ID_WINDOW_MS);
        self.seen_message_id
            .retain(|_, seen| now_ms.saturating_sub(*seen) <= DEDUP_ID_WINDOW_MS);
        self.seen_shape
            .retain(|_, seen| now_ms.saturating_sub(*seen) <= DEDUP_SHAPE_WINDOW_MS);
    }

    /// Feed one NDJSON line. `now_ms` is injected so replay cases are
    /// deterministic.
    pub fn feed(&mut self, line: &str, now_ms: i64) -> Result<FeedOutcome, SubscriptionError> {
        if line.len() > MAX_SUBSCRIPTION_RECORD_BYTES {
            return Err(SubscriptionError::RecordTooLarge { len: line.len() });
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err(SubscriptionError::InvalidJson("empty line".into()));
        }
        let value: Value = serde_json::from_str(trimmed)
            .map_err(|e| SubscriptionError::InvalidJson(e.to_string()))?;

        if !self.records_mode {
            if let Some(ack) = parse_ack(&value) {
                self.acked = true;
                return Ok(ack);
            }
        }
        // Parse before mutating ack state: a malformed first line
        // must not consume the implicit ack (cycle 14D). In records
        // mode an ack-shaped line has no ack semantics and falls
        // through to MissingEvent like any event-less record.
        let record = parse_record(&value)?;
        if !self.records_mode && !self.acked {
            // An event before the ack line is an implicit ack.
            self.acked = true;
            self.implicit_ack = true;
        }
        self.prune(now_ms);

        if let Some(ts) = record.ts_ms {
            if ts < self.started_ms.saturating_sub(REPLAY_CUTOFF_MS)
                && record.event != "approvals.snapshot"
            {
                return Ok(FeedOutcome::StaleReplay);
            }
        }

        let shape = fnv1a(trimmed.as_bytes());
        let duplicate = record
            .seq
            .map(|s| self.seen_seq.contains_key(&s))
            .unwrap_or(false)
            || record
                .message_id
                .as_ref()
                .map(|id| self.seen_message_id.contains_key(id))
                .unwrap_or(false)
            || (record.seq.is_none()
                && record.message_id.is_none()
                && self.seen_shape.contains_key(&shape));
        if duplicate {
            return Ok(FeedOutcome::Duplicate);
        }

        if let Some(seq) = record.seq {
            self.seen_seq.insert(seq, now_ms);
            self.cursor = Some(match self.cursor {
                Some(c) => c.max(seq),
                None => seq,
            });
        }
        if let Some(id) = &record.message_id {
            self.seen_message_id.insert(id.clone(), now_ms);
        }
        if record.seq.is_none() && record.message_id.is_none() {
            self.seen_shape.insert(shape, now_ms);
        }
        self.delivered += 1;
        Ok(FeedOutcome::Event(record))
    }
}

fn parse_ack(value: &Value) -> Option<FeedOutcome> {
    let result = value.get("result")?;
    if value.get("ok")?.as_bool()? && result.get("subscribed")?.as_bool()? {
        Some(FeedOutcome::Ack {
            agent_id: result
                .get("agent_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            conn_id: result
                .get("conn_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        })
    } else {
        None
    }
}

fn parse_record(value: &Value) -> Result<Record, SubscriptionError> {
    // An empty/non-string `event` falls back to `event_name`
    // (it used to shadow it and fail MissingEvent, cycle 17C).
    let event = ["event", "event_name"]
        .into_iter()
        .filter_map(|key| value.get(key).and_then(|v| v.as_str()))
        .find(|s| !s.is_empty())
        .ok_or(SubscriptionError::MissingEvent)?
        .to_string();
    Ok(Record {
        event,
        payload: value.get("payload").cloned().unwrap_or(Value::Null),
        seq: value.get("seq").and_then(|v| v.as_i64()),
        ts_ms: value.get("ts_ms").and_then(|v| v.as_i64()),
        // An empty message_id is no identity: it must not dedup
        // every later empty-id record (17C).
        message_id: value
            .get("message_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
    })
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Distinct event names seen, for classification checks in replay.
pub fn known_event_names() -> HashSet<&'static str> {
    KNOWN_EVENTS.iter().copied().collect()
}
