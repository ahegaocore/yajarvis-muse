//! Cycle 65A: chat.subscribe thread events -> window dispatch.
//!
//! Bundle 7.19 pins (Embed/hatch/index.html, read offline):
//! - subscribe body `w3e(route, rr, ir)` / `C3e(e, t = e)`:
//!   main/thread `{after_stream_seq: p3e(rr),
//!   after_chat_event_seq: p3e(ir), capabilities: S3e()}`,
//!   thread adds `session_id`, draft is capabilities only.
//!   `p3e(v) = finite ? max(0, trunc(v)) : 0`. `S3e()` is the
//!   7-string list in muse-proto `SUBSCRIPTION_CAPABILITIES`
//!   (send `x3e()` is its first five).
//! - cursors: `rr` (stream seq) starts 0, `ir` (chat_event_seq)
//!   starts `KC(chat)` = max non-delta sortSeq of the loaded
//!   transcript; both advance only through `UC(cur, v)` =
//!   finite trunc(v) > 0 ? max(cur, trunc(v)) : cur
//!   (`Rr(seq)` for rr, `zr(message_seq|chat_event_seq)` for ir).
//! - anchor `ar.current = {sourceKey, seq: ir.current}` is set
//!   BEFORE the `chat.subscribe` call; the ack result carries
//!   `{agent_id, conn_id, session_id, capabilities}`.
//! - thread handlers are registered with `j(name, (payload,
//!   meta) => ...)` for exactly [`THREAD_EVENTS`]; meta carries
//!   `seq` / `ts_ms`. Scope guard `Qr`/`Zr`: payload (or
//!   payload.payload) `session_id` / `thread_id` / `is_thread`
//!   must match the open route. `reactions.updated` is stricter
//!   (`$r`): main requires `is_thread === false`, a thread
//!   requires `is_thread === true` and `IS(session_id)` equal to
//!   the route session; `IS(v)` = trimmed non-empty string.
//! - `reactions.updated` payload reads `message_id` and
//!   `reactions` through `d3e`: the FIRST entry that is a string
//!   (or `{emoji}`) of 1..=64 UTF-8 bytes wins, as a one-item
//!   list; the per-message cache is capped at 256 (`i0n`).
//! - delta payloads: message_start/text_append/message_done/
//!   placeholder read `message_id`, `message_seq`,
//!   `reply_to_message_id`, text_append `text`, message_done
//!   `status`; tool_start/tool_done/presentation advance ir by
//!   `chat_event_seq` (tool reads `name`, tool_done
//!   `completed_at_ms`); message_removed reads `message_ids`,
//!   `selected_message_id`, `transcript_revision`.
//!
//! Cycle 66A pins (same bundle, read offline):
//! - `v8e(i)` @18646379: content = `_8e(transcript,id)` ??
//!   `_8e(payload.transcript,id)` ?? `ow(display_text)` ??
//!   `ow(content)` ?? `ow(payload.content)` ??
//!   `ow(fallback_text)` ?? `ow(payload.fallback_text)`;
//!   `ow` = string with non-empty trim (value untrimmed).
//!   `_8e`: transcript object or JSON string, `messages` all
//!   user/assistant with valid content parts (text:string /
//!   sub_agent nested / tool_call); assistant matching
//!   message_id first, else (no id) all assistants reversed,
//!   else envelope message_id==id ? last assistant : none;
//!   first with non-empty trimmed joined text wins (e6e).
//!   productSegments = `rw(segments) ?? rw(payload.segments)`;
//!   rw: non-array non-null/empty/>512 (`q6e`) -> null, each
//!   segment `$6e` text/product/ads_entity/place, empty text
//!   skipped, at least one entity required else null; the
//!   handler stores `iw(f, IC)` (trim ends, drop empty text)
//!   unless refusal (`n6e`: override_source=static_response
//!   + transcript refusal text) or segments null.
//! - `delta.presentation` @20915520: scope, then
//!   `data.type ?? kind`: start_call/end_call = cursors only;
//!   call_summary inserts system voice_call_summary
//!   (id voice-call-summary:{data.id} | message_id |
//!   call-summary-{now}, content topics[0].summarySubtitle ??
//!   summaryTitle ?? "", systemData=data, sortSeq canonical);
//!   else `_In` @20594616: transcript_surface not main_chat
//!   -> null, DS widget else kS presentation, widget_id/id/
//!   message_id (DS) or presentation_id/widget_id/id/
//!   message_id (kS), host = host_message_id ?? message_id
//!   ?? id, sortSeq WC(chat_event_seq) ?? GC(meta,payload)
//!   with source canonical|delta. DS/kS per-kind data
//!   validation is cycle 67A (`widget_kinds`).
//! - `widget.state_updated` @20916412: host_message_id +
//!   widget_id (IS), state `SS` @18542436 (JSON string or
//!   {version:I$e floor>=0, data:xS object <=16384 bytes}
//!   else {version:0,data:xS??{}}), applied in place by
//!   `tMn` @20527079 (widgets then presentations; older
//!   version rejected, same version+data no-op).
//! - sxs pGn/mGn/hGn @20691240: started needs
//!   assistant_message_id, carries sxs_id, reply_to,
//!   primary/alternate candidate+model, alternateText="",
//!   isAlternateReady=false, isAlternateFirst = odd byte-sum
//!   of sxs_id ($3e); ready only for current sxs_id, empty
//!   text closes, else candidate_id/text; resolved only for
//!   current, reason=selected -> selected_candidate_id.
//! - resubscribe: subscribe effect deps include route `_t`
//!   @20894872; cursors rr/ir are single refs persisting
//!   across routes (init rr=0, ir=KC @20859112, ir=max KC on
//!   history), anchor {sourceKey:Nn.current, seq:ir} set
//!   before each chat.subscribe, body w3e(route,rr,ir),
//!   cleanup aborts the previous effect. Dedup of replayed
//!   records is the shared SubscriptionState seq dedup.
//!
//! Cycle 67A pins (same bundle): DS/kS per-kind validation
//! (24 widget + 17 presentation kinds), Q6e/N6e/B6e/M6e
//! entity validation in rw, IC transform in iw — all in
//! `widget_kinds`, with its named nested remainder.
//!
//! What is NOT pinned and stays named: exact NDJSON envelope
//! split beyond the recorded form, sxs comparison
//! rendering/pick UI, widget_kinds nested remainder.

use muse_proto::subscription::{
    subscribe_body, Record, SubscribeTarget, SUBSCRIPTION_CAPABILITIES,
};

/// Bundle `S3e()` subscribe capabilities, exact order.
pub const SUBSCRIBE_CAPABILITIES: [&str; 7] = SUBSCRIPTION_CAPABILITIES;
use serde_json::{json, Map, Value};
use std::collections::VecDeque;

/// The 22 `j(...)` thread-handler registrations, bundle order.
pub const THREAD_EVENTS: [&str; 22] = [
    "model_lock.updated",
    "pin.updated",
    "model.updated",
    "delta.message_start",
    "delta.text_append",
    "delta.message_done",
    "delta.tool_start",
    "delta.tool_done",
    "delta.placeholder",
    "delta.presentation",
    "widget.state_updated",
    "message.user",
    "message.user_metadata_updated",
    "delta.message_removed",
    "message.assistant",
    "agent.status",
    "task.status",
    "reactions.updated",
    "delta.marker",
    "sxs.started",
    "sxs.ready",
    "sxs.resolved",
];

/// Window event queue cap (port guard; bundle cache cap for
/// reactions is 256, the queue itself is ours). Overflow drops
/// the oldest and counts, never blocks the transport.
pub const THREAD_EVENT_QUEUE_MAX: usize = 512;
/// Bundle `i0n`: reactions.updated per-message cache cap.
pub const REACTIONS_CACHE_MAX: usize = 256;

/// Bundle `UC(cur, v)`: advance a cursor monotonically.
pub fn uc(cur: i64, v: Option<f64>) -> i64 {
    match v {
        Some(n) if n.is_finite() => {
            let t = n.trunc() as i64;
            if t <= 0 {
                cur
            } else {
                cur.max(t)
            }
        }
        _ => cur,
    }
}

/// Bundle `p3e(v)` for subscribe cursors.
pub fn p3e(v: f64) -> i64 {
    if v.is_finite() {
        (v.trunc() as i64).max(0)
    } else {
        0
    }
}

/// Subscribe anchor + cursors (bundle `ar`/`rr`/`ir`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscribeAnchor {
    /// Route source key: `""` main, session id for a thread.
    pub source_key: String,
    /// `rr`: after_stream_seq cursor.
    pub stream_seq: i64,
    /// `ir`: after_chat_event_seq cursor; `ar.seq` mirrors it.
    pub chat_event_seq: i64,
}

impl Default for SubscribeAnchor {
    fn default() -> Self {
        SubscribeAnchor {
            source_key: String::new(),
            stream_seq: 0,
            chat_event_seq: 0,
        }
    }
}

impl SubscribeAnchor {
    /// `Rr(seq)`: stream cursor from event meta.
    pub fn note_stream_seq(&mut self, seq: Option<i64>) {
        self.stream_seq = uc(self.stream_seq, seq.map(|s| s as f64));
    }

    /// `zr(v)`: chat-event cursor from message_seq/chat_event_seq.
    pub fn note_chat_event_seq(&mut self, v: Option<f64>) {
        self.chat_event_seq = uc(self.chat_event_seq, v);
    }

    /// History loaded for a source: ir starts at KC (max
    /// non-delta sortSeq), never moves backwards (UC).
    pub fn note_history(&mut self, source_key: &str, kc: i64) {
        if self.source_key != source_key {
            self.source_key = source_key.to_string();
        }
        self.note_chat_event_seq(Some(kc as f64));
    }

    /// Exact `w3e` subscribe body for a target.
    pub fn body(&self, target: &SubscribeTarget) -> Value {
        subscribe_body(
            target,
            p3e(self.stream_seq as f64),
            p3e(self.chat_event_seq as f64),
        )
    }

    pub fn window_json(&self) -> Value {
        json!({
            "source_key": self.source_key,
            "seq": self.chat_event_seq,
            "after_stream_seq": p3e(self.stream_seq as f64),
            "after_chat_event_seq": p3e(self.chat_event_seq as f64),
        })
    }
}

/// Bundle `d3e(reactions)`: first valid emoji, one-item list.
/// Valid = string (or `{emoji}` string), non-empty, <= 64
/// UTF-8 bytes (`u3e`).
pub fn normalize_reactions(value: Option<&Value>) -> Vec<String> {
    let Some(items) = value.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    for item in items {
        let candidate = match item {
            Value::String(s) => Some(s.as_str()),
            Value::Object(obj) => obj.get("emoji").and_then(|v| v.as_str()),
            _ => None,
        };
        if let Some(s) = candidate {
            if !s.is_empty() && s.len() <= 64 {
                return vec![s.to_string()];
            }
        }
    }
    Vec::new()
}

/// Bundle `IS(v)`: trimmed non-empty string, else None.
fn is_str(value: Option<&Value>) -> Option<String> {
    value
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn num(value: Option<&Value>) -> Option<f64> {
    value.and_then(|v| v.as_f64()).filter(|n| n.is_finite())
}

/// Which payload field advances ir (`zr`) for an event, per the
/// bundle handlers; None = handler does not call zr.
pub fn chat_event_cursor_field(event: &str) -> Option<&'static str> {
    match event {
        "delta.message_start" | "delta.text_append" | "delta.message_done"
        | "delta.placeholder" => Some("message_seq"),
        "delta.tool_start" | "delta.tool_done" | "delta.presentation" => {
            Some("chat_event_seq")
        }
        _ => None,
    }
}

// ---- Cycle 66A: v8e / presentation / widget / sxs / resubscribe ----

/// Bundle `ow(v)`: non-empty-trim string, value untrimmed.
fn ow(value: Option<&Value>) -> Option<String> {
    value
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
}

fn aw(value: Option<&Value>) -> Map<String, Value> {
    value
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default()
}

/// Bundle `p8e/m8e`: valid transcript content parts.
fn valid_parts(value: Option<&Value>) -> bool {
    let Some(parts) = value.and_then(|v| v.as_array()) else {
        return false;
    };
    parts.iter().all(|part| {
        let part = aw(Some(part));
        match part.get("type").and_then(|v| v.as_str()) {
            Some("text") => part.get("text").map(|v| v.is_string()).unwrap_or(false),
            Some("sub_agent") => match part.get("content") {
                None | Some(Value::Null) => true,
                Some(c) => valid_parts(Some(c)),
            },
            Some("tool_call") => true,
            _ => false,
        }
    })
}

/// Bundle `e6e`: joined text parts, sub_agent nested.
fn parts_text(parts: &[Value]) -> String {
    let mut out = String::new();
    for part in parts {
        let part = aw(Some(part));
        match part.get("type").and_then(|v| v.as_str()) {
            Some("text") => {
                if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                    out.push_str(t);
                }
            }
            Some("sub_agent") => {
                if let Some(c) = part.get("content").and_then(|v| v.as_array()) {
                    out.push_str(&parts_text(c));
                }
            }
            _ => {}
        }
    }
    out
}

/// Bundle `g8e/_8e`: final assistant text from a transcript
/// (object or JSON string) for message `id`.
pub fn transcript_final_text(transcript: Option<&Value>, id: Option<&str>) -> Option<String> {
    let parsed;
    let value = match transcript {
        Some(Value::String(s)) => {
            parsed = serde_json::from_str::<Value>(s).ok()?;
            &parsed
        }
        Some(v) => v,
        None => return None,
    };
    let root = aw(Some(value));
    let messages = root.get("messages")?.as_array()?;
    // h8e: every message user/assistant with valid parts.
    for m in messages {
        let m = aw(Some(m));
        let role = m.get("role").and_then(|v| v.as_str());
        if role != Some("user") && role != Some("assistant") {
            return None;
        }
        if !valid_parts(m.get("content")) {
            return None;
        }
    }
    let envelope_id = ow(root.get("message_id"));
    let assistants: Vec<&Value> = messages
        .iter()
        .filter(|m| aw(Some(m)).get("role").and_then(|v| v.as_str()) == Some("assistant"))
        .collect();
    let matched = id.and_then(|want| {
        assistants
            .iter()
            .find(|m| aw(Some(m)).get("id").and_then(|v| v.as_str()) == Some(want))
            .copied()
    });
    let candidates: Vec<&Value> = match (matched, id) {
        (Some(m), _) => vec![m],
        (None, None) => assistants.iter().rev().copied().collect(),
        (None, Some(want)) => {
            if envelope_id.as_deref() == Some(want) {
                assistants.last().copied().into_iter().collect()
            } else {
                Vec::new()
            }
        }
    };
    for m in candidates {
        let m = aw(Some(m));
        if let Some(parts) = m.get("content").and_then(|v| v.as_array()) {
            let text = parts_text(parts);
            if !text.trim().is_empty() {
                return Some(text);
            }
        }
    }
    None
}

/// Bundle `n6e/r6e`: static_response refusal override.
/// Returns Some(Some(text)) refusal, Some(None) invalid,
/// None = no override.
pub fn refusal_override(payload: &Map<String, Value>) -> Option<Option<String>> {
    if payload.get("override_source").and_then(|v| v.as_str()) != Some("static_response") {
        return None;
    }
    let parsed;
    let transcript = match payload.get("transcript") {
        Some(Value::String(s)) => {
            parsed = serde_json::from_str::<Value>(s).ok();
            parsed.as_ref()
        }
        other => other,
    };
    let text = transcript
        .and_then(|t| aw(Some(t)).get("messages").cloned())
        .and_then(|m| m.as_array().cloned())
        .and_then(|messages| {
            messages.iter().rev().find_map(|m| {
                let m = aw(Some(m));
                if m.get("role").and_then(|v| v.as_str()) != Some("assistant") {
                    return None;
                }
                let parts = m.get("content")?.as_array()?.clone();
                let joined: String = parts
                    .iter()
                    .filter_map(|p| {
                        let p = aw(Some(p));
                        if p.get("type").and_then(|v| v.as_str()) == Some("text") {
                            p.get("text").and_then(|v| v.as_str()).map(|s| s.to_string())
                        } else {
                            None
                        }
                    })
                    .collect();
                let trimmed = joined.trim().to_string();
                if trimmed.is_empty() { None } else { Some(trimmed) }
            })
        });
    Some(text)
}

/// Cycle 67A: `rw/$6e` with Q6e/N6e/B6e/M6e validation and
/// `iw(f, IC)` live in `widget_kinds`.
pub use crate::widget_kinds::{ic_transform, product_segments, trim_segments};

/// Bundle `v8e(i)`: final content + product segments.
pub fn message_done_final(payload: &Map<String, Value>) -> (Option<String>, Option<Vec<Value>>) {
    let nested = aw(payload.get("payload"));
    let id = ow(payload.get("message_id")).or_else(|| ow(nested.get("message_id")));
    let content = transcript_final_text(payload.get("transcript"), id.as_deref())
        .or_else(|| transcript_final_text(nested.get("transcript"), id.as_deref()))
        .or_else(|| ow(payload.get("display_text")))
        .or_else(|| ow(payload.get("content")))
        .or_else(|| ow(nested.get("content")))
        .or_else(|| ow(payload.get("fallback_text")))
        .or_else(|| ow(nested.get("fallback_text")));
    let segments = product_segments(payload.get("segments"))
        .or_else(|| product_segments(nested.get("segments")));
    (content, segments)
}

/// Bundle `xS`: state data object, JSON <= 16384 bytes.
fn xs(value: Option<&Value>) -> Option<Value> {
    let parsed;
    let value = match value {
        Some(Value::String(s)) => {
            parsed = serde_json::from_str::<Value>(s).ok()?;
            return xs(Some(&parsed));
        }
        Some(v) => v,
        None => return None,
    };
    if !value.is_object() {
        return None;
    }
    let encoded = serde_json::to_string(value).ok()?;
    if encoded.len() > 16384 {
        return None;
    }
    serde_json::from_str(&encoded).ok()
}

/// Bundle `SS(state)`: {version, data}.
pub fn widget_state(value: Option<&Value>) -> Value {
    let parsed;
    let value = match value {
        Some(Value::String(s)) => {
            parsed = serde_json::from_str::<Value>(s).ok();
            parsed.as_ref()
        }
        other => other,
    };
    if let Some(obj) = value.and_then(|v| v.as_object()) {
        let data = xs(obj.get("data"));
        let version = obj
            .get("version")
            .and_then(|v| v.as_f64())
            .filter(|n| n.is_finite() && *n >= 0.0)
            .map(|n| n.floor() as i64);
        if let (Some(data), Some(version)) = (data, version) {
            return json!({"version": version, "data": data});
        }
    }
    json!({"version": 0, "data": xs(value).unwrap_or_else(|| json!({}))})
}

/// Bundle `WC/GC`: positive trunc seq.
fn wc(value: Option<&Value>) -> Option<i64> {
    let n = value.and_then(|v| v.as_f64()).filter(|n| n.is_finite())?;
    let t = n.trunc() as i64;
    if t > 0 { Some(t) } else { None }
}

/// Cycle 66A resubscribe plan: route change -> new subscribe
/// body from the persisted anchor; same route -> None (the
/// bundle effect does not rerun). Generation counts route
/// changes so a stale ack cannot win over a newer route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResubscribeState {
    pub source_key: Option<String>,
    pub generation: u64,
    pub resubscribes: u64,
}

impl ResubscribeState {
    /// Initial main subscription at connect.
    pub fn note_initial(&mut self) {
        if self.source_key.is_none() {
            self.source_key = Some(String::new());
        }
    }

    /// Plan for opening `source_key` ("" main, else thread
    /// session id). Some(body) only on an actual route change.
    pub fn plan(
        &mut self,
        source_key: &str,
        anchor: &SubscribeAnchor,
    ) -> Option<(u64, Value)> {
        if self.source_key.as_deref() == Some(source_key) {
            return None;
        }
        self.generation += 1;
        self.resubscribes += 1;
        self.source_key = Some(source_key.to_string());
        let target = if source_key.is_empty() {
            SubscribeTarget::Main
        } else {
            SubscribeTarget::Thread(source_key.to_string())
        };
        Some((self.generation, anchor.body(&target)))
    }

    pub fn window_json(&self) -> Value {
        json!({
            "source_key": self.source_key.clone().unwrap_or_default(),
            "generation": self.generation,
            "resubscribes": self.resubscribes,
        })
    }
}

/// One subscription record as a window event. Only the fields
/// the bundle handler reads are carried; everything else is
/// name+seq. Message text crosses only for delta/message
/// events, to the owner's window, never to logs (no Debug of
/// payloads anywhere on this path).
pub fn window_event(record: &Record) -> Value {
    window_event_with_meta(record, None)
}

/// Cycle 74A: window event with the bundle `eMt` meta
/// stamped beside the record fields. The meta is not
/// part of the backend Record: `websocketConnectionID`
/// is the client ws-N of the socket the record arrived
/// on, `subscriptionTag` rides only when the owning
/// subscription was tagged (main/thread
/// `chat.subscribe` passes no tag). For
/// `model_lock.updated` the merge key is exactly
/// `meta.websocketConnectionID` (handler @20861341);
/// a payload connection id is ignored when meta is
/// present. Without meta the old shape stands and the
/// front falls back to
/// `${gatewayScope}:${connectionGeneration}`.
pub fn window_event_with_meta(
    record: &Record,
    meta: Option<&crate::sxs::EventMeta>,
) -> Value {
    let payload = record.payload.as_object().cloned().unwrap_or_default();
    let get = |key: &str| payload.get(key);
    let mut out = Map::new();
    // Scope fields (Qr) ride for every event.
    for key in ["session_id", "thread_id", "is_thread"] {
        if let Some(v) = get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }
    for key in ["message_seq", "chat_event_seq", "seq"] {
        if let Some(v) = get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }
    let message_id = is_str(get("message_id")).or_else(|| record.message_id.clone());
    match record.event.as_str() {
        "delta.message_start" => {
            if let Some(v) = get("reply_to_message_id") {
                out.insert("reply_to_message_id".into(), v.clone());
            }
            if let Some(meta) = get("metadata").and_then(|v| v.as_object()) {
                let mut m = Map::new();
                for key in ["source", "started_at_ms"] {
                    if let Some(v) = meta.get(key) {
                        m.insert(key.into(), v.clone());
                    }
                }
                out.insert("metadata".into(), Value::Object(m));
            }
        }
        "delta.text_append" => {
            out.insert(
                "text".into(),
                json!(get("text").and_then(|v| v.as_str()).unwrap_or("")),
            );
            if let Some(v) = get("reply_to_message_id") {
                out.insert("reply_to_message_id".into(), v.clone());
            }
        }
        "delta.message_done" => {
            if let Some(v) = get("status").and_then(|v| v.as_str()) {
                out.insert("status".into(), json!(v));
            }
            if let Some(v) = get("reply_to_message_id") {
                out.insert("reply_to_message_id".into(), v.clone());
            }
            let (content, segments) = message_done_final(&payload);
            match refusal_override(&payload) {
                Some(Some(text)) => {
                    out.insert("content".into(), json!(text));
                    out.insert("refusal".into(), json!(true));
                }
                Some(None) => {
                    out.insert("refusal_invalid".into(), json!(true));
                    if let Some(c) = content {
                        out.insert("content".into(), json!(c));
                    }
                }
                None => {
                    if let Some(c) = content {
                        out.insert("content".into(), json!(c));
                    }
                    if let Some(segs) = segments {
                        out.insert("product_segments".into(), json!(trim_segments(segs)));
                    }
                }
            }
            if let Some(widgets) = get("widgets").and_then(|v| v.as_array()) {
                out.insert("widgets_count".into(), json!(widgets.len()));
            }
        }
        "delta.tool_start" | "delta.tool_done" => {
            if let Some(v) = get("name").and_then(|v| v.as_str()) {
                out.insert("name".into(), json!(v));
            }
            if let Some(v) = get("completed_at_ms") {
                out.insert("completed_at_ms".into(), v.clone());
            }
        }
        "delta.placeholder" => {
            for key in ["placeholder_id", "kind", "resolved"] {
                if let Some(v) = get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
        }
        "delta.presentation" => {
            let data = aw(get("data"));
            let kind = data.get("type").and_then(|v| v.as_str())
                .or_else(|| get("kind").and_then(|v| v.as_str()))
                .map(|s| s.to_string());
            if let Some(k) = &kind {
                out.insert("kind".into(), json!(k));
                out.insert("data_type".into(), json!(k));
            }
            match kind.as_deref() {
                Some("start_call") | Some("end_call") => {
                    out.insert("call_boundary".into(), json!(true));
                }
                Some("call_summary") => {
                    let summary_id = match data.get("id").and_then(|v| v.as_str()) {
                        Some(id) => format!("voice-call-summary:{id}"),
                        None => message_id.clone()
                            .unwrap_or_else(|| "call-summary-pending".into()),
                    };
                    let topic = data.get("topics").and_then(|v| v.as_array())
                        .and_then(|a| a.first()).map(|t| aw(Some(t)))
                        .unwrap_or_default();
                    let content = topic.get("summarySubtitle").and_then(|v| v.as_str())
                        .or_else(|| topic.get("summaryTitle").and_then(|v| v.as_str()))
                        .unwrap_or("");
                    out.insert("summary_id".into(), json!(summary_id));
                    out.insert("content".into(), json!(content));
                    out.insert("source".into(), json!("voice_call_summary"));
                    if let Some(seq) = wc(get("chat_event_seq"))
                        .or_else(|| record.seq.filter(|n| *n > 0))
                        .or_else(|| wc(get("seq"))) {
                        out.insert("sort_seq".into(), json!(seq));
                        out.insert("sort_seq_source".into(), json!("canonical"));
                    }
                }
                _ => {
                    // Cycle 67A: _In surface gate, then DS/kS
                    // per-kind classification (widget_kinds).
                    let surface = get("transcript_surface");
                    if surface.map(|v| !v.is_null()).unwrap_or(false)
                        && surface.and_then(|v| v.as_str()) != Some("main_chat")
                    {
                        out.insert("presentation_dropped".into(), json!("surface"));
                    } else {
                        use crate::widget_kinds::{
                            classify_presentation, PresentationClass,
                        };
                        match classify_presentation(&payload) {
                            PresentationClass::Dropped(reason) => {
                                out.insert(
                                    "presentation_dropped".into(),
                                    json!(reason),
                                );
                            }
                            PresentationClass::Entry(entry) => {
                                let host = is_str(get("host_message_id"))
                                    .or_else(|| message_id.clone())
                                    .unwrap_or_else(|| entry.entry_id.clone());
                                out.insert("host_message_id".into(), json!(host));
                                out.insert(
                                    if entry.entry_type == "presentation" {
                                        "presentation_id"
                                    } else {
                                        "widget_id"
                                    }
                                    .into(),
                                    json!(entry.entry_id),
                                );
                                out.insert("entry_type".into(), json!(entry.entry_type));
                                out.insert("entry_kind".into(), json!(entry.kind));
                                if let Some(origin) = &entry.origin_kind {
                                    out.insert("origin_kind".into(), json!(origin));
                                }
                                if let Some(reason) = &entry.fallback_reason {
                                    out.insert(
                                        "fallback_reason".into(),
                                        json!(reason),
                                    );
                                }
                                if let Some(copyable) = entry.copyable {
                                    out.insert("copyable".into(), json!(copyable));
                                }
                                out.insert("data".into(), entry.data.clone());
                                if let Some(v) = &entry.display_text {
                                    out.insert("display_text".into(), json!(v));
                                }
                                if let Some(v) = &entry.reply_to_text {
                                    out.insert("reply_to_text".into(), json!(v));
                                }
                                if payload.contains_key("state") {
                                    out.insert(
                                        "state".into(),
                                        widget_state(get("state")),
                                    );
                                }
                                let canonical = wc(get("chat_event_seq"));
                                if let Some(seq) = canonical
                                    .or_else(|| record.seq.filter(|n| *n > 0))
                                    .or_else(|| wc(get("seq")))
                                {
                                    out.insert("sort_seq".into(), json!(seq));
                                    out.insert(
                                        "sort_seq_source".into(),
                                        json!(if canonical.is_some() {
                                            "canonical"
                                        } else {
                                            "delta"
                                        }),
                                    );
                                }
                                if let Some(v) = is_str(get("reply_to_message_id")) {
                                    out.insert(
                                        "reply_to_message_id".into(),
                                        json!(v),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        "delta.message_removed" => {
            let ids: Vec<String> = get("message_ids")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| is_str(Some(v))).collect())
                .unwrap_or_default();
            out.insert("message_ids".into(), json!(ids));
            if let Some(v) = is_str(get("selected_message_id")) {
                out.insert("selected_message_id".into(), json!(v));
            }
            if let Some(v) = get("transcript_revision") {
                out.insert("transcript_revision".into(), v.clone());
            }
        }
        "delta.marker" => {
            if let Some(v) = get("kind").and_then(|v| v.as_str()) {
                out.insert("kind".into(), json!(v));
            }
        }
        "message.user" | "message.user_metadata_updated" | "message.assistant" => {
            for key in ["text", "content"] {
                if let Some(v) = get(key).and_then(|v| v.as_str()) {
                    out.insert("text".into(), json!(v));
                    break;
                }
            }
            if let Some(v) = get("reply_to_message_id") {
                out.insert("reply_to_message_id".into(), v.clone());
            }
            // Cycle 70A: live canonical assistant insert
            // `"sxs" in payload ? Q3e(payload.sxs) :
            // existing.sxs` @20908238. Presence rides
            // explicitly so the front can tell explicit
            // clear (present, null) from keep (absent).
            if record.event == "message.assistant"
                && payload.contains_key("sxs")
            {
                let (_, value) = crate::sxs::canonical_payload_sxs(
                    &payload,
                    None,
                );
                out.insert("sxs_present".into(), json!(true));
                out.insert(
                    "sxs".into(),
                    value.unwrap_or(Value::Null),
                );
            }
        }
        // Cycle 70A: modelLock source event. Bundle
        // handler @20861152 t5e-parses the payload and
        // merges n5e under meta.websocketConnectionID
        // (fallback gatewayScope:connectionGeneration).
        // Cycle 72A/74A: meta.websocketConnectionID is
        // client-generated `ws-${++i}` per connect
        // attempt (nextConnectionID @19686487, eMt meta
        // @19279070), not a backend Record field. Cycle
        // 74A stamps it in the gateway client: the meta
        // rides beside the window event and its ws-N is
        // the merge key; without meta a payload
        // connection id rides and the front supplies
        // its gatewayScope:connectionGeneration
        // fallback.
        // Invalid payloads ride as {invalid:true} — the
        // bundle logs and drops them, state unchanged.
        "model_lock.updated" => {
            match crate::sxs::parse_model_lock_event(
                &Value::Object(payload.clone()),
            ) {
                Some(event) => {
                    out.insert("locked".into(), json!(event.locked));
                    out.insert("version".into(), json!(event.version));
                    if let Some(ms) = event.locked_at_ms {
                        out.insert("locked_at_ms".into(), json!(ms));
                    }
                    out.insert(
                        "appeal_status".into(),
                        event
                            .appeal_status
                            .map(Value::String)
                            .unwrap_or(Value::Null),
                    );
                }
                None => {
                    out.insert("invalid".into(), json!(true));
                }
            }
            // Cycle 74A: meta ws-N is the merge key;
            // payload ids only ride without meta.
            if let Some(meta) = meta {
                out.insert(
                    "connection_key".into(),
                    json!(meta.websocket_connection_id),
                );
            } else if let Some(key) =
                is_str(get("websocketConnectionID"))
                    .or_else(|| is_str(get("connection_key")))
            {
                out.insert("connection_key".into(), json!(key));
            }
        }
        "reactions.updated" => {
            out.insert(
                "reactions".into(),
                json!(normalize_reactions(get("reactions"))),
            );
        }
        "agent.status" => {
            for key in [
                "agent_id",
                "activity_code",
                "activity_text",
                "activity_emoji",
                "count",
            ] {
                if let Some(v) = get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
        }
        "task.status" => {
            for key in [
                "task_id",
                "status",
                "agent_id",
                "active_subagent_count",
            ] {
                if let Some(v) = get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
        }
        "widget.state_updated" => {
            for key in ["host_message_id", "widget_id"] {
                if let Some(v) = is_str(get(key)) {
                    out.insert(key.into(), json!(v));
                }
            }
            out.insert("state".into(), widget_state(get("state")));
        }
        "sxs.started" => {
            if let Some(v) = is_str(get("assistant_message_id")) {
                out.insert("assistant_message_id".into(), json!(v));
            }
            for key in ["sxs_id", "reply_to_message_id", "primary_candidate_id",
                "alternate_candidate_id", "primary_model", "alternate_model"] {
                if let Some(v) = get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
            if let Some(id) = get("sxs_id").and_then(|v| v.as_str()) {
                let odd = id.bytes().fold(0u32, |a, b| a + b as u32) % 2 == 1;
                out.insert("is_alternate_first".into(), json!(odd));
            }
        }
        "sxs.ready" => {
            for key in ["sxs_id", "candidate_id"] {
                if let Some(v) = get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
            out.insert("text".into(),
                json!(get("text").and_then(|v| v.as_str()).unwrap_or("")));
            // Cycle 68A: mGn displayTag = JC(payload).
            if let Some(tag) =
                crate::sxs::display_tag(&[&Value::Object(
                    payload.clone(),
                )])
            {
                out.insert("display_tag".into(), tag);
            }
        }
        "sxs.resolved" => {
            for key in ["sxs_id", "reason", "selected_candidate_id"] {
                if let Some(v) = get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
        }
        "chat.seen" => {
            if let Some(v) = is_str(get("thread_id")) {
                out.insert("thread_id".into(), json!(v));
            }
            if let Some(v) = get("seen_at_ms") {
                out.insert("seen_at_ms".into(), v.clone());
            }
        }
        _ => {}
    }
    let mut event = json!({
        "event": record.event,
        "seq": record.seq,
        "ts_ms": record.ts_ms,
        "message_id": message_id,
        "payload": Value::Object(out),
    });
    if let Some(meta) = meta {
        event["meta"] = meta.window_json();
    }
    event
}

/// Bounded FIFO of window events awaiting dispatch.
#[derive(Default)]
pub struct ThreadEventQueue {
    events: VecDeque<Value>,
    pub dropped: usize,
}

impl ThreadEventQueue {
    pub fn push(&mut self, event: Value) {
        if self.events.len() >= THREAD_EVENT_QUEUE_MAX {
            self.events.pop_front();
            self.dropped += 1;
        }
        self.events.push_back(event);
    }

    pub fn drain(&mut self) -> Vec<Value> {
        self.events.drain(..).collect()
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// Ack fields the bundle reads from the subscribe result
/// (`agent_id`, `conn_id`, `session_id`, `capabilities`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscribeAck {
    pub agent_id: Option<String>,
    pub conn_id: Option<String>,
    pub session_id: Option<String>,
    pub capabilities: Vec<String>,
}

pub fn parse_subscribe_ack(line: &str) -> Option<SubscribeAck> {
    let value: Value = serde_json::from_str(line).ok()?;
    let result = value.get("result")?;
    let acked = result
        .get("subscribed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || result.get("conn_id").is_some()
        || result.get("agent_id").is_some();
    if !acked {
        return None;
    }
    Some(SubscribeAck {
        agent_id: is_str(result.get("agent_id")),
        conn_id: is_str(result.get("conn_id")),
        session_id: is_str(result.get("session_id")),
        capabilities: result
            .get("capabilities")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// Feed one delivered record into anchor + queue (the dispatch
/// the bundle handlers do: Rr(meta.seq), zr(cursor field)).
pub fn dispatch_record(
    record: &Record,
    anchor: &mut SubscribeAnchor,
    queue: &mut ThreadEventQueue,
) {
    dispatch_record_with_meta(record, None, anchor, queue);
}

/// Cycle 74A dispatch with `eMt` meta stamped from the
/// socket ws-N (+ subscription tag when tagged). The
/// anchor cursors still advance from the record
/// envelope (`Rr(meta.seq)` is the same seq).
pub fn dispatch_record_with_meta(
    record: &Record,
    meta: Option<&crate::sxs::EventMeta>,
    anchor: &mut SubscribeAnchor,
    queue: &mut ThreadEventQueue,
) {
    anchor.note_stream_seq(record.seq);
    if let Some(field) = chat_event_cursor_field(&record.event) {
        anchor.note_chat_event_seq(num(record.payload.get(field)));
    }
    queue.push(window_event_with_meta(record, meta));
}
