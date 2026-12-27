//! Sending a chat message (cycle 1B): registry method `chat.stream`
//! (`POST /chat/stream`, noiseOnly, `streamMode=subscription`,
//! docs/REGISTRY-7.19.md), built by muse-api's typed builder and
//! read back as an NDJSON record stream on the same Noise
//! connection the subscription already rides.
//!
//! Wire shape pinned statically from the 7.19 bundle
//! (pkg/client-7.19 Embed/hatch/index.html, 2026-12-26):
//! the composer send builds `{message: text, node_id: deviceId,
//! capabilities: [hotel_results, chat_cancel, delta_stream,
//! custom_reactions, custom_reactions_facebook_thumbs_up_v1],
//! hidden_prompt?, session_id?, client_ip?, timezone?,
//! metadata?}` — helper `BFn(text, contextItems, mediaEdit)`
//! (cycle 19D, read verbatim) is: no media edit ->
//! `{message: text, items?: contextItems}` (context items ride
//! beside `message`, no text item); media edit ->
//! `{items: [textItem?, ...contextItems]}` with no `message`.
//! The attachment branch never calls BFn: it uploads first
//! (helper `e$e`) and sends `{items: [attachmentItems...,
//! textItem?, ...contextItems]}` with no `message` either.
//! The params builder adds the recorded optional five, and the
//! call is `chat.stream` with an `x-request-id` header (our
//! build_options already stamps one). Main chat omits
//! `session_id` (route kind main -> null); a thread sends its
//! id. The resolved result carries `{message_id,
//! reply_to_message_id, session_id}`. The old candidate field
//! `prompt` was wrong; the bundle says `message`. Plain live
//! sending is enabled and was owner-probed 2026-12-26; the
//! items model below is offline/mock only this cycle (uploads
//! are planned, never executed; no new live send).
//!
//! `chat.mark_seen` (`POST /api/chat/{thread_id}/seen`) is
//! bundle-pinned offline (cycle 19D): both call sites send
//! exactly `{thread_id}` — `"main"` for the main chat, the
//! session id for a side chat — and ignore the response value
//! (invalidate sessions on settle). The matching read receipt
//! is the `chat.seen` subscription event `{thread_id,
//! seen_at_ms}` (muse-proto). `chat.unread_count` has no bundle
//! call site (registry only), so its response shape stays
//! unrecorded and parsed tolerantly; per-row read state rides
//! `sessions.list` `unread_count`.
//!
//! Cycle 20D executes the upload plan offline (mock-proven, no
//! live send this cycle): bundle `uploadFile` (`fs.write` chunks
//! of 512 KiB, staging `.upload-{uuid}.part` + `fs.stat` size
//! check + `fs.rename` publish when staged and multi-chunk,
//! staging delete on failure) behind an injected call seam, and
//! the exact `Dx`/`yo` existing-path normaliser replacing the
//! 19D gate approximation. The unread badge form is the
//! bundle's derived one (`T_i` over sessions rows + the dock
//! formula), since `chat.unread_count` has no call site.
//!
//! Cycle 21D ports the remaining offline pieces: the `HHn`
//! visible-message unread model (`SC`/`u4e` visibility,
//! `m4e` empty-assistant, `xC` no-op tool, voice-transcript
//! de-duplication, last-seen stamp writers) and the context
//! data internals (`LFn` slot assembly, artifact annotations,
//! media preset, connection-permission product request,
//! media-edit context build/validate `MFn`/`NFn`/`PFn`).
//! No live send this cycle.
//!
//! Cycle 22D closes the W2e/G2e remainder: the summary flags
//! are derived from raw `data` by a full parse (`U2e` local-map
//! html, `M2e` space proposal, `gC` generic-list items over
//! `nx` connector links, `DLe` browser-task hiding — 21D had
//! `DLe` inverted, corrected here and in the 21D cases).

use crate::client::LiveClient;
use crate::{sync_client_evidence, NoiseClient, SpikeError, SpikeReport, SpikeResult};
use muse_proto::envelope::ServiceFrameKind;
use muse_proto::subscription::SubscriptionState;
use muse_proto::zstd_codec::{self, ResponseEncoding};
use serde_json::{json, Map, Value};

/// Wire key for the user's text, pinned from the bundle helper
/// `BFn` (see module docs): plain send is `{message: text}`.
pub const MESSAGE_FIELD: &str = "message";

/// Send capabilities, bundle `x3e()` verbatim and in order.
pub const SEND_CAPABILITIES: [&str; 5] = [
    "hotel_results",
    "chat_cancel",
    "delta_stream",
    "custom_reactions",
    "custom_reactions_facebook_thumbs_up_v1",
];

/// Local guard, not a recorded server limit: refuse absurd drafts
/// before they reach the wire. 64 KiB of UTF-8.
pub const MAX_SEND_TEXT_BYTES: usize = 64 * 1024;

/// Local guard on the accumulated `chat.stream` response body.
/// The registry records no `maxResponseBytes` for chat.stream;
/// subscription records cap at max(4 MiB, option) per record
/// (REGISTRY-7.19 defaults), so 16 MiB total is a flood stop,
/// not a shape claim.
pub const MAX_STREAM_BODY_BYTES: usize = 16 * 1024 * 1024;

/// One outgoing message draft. `session_id` `""` = main chat (the
/// bundle convention history already uses); the field is omitted
/// from the wire params for the main chat because the recorded
/// send params mark it optional.
#[derive(Clone, PartialEq)]
pub struct SendDraft {
    pub session_id: String,
    pub text: String,
    pub timezone: Option<String>,
    /// Bundle `node_id: deviceContext.local.deviceId`; `None`
    /// omits it (mock/tests), the app passes the durable device id.
    pub node_id: Option<String>,
}

// No Debug derive: the draft carries the owner's message text and
// must not land in logs through a stray `{:?}` (same rule as
// SessionRow/HistoryMessage).

/// What one send produced, from the record stream. `delta_text` is
/// the joined assistant delta text as received (owner's window
/// only, never logged); everything else is counts/names.
#[derive(Clone, PartialEq)]
pub struct SendOutcome {
    pub records: usize,
    pub malformed_records: usize,
    pub event_names: Vec<String>,
    pub delta_text: String,
    pub message_id: Option<String>,
    /// Bundle result fields, when the server sent them.
    pub reply_to_message_id: Option<String>,
    pub session_id: Option<String>,
    pub done: bool,
    pub acked: bool,
}

// Manual Debug: delta_text is message content; only its length
// may appear in logs/evidence.
impl std::fmt::Debug for SendOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendOutcome")
            .field("records", &self.records)
            .field("malformed_records", &self.malformed_records)
            .field("event_names", &self.event_names)
            .field("delta_text_len", &self.delta_text.len())
            .field("message_id", &self.message_id)
            .field("reply_to_message_id", &self.reply_to_message_id)
            .field("session_id", &self.session_id)
            .field("done", &self.done)
            .field("acked", &self.acked)
            .finish()
    }
}

/// Validate a draft and build the typed chat.stream params:
/// `{message, capabilities, node_id?, session_id?, timezone?}`
/// (bundle shape, module docs). Pure.
pub fn send_chat_params(
    draft: &SendDraft,
) -> SpikeResult<muse_api::groups::ChatSendParams> {
    if draft.text.trim().is_empty() {
        return Err(SpikeError::new(
            "send_empty_text",
            "chat.stream",
            "message text is empty or whitespace; nothing sent",
        ));
    }
    if draft.text.len() > MAX_SEND_TEXT_BYTES {
        return Err(SpikeError::new(
            "send_text_too_large",
            "chat.stream",
            format!(
                "message text {} bytes over local guard {MAX_SEND_TEXT_BYTES}; nothing sent",
                draft.text.len()
            ),
        ));
    }
    let mut extra = Map::new();
    extra.insert(MESSAGE_FIELD.to_string(), json!(draft.text));
    extra.insert("capabilities".to_string(), json!(SEND_CAPABILITIES));
    if let Some(node_id) = draft
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        extra.insert("node_id".to_string(), json!(node_id));
    }
    // Cycle 14D: whitespace-only session/timezone is absent, not a
    // wire value; padded values ride trimmed (ids are not text).
    let session_id = draft.session_id.trim();
    Ok(muse_api::groups::ChatSendParams {
        hidden_prompt: None,
        session_id: if session_id.is_empty() {
            None
        } else {
            Some(session_id.to_string())
        },
        client_ip: None,
        timezone: draft
            .timezone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        metadata: None,
        extra,
    })
}

/// Validate a draft and build the exact params object that rides
/// the wire. Pure: cases pin the key set without a connection.
pub fn send_params(draft: &SendDraft) -> SpikeResult<Value> {
    Ok(send_chat_params(draft)?.to_params())
}

/// Sorted key names of the send params — counts/names evidence.
pub fn send_param_keys(draft: &SendDraft) -> SpikeResult<Vec<String>> {
    let params = send_params(draft)?;
    let mut keys: Vec<String> = params
        .as_object()
        .map(|obj| obj.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    Ok(keys)
}

// ---- slash gateway commands + cancel (cycle 62A) --------------------
//
// Bundle 7.19 registry `_6` @24003041 + hook `_Ei` @24005100:
// /status, /compact, /clear execute(args) ignores args and calls
// sendGatewayCommand("/status"|"/compact"|"/clear") after the
// cEi connection gate (connectionState !== "connected" ->
// system message "Not connected to gateway.", nothing sent);
// /usage trims+lowercases its arg, refuses anything but on/off
// with the system message "Expected: /usage on | off" (before
// the connection gate), then sends "/usage on"|"/usage off";
// /stop calls cancelStream() (or the system message "Stop is
// unavailable right now." when the hook is null).
// sendGatewayCommand(text): modelLock.locked -> silent no-op;
// else dispatch chat/start_stream {setExpectingBotResponse:
// true}, fire hatch-user-message-sent, and sendRequest(
// "chat.stream", {items: [{type: "text", text}], node_id:
// deviceContext.local.deviceId, session_id? (thread route
// only), capabilities: x3e()}) — NO `message`, NO timezone,
// unlike the composer send. The promise result is ignored;
// the reply renders through chat.subscribe. On rejection:
// inference_model_locked (Zv) -> chat/stop_stream silently;
// anything else -> chat/stop_stream + system message
// "Failed to send /<first-word>.". No user bubble is inserted.
// cancelStream (va -> _a(route)): chat.cancel with {} for the
// main route, {session_id} for a thread (draft -> its uuid);
// the answer's `cancelled` boolean decides the local clear
// (streaming/expecting/text-streaming flags); a failed call
// still clears locally for the current route and returns
// false. Registry: chat.cancel POST /chat/cancel noiseOnly,
// chat.stream POST /chat/stream noiseOnly subscription.

/// The five wire texts a slash gateway command may ever carry.
/// Anything else is refused before the wire — this path can
/// never become a free-form message send.
pub const GATEWAY_COMMAND_TEXTS: [&str; 5] = [
    "/status",
    "/compact",
    "/clear",
    "/usage on",
    "/usage off",
];

/// Bundle execute() normalisation, pinned: /status, /compact
/// and /clear ignore their args entirely; /usage requires the
/// trimmed lowercased arg to be exactly on|off. Names are the
/// registry names (lowercase, slash included).
pub fn gateway_command_wire_text(name: &str, args: &str) -> SpikeResult<String> {
    let text = match name {
        "/status" => "/status".to_string(),
        "/compact" => "/compact".to_string(),
        "/clear" => "/clear".to_string(),
        "/usage" => {
            let arg = args.trim().to_lowercase();
            if arg != "on" && arg != "off" {
                return Err(SpikeError::new(
                    "gateway_usage_args",
                    "chat.stream",
                    "Expected: /usage on | off",
                ));
            }
            format!("/usage {arg}")
        }
        other => {
            return Err(SpikeError::new(
                "gateway_command_unknown_stop",
                "chat.stream",
                format!("{other} is not a gateway slash command; nothing sent"),
            ));
        }
    };
    debug_assert!(GATEWAY_COMMAND_TEXTS.contains(&text.as_str()));
    Ok(text)
}

/// Exact chat.stream params for a gateway command (bundle
/// object literal above). `session_id` "" = main chat, the
/// key is omitted; `node_id` None omits it (mock/tests).
pub fn gateway_command_params(
    session_id: &str,
    wire_text: &str,
    node_id: Option<&str>,
) -> SpikeResult<Value> {
    if !GATEWAY_COMMAND_TEXTS.contains(&wire_text) {
        return Err(SpikeError::new(
            "gateway_command_unknown_stop",
            "chat.stream",
            "wire text is not one of the five gateway commands; nothing sent",
        ));
    }
    let mut extra = Map::new();
    extra.insert(
        "items".to_string(),
        json!([{ "type": "text", "text": wire_text }]),
    );
    if let Some(node_id) = node_id.map(str::trim).filter(|s| !s.is_empty()) {
        extra.insert("node_id".to_string(), json!(node_id));
    }
    extra.insert("capabilities".to_string(), json!(SEND_CAPABILITIES));
    let session_id = session_id.trim();
    Ok(muse_api::groups::ChatSendParams {
        hidden_prompt: None,
        session_id: if session_id.is_empty() {
            None
        } else {
            Some(session_id.to_string())
        },
        client_ip: None,
        timezone: None,
        metadata: None,
        extra,
    }
    .to_params())
}

/// Exact chat.cancel params (bundle _a): main route `{}`,
/// thread `{session_id}`.
pub fn chat_cancel_params(session_id: &str) -> Value {
    let session_id = session_id.trim();
    if session_id.is_empty() {
        json!({})
    } else {
        json!({ "session_id": session_id })
    }
}

// ---- send items model (cycle 19D, bundle e$e/RFn/LFn/QFn) -----------

/// Bundle `NQe`: inline budget / non-video file-ref threshold.
pub const INLINE_BUDGET_BYTES: u64 = 10 * 1024 * 1024;
/// Bundle `PQe`: video inline threshold without file-ref ingest.
pub const VIDEO_INLINE_LIMIT_BYTES: u64 = 60 * 1024 * 1024;

/// One composer attachment before the wire decision. `raw_size`
/// is the bundle `rawFile.size` (`None` = no raw file, e.g. a
/// pasted image carrying only `data_base64`); `inline_limit` is
/// the per-file cap the bundle keeps in a WeakMap (`Fx`).
/// No Debug derive: `data_base64` is owner content.
#[derive(Clone, PartialEq)]
pub struct AttachmentDraft {
    pub category: String,
    pub mime_type: String,
    pub filename: String,
    pub data_base64: String,
    pub raw_size: Option<u64>,
    pub existing_file_path: Option<String>,
    pub upload_path: Option<String>,
    pub requires_file_ref: bool,
    pub inline_limit: Option<u64>,
    /// Raw file bytes for upload execution (bundle `rawFile`);
    /// `None` = plan-only draft, execution refuses by name.
    pub raw_bytes: Option<Vec<u8>>,
}

impl std::fmt::Debug for AttachmentDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentDraft")
            .field("category", &self.category)
            .field("mime_type", &self.mime_type)
            .field("data_base64_len", &self.data_base64.len())
            .field("raw_size", &self.raw_size)
            .field("raw_bytes_len", &self.raw_bytes.as_ref().map(|b| b.len()))
            .finish()
    }
}

/// One context item (bundle `LFn` slots, in order:
/// artifactAnnotations, mediaPreset, browserTab,
/// connectionPermission, mediaEdit.context,
/// mediaEdit.trimContext — nulls filtered). Every recorded
/// producer builds `{type:"context_attachment", context_type,
/// data:{...}}`; `data` stays opaque here.
#[derive(Clone, PartialEq)]
pub struct ContextItem {
    pub context_type: String,
    pub data: Value,
}

impl std::fmt::Debug for ContextItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextItem")
            .field("context_type", &self.context_type)
            .finish()
    }
}

impl ContextItem {
    pub fn to_item(&self) -> Value {
        json!({
            "type": "context_attachment",
            "context_type": self.context_type,
            "data": self.data,
        })
    }

    /// Bundle `QFn`: browser-tab context. With a pairing `code`
    /// the data is `{code, node_id, title, url}` and the send
    /// also carries `tool_call_prefill` (see [`SendItems`]);
    /// without, `{browser_task_id?, title, url}`.
    pub fn browser_tab(
        title: &str,
        url: &str,
        code: Option<(&str, &str)>,
        browser_task_id: Option<&str>,
    ) -> ContextItem {
        let data = match code {
            Some((code, node_id)) => json!({
                "code": code, "node_id": node_id,
                "title": title, "url": url,
            }),
            None => {
                let mut data = Map::new();
                if let Some(id) = browser_task_id.filter(|s| !s.is_empty()) {
                    data.insert("browser_task_id".into(), json!(id));
                }
                data.insert("title".into(), json!(title));
                data.insert("url".into(), json!(url));
                Value::Object(data)
            }
        };
        ContextItem { context_type: "browser_tab".to_string(), data }
    }
}

/// Everything beyond the plain draft that shapes `items`.
/// `upload_suffix` replaces the bundle's random 4 chars in a
/// generated upload path so planning stays deterministic;
/// `upload_counter` replaces its module counter.
#[derive(Clone, PartialEq, Default)]
pub struct SendItems {
    pub attachments: Vec<AttachmentDraft>,
    pub context_items: Vec<ContextItem>,
    pub media_edit: bool,
    /// Browser tab carries a pairing code (`zFn`): the send
    /// gains `tool_call_prefill:[{tool_name:"browser.windows",
    /// arguments:"{\"action\":\"open\"}"}]`.
    pub browser_tab_code: bool,
    /// `supportsVideoFileRefIngestion` (`M.withFileRefs`).
    pub video_file_ref_ingest: bool,
    pub upload_suffix: String,
    pub upload_counter: u64,
}

impl std::fmt::Debug for SendItems {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendItems")
            .field("attachments", &self.attachments.len())
            .field("context_items", &self.context_items.len())
            .field("media_edit", &self.media_edit)
            .finish()
    }
}

/// An upload the bundle runs before sending (`e$e` file-ref
/// branch). Cycle 20D executes it ([`execute_upload`]) before
/// the send; a plan whose attachment carries no bytes refuses
/// by name rather than sending a dangling `file_ref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadPlan {
    pub path: String,
    pub filename: String,
    pub mime_type: String,
    pub raw_size: u64,
    /// Index into the attachment list the plan came from.
    pub attachment_index: usize,
}

/// Bundle `$Qe`: decoded size from base64 length, else raw size.
fn attachment_size(a: &AttachmentDraft) -> u64 {
    if a.data_base64.is_empty() {
        return a.raw_size.unwrap_or(0);
    }
    let pad = if a.data_base64.ends_with("==") {
        2
    } else if a.data_base64.ends_with('=') {
        1
    } else {
        0
    };
    ((a.data_base64.len() as u64 * 3) / 4).saturating_sub(pad)
}

/// Bundle `FQe(category, size, ingest)`.
fn over_inline_threshold(category: &str, size: u64, ingest: bool) -> bool {
    if category == "image" {
        return false;
    }
    size >= if category == "video" && !ingest {
        VIDEO_INLINE_LIMIT_BYTES
    } else {
        INLINE_BUDGET_BYTES
    }
}

/// Bundle `RQe` filename sanitising for a generated upload path.
fn sanitize_upload_name(filename: &str) -> String {
    let (stem, ext) = match filename.rfind('.') {
        Some(i) if i > 0 => (&filename[..i], &filename[i..]),
        _ => (filename, ""),
    };
    let stem: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ext: String = ext
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' { c } else { '_' })
        .collect();
    format!("{stem}{ext}")
}

/// Bundle `BQe`: `workspace/user/files/{stem}_{counter}_{suffix}{ext}`.
fn generated_upload_path(filename: &str, counter: u64, suffix: &str) -> String {
    let clean = sanitize_upload_name(filename);
    let (stem, ext) = match clean.rfind('.') {
        Some(i) if i > 0 => (&clean[..i], &clean[i..]),
        _ => (clean.as_str(), ""),
    };
    format!("workspace/user/files/{stem}_{counter}_{suffix}{ext}")
}

fn bad_attachment(message: &str) -> SpikeError {
    SpikeError::new("send_bad_attachment", "chat.stream", message.to_string())
}

/// Bundle `_o(path, strip_query)`: segment normalisation shared
/// by `bo` (upload target) and `yo` (existing-path gate).
fn path_segments(path: &str, strip_query: bool) -> Vec<String> {
    let head = if strip_query {
        path.split(['?', '#']).next().unwrap_or(path)
    } else {
        path
    };
    let cleaned = head
        .trim()
        .strip_prefix("file://")
        .unwrap_or(head.trim())
        .replace('\\', "/");
    let mut collapsed = String::with_capacity(cleaned.len());
    let mut prev_slash = false;
    for c in cleaned.chars() {
        if c == '/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        collapsed.push(c);
    }
    let segments: Vec<String> = collapsed
        .trim_start_matches('/')
        .split('/')
        .filter(|seg| !seg.is_empty())
        .map(str::to_string)
        .collect();
    if let Some(i) = segments.iter().position(|seg| seg == "workspace") {
        return segments[i..].to_vec();
    }
    if segments.len() >= 3 && (segments[0] == "home" || segments[0] == "Users") {
        return segments[2..].to_vec();
    }
    segments
}

/// Bundle `bo(path)`: the fs path an upload actually writes
/// (`/workspace/...` -> `workspace/...`, query/fragment cut,
/// `home/<user>/...` and `Users/<user>/...` rebased).
pub fn upload_target_path(path: &str) -> String {
    path_segments(path, true).join("/")
}

/// Percent-decode one segment like JS `decodeURIComponent`
/// (strict UTF-8; `None` on a malformed escape/sequence, the
/// caller keeps the raw segment like the bundle's catch).
fn decode_uri_component(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = segment.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Bundle `yo(path)`: an existing media path is valid only as
/// a `workspace/...` path of at most 4096 chars, no scheme
/// (except the `sandbox://` prefix it strips), no `//` head,
/// no backslash, and no segment decoding to `.`/`..`/a
/// separator/NUL. Returns the normalised path or `None`.
pub fn normalize_existing_path(path: &str) -> Option<String> {
    let trimmed = path.trim();
    // JS length is UTF-16 units; chars are the honest proxy.
    if trimmed.is_empty() || trimmed.chars().count() > 4096 {
        return None;
    }
    let rest = trimmed.strip_prefix("sandbox://").unwrap_or(trimmed);
    let scheme = rest
        .split_once(':')
        .is_some_and(|(head, _)| {
            !head.is_empty()
                && head.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && head
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        });
    if scheme || rest.starts_with("//") || rest.contains('\\') {
        return None;
    }
    let segments = path_segments(rest, false);
    if segments.len() < 2 || segments[0] != "workspace" {
        return None;
    }
    for segment in &segments {
        let decoded = decode_uri_component(segment).unwrap_or_else(|| segment.clone());
        if decoded == "." || decoded == ".." || decoded.contains(['/', '\\', '\0']) {
            return None;
        }
    }
    Some(segments.join("/"))
}

/// Bundle `Dx(path)`: query/fragment cut, then [`normalize_existing_path`].
pub fn existing_media_path(path: &str) -> Option<String> {
    let head = path.trim().split(['?', '#']).next().unwrap_or("");
    if head.is_empty() {
        None
    } else {
        normalize_existing_path(head)
    }
}

/// Bundle `e$e` decision for every attachment, in order:
/// existing path -> `file_ref`; image under threshold ->
/// `image`; file-ref branch -> `file_ref` + [`UploadPlan`];
/// else inline `file`. The 10 MiB budget starts at
/// `INLINE_BUDGET - sum(sizes of non-eligible attachments)` and
/// only inline eligible files draw it down. Pure.
pub fn plan_attachment_items(
    attachments: &[AttachmentDraft],
    video_file_ref_ingest: bool,
    upload_suffix: &str,
    upload_counter: u64,
) -> SpikeResult<(Vec<Value>, Vec<UploadPlan>)> {
    let eligible = |a: &AttachmentDraft| {
        a.raw_size.is_some_and(|size| {
            a.category != "image"
                && (a.category != "video"
                    || video_file_ref_ingest
                    || over_inline_threshold(&a.category, size, video_file_ref_ingest))
        })
    };
    let reserved: u64 = attachments
        .iter()
        .filter(|a| !eligible(a))
        .map(attachment_size)
        .sum();
    let mut remaining = INLINE_BUDGET_BYTES.saturating_sub(reserved);
    let mut items = Vec::new();
    let mut uploads = Vec::new();
    let mut counter = upload_counter;
    for (attachment_index, a) in attachments.iter().enumerate() {
        if a.filename.trim().is_empty() || a.mime_type.trim().is_empty() {
            return Err(bad_attachment("attachment filename/mime_type is empty"));
        }
        if let Some(path) = &a.existing_file_path {
            // Bundle: Dx(path) must round-trip exactly or it
            // throws `Invalid existing media path` (cycle 20D:
            // the exact normaliser, not the 19D gate proxy).
            if existing_media_path(path).as_deref() != Some(path.as_str()) {
                return Err(bad_attachment("invalid existing media path"));
            }
            items.push(json!({
                "type": "file_ref", "mime_type": a.mime_type,
                "path": path, "filename": a.filename,
            }));
            continue;
        }
        if a.requires_file_ref && a.raw_size.is_none() {
            return Err(bad_attachment("path-bound reference has no upload file"));
        }
        let size = attachment_size(a);
        let file_ref = a.raw_size.is_some_and(|raw| {
            a.requires_file_ref
                || (a.category != "image"
                    && (over_inline_threshold(&a.category, raw, video_file_ref_ingest)
                        || raw >= a.inline_limit.unwrap_or(u64::MAX)))
                || (eligible(a) && size > remaining)
        });
        if a.category == "image" && !file_ref {
            items.push(json!({
                "type": "image", "mime_type": a.mime_type,
                "data_base64": a.data_base64, "filename": a.filename,
            }));
        } else if file_ref {
            let raw = a.raw_size.unwrap_or(0);
            let path = match &a.upload_path {
                Some(path) if !path.trim().is_empty() => path.clone(),
                _ => {
                    let path = generated_upload_path(&a.filename, counter, upload_suffix);
                    counter += 1;
                    path
                }
            };
            uploads.push(UploadPlan {
                path: path.clone(),
                filename: a.filename.clone(),
                mime_type: a.mime_type.clone(),
                raw_size: raw,
                attachment_index,
            });
            items.push(json!({
                "type": "file_ref", "mime_type": a.mime_type,
                "path": path, "filename": a.filename,
            }));
        } else {
            if a.data_base64.is_empty() && a.raw_size.is_some() {
                // The bundle reads the raw file to base64 here;
                // the offline model has no bytes to read.
                return Err(SpikeError::new(
                    "send_attachment_data_missing",
                    "chat.stream",
                    "inline attachment carries a raw file but no data_base64; nothing sent",
                ));
            }
            if eligible(a) {
                remaining = remaining.saturating_sub(size);
            }
            items.push(json!({
                "type": "file", "mime_type": a.mime_type,
                "data_base64": a.data_base64, "filename": a.filename,
            }));
        }
    }
    Ok((items, uploads))
}

/// Bundle `RFn`: text item first (only when the text trims
/// non-empty; the item text itself rides verbatim), then the
/// context items.
fn text_and_context_items(text: &str, context: &[ContextItem]) -> Vec<Value> {
    let mut items = Vec::new();
    if !text.trim().is_empty() {
        items.push(json!({"type": "text", "text": text}));
    }
    items.extend(context.iter().map(ContextItem::to_item));
    items
}

/// Full send params with items (cycle 19D). Branch order is the
/// bundle's: attachments -> `items` only; else media edit ->
/// `items` only; else `message` (+ `items` when context items
/// exist). An all-empty send is refused like an empty draft;
/// attachment-only and context-only sends are allowed shapes.
/// Returns the params plus outstanding uploads. Pure.
pub fn plan_send_params(
    draft: &SendDraft,
    send_items: &SendItems,
) -> SpikeResult<(Value, Vec<UploadPlan>)> {
    if draft.text.len() > MAX_SEND_TEXT_BYTES {
        return Err(SpikeError::new(
            "send_text_too_large",
            "chat.stream",
            format!(
                "message text {} bytes over local guard {MAX_SEND_TEXT_BYTES}; nothing sent",
                draft.text.len()
            ),
        ));
    }
    for item in &send_items.context_items {
        if item.context_type.trim().is_empty() || !item.data.is_object() {
            return Err(bad_attachment(
                "context item needs a context_type and object data",
            ));
        }
    }
    let (mut extra, uploads) = if !send_items.attachments.is_empty() {
        let (mut items, uploads) = plan_attachment_items(
            &send_items.attachments,
            send_items.video_file_ref_ingest,
            &send_items.upload_suffix,
            send_items.upload_counter,
        )?;
        items.extend(text_and_context_items(&draft.text, &send_items.context_items));
        let mut extra = Map::new();
        extra.insert("items".to_string(), Value::Array(items));
        (extra, uploads)
    } else if send_items.media_edit {
        let items = text_and_context_items(&draft.text, &send_items.context_items);
        if items.is_empty() {
            return Err(SpikeError::new(
                "send_empty_text",
                "chat.stream",
                "media-edit send carries no text or context items; nothing sent",
            ));
        }
        let mut extra = Map::new();
        extra.insert("items".to_string(), Value::Array(items));
        (extra, Vec::new())
    } else {
        if draft.text.trim().is_empty() && send_items.context_items.is_empty() {
            return Err(SpikeError::new(
                "send_empty_text",
                "chat.stream",
                "message text is empty or whitespace; nothing sent",
            ));
        }
        let mut extra = Map::new();
        extra.insert(MESSAGE_FIELD.to_string(), json!(draft.text));
        if !send_items.context_items.is_empty() {
            extra.insert(
                "items".to_string(),
                Value::Array(
                    send_items.context_items.iter().map(ContextItem::to_item).collect(),
                ),
            );
        }
        (extra, Vec::new())
    };
    if send_items.browser_tab_code {
        extra.insert(
            "tool_call_prefill".to_string(),
            json!([{
                "tool_name": "browser.windows",
                "arguments": "{\"action\":\"open\"}",
            }]),
        );
    }
    extra.insert("capabilities".to_string(), json!(SEND_CAPABILITIES));
    if let Some(node_id) = draft
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        extra.insert("node_id".to_string(), json!(node_id));
    }
    let session_id = draft.session_id.trim();
    let params = muse_api::groups::ChatSendParams {
        hidden_prompt: None,
        session_id: if session_id.is_empty() {
            None
        } else {
            Some(session_id.to_string())
        },
        client_ip: None,
        timezone: draft
            .timezone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        metadata: None,
        extra,
    };
    Ok((params.to_params(), uploads))
}


// ---- upload execution (cycle 20D, bundle uploadFile) ---------------

/// Bundle upload chunk: 512 KiB of raw bytes per `fs.write`.
pub const UPLOAD_CHUNK_BYTES: usize = 512 * 1024;
/// Bundle prefetches base64 for up to 3 chunks ahead; the
/// sequential driver here only pins the constant (no observable
/// wire difference).
pub const UPLOAD_PREFETCH_CHUNKS: usize = 3;

/// One failed upload call, bundle `Iv` error form: `kind` is one
/// of unavailable/network/server/not_found/unknown. The message
/// is server text: it is carried for the caller's error line
/// length only, never logged verbatim (counts/names rule).
#[derive(Clone, PartialEq, Eq)]
pub struct UploadCallError {
    pub kind: String,
    pub message: String,
}

impl std::fmt::Debug for UploadCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadCallError")
            .field("kind", &self.kind)
            .field("message_len", &self.message.len())
            .finish()
    }
}

/// What one executed upload did, counts/names only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadOutcome {
    /// Normalised fs path the file landed at (`bo` form).
    pub target_path: String,
    /// Staged through `.upload-{id}.part` (multi-chunk only).
    pub staged: bool,
    pub chunks: usize,
    pub bytes: usize,
    /// Progress percents in order, bundle `Math.round` form.
    pub progress: Vec<u32>,
    /// The target-scoped cleanup would delete the target
    /// (published or direct); an unpublished staging file is
    /// deleted by the failure path instead.
    pub cleanup_deletes_target: bool,
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (the `data_base64` form).
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for triple in data.chunks(3) {
        let b = [triple[0], *triple.get(1).unwrap_or(&0), *triple.get(2).unwrap_or(&0)];
        out.push(B64[(b[0] >> 2) as usize] as char);
        out.push(B64[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if triple.len() > 1 {
            B64[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if triple.len() > 2 {
            B64[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Strict-ish base64 decode for an attachment that carries only
/// `data_base64`; `None` on any non-alphabet byte or bad length.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let value = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for quad in bytes.chunks(4) {
        let pad = quad.iter().filter(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && quad[4 - pad..].iter().any(|&c| c != b'=')) {
            return None;
        }
        let mut acc = 0u32;
        for (i, &c) in quad.iter().enumerate() {
            acc = (acc << 6) | if c == b'=' { 0 } else { value(c)? };
            let _ = i;
        }
        out.push((acc >> 16) as u8);
        if pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// Bundle `crypto.randomUUID()` for the staging name; shaped
/// like a UUID from time+pid (uniqueness, not secrecy).
fn staging_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mix = nanos ^ ((std::process::id() as u128) << 64) ^ (nanos << 17);
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        (mix >> 96) as u32,
        (mix >> 80) as u16,
        (mix >> 64) as u16,
        (mix >> 48) as u16,
        mix & 0xffff_ffff_ffff
    )
}

fn upload_failed(error: &UploadCallError) -> SpikeError {
    SpikeError::new(
        "send_upload_failed",
        "fs.write",
        format!(
            "attachment upload failed ({}): {} message bytes; nothing sent",
            crate::live::safe_name(&error.kind),
            error.message.len()
        ),
    )
}

/// Execute one upload exactly as bundle `uploadFile` with
/// `stageBeforePublish: true` (the attachment call site):
/// 512 KiB `fs.write` chunks (`overwrite`+`create_parent` on
/// the first, `append` after), one empty write for a 0-byte
/// file, staging through `{dir}/.upload-{staging_id}.part`
/// when multi-chunk, then `fs.stat` size validation and
/// `fs.rename` publish (a rename error still succeeds when the
/// staging file is gone and the target already holds the full
/// size). Any failure deletes the staging file (best effort)
/// and refuses; `aborted` is polled before each chunk like
/// `signal.throwIfAborted`. `call(method, params)` is the
/// injected transport seam; offline/mock in this cycle.
pub fn execute_upload<F>(
    path: &str,
    bytes: &[u8],
    staging_id: &str,
    aborted: &dyn Fn() -> bool,
    call: &mut F,
) -> SpikeResult<UploadOutcome>
where
    F: FnMut(&str, &Value) -> Result<Value, UploadCallError>,
{
    let target = upload_target_path(path);
    if target.is_empty() {
        return Err(SpikeError::new(
            "send_upload_data_missing",
            "fs.write",
            "upload path normalises to empty; nothing sent",
        ));
    }
    let total = bytes.len();
    let chunks = total.div_ceil(UPLOAD_CHUNK_BYTES);
    let staged = chunks > 1;
    let staging = match target.rfind('/') {
        Some(i) => format!("{}.upload-{staging_id}.part", &target[..=i]),
        None => format!(".upload-{staging_id}.part"),
    };
    let write_path = if staged { staging.clone() } else { target.clone() };
    let mut progress = Vec::new();
    let run = |call: &mut F, progress: &mut Vec<u32>| -> SpikeResult<()> {
        if chunks == 0 {
            call(
                "fs.write",
                &json!({"path": write_path, "data_base64": "",
                        "overwrite": true, "append": false,
                        "create_parent": true}),
            )
            .map_err(|e| upload_failed(&e))?;
            return Ok(());
        }
        let mut sent = 0usize;
        for index in 0..chunks {
            if aborted() {
                return Err(SpikeError::new(
                    "send_upload_aborted",
                    "fs.write",
                    "attachment upload aborted before a chunk; nothing sent",
                ));
            }
            let end = (sent + UPLOAD_CHUNK_BYTES).min(total);
            call(
                "fs.write",
                &json!({"path": write_path,
                        "data_base64": base64_encode(&bytes[sent..end]),
                        "overwrite": index == 0,
                        "append": index != 0,
                        "create_parent": index == 0}),
            )
            .map_err(|e| upload_failed(&e))?;
            sent = end;
            // Bundle Math.round(sent/total*100), half up.
            progress.push(((sent as u128 * 200 + total as u128) / (2 * total as u128)) as u32);
        }
        if !staged {
            return Ok(());
        }
        let stat = call("fs.stat", &json!({"path": staging}))
            .map_err(|e| upload_failed(&e))?;
        if stat.get("kind").and_then(|v| v.as_str()) != Some("file")
            || stat.get("size").and_then(|v| v.as_u64()) != Some(total as u64)
        {
            return Err(SpikeError::new(
                "send_upload_failed",
                "fs.stat",
                "uploaded file failed size validation; nothing sent",
            ));
        }
        match call(
            "fs.rename",
            &json!({"source": staging, "destination": target,
                    "create_parent": true, "overwrite": true}),
        ) {
            Ok(_) => Ok(()),
            Err(rename_error) => {
                // Bundle recovery: staging gone + target already
                // full-size means the rename landed anyway.
                let staging_gone = match call("fs.stat", &json!({"path": staging})) {
                    Ok(_) => false,
                    Err(e) => e.kind == "not_found",
                };
                let target_ok = call("fs.stat", &json!({"path": target}))
                    .map(|stat| {
                        stat.get("kind").and_then(|v| v.as_str()) == Some("file")
                            && stat.get("size").and_then(|v| v.as_u64())
                                == Some(total as u64)
                    })
                    .unwrap_or(false);
                if staging_gone && target_ok {
                    Ok(())
                } else {
                    Err(upload_failed(&rename_error))
                }
            }
        }
    };
    match run(call, &mut progress) {
        Ok(()) => Ok(UploadOutcome {
            target_path: target,
            staged,
            // A 0-byte file still writes one empty chunk.
            chunks: chunks.max(1),
            bytes: total,
            progress,
            cleanup_deletes_target: true,
        }),
        Err(error) => {
            if staged {
                // Best-effort staging delete, errors swallowed
                // exactly like the bundle catch.
                let _ = call(
                    "fs.delete",
                    &json!({"path": staging, "recursive": false}),
                );
            }
            Err(error)
        }
    }
}

/// Eager-upload state for one attachment (bundle
/// `uploadPromise`): what `e$e` does at send time with an
/// upload that already ran at attach time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EagerUpload {
    /// No eager upload; run it now.
    None,
    /// Eager upload resolved ok; skip.
    Done,
    /// Eager upload resolved not-ok or rejected (not aborted):
    /// log and retry before sending.
    Retry,
    /// Aborted: clear every attachment's eager state, rethrow.
    Aborted,
}

/// Bundle `e$e` eager decision, pure: an aborted eager upload
/// aborts the whole send; a failed one retries; a done one is
/// skipped. `resolved_ok` is `None` when the promise rejected.
pub fn eager_upload_decision(
    has_eager: bool,
    aborted: bool,
    resolved_ok: Option<bool>,
) -> EagerUpload {
    if !has_eager {
        return EagerUpload::None;
    }
    if aborted {
        return EagerUpload::Aborted;
    }
    match resolved_ok {
        Some(true) => EagerUpload::Done,
        _ => EagerUpload::Retry,
    }
}

// ---- unread badge form (cycle 20D, bundle T_i + dock) --------------

/// One sessions.list row as the unread aggregation reads it
/// (bundle `T_i`): only these fields are consumed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnreadRow {
    pub session_id: String,
    pub is_primary: bool,
    pub is_thread: bool,
    pub archived: bool,
    /// `channel != null` (a channel row is not a listed side chat).
    pub has_channel: bool,
    /// `peer_sidechat === true` rows are excluded (bundle `oVn`).
    pub peer_sidechat: bool,
    /// `unread_count ?? 0`.
    pub unread: i64,
}

/// Bundle `T_i` result, field for field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UnreadSummary {
    pub has_listed_side_chat: bool,
    pub active_unread: i64,
    pub inactive_unread: i64,
    pub side_chat_unread: i64,
}

/// Which chat is open, for the active-row predicate (bundle:
/// main -> `is_primary`, thread -> session id match, else none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveChat {
    Main,
    Thread(String),
    Other,
}

/// Bundle `T_i(rows, isActive)` verbatim, including its edge:
/// the first active row claims the active count even when it is
/// archived or a peer row (the claim precedes the skip), so a
/// later active row contributes to neither bucket.
pub fn unread_summary(rows: &[UnreadRow], active: &ActiveChat) -> UnreadSummary {
    let is_active = |row: &UnreadRow| match active {
        ActiveChat::Main => row.is_primary,
        ActiveChat::Thread(id) => &row.session_id == id,
        ActiveChat::Other => false,
    };
    let mut summary = UnreadSummary::default();
    let mut claimed = false;
    for row in rows {
        if !claimed && is_active(row) {
            claimed = true;
            summary.active_unread = row.unread;
        }
        if row.archived || row.peer_sidechat {
            continue;
        }
        let side = row.is_thread && !row.is_primary;
        if side && !row.has_channel {
            summary.has_listed_side_chat = true;
        }
        if side {
            summary.side_chat_unread = summary.side_chat_unread.saturating_add(row.unread);
        }
        if !is_active(row) {
            summary.inactive_unread =
                summary.inactive_unread.saturating_add(row.unread);
        }
    }
    summary
}

/// Bundle dock formula: `badge = (chat_visible ? local_main :
/// max(local_main, active)) + inactive`, the `unreadBadge`
/// bridge count; `notification = (suppressed ? 0 : badge) +
/// approvals`. `local_main` is the bundle `HHn` local count
/// ([`local_unread_count`], cycle 21D).
pub fn dock_unread(
    local_main: i64,
    summary: &UnreadSummary,
    chat_visible: bool,
    suppressed: bool,
    approvals: i64,
) -> (i64, i64) {
    let base = if chat_visible {
        local_main
    } else {
        local_main.max(summary.active_unread)
    };
    let badge = base.saturating_add(summary.inactive_unread);
    let notification = (if suppressed { 0 } else { badge }).saturating_add(approvals);
    (badge, notification)
}


// ---- HHn visible-message model (cycle 21D, bundle SC/u4e) ----------

/// One chat message as the bundle visible/unread model reads it
/// (`messageIds` + `messagesById`). Only consumed fields ride;
/// `content` is owner text (no Debug, like the drafts above).
/// Counts stand in for arrays the bundle only length-checks;
/// widget/presentation summaries carry exactly the fields
/// `W2e`/`G2e`/`i4e`/`a4e` read.
#[derive(Clone, PartialEq, Default)]
pub struct VisibleMessage {
    pub id: String,
    pub role: String,
    pub source: Option<String>,
    pub created_at: f64,
    pub message_id: Option<String>,
    pub reply_to_message_id: Option<String>,
    pub content: String,
    pub is_text_streaming: bool,
    pub is_background: bool,
    pub is_deleted: bool,
    pub is_tool_transcript: bool,
    pub presentation_carrier: bool,
    pub generation_status: Option<String>,
    pub has_delivery: bool,
    pub tool_call: Option<VisibleToolCall>,
    pub images: usize,
    pub files: usize,
    pub widgets: Vec<VisibleWidget>,
    pub presentations: Vec<VisiblePresentation>,
    pub companion_full_message_ids: usize,
    pub placeholders: usize,
    pub product_segments: usize,
    pub resources: usize,
}

impl std::fmt::Debug for VisibleMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VisibleMessage")
            .field("id", &self.id)
            .field("role", &self.role)
            .field("content_len", &self.content.len())
            .finish()
    }
}

/// Bundle `toolCall` summary for `xC` (no-op tool detection).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct VisibleToolCall {
    pub status: Option<String>,
    pub tool_type: Option<String>,
    pub name: Option<String>,
    pub summary: Option<String>,
    pub request_label: Option<String>,
    pub request_summary: Option<String>,
    pub request_detail: Option<String>,
    pub request_metadata: Option<Value>,
    pub result_label: Option<String>,
    pub result_summary: Option<String>,
    pub result_detail: Option<String>,
    pub result_error: Option<String>,
    pub result_metadata: Option<Value>,
}

/// Bundle widget summary for `W2e`/`i4e`/`a4e`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct VisibleWidget {
    pub kind: String,
    pub widget_id: String,
    /// `data.html` non-empty (local_map leg of `W2e`).
    pub html_present: bool,
    /// `U2e(html) != null`: local-map section with places.
    pub local_map_html_valid: bool,
    /// `data.scene.elements.length` (local_map) /
    /// `data.scene.listings.length` (marketplace_map).
    pub scene_count: usize,
    /// browser_task `data.browserTask.status`.
    pub browser_task_status: Option<String>,
    /// browser_task `preview_available === true`.
    pub preview_available: bool,
}

/// Bundle presentation summary for `G2e`/`i4e`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct VisiblePresentation {
    pub kind: String,
    pub presentation_id: String,
    /// space_proposal: `M2e(proposal).slug != null`.
    pub proposal_slug_present: bool,
    /// generic_list: any item/moreItem passes `gC` (non-link,
    /// no url, unparseable, or a non-ads connector link).
    pub generic_visible: bool,
    /// internal_link_action_card `data.action.type`.
    pub action_type: Option<String>,
    /// internal_link_action_card `data.action.connectorId`.
    pub action_connector_id: Option<String>,
}

fn js_trimmed_nonempty(v: Option<&str>) -> Option<String> {
    v.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

/// Bundle `Q2e`: trim, lowercase, `[\s-]+` -> `_`.
fn normalize_tool_name(v: Option<&str>) -> Option<String> {
    let t = js_trimmed_nonempty(v)?.to_lowercase();
    let mut out = String::with_capacity(t.len());
    let mut prev_us = false;
    for c in t.chars() {
        if c.is_whitespace() || c == '-' {
            if !prev_us {
                out.push('_');
            }
            prev_us = true;
        } else {
            out.push(c);
            prev_us = false;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn is_noop_name(n: &str) -> bool {
    matches!(n, "noop" | "no_op" | "nothing_to_do")
}
fn is_tool_name(n: &str) -> bool {
    matches!(n, "tool" | "tool_call")
}

/// Bundle `t4e`: trimmed lowercase, `[_-]+` -> space, collapse.
fn is_nothing_to_do_text(v: &str) -> bool {
    let t = v.trim().to_lowercase().replace(['_', '-'], " ");
    t.split_whitespace().collect::<Vec<_>>().join(" ") == "nothing to do"
}

/// Bundle `n4e`: exactly `{ok:true}`, directly or JSON-encoded.
fn is_ok_true_only(v: &Value) -> bool {
    match v {
        Value::Object(obj) => obj.len() == 1 && obj.get("ok") == Some(&Value::Bool(true)),
        Value::String(s) => js_trimmed_nonempty(Some(s))
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .is_some_and(|parsed| is_ok_true_only(&parsed)),
        _ => false,
    }
}

/// Bundle `r4e(metadata, allowOkTrue)`.
fn tool_metadata_clean(metadata: Option<&Value>, allow_ok_true: bool) -> bool {
    let Some(Value::Object(obj)) = metadata else {
        return true;
    };
    obj.iter().all(|(key, value)| {
        key == "tool"
            || (allow_ok_true && key == "ok" && value == &Value::Bool(true))
            || (allow_ok_true && key == "output" && is_ok_true_only(value))
    })
}

/// Bundle `xC`: a no-op tool call that renders as nothing.
/// Errored calls, real tool names, files, details/errors and
/// any non-"nothing to do" summary all defeat it.
pub fn is_noop_tool_call(message: &VisibleMessage) -> bool {
    let Some(tool) = &message.tool_call else {
        return false;
    };
    if tool.status.as_deref() == Some("errored") {
        return false;
    }
    let meta_tool = |m: &Option<Value>| {
        m.as_ref()
            .and_then(|v| v.get("tool"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    let names: Vec<String> = [
        tool.tool_type.clone(),
        tool.name.clone(),
        meta_tool(&tool.request_metadata),
        meta_tool(&tool.result_metadata),
    ]
    .iter()
    .filter_map(|n| normalize_tool_name(n.as_deref()))
    .collect();
    let has_real = names.iter().any(|n| !is_noop_name(n) && !is_tool_name(n));
    let has_noop = names.iter().any(|n| is_noop_name(n) || is_tool_name(n));
    if has_real
        || !has_noop
        || message.files > 0
        || js_trimmed_nonempty(tool.request_detail.as_deref()).is_some()
        || js_trimmed_nonempty(tool.result_detail.as_deref()).is_some()
        || js_trimmed_nonempty(tool.result_error.as_deref()).is_some()
    {
        return false;
    }
    let summaries: Vec<&str> = [
        tool.summary.as_deref(),
        tool.request_label.as_deref(),
        tool.request_summary.as_deref(),
        tool.result_label.as_deref(),
        tool.result_summary.as_deref(),
    ]
    .into_iter()
    .filter(|s| js_trimmed_nonempty(*s).is_some())
    .flatten()
    .collect();
    if summaries.is_empty() || !summaries.iter().all(|s| is_nothing_to_do_text(s)) {
        return false;
    }
    tool_metadata_clean(tool.request_metadata.as_ref(), false)
        && tool_metadata_clean(tool.result_metadata.as_ref(), true)
}

/// Bundle `W2e(widget, voiceOptionsVisible=true)`.
pub fn widget_visible(widget: &VisibleWidget) -> bool {
    widget_visible_with_voice(widget, true)
}

/// Bundle `W2e(widget, voiceOptionsVisible)`: the
/// `voice_options` kind shows exactly when the caller says so.
pub fn widget_visible_with_voice(
    widget: &VisibleWidget,
    voice_options_visible: bool,
) -> bool {
    match widget.kind.as_str() {
        "hotel_results" | "hotel_results_v2" | "experience_options"
        | "maps_app_navigation_link" | "phone_call" | "payment_handoff"
        | "payment_verification" | "html" | "meeting" | "option"
        | "image_options" | "idea" | "letter" | "node_card"
        | "space_build_completed" | "shared_space" | "shared_game"
        | "idea_group" | "peloton_classes" | "fallback" | "navigation" => true,
        "voice_options" => voice_options_visible,
        "local_map" => widget.scene_count > 0
            || (widget.html_present && widget.local_map_html_valid),
        "marketplace_map" => widget.scene_count > 0,
        // !DLe: terminal shows only with a preview, superseded
        // hides, anything else shows. (Cycle 22D correction:
        // 21D had DLe inverted.)
        "browser_task" => !browser_task_hidden(
            widget.browser_task_status.as_deref(),
            widget.preview_available,
        ),
        _ => false,
    }
}

/// Bundle `G2e(presentation)`.
pub fn presentation_visible(presentation: &VisiblePresentation) -> bool {
    match presentation.kind.as_str() {
        "space_proposal" => presentation.proposal_slug_present,
        "avatar_share" | "file" | "image" | "video" | "audio" | "slides"
        | "text_with_button" | "complimentary_subscription"
        | "external_link" | "shopping_cart" | "shopping_results"
        | "shopping_results_v2" | "professional_consent"
        | "pairing_launcher" => true,
        "generic_list" => presentation.generic_visible,
        "internal_link_action_card" => {
            let connector_action = matches!(
                presentation.action_type.as_deref(),
                Some("connector") | Some("connector_add_account")
            );
            let ads = presentation
                .action_connector_id
                .as_deref()
                .is_some_and(is_ads_connector);
            !(connector_action && ads)
        }
        _ => false,
    }
}


// ---- W2e/G2e data full parse (cycle 22D) ---------------------------
//
// The 21D summary flags are derived here from raw `data` exactly
// as the bundle reads it: `U2e` local-map html, `M2e` space
// proposal, `gC` generic-list items over `nx` connector links,
// `DLe` browser-task hiding. Where the bundle would throw on
// hostile data (missing scene/items/action/proposal/browserTask)
// the port is total: the throw site reads as absent, which is
// invisible for scene/items/proposal and visible for
// browser_task (`DLe(undefined)` is false) and
// internal_link_action_card (no connector action).

/// Bundle `hC`: trimmed non-empty string.
fn hc(v: Option<&Value>) -> Option<String> {
    v.and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// JS `.length` on a JSON value, tolerant: array/string length,
/// an object's numeric `length`, else 0.
fn js_length(v: Option<&Value>) -> usize {
    match v {
        Some(Value::Array(items)) => items.len(),
        Some(Value::String(s)) => s.chars().count(),
        Some(Value::Object(obj)) => obj
            .get("length")
            .and_then(|n| n.as_f64())
            .filter(|n| n.is_finite() && *n > 0.0)
            .map(|n| n as usize)
            .unwrap_or(0),
        _ => 0,
    }
}

/// One `V2e` place from local-map html.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalMapPlace {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub category: Option<String>,
    pub latitude: f64,
    pub longitude: f64,
}

/// Bundle `U2e(html)` result.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalMapData {
    pub places: Vec<LocalMapPlace>,
    pub light_style_url: Option<String>,
    pub dark_style_url: Option<String>,
    pub initial_zoom: Option<f64>,
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Case-insensitive substring search from `from` (ASCII needles).
fn find_ci(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() || from > h.len() - n.len() {
        return None;
    }
    (from..=h.len() - n.len())
        .find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

/// Bundle `N2e`: `<section[^>]*\bdata-local-map-widget\b[^>]*>`
/// (note: no word boundary after `section`, so `<sectionx …>`
/// matches; the attribute needs boundaries on both sides).
fn has_local_map_section(html: &str) -> bool {
    let bytes = html.as_bytes();
    let mut from = 0;
    while let Some(start) = find_ci(html, "<section", from) {
        let tag_end = html[start..]
            .find('>')
            .map(|i| start + i)
            .unwrap_or(html.len());
        let tag = &html[start..tag_end];
        let mut search = 0;
        while let Some(rel) = find_ci(tag, "data-local-map-widget", search) {
            let before_ok = rel == 0 || !is_word_byte(tag.as_bytes()[rel - 1]);
            let after = rel + "data-local-map-widget".len();
            let after_ok = after >= tag.len()
                || !is_word_byte(tag.as_bytes()[after]);
            if before_ok && after_ok {
                return true;
            }
            search = rel + 1;
        }
        if tag_end >= bytes.len() {
            break;
        }
        from = tag_end + 1;
    }
    false
}

/// Bundle `P2e`: `\b(?:const|let|var)\s+places\s*=\s*(\[[\s\S]*?\])\s*;`
/// — lazy capture: the first `]` followed by optional whitespace
/// and `;` ends it; a JSON failure does not retry longer.
fn places_json_text(html: &str) -> Option<&str> {
    let bytes = html.as_bytes();
    // Earliest match wins, whichever keyword it uses.
    for start in 0..bytes.len() {
        if start > 0 && is_word_byte(bytes[start - 1]) {
            continue;
        }
        let Some(keyword) = ["const", "let", "var"]
            .iter()
            .find(|kw| find_ci(html, kw, start) == Some(start))
        else {
            continue;
        };
        let mut i = start + keyword.len();
        if i >= bytes.len() || !bytes[i].is_ascii_whitespace() {
            continue;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if find_ci(html, "places", i) != Some(i) {
            continue;
        }
        i += "places".len();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'[' {
            continue;
        }
        // Lazy: try each `]` in order.
        let mut j = i + 1;
        while j < bytes.len() {
            if bytes[j] == b']' {
                let mut k = j + 1;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b';' {
                    return Some(&html[i..=j]);
                }
            }
            j += 1;
        }
        return None;
    }
    None
}

/// JS `Number.parseFloat` prefix parse.
fn js_parse_float(s: &str) -> f64 {
    let t = s.trim_start();
    let bytes = t.as_bytes();
    let mut i = 0;
    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
        i += 1;
    }
    if t[i..].starts_with("Infinity") {
        return if t.starts_with('-') {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    let start = i;
    let mut digits = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
        digits = true;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
            digits = true;
        }
    }
    if !digits {
        return f64::NAN;
    }
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        let mut j = i + 1;
        if j < bytes.len() && matches!(bytes[j], b'+' | b'-') {
            j += 1;
        }
        let exp_start = j;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j > exp_start {
            i = j;
        }
    }
    let _ = start;
    t[..i].parse::<f64>().unwrap_or(f64::NAN)
}

/// `\b<attr>\s*=\s*"([^"]*)"` first match, `hC`-trimmed.
fn html_attr(html: &str, attr: &str) -> Option<String> {
    let bytes = html.as_bytes();
    let mut from = 0;
    while let Some(start) = find_ci(html, attr, from) {
        from = start + 1;
        if start > 0 && is_word_byte(bytes[start - 1]) {
            continue;
        }
        let mut i = start + attr.len();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            continue;
        }
        let value_start = i + 1;
        let value_end = html[value_start..].find('"')? + value_start;
        return hc(Some(&Value::String(
            html[value_start..value_end].to_string(),
        )));
    }
    None
}

/// Bundle `U2e(html)`: local-map section with at least one valid
/// place (`V2e`: trimmed name, finite latitude/longitude).
pub fn parse_local_map_html(html: &str) -> Option<LocalMapData> {
    if !has_local_map_section(html) {
        return None;
    }
    let mut places = Vec::new();
    if let Some(text) = places_json_text(html) {
        // serde_json reads 1e999 as infinity, like JSON.parse;
        // the finite check in V2e then drops that place.
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(text) {
            for (index, item) in items.iter().enumerate() {
                let Some(obj) = item.as_object() else { continue };
                let (Some(name), Some(lat), Some(lon)) = (
                    hc(obj.get("name")),
                    obj.get("latitude").and_then(|v| v.as_f64()),
                    obj.get("longitude").and_then(|v| v.as_f64()),
                ) else {
                    continue;
                };
                if !lat.is_finite() || !lon.is_finite() {
                    continue;
                }
                places.push(LocalMapPlace {
                    id: hc(obj.get("id"))
                        .unwrap_or_else(|| format!("local-map-place-{index}")),
                    name,
                    description: hc(obj.get("description")),
                    category: hc(obj.get("category")),
                    latitude: lat,
                    longitude: lon,
                });
            }
        }
    }
    if places.is_empty() {
        return None;
    }
    let initial_zoom = html_attr(html, "data-initial-zoom")
        .map(|v| js_parse_float(&v))
        .filter(|z| z.is_finite())
        .map(|z| z.clamp(1.0, 20.0));
    Some(LocalMapData {
        places,
        light_style_url: html_attr(html, "data-style-url"),
        dark_style_url: html_attr(html, "data-dark-style-url"),
        initial_zoom,
    })
}

/// JS `String(v)` for JSON values (M2e description).
fn js_string(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => match n.as_f64() {
            Some(x) if x == 0.0 => "0".to_string(),
            Some(x) if x.fract() == 0.0 && x.abs() < 1e21 => {
                format!("{}", x as i64)
            }
            Some(x) if x.abs() >= 1e21 || (x != 0.0 && x.abs() < 1e-6) => {
                let s = format!("{x:e}");
                match s.split_once('e') {
                    Some((mant, exp)) => {
                        let exp: i64 = exp.parse().unwrap_or(0);
                        format!(
                            "{mant}e{}{}",
                            if exp >= 0 { "+" } else { "-" },
                            exp.abs()
                        )
                    }
                    None => s,
                }
            }
            _ => n.to_string(),
        },
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(|item| {
                if item.is_null() {
                    String::new()
                } else {
                    js_string(item)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

/// Bundle `M2e(proposal)` result.
#[derive(Debug, Clone, PartialEq)]
pub struct SpaceProposal {
    pub name: String,
    pub slug: Option<String>,
    pub description: String,
    pub features: Vec<String>,
    pub image_url: Option<String>,
    pub proposal_state: String,
    pub superseded_by: Option<String>,
    pub construction_status: Option<String>,
}

/// Bundle `A2e` construction-status mapping.
fn construction_status(v: Option<&Value>) -> Option<String> {
    let mapped = match v.and_then(|v| v.as_str())? {
        "constructing" | "BUILDING" => "constructing",
        "succeeded" | "READY" => "succeeded",
        "failed" | "FAILED" => "failed",
        "interrupted" | "INTERRUPTED" => "interrupted",
        "updating" | "UPDATING" => "updating",
        _ => return None,
    };
    Some(mapped.to_string())
}

/// Bundle `M2e(proposal)`. A non-object proposal reads as empty
/// (the bundle throws; slug stays absent, so G2e hides it).
pub fn parse_space_proposal(proposal: &Value) -> SpaceProposal {
    let empty = Map::new();
    let obj = proposal.as_object().unwrap_or(&empty);
    let description = match obj.get("description") {
        None | Some(Value::Null) => String::new(),
        Some(v) => js_string(v),
    };
    let status_raw = match obj.get("construction_status") {
        None | Some(Value::Null) => obj.get("build_status"),
        some => some,
    };
    SpaceProposal {
        name: hc(obj.get("name")).unwrap_or_else(|| "New Artifact".into()),
        slug: hc(obj.get("slug")),
        description,
        features: obj
            .get("features")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|f| f.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        image_url: obj
            .get("image_url")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        proposal_state: if obj.get("proposal_state")
            == Some(&Value::String("superseded".into()))
        {
            "superseded".into()
        } else {
            "active".into()
        },
        superseded_by: hc(obj.get("superseded_by_presentation_id")),
        construction_status: construction_status(status_raw),
    }
}

/// Bundle `tx`: ads connector id (`ads_mcp`/`meta_ads` after
/// trim/lowercase/`-`→`_`).
pub fn is_ads_connector(id: &str) -> bool {
    matches!(
        id.trim().to_lowercase().replace('-', "_").as_str(),
        "ads_mcp" | "meta_ads"
    )
}

/// Bundle `nx(url)` result.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectorLink {
    pub action: String,
    pub id: String,
    pub account_id: Option<String>,
}

/// Bundle `Ch()` origins: production hosts + localhost 3000–3005
/// (the bundle's `NEXT_PUBLIC_APP_URL` is empty).
const CONNECTOR_ORIGINS: &[&str] = &[
    "https://hatch.ecto1.ai",
    "https://hatch.club",
    "https://hatch.meta.ai",
    "https://agent.meta.ai",
    "https://muse.ai",
    "https://production.museai.com",
    "http://localhost:3000",
    "http://localhost:3001",
    "http://localhost:3002",
    "http://localhost:3003",
    "http://localhost:3004",
    "http://localhost:3005",
];

struct SplitUrl {
    origin: String,
    username: String,
    password: String,
    pathname: String,
    search: String,
    hash: String,
}

/// WHATWG dot-segment removal (incl. `%2e` spellings).
fn normalize_path(path: &str) -> String {
    if path.is_empty() {
        return "/".into();
    }
    let lower = path.to_lowercase();
    let trailing = path.ends_with('/')
        || lower.ends_with("/.")
        || lower.ends_with("/..")
        || lower.ends_with("/%2e")
        || lower.ends_with("/.%2e")
        || lower.ends_with("/%2e.")
        || lower.ends_with("/%2e%2e");
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg.to_lowercase().as_str() {
            "" | "." | "%2e" => {}
            ".." | ".%2e" | "%2e." | "%2e%2e" => {
                out.pop();
            }
            _ => out.push(seg),
        }
    }
    let mut res = format!("/{}", out.join("/"));
    if trailing && !res.ends_with('/') {
        res.push('/');
    }
    res
}

/// WHATWG-ish URL split for the shapes `nx` reads: C0/space
/// trim, tab/newline removal, backslash as slash in special
/// schemes, lowercased scheme/host, default port dropped.
fn split_url(url: &str) -> Option<SplitUrl> {
    let cleaned: String = url
        .trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let (scheme_raw, rest_raw) = cleaned.split_once(':')?;
    if scheme_raw.is_empty()
        || !scheme_raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        || !scheme_raw.chars().next()?.is_ascii_alphabetic()
    {
        return None;
    }
    let scheme = scheme_raw.to_lowercase();
    let rest_owned;
    let rest = if matches!(scheme.as_str(), "http" | "https" | "ws" | "wss" | "ftp" | "file")
    {
        rest_owned = rest_raw.replace('\\', "/");
        &rest_owned
    } else {
        rest_raw
    };
    let rest = rest.strip_prefix("//")?;
    let auth_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    let (username, password, host_port) = match authority.rsplit_once('@') {
        Some((userinfo, host_port)) => {
            let (user, pass) = userinfo.split_once(':').unwrap_or((userinfo, ""));
            (user.to_string(), pass.to_string(), host_port)
        }
        None => (String::new(), String::new(), authority),
    };
    let (host_raw, port) = match host_port.split_once(':') {
        Some((host, port_raw)) => {
            if port_raw.is_empty() || !port_raw.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port: u32 = port_raw.parse().ok()?;
            let port = if matches!((scheme.as_str(), port), ("https", 443) | ("http", 80)) {
                None
            } else {
                Some(port)
            };
            (host, port)
        }
        None => (host_port, None),
    };
    if host_raw.is_empty() || host_raw.contains(' ') {
        return None;
    }
    let host = host_raw.to_lowercase();
    let (tail, hash) = match tail.split_once('#') {
        Some((before, after)) => (before, format!("#{after}")),
        None => (tail, String::new()),
    };
    let (path, search) = match tail.split_once('?') {
        Some((before, after)) => (before, format!("?{after}")),
        None => (tail, String::new()),
    };
    Some(SplitUrl {
        origin: match port {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        },
        username,
        password,
        pathname: normalize_path(path),
        search,
        hash,
    })
}

fn is_wallet_path(path: &str) -> bool {
    matches!(
        path.trim_end_matches('/'),
        "/connectors/connect/muse-wallet" | "/connectors/connect/muse_wallet"
    )
}

/// Bundle `eJe`: muse-wallet connect URL (relative or own origin).
fn is_wallet_url(url: &str) -> bool {
    if url.starts_with('/') && !url.starts_with("//") {
        let path = url.split(['?', '#']).next().unwrap_or("");
        return is_wallet_path(path);
    }
    match split_url(url) {
        Some(parts) => {
            CONNECTOR_ORIGINS.contains(&parts.origin.as_str())
                && parts.username.is_empty()
                && parts.password.is_empty()
                && is_wallet_path(&parts.pathname)
        }
        None => false,
    }
}

/// `decodeURIComponent`: bad escapes / invalid UTF-8 refuse.
fn decode_component(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Bundle `Gb`: connector id grammar for reconnect.
fn valid_reconnect_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().any(|b| b.is_ascii_alphanumeric())
        && id.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Bundle `Wb`: reconnect account id grammar.
fn valid_account_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id != "."
        && id != ".."
        && id.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Bundle `nx(url)`: connector connect/disconnect/add-account/
/// reconnect link on an own origin; wallet links excluded.
pub fn connector_link(url: &str) -> Option<ConnectorLink> {
    if is_wallet_url(url) {
        return None;
    }
    let parts = split_url(url)?;
    if !CONNECTOR_ORIGINS.contains(&parts.origin.as_str())
        || !parts.username.is_empty()
        || !parts.password.is_empty()
    {
        return None;
    }
    // Raw path capture `/^[a-z]+:\/\/[^/?#]+([^?#]*)/i` on the
    // original string (fails for backslash/leading-space forms).
    let raw_path = (|| {
        let scheme_end = url.find("://")?;
        let scheme = &url[..scheme_end];
        if scheme.is_empty()
            || !scheme.bytes().all(|b| b.is_ascii_alphabetic())
        {
            return None;
        }
        let after = &url[scheme_end + 3..];
        let auth_end = after.find(['/', '?', '#']).unwrap_or(after.len());
        if auth_end == 0 {
            return None;
        }
        let tail = &after[auth_end..];
        let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
        Some(&tail[..path_end])
    })();
    if let Some(raw) = raw_path {
        if let Some(rest) = raw.strip_prefix("/connectors/reconnect/") {
            if !parts.search.is_empty()
                || !parts.hash.is_empty()
                || raw != parts.pathname
            {
                return None;
            }
            let (id, account) = match rest.split_once('/') {
                Some((id, account)) => {
                    if account.contains('/') {
                        return None;
                    }
                    (id, Some(account))
                }
                None => (rest, None),
            };
            if !valid_reconnect_id(id)
                || account.is_some_and(|a| !valid_account_id(a))
            {
                return None;
            }
            return Some(ConnectorLink {
                action: "reconnect".into(),
                id: id.to_string(),
                account_id: account.map(str::to_string),
            });
        }
    }
    let path = parts.pathname.trim_end_matches('/');
    if path == "/connect/consent" {
        let service = parts.search[1.min(parts.search.len())..]
            .split('&')
            .find_map(|pair| {
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                (decode_component(&key.replace('+', " ")).as_deref()
                    == Some("service"))
                .then(|| decode_component(&value.replace('+', " ")))
                .flatten()
            });
        return (service.as_deref() == Some("meta_business")).then(|| {
            ConnectorLink {
                action: "connect".into(),
                id: "meta_business".into(),
                account_id: None,
            }
        });
    }
    if let Some(rest) = path.strip_prefix("/connectors/") {
        if let Some(id_raw) = rest.strip_suffix("/accounts/link") {
            if id_raw.contains('/') || !parts.search.is_empty()
                || !parts.hash.is_empty()
            {
                return None;
            }
            let id = decode_component(id_raw).filter(|id| !id.is_empty())?;
            return Some(ConnectorLink {
                action: "add_account".into(),
                id,
                account_id: None,
            });
        }
        for action in ["connect", "disconnect"] {
            if let Some(id_raw) = rest.strip_prefix(&format!("{action}/")) {
                if id_raw.contains('/') {
                    return None;
                }
                let id = decode_component(id_raw).filter(|id| !id.is_empty())?;
                return Some(ConnectorLink {
                    action: action.into(),
                    id,
                    account_id: None,
                });
            }
        }
    }
    None
}

/// Bundle `gC(item)`: a generic-list item that renders (non-link,
/// no url, unparseable url, or a non-ads connector link).
pub fn generic_item_visible(item: &Value) -> bool {
    let Some(obj) = item.as_object() else {
        return true;
    };
    if obj.get("kind") != Some(&Value::String("link".into())) {
        return true;
    }
    match obj.get("url") {
        None | Some(Value::Null) => true,
        Some(Value::String(url)) => connector_link(url)
            .is_none_or(|link| !is_ads_connector(&link.id)),
        Some(_) => true,
    }
}

/// Bundle `G2e` generic_list leg: any visible item, or a
/// visible moreItem carrying a flight id (`flight?.id != null`,
/// so `0`/`false`/`""` count). Non-array `items` reads absent.
pub fn generic_list_visible(data: &Value) -> bool {
    let Some(obj) = data.as_object() else {
        return false;
    };
    let Some(items) = obj.get("items").and_then(|v| v.as_array()) else {
        return false;
    };
    if items.iter().any(generic_item_visible) {
        return true;
    }
    obj.get("moreItems")
        .and_then(|v| v.as_array())
        .is_some_and(|more| {
            more.iter().any(|item| {
                let flight_id = item
                    .as_object()
                    .and_then(|o| o.get("flight"))
                    .and_then(|f| f.as_object())
                    .and_then(|f| f.get("id"));
                generic_item_visible(item)
                    && flight_id.is_some_and(|id| !id.is_null())
            })
        })
}

/// Bundle `ly`: trim, lowercase, `[_-]+` → single space.
fn ly(status: Option<&str>) -> String {
    let Some(status) = status else {
        return String::new();
    };
    let mut out = String::new();
    let mut prev_space = false;
    for c in status.trim().to_lowercase().chars() {
        if c == '_' || c == '-' {
            if !prev_space {
                out.push(' ');
            }
            prev_space = true;
        } else {
            out.push(c);
            prev_space = false;
        }
    }
    out
}

/// Bundle `DLe`: browser task hidden (terminal without preview,
/// or superseded). `W2e` shows `!DLe`.
fn browser_task_hidden(status: Option<&str>, preview_available: bool) -> bool {
    let status = ly(status);
    if matches!(
        status.as_str(),
        "needs user" | "completed" | "available" | "failed"
            | "disconnected" | "stopped"
    ) {
        !preview_available
    } else {
        status == "superseded"
    }
}

/// Derive the 21D [`VisibleWidget`] summary from raw `data`
/// (bundle `wS`/`TS`/scene listings/browserTask reads).
pub fn visible_widget_from_data(
    kind: &str,
    widget_id: &str,
    data: &Value,
) -> VisibleWidget {
    let empty = Map::new();
    let obj = data.as_object().unwrap_or(&empty);
    let html = obj.get("html").and_then(|v| v.as_str());
    let scene = obj.get("scene").and_then(|v| v.as_object());
    let task = obj.get("browserTask").and_then(|v| v.as_object());
    VisibleWidget {
        kind: kind.to_string(),
        widget_id: widget_id.to_string(),
        html_present: html.is_some_and(|h| !h.is_empty()),
        local_map_html_valid: html
            .is_some_and(|h| parse_local_map_html(h).is_some()),
        scene_count: match kind {
            "local_map" => {
                js_length(scene.and_then(|s| s.get("elements")))
            }
            "marketplace_map" => {
                js_length(scene.and_then(|s| s.get("listings")))
            }
            _ => 0,
        },
        browser_task_status: task
            .and_then(|t| t.get("status"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        preview_available: task
            .and_then(|t| t.get("preview_available"))
            == Some(&Value::Bool(true)),
    }
}

/// Derive the 21D [`VisiblePresentation`] summary from raw
/// `data` (bundle `M2e`/`gC`/`action` reads).
pub fn visible_presentation_from_data(
    kind: &str,
    presentation_id: &str,
    data: &Value,
) -> VisiblePresentation {
    let empty = Map::new();
    let obj = data.as_object().unwrap_or(&empty);
    let action = obj.get("action").and_then(|v| v.as_object());
    VisiblePresentation {
        kind: kind.to_string(),
        presentation_id: presentation_id.to_string(),
        proposal_slug_present: obj
            .get("proposal")
            .is_some_and(|p| parse_space_proposal(p).slug.is_some()),
        generic_visible: generic_list_visible(data),
        action_type: action
            .and_then(|a| a.get("type"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        action_connector_id: action
            .and_then(|a| a.get("connectorId"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
    }
}

/// Bundle `W2e(widget, voiceOptionsVisible)` over raw `data`.
pub fn widget_visible_data(
    kind: &str,
    data: &Value,
    voice_options_visible: bool,
) -> bool {
    widget_visible_with_voice(
        &visible_widget_from_data(kind, "", data),
        voice_options_visible,
    )
}

/// Bundle `G2e(presentation)` over raw `data`.
pub fn presentation_visible_data(kind: &str, data: &Value) -> bool {
    presentation_visible(&visible_presentation_from_data(kind, "", data))
}

/// Bundle `o4e`: any visible widget/presentation.
fn has_visible_attachment(message: &VisibleMessage) -> bool {
    message.widgets.iter().any(widget_visible)
        || message.presentations.iter().any(presentation_visible)
}

/// Bundle `CC`: assistant message carries visible content.
pub fn assistant_has_content(message: &VisibleMessage) -> bool {
    message.role == "assistant"
        && (message.tool_call.is_some()
            || !message.content.trim().is_empty()
            || message.images > 0
            || message.files > 0
            || has_visible_attachment(message)
            || message.generation_status.as_deref() == Some("failed"))
}

/// Bundle `m4e`: assistant row that renders empty (no-op tool
/// or no content) yet carries a server message id.
pub fn is_empty_assistant(message: &VisibleMessage) -> bool {
    message.role == "assistant"
        && message.message_id.is_some()
        && (is_noop_tool_call(message) || !assistant_has_content(message))
}

/// Bundle `Fze`: `[[hatch_widget:<id>]]` refs in content.
pub fn hatch_widget_refs(content: &str) -> Vec<String> {
    let mut refs = Vec::new();
    let mut rest = content;
    while let Some(start) = rest.find("[[hatch_widget:") {
        let after = &rest[start + "[[hatch_widget:".len()..];
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-')));
        let (id, tail) = match end {
            Some(i) => (&after[..i], &after[i..]),
            None => (after, ""),
        };
        if !id.is_empty() && tail.starts_with("]]") {
            refs.push(id.to_string());
            rest = &tail[2..];
        } else {
            rest = after;
        }
    }
    refs
}

fn is_voice_call_activity(message: &VisibleMessage) -> bool {
    message.role == "system" && message.source.as_deref() == Some("voice_call_activity")
}

/// Bundle `s4e`: plain assistant text row eligible for voice
/// transcript de-duplication (`c4e`).
fn is_plain_assistant_text(message: &VisibleMessage) -> bool {
    message.role == "assistant"
        && !message.is_tool_transcript
        && message.tool_call.is_none()
        && !message.is_deleted
        && !message.is_background
        && !message.presentation_carrier
        && message.generation_status.as_deref() != Some("failed")
        && !message.has_delivery
        && !message.content.trim().is_empty()
        && message.companion_full_message_ids == 0
        && message.images == 0
        && message.files == 0
        && message.widgets.is_empty()
        && message.presentations.is_empty()
        && message.placeholders == 0
        && message.product_segments == 0
        && message.resources == 0
}

/// Bundle `SC(messageIds, messagesById)` / `u4e`: visible ids
/// in order. Skips missing rows, voice-transcript duplicates
/// (`c4e`), voice-call-activity system rows and no-op tool
/// calls; a presentation carrier is dropped when its first
/// presentation/widget id was already claimed — including by
/// an inline `[[hatch_widget:…]]` shared-game reference (`a4e`).
/// Duplicate ids in `ids` ride twice, exactly like the bundle
/// (the map lookup is by id, last row wins).
pub fn visible_message_ids(ids: &[String], messages: &[VisibleMessage]) -> Vec<String> {
    use std::collections::{HashMap, HashSet};
    let by_id: HashMap<&str, &VisibleMessage> =
        messages.iter().map(|m| (m.id.as_str(), m)).collect();
    // a4e: shared-game widget ids referenced inline.
    let mut claimed: HashSet<String> = HashSet::new();
    for id in ids {
        let Some(message) = by_id.get(id.as_str()) else { continue };
        if message.presentation_carrier || message.is_deleted {
            continue;
        }
        let game_widgets: Vec<&str> = message
            .widgets
            .iter()
            .filter(|w| w.kind == "shared_game")
            .map(|w| w.widget_id.as_str())
            .collect();
        if game_widgets.is_empty() {
            continue;
        }
        let refs: HashSet<String> = hatch_widget_refs(&message.content).into_iter().collect();
        for widget_id in game_widgets {
            if refs.contains(widget_id) {
                claimed.insert(widget_id.to_string());
            }
        }
    }
    // c4e: voice transcript duplicates (audio row -> delegate row).
    let mut voice_duplicates: HashSet<String> = HashSet::new();
    {
        let mut after_user = false;
        // reply_to -> content -> stack of audio row ids
        let mut by_reply: HashMap<String, HashMap<String, Vec<String>>> = HashMap::new();
        let mut by_content: HashMap<String, Vec<String>> = HashMap::new();
        for id in ids {
            let Some(message) = by_id.get(id.as_str()) else { continue };
            let is_user = message.role == "user";
            let is_voice_system = message.role == "system"
                && (is_voice_call_activity(message)
                    || message.source.as_deref() == Some("voice_call_summary"));
            if is_user || is_voice_system {
                after_user = is_user;
                by_reply.clear();
                by_content.clear();
                continue;
            }
            if !is_plain_assistant_text(message) {
                continue;
            }
            let content = message.content.trim_end().to_string();
            match message.source.as_deref() {
                Some("runtime.voice_audio") => match &message.reply_to_message_id {
                    None => {
                        if after_user {
                            by_content.entry(content).or_default().push(id.clone());
                        }
                    }
                    Some(reply) => {
                        by_reply
                            .entry(reply.clone())
                            .or_default()
                            .entry(content)
                            .or_default()
                            .push(id.clone());
                    }
                },
                Some("runtime.voice_direct_speech")
                | Some("runtime.voice_delegate_bridge") => {
                    if message.is_text_streaming {
                        continue;
                    }
                    let matched = match &message.reply_to_message_id {
                        None => {
                            if after_user {
                                by_content.get_mut(&content).and_then(|s| s.pop())
                            } else {
                                None
                            }
                        }
                        Some(reply) => by_reply
                            .get_mut(reply)
                            .and_then(|m| m.get_mut(&content))
                            .and_then(|s| s.pop()),
                    };
                    if let Some(audio_id) = matched {
                        voice_duplicates.insert(audio_id);
                    }
                }
                _ => {}
            }
        }
    }
    // u4e proper, reverse with carrier de-duplication.
    let mut visible: Vec<String> = Vec::new();
    for id in ids.iter().rev() {
        let Some(message) = by_id.get(id.as_str()) else { continue };
        if voice_duplicates.contains(id)
            || is_voice_call_activity(message)
            || is_noop_tool_call(message)
        {
            continue;
        }
        if message.presentation_carrier {
            let carrier_key = message
                .presentations
                .first()
                .map(|p| p.presentation_id.clone())
                .or_else(|| message.widgets.first().map(|w| w.widget_id.clone()));
            if let Some(key) = carrier_key {
                if claimed.contains(&key) {
                    continue;
                }
                claimed.insert(key);
            }
        }
        visible.push(id.clone());
    }
    visible.reverse();
    visible
}

/// Bundle `HHn`: local main-chat unread count. No last-seen
/// stamp (absent, 0 or NaN — JS falsy) counts 0; over visible
/// rows only, streaming/background and user/system rows never
/// count, an empty assistant row (`m4e`) never counts even
/// when newer, everything else counts when strictly newer
/// than the stamp.
pub fn local_unread_count(
    ids: &[String],
    messages: &[VisibleMessage],
    last_seen_timestamp: Option<f64>,
) -> usize {
    let Some(last_seen) = last_seen_timestamp.filter(|t| *t != 0.0 && !t.is_nan()) else {
        return 0;
    };
    let by_id: std::collections::HashMap<&str, &VisibleMessage> =
        messages.iter().map(|m| (m.id.as_str(), m)).collect();
    visible_message_ids(ids, messages)
        .iter()
        .filter_map(|id| by_id.get(id.as_str()))
        .filter(|message| {
            !message.is_text_streaming
                && !message.is_background
                && message.role != "user"
                && message.role != "system"
                && !is_empty_assistant(message)
                && message.created_at > last_seen
        })
        .count()
}

/// Bundle `W7e` (`chat/markMessagesSeen`): the stamp advances
/// to the newest `createdAt` over ALL rows (not only visible),
/// skipping streaming and empty-assistant rows; monotonic —
/// never moves backwards, unchanged when nothing qualifies.
pub fn mark_messages_seen(
    ids: &[String],
    messages: &[VisibleMessage],
    last_seen_timestamp: Option<f64>,
) -> Option<f64> {
    let by_id: std::collections::HashMap<&str, &VisibleMessage> =
        messages.iter().map(|m| (m.id.as_str(), m)).collect();
    let mut newest: Option<f64> = None;
    for id in ids.iter().rev() {
        let Some(message) = by_id.get(id.as_str()) else { continue };
        if message.is_text_streaming || is_empty_assistant(message) {
            continue;
        }
        // JS: (t==null || createdAt>t) && (t=createdAt); a NaN
        // createdAt poisons t exactly like the bundle.
        if newest.is_none_or(|t| message.created_at > t) {
            newest = Some(message.created_at);
        }
    }
    match newest {
        Some(t) if t != 0.0 && !t.is_nan() => match last_seen_timestamp {
            Some(current) if t <= current => Some(current),
            _ => Some(t),
        },
        _ => last_seen_timestamp,
    }
}

/// Bundle `G7e` (`chat/setLastSeenTimestamp`): monotonic set.
pub fn set_last_seen_timestamp(current: Option<f64>, stamp: f64) -> Option<f64> {
    match current {
        Some(existing) if existing >= stamp => Some(existing),
        _ => Some(stamp),
    }
}

/// Bundle `K7e` (`chat/restoreLastSeenTimestamp`): stamp from
/// the last row's `createdAt`, monotonic; empty list is a no-op.
pub fn restore_last_seen_timestamp(
    ids: &[String],
    messages: &[VisibleMessage],
    current: Option<f64>,
) -> Option<f64> {
    let last = ids.last()?;
    let message = messages.iter().rev().find(|m| &m.id == last)?;
    match current {
        Some(existing) if existing >= message.created_at => Some(existing),
        _ => Some(message.created_at),
    }
}

// ---- context data internals (cycle 21D, bundle LFn producers) ------

/// Bundle `LFn` slots in order. `connection_permission` rides
/// only when it is a typed context item (`"type" in t`); a raw
/// target object is NOT a context item — it becomes
/// `product_request.connection_permission` instead (`xLn`).
#[derive(Clone, PartialEq, Default)]
pub struct ContextSlots {
    pub artifact_annotations: Option<ContextItem>,
    pub media_preset: Option<ContextItem>,
    pub browser_tab: Option<ContextItem>,
    pub connection_permission: Option<Value>,
    pub media_edit_context: Option<ContextItem>,
    pub media_edit_trim_context: Option<ContextItem>,
}

impl std::fmt::Debug for ContextSlots {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextSlots")
            .field("artifact_annotations", &self.artifact_annotations.is_some())
            .field("media_preset", &self.media_preset.is_some())
            .field("browser_tab", &self.browser_tab.is_some())
            .field("connection_permission", &self.connection_permission.is_some())
            .field("media_edit_context", &self.media_edit_context.is_some())
            .field("media_edit_trim_context", &self.media_edit_trim_context.is_some())
            .finish()
    }
}

/// Bundle `LFn`: slot order, nulls filtered.
pub fn assemble_context_items(slots: &ContextSlots) -> Vec<ContextItem> {
    let connection = slots
        .connection_permission
        .as_ref()
        .filter(|v| v.get("type").is_some())
        .and_then(|v| {
            Some(ContextItem {
                context_type: v.get("context_type")?.as_str()?.to_string(),
                data: v.get("data")?.clone(),
            })
        });
    [
        slots.artifact_annotations.clone(),
        slots.media_preset.clone(),
        slots.browser_tab.clone(),
        connection,
        slots.media_edit_context.clone(),
        slots.media_edit_trim_context.clone(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Bundle `xLn`: raw connection-permission target and space
/// requests ride as `product_request`, never as context items;
/// a typed connection item rides as context only. Returns the
/// params fragment (`{}` when neither applies; connection
/// wins over space, exactly like the bundle ternary).
pub fn product_request_params(
    connection_permission: Option<&Value>,
    space_request: Option<&Value>,
) -> Value {
    match connection_permission {
        Some(target) if target.get("type").is_none() => {
            json!({"product_request": {"connection_permission": target}})
        }
        Some(_) => json!({}),
        None => match space_request {
            Some(space) => json!({"product_request": {"space": space}}),
            None => json!({}),
        },
    }
}

/// Connection-permission edit item (bundle connections flow):
/// `product_context` with the fixed entrypoint.
pub fn connection_permission_edit_item(connection_id: &str, rule_id: &str) -> ContextItem {
    ContextItem {
        context_type: "product_context".to_string(),
        data: json!({
            "entrypoint": "HATCH__CONNECTIONS__EDIT_PERMISSION",
            "params": {"connection_id": connection_id, "rule_id": rule_id},
        }),
    }
}

/// Bundle media-preset id grammar (announcement validator):
/// `^[a-zA-Z0-9_-]{1,128}(@[1-9]\d{0,8})?$`.
pub fn valid_media_preset_id(preset_id: &str) -> bool {
    let (base, version) = match preset_id.split_once('@') {
        Some((base, version)) => (base, Some(version)),
        None => (preset_id, None),
    };
    if base.is_empty()
        || base.chars().count() > 128
        || !base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return false;
    }
    match version {
        None => true,
        Some(version) => {
            !version.is_empty()
                && version.len() <= 9
                && version.starts_with(|c: char| ('1'..='9').contains(&c))
                && version.chars().all(|c| c.is_ascii_digit())
        }
    }
}

/// `media_preset` context item; `None` when the id fails the
/// bundle grammar (the announcement validator drops the page).
pub fn media_preset_item(preset_id: &str) -> Option<ContextItem> {
    valid_media_preset_id(preset_id).then(|| ContextItem {
        context_type: "media_preset".to_string(),
        data: json!({"preset_id": preset_id}),
    })
}

/// Space-element annotation input (bundle `it` validator caps:
/// tag 64, entityId 512, descriptor 1024, text 201, label 80,
/// domPath 8192, documentTitle 200; rect finite, w/h >= 0).
#[derive(Debug, Clone, PartialEq)]
pub struct SpaceElement {
    pub tag: String,
    pub entity_id: String,
    pub descriptor: String,
    pub text: String,
    pub label: String,
    pub dom_path: String,
    pub document_title: String,
    pub rect_x: f64,
    pub rect_y: f64,
    pub rect_width: f64,
    pub rect_height: f64,
}

/// Bundle `it`/`at`: parse a picked-element payload, `None`
/// on any cap/shape violation (JS string length = UTF-16
/// units; chars are the honest proxy, as elsewhere).
pub fn parse_space_element(payload: &Value) -> Option<SpaceElement> {
    let capped = |key: &str, cap: usize| -> Option<String> {
        let text = payload.get(key)?.as_str()?;
        (text.chars().count() <= cap).then(|| text.to_string())
    };
    let rect = payload.get("rect")?;
    let finite = |key: &str| rect.get(key)?.as_f64().filter(|n| n.is_finite());
    let element = SpaceElement {
        tag: capped("tag", 64)?,
        entity_id: capped("entityId", 512)?,
        descriptor: capped("descriptor", 1024)?,
        text: capped("text", 201)?,
        label: capped("label", 80)?,
        dom_path: capped("domPath", 8192)?,
        document_title: capped("documentTitle", 200)?,
        rect_x: finite("x")?,
        rect_y: finite("y")?,
        rect_width: finite("width")?,
        rect_height: finite("height")?,
    };
    if element.tag.is_empty() || element.rect_width < 0.0 || element.rect_height < 0.0 {
        return None;
    }
    Some(element)
}

fn js_round(value: f64) -> i64 {
    // Math.round: half toward +infinity.
    (value + 0.5).floor() as i64
}

/// Bundle `lt`: `artifact_annotations` item for one picked
/// element. Annotation text is whitespace-collapsed, trimmed
/// and cut to 200 chars, omitted when empty; point/rect and
/// viewport round like `Math.round`.
pub fn artifact_annotation_item(
    artifact_slug: &str,
    element: &SpaceElement,
    point_x: f64,
    point_y: f64,
    viewport_width: f64,
    viewport_height: f64,
) -> ContextItem {
    let collapsed: String = element
        .text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(200)
        .collect();
    let mut annotation = Map::new();
    annotation.insert("element".into(), json!(element.descriptor));
    annotation.insert("path".into(), json!(element.dom_path));
    if !collapsed.is_empty() {
        annotation.insert("text".into(), json!(collapsed));
    }
    annotation.insert(
        "point".into(),
        json!({"x": js_round(point_x), "y": js_round(point_y)}),
    );
    annotation.insert(
        "rect".into(),
        json!({
            "x": js_round(element.rect_x),
            "y": js_round(element.rect_y),
            "width": js_round(element.rect_width),
            "height": js_round(element.rect_height),
        }),
    );
    ContextItem {
        context_type: "artifact_annotations".to_string(),
        data: json!({
            "artifact_slug": artifact_slug,
            "viewport": {
                "width": js_round(viewport_width),
                "height": js_round(viewport_height),
            },
            "annotations": [Value::Object(annotation)],
        }),
    }
}

/// One media-edit note (bundle composer edit rows). `time_ms`
/// marks a video timestamp note, `x`/`y` an image pin.
#[derive(Clone, PartialEq, Default)]
pub struct MediaEditNote {
    pub id: String,
    pub text: String,
    pub status: Option<String>,
    pub time_ms: Option<f64>,
    pub x: Option<f64>,
    pub y: Option<f64>,
}

impl std::fmt::Debug for MediaEditNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaEditNote")
            .field("id", &self.id)
            .field("text_len", &self.text.len())
            .finish()
    }
}

/// Bundle `OFn`: keep notes with text, the active note, or a
/// note carrying attachments; the active note becomes saved.
pub fn filter_media_edit_notes(
    notes: &[MediaEditNote],
    active_id: Option<&str>,
    attachment_ids: &[String],
) -> Vec<MediaEditNote> {
    notes
        .iter()
        .filter(|note| {
            Some(note.id.as_str()) != active_id
                || !note.text.trim().is_empty()
                || attachment_ids.contains(&note.id)
        })
        .map(|note| {
            let mut note = note.clone();
            if Some(note.id.as_str()) == active_id {
                note.status = Some("saved".to_string());
            }
            note
        })
        .collect()
}

/// Bundle `kFn`: numbered notes (text, active, or attached).
pub fn numbered_media_edit_notes(
    notes: &[MediaEditNote],
    active_id: Option<&str>,
    attachment_ids: &[String],
) -> Vec<(usize, MediaEditNote)> {
    notes
        .iter()
        .filter(|note| {
            !note.text.trim().is_empty()
                || Some(note.id.as_str()) == active_id
                || attachment_ids.contains(&note.id)
        })
        .cloned()
        .enumerate()
        .map(|(i, note)| (i + 1, note))
        .collect()
}

/// Bundle `EW`: `m:ss` / `h:mm:ss` from milliseconds,
/// clamped at 0, floored to whole seconds.
pub fn format_media_time(ms: f64) -> String {
    let total = ((ms / 1000.0).floor() as i64).max(0);
    let minutes = total / 60;
    let seconds = total % 60;
    if minutes < 60 {
        format!("{minutes}:{seconds:02}")
    } else {
        format!("{}:{:02}:{seconds:02}", minutes / 60, minutes % 60)
    }
}

/// Bundle `AFn`: numbered edit text (note text collapsed to
/// one line, else attachment names), then the free text.
pub fn media_edit_text(
    free_text: &str,
    notes: &[MediaEditNote],
    attachment_names: &[(String, Vec<String>)],
) -> String {
    let attached: Vec<String> = attachment_names
        .iter()
        .filter(|(_, names)| !names.is_empty())
        .map(|(id, _)| id.clone())
        .collect();
    let numbered = numbered_media_edit_notes(notes, None, &attached);
    let lines: Vec<String> = numbered
        .iter()
        .map(|(number, note)| {
            let collapsed = note
                .text
                .trim()
                .split(['\r', '\n', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}'])
                .collect::<Vec<_>>()
                .join(" ");
            let body = if !collapsed.is_empty() {
                collapsed
            } else {
                attachment_names
                    .iter()
                    .find(|(id, _)| id == &note.id)
                    .map(|(_, names)| names.join(", "))
                    .unwrap_or_default()
            };
            let stamp = note
                .time_ms
                .map(|ms| format!("{}: ", format_media_time(ms)))
                .unwrap_or_default();
            format!("{number}. {stamp}{body}")
        })
        .collect();
    [lines.join("\n"), free_text.trim().to_string()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

pub const VIDEO_TRIM_DESCRIPTION: &str = "The part of the video the user chose to keep: start_ms is the new start and end_ms the new end, as presentation times in milliseconds from the video's start; an absent one is unchanged. The message text rounds them to the nearest second. Use these exact values for those times, but if the text names a different time, follow the text.";
pub const VIDEO_TIMESTAMPS_DESCRIPTION: &str = "Timestamps identify when in the video to apply the matching numbered edits: time_ms is the presentation time of the frame the edit refers to, in milliseconds from the video's start. They are not video content. Do not draw timestamps, numbers, or labels unless explicitly requested.";

/// JS number: integral values serialise without a fraction.
fn json_number(value: f64) -> Value {
    if value.fract() == 0.0 && value.abs() <= 9_007_199_254_740_991.0 {
        json!(value as i64)
    } else {
        json!(value)
    }
}

/// Bundle `MFn(kind, notes, replyPath, attachmentsByNote,
/// trim)`: the media-edit context item. Trim wins for video
/// when present; timestamp notes for video, pins otherwise;
/// a bare reply path becomes an edit-reference item.
pub fn media_edit_context(
    kind: &str,
    notes: &[MediaEditNote],
    reply_path: Option<&str>,
    attachment_paths: &[(String, Vec<String>)],
    trim: Option<&Value>,
) -> Option<ContextItem> {
    if kind == "video" {
        if let Some(trim) = trim {
            let mut data = Map::new();
            data.insert("description".into(), json!(VIDEO_TRIM_DESCRIPTION));
            if let Some(obj) = trim.as_object() {
                for (key, value) in obj {
                    data.insert(key.clone(), value.clone());
                }
            }
            match reply_path {
                None => {
                    data.insert("video_number".into(), json!(1));
                }
                Some(path) => {
                    data.insert("reply_video_path".into(), json!(path));
                }
            }
            return Some(ContextItem {
                context_type: "video_trim_range".to_string(),
                data: Value::Object(data),
            });
        }
    }
    let attached: Vec<String> = attachment_paths
        .iter()
        .filter(|(_, paths)| !paths.is_empty())
        .map(|(id, _)| id.clone())
        .collect();
    let numbered = numbered_media_edit_notes(notes, None, &attached);
    let paths_for = |id: &str| -> Option<Vec<String>> {
        attachment_paths
            .iter()
            .find(|(note_id, paths)| note_id == id && !paths.is_empty())
            .map(|(_, paths)| paths.clone())
    };
    if !numbered.is_empty() && kind == "video" {
        let timestamps: Vec<Value> = numbered
            .iter()
            .map(|(number, note)| {
                let mut row = Map::new();
                row.insert("number".into(), json!(number));
                // Bundle: `"timeMs" in e ? e.timeMs : NaN` —
                // NaN serialises as null on the wire.
                row.insert(
                    "time_ms".into(),
                    note.time_ms.map(json_number).unwrap_or(Value::Null),
                );
                if let Some(paths) = paths_for(&note.id) {
                    row.insert("attachment_paths".into(), json!(paths));
                }
                Value::Object(row)
            })
            .collect();
        let mut data = Map::new();
        data.insert("description".into(), json!(VIDEO_TIMESTAMPS_DESCRIPTION));
        data.insert("time_unit".into(), json!("milliseconds"));
        data.insert("timestamps".into(), Value::Array(timestamps));
        match reply_path {
            None => {
                data.insert("video_number".into(), json!(1));
            }
            Some(path) => {
                data.insert("reply_video_path".into(), json!(path));
            }
        }
        return Some(ContextItem {
            context_type: "video_edit_timestamps".to_string(),
            data: Value::Object(data),
        });
    }
    if !numbered.is_empty() {
        let pins: Vec<Value> = numbered
            .iter()
            .map(|(number, note)| {
                let mut row = Map::new();
                row.insert("number".into(), json!(number));
                row.insert("x".into(), note.x.map(json_number).unwrap_or(Value::Null));
                row.insert("y".into(), note.y.map(json_number).unwrap_or(Value::Null));
                if let Some(paths) = paths_for(&note.id) {
                    row.insert("attachment_paths".into(), json!(paths));
                }
                Value::Object(row)
            })
            .collect();
        let mut data = Map::new();
        data.insert("coordinate_space".into(), json!("normalized_0_1_top_left"));
        data.insert("pins".into(), Value::Array(pins));
        match reply_path {
            None => {
                data.insert("image_number".into(), json!(1));
            }
            Some(path) => {
                data.insert("reply_image_path".into(), json!(path));
            }
        }
        return Some(ContextItem {
            context_type: "image_comment_pins".to_string(),
            data: Value::Object(data),
        });
    }
    reply_path.map(|path| {
        if kind == "image" {
            ContextItem {
                context_type: "image_edit_reference".to_string(),
                data: json!({"reply_image_path": path}),
            }
        } else {
            ContextItem {
                context_type: "video_edit_reference".to_string(),
                data: json!({"reply_video_path": path}),
            }
        }
    })
}

/// Bundle `NFn`: (context, trimContext) pair. A trim item
/// beside timestamp notes keeps both; a lone trim becomes
/// the context; anything else is context-only.
pub fn media_edit_context_pair(
    kind: &str,
    notes: &[MediaEditNote],
    reply_path: Option<&str>,
    attachment_paths: &[(String, Vec<String>)],
    trim: Option<&Value>,
) -> (Option<ContextItem>, Option<ContextItem>) {
    let context = media_edit_context(kind, notes, reply_path, attachment_paths, None);
    let trim_item = trim.and_then(|trim| {
        media_edit_context(kind, &[], reply_path, attachment_paths, Some(trim))
    });
    match trim_item {
        Some(item) if item.context_type == "video_trim_range" => {
            if context
                .as_ref()
                .is_some_and(|c| c.context_type == "video_edit_timestamps")
            {
                (context, Some(item))
            } else {
                (Some(item), None)
            }
        }
        _ => (context, None),
    }
}

fn valid_context_path(path: Option<&Value>) -> bool {
    // Bundle PFn `t`: non-empty and Dx(path) === path.
    path.and_then(|v| v.as_str())
        .is_some_and(|p| !p.is_empty() && existing_media_path(p).as_deref() == Some(p))
}

fn safe_integer_at_least(value: Option<&Value>, min: i64) -> bool {
    value
        .and_then(|v| v.as_f64())
        .is_some_and(|n| n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0 && n >= min as f64)
}

/// Bundle `PFn`: media-edit context validation. `None` is
/// valid; a non-context item or unknown context type is not;
/// descriptions must match verbatim, reply paths must
/// round-trip `Dx`, numbers are sequential from 1, at most
/// 200 rows and 9 attachment paths in total (each 1..=9).
pub fn valid_media_edit_context(item: Option<&ContextItem>) -> bool {
    let Some(item) = item else {
        return true;
    };
    let data = &item.data;
    let reply_or_number = |path_key: &str, number_key: &str| -> bool {
        if data.get(path_key).is_some() {
            valid_context_path(data.get(path_key))
        } else {
            data.get(number_key).and_then(|v| v.as_i64()) == Some(1)
        }
    };
    let attachment_paths_ok = |rows: &[Value]| -> bool {
        let total: usize = rows
            .iter()
            .map(|row| {
                row.get("attachment_paths")
                    .and_then(|v| v.as_array())
                    .map_or(0, |paths| paths.len())
            })
            .sum();
        total <= 9
            && rows.iter().all(|row| match row.get("attachment_paths") {
                None | Some(Value::Null) => true,
                Some(Value::Array(paths)) => {
                    !paths.is_empty()
                        && paths.len() <= 9
                        && paths.iter().all(|p| valid_context_path(Some(p)))
                }
                Some(_) => false,
            })
    };
    match item.context_type.as_str() {
        "video_trim_range" => {
            let start = data.get("start_ms");
            let end = data.get("end_ms");
            data.get("description").and_then(|v| v.as_str())
                == Some(VIDEO_TRIM_DESCRIPTION)
                && reply_or_number("reply_video_path", "video_number")
                && (start.is_some() || end.is_some())
                && start.is_none_or(|v| safe_integer_at_least(Some(v), 0))
                && end.is_none_or(|v| safe_integer_at_least(Some(v), 1))
                && match (
                    start.and_then(|v| v.as_f64()),
                    end.and_then(|v| v.as_f64()),
                ) {
                    (Some(start), Some(end)) => start < end,
                    _ => true,
                }
        }
        "image_edit_reference" => valid_context_path(data.get("reply_image_path")),
        "video_edit_reference" => valid_context_path(data.get("reply_video_path")),
        "video_edit_timestamps" => {
            let Some(rows) = data.get("timestamps").and_then(|v| v.as_array()) else {
                return false;
            };
            data.get("description").and_then(|v| v.as_str())
                == Some(VIDEO_TIMESTAMPS_DESCRIPTION)
                && data.get("time_unit").and_then(|v| v.as_str()) == Some("milliseconds")
                && reply_or_number("reply_video_path", "video_number")
                && !rows.is_empty()
                && rows.len() <= 200
                && attachment_paths_ok(rows)
                && rows.iter().enumerate().all(|(i, row)| {
                    row.get("number").and_then(|v| v.as_i64()) == Some(i as i64 + 1)
                        && safe_integer_at_least(row.get("time_ms"), 0)
                })
        }
        "image_comment_pins" => {
            let Some(rows) = data.get("pins").and_then(|v| v.as_array()) else {
                return false;
            };
            data.get("coordinate_space").and_then(|v| v.as_str())
                == Some("normalized_0_1_top_left")
                && reply_or_number("reply_image_path", "image_number")
                && !rows.is_empty()
                && rows.len() <= 200
                && attachment_paths_ok(rows)
                && rows.iter().enumerate().all(|(i, row)| {
                    let coord = |key: &str| {
                        row.get(key)
                            .and_then(|v| v.as_f64())
                            .is_some_and(|n| n.is_finite() && (0.0..=1.0).contains(&n))
                    };
                    row.get("number").and_then(|v| v.as_i64()) == Some(i as i64 + 1)
                        && coord("x")
                        && coord("y")
                })
        }
        _ => false,
    }
}

/// Bundle `FFn`/`IFn`: true when the send must refuse with
/// "Invalid media edit context" (context checked first).
pub fn media_edit_context_refused(
    context: Option<&ContextItem>,
    trim_context: Option<&ContextItem>,
) -> bool {
    !valid_media_edit_context(context) || !valid_media_edit_context(trim_context)
}

/// `chat.mark_seen` params, bundle-pinned (module docs):
/// exactly `{thread_id}`; `""`/whitespace is refused locally,
/// `"main"` is the main chat. Pure.
pub fn mark_seen_params(thread_id: &str) -> SpikeResult<Value> {
    let thread_id = thread_id.trim();
    if thread_id.is_empty() || thread_id.chars().any(char::is_control) {
        return Err(SpikeError::new(
            "mark_seen_empty_thread",
            "chat.mark_seen",
            "thread_id is empty or carries control characters; nothing sent",
        ));
    }
    Ok(json!({"thread_id": thread_id}))
}

/// One `feed.units.seen` view (bundle `ja` mapping): the wire
/// form is `{views:[{unit_id, timespent_ms, seen_at_ms}]}` and
/// an empty view list is never sent (`Ma` returns early).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedUnitView {
    pub unit_id: String,
    pub timespent_ms: i64,
    pub seen_at_ms: i64,
}

pub fn feed_units_seen_params(views: &[FeedUnitView]) -> SpikeResult<Option<Value>> {
    if views.is_empty() {
        return Ok(None);
    }
    let mut rows = Vec::with_capacity(views.len());
    for view in views {
        if view.unit_id.trim().is_empty() {
            return Err(SpikeError::new(
                "feed_seen_empty_unit",
                "feed.units.seen",
                "unit_id is empty; nothing sent",
            ));
        }
        rows.push(json!({
            "unit_id": view.unit_id.trim(),
            "timespent_ms": view.timespent_ms.max(0),
            "seen_at_ms": view.seen_at_ms.max(0),
        }));
    }
    Ok(Some(json!({"views": rows})))
}

fn record_event_name(record: &Value) -> Option<String> {
    for name in ["event", "type", "kind"] {
        if let Some(v) = record.get(name).and_then(|v| v.as_str()) {
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Envelope nesting cap for the tolerant record readers
/// (cycle 20D): a hostile body nested deeper than this is
/// simply not read further, never a stack overflow.
pub const MAX_RECORD_NESTING: usize = 8;

fn record_delta_text(record: &Value) -> Option<&str> {
    record_delta_text_depth(record, 0)
}

fn record_delta_text_depth(record: &Value, depth: usize) -> Option<&str> {
    if depth > MAX_RECORD_NESTING {
        return None;
    }
    // Direct fields, then one payload/data envelope (the same
    // tolerance history parsing uses; live record shape unproven).
    for name in ["text", "delta", "content", "append"] {
        // Cycle 17D: an empty field does not shadow a later
        // one — the same fall-through event names and message
        // ids already had.
        if let Some(v) = record.get(name).and_then(|v| v.as_str()) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    for name in ["payload", "data", "message"] {
        if let Some(inner) = record.get(name) {
            if let Some(v) = record_delta_text_depth(inner, depth + 1) {
                return Some(v);
            }
        }
    }
    None
}

fn record_message_id(record: &Value) -> Option<String> {
    record_message_id_depth(record, 0)
}

fn record_message_id_depth(record: &Value, depth: usize) -> Option<String> {
    if depth > MAX_RECORD_NESTING {
        return None;
    }
    for name in ["message_id", "messageId", "id"] {
        if let Some(v) = record.get(name).and_then(|v| v.as_str()) {
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    for name in ["result", "payload", "data"] {
        if let Some(inner) = record.get(name) {
            if let Some(v) = record_message_id_depth(inner, depth + 1) {
                return Some(v);
            }
        }
    }
    None
}

/// NDJSON body -> outcome. Pure. A body with bytes but zero
/// parseable records is a named shape stop (key evidence would be
/// invented; the byte count is the honest part). An `ok:false`
/// record is a server rejection, named by its `code` when present
/// (codes are server vocabulary, not message content).
pub fn parse_send_records(body: &[u8]) -> SpikeResult<SendOutcome> {
    let text = String::from_utf8_lossy(body);
    let mut outcome = SendOutcome {
        records: 0,
        malformed_records: 0,
        event_names: Vec::new(),
        delta_text: String::new(),
        message_id: None,
        reply_to_message_id: None,
        session_id: None,
        done: false,
        acked: false,
    };
    // NDJSON lines, or one whole-body JSON value (a compact or
    // pretty envelope `{ok,result:{message_id,...}}` is one
    // record either way; lines of a pretty body are not records).
    let whole: Option<Value> = serde_json::from_str(text.trim()).ok();
    let lines: Vec<&str> = match &whole {
        Some(v) if v.is_object() => vec![text.trim()],
        _ => text.lines().collect(),
    };
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let record: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                outcome.malformed_records += 1;
                continue;
            }
        };
        outcome.records += 1;
        if record.get("ok").and_then(|v| v.as_bool()) == Some(false) {
            // Cycle 14D: the code is server vocabulary only if it
            // is name-shaped; anything else is redacted by length
            // so a hostile body cannot smuggle text into evidence.
            let code = record
                .get("code")
                .and_then(|v| v.as_str())
                .map(crate::live::safe_name)
                .unwrap_or_else(|| "<no code>".to_string());
            return Err(SpikeError::new(
                "send_rejected",
                "chat.stream",
                format!("server answered ok:false code {code}"),
            ));
        }
        if record.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            outcome.acked = true;
        }
        if let Some(name) = record_event_name(&record) {
            if name.contains("message_done") || name == "done" || name.contains("turn_done") {
                outcome.done = true;
            }
            // Cycle 14D: a done record is not a delta even though
            // "delta.message_done" contains "delta" — its text
            // field must not be appended as assistant delta.
            let is_done = name.contains("message_done")
                || name == "done"
                || name.contains("turn_done");
            if !is_done && (name.contains("text_append") || name.contains("delta")) {
                if let Some(delta) = record_delta_text(&record) {
                    outcome.delta_text.push_str(delta);
                }
            }
            outcome.event_names.push(crate::live::safe_name(&name));
        }
        if outcome.message_id.is_none() {
            outcome.message_id = record_message_id(&record);
        }
        // Bundle result fields (top level or under result/data).
        for (slot, key) in [
            (&mut outcome.reply_to_message_id, "reply_to_message_id"),
            (&mut outcome.session_id, "session_id"),
        ] {
            if slot.is_none() {
                *slot = record
                    .get(key)
                    .and_then(|v| v.as_str())
                    .filter(|v| !v.is_empty())
                    .map(str::to_string)
                    .or_else(|| {
                        ["result", "data"].iter().find_map(|w| {
                            record
                                .get(w)
                                .and_then(|inner| inner.get(key))
                                .and_then(|v| v.as_str())
                                .filter(|v| !v.is_empty())
                                .map(str::to_string)
                        })
                    });
            }
        }
    }
    // The bundle's terminal result (message_id beside
    // reply_to_message_id/session_id) is an ack even without
    // ok:true; a bare id record is not.
    if outcome.message_id.is_some()
        && (outcome.reply_to_message_id.is_some() || outcome.session_id.is_some())
    {
        outcome.acked = true;
    }
    if outcome.records == 0 && !body.is_empty() {
        return Err(SpikeError::new(
            "send_stream_shape_unknown_stop",
            "chat.stream",
            format!(
                "no parseable NDJSON records in {} response bytes ({} malformed lines)",
                body.len(),
                outcome.malformed_records
            ),
        ));
    }
    Ok(outcome)
}

/// `chat.unread_count` result -> count, tolerant like the other
/// reads: bare number, or count/unread/unread_count/total field,
/// number or numeric string, negatives clamp to 0.
pub fn parse_unread_count(result: &Value) -> Option<u32> {
    parse_unread_count_depth(result, 0)
}

fn parse_unread_count_depth(result: &Value, depth: usize) -> Option<u32> {
    if depth > MAX_RECORD_NESTING {
        return None;
    }
    fn as_count(v: &Value) -> Option<u32> {
        match v {
            Value::Number(n) => n
                .as_i64()
                .map(|i| i.clamp(0, u32::MAX as i64) as u32)
                .or_else(|| n.as_f64().map(|f| f.clamp(0.0, u32::MAX as f64) as u32)),
            Value::String(s) => {
                let s = s.trim();
                s.parse::<i64>()
                    .ok()
                    .map(|i| i.clamp(0, u32::MAX as i64) as u32)
                    .or_else(|| {
                        s.parse::<u64>()
                            .ok()
                            .map(|u| u.min(u32::MAX as u64) as u32)
                    })
                    .or_else(|| {
                        s.parse::<f64>()
                            .ok()
                            .filter(|f| f.is_finite())
                            .map(|f| f.clamp(0.0, u32::MAX as f64) as u32)
                    })
            }
            Value::Bool(true) => Some(1),
            Value::Bool(false) => Some(0),
            _ => None,
        }
    }
    if let Some(n) = as_count(result) {
        return Some(n);
    }
    let obj = result.as_object()?;
    for name in ["count", "unread_count", "unreadCount", "unread", "total"] {
        if let Some(n) = obj.get(name).and_then(as_count) {
            return Some(n);
        }
    }
    for wrapper in ["result", "data"] {
        if let Some(inner) = obj.get(wrapper) {
            if let Some(n) = parse_unread_count_depth(inner, depth + 1) {
                return Some(n);
            }
        }
    }
    None
}

/// True when the accumulated body already carries the bundle's
/// terminal send result (`reply_to_message_id` or `session_id`
/// beside `message_id`, top level or under result/data): the
/// gateway promise resolves there, deltas ride chat.subscribe,
/// so waiting for end_body would only hang on a subscription
/// stream that stays open.
fn body_has_terminal_result(body: &[u8]) -> bool {
    let Ok(outcome) = parse_send_records(body) else {
        return false;
    };
    outcome.message_id.is_some()
        && (outcome.reply_to_message_id.is_some() || outcome.session_id.is_some())
}

impl NoiseClient {
    /// Subscription-mode call: like `call_raw`, but the answer is
    /// an NDJSON record stream accumulated until `end_body`
    /// (ack head + body chunks), returned as raw bytes for
    /// [`parse_send_records`]. Subscription frames interleaved on
    /// the chat.subscribe stream are dispatched, foreign frames
    /// counted — same demux contract as unary calls.
    fn call_stream_body(
        &mut self,
        built: muse_api::BuiltRequest,
        subscription: &mut SubscriptionState,
        report: &mut SpikeReport,
    ) -> SpikeResult<(i32, Vec<u8>)> {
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
            .map_err(|e| SpikeError::new("protocol", "chat.stream", e.to_string()))?;
        self.stream_ids.push(stream_id);
        self.send_app(service, stream_id, built.verb, &built.path, prepared.headers, prepared.body)?;

        let mut status: Option<i32> = None;
        let mut response_headers = Vec::new();
        let mut body: Vec<u8> = Vec::new();
        loop {
            let frame = self.read_frame()?;
            if frame.stream_id != stream_id {
                if Some(frame.stream_id) == self.sub_stream {
                    self.feed_subscription_frame(frame, subscription, report)?;
                    continue;
                }
                self.note_foreign("chat.stream", &frame)?;
                continue;
            }
            if matches!(frame.kind, ServiceFrameKind::Request(_)) {
                self.note_foreign("chat.stream", &frame)?;
                continue;
            }
            let (chunk, end_body) = match frame.kind {
                ServiceFrameKind::Response(resp) => {
                    status = Some(resp.status);
                    response_headers = resp.headers;
                    (resp.body, resp.end_body)
                }
                ServiceFrameKind::BodyChunk(chunk) => (chunk.data, chunk.end_body),
                ServiceFrameKind::Reset(reset) => {
                    let _ = self.registry.close(stream_id);
                    return Err(SpikeError::new(
                        "reset_received",
                        "chat.stream",
                        format!("stream reset code {:?}", reset.code_enum()),
                    ));
                }
                ServiceFrameKind::Request(_) => unreachable!("noted as foreign above"),
            };
            body.extend_from_slice(&chunk);
            if body.len() > MAX_STREAM_BODY_BYTES {
                let _ = self.registry.close(stream_id);
                return Err(SpikeError::new(
                    "send_stream_too_large_stop",
                    "chat.stream",
                    format!("response body over local guard {MAX_STREAM_BODY_BYTES} bytes"),
                ));
            }
            if end_body || body_has_terminal_result(&body) {
                break;
            }
        }
        let _ = self.registry.close(stream_id);
        let status = status.unwrap_or(0);
        if let Ok(ResponseEncoding::Zstd) = zstd_codec::classify_response_head(
            service,
            status,
            true,
            body.len(),
            &response_headers,
        ) {
            body = zstd_codec::decompress(&body, MAX_STREAM_BODY_BYTES)
                .map_err(|e| SpikeError::new("protocol", "chat.stream", e.to_string()))?;
        }
        Ok((status, body))
    }
}

impl LiveClient {
    /// Send one message via `chat.stream`, bundle-pinned shape
    /// (module docs). Same path live and against the mock.
    pub fn send_message(&mut self, draft: &SendDraft) -> SpikeResult<SendOutcome> {
        crate::step(&mut self.report, "chat.stream");
        let result = self.send_message_inner(draft);
        self.note(&result);
        result
    }

    /// Send with attachments/context items (19D model, 20D
    /// upload execution): outstanding uploads run first
    /// (`fs.write` chunks + staging publish, [`execute_upload`]),
    /// a plan without bytes refuses before the wire, and a
    /// failed upload means nothing is sent. Identical path
    /// live and against the mock; this cycle exercised it
    /// against the mock only, no live send.
    pub fn send_message_items(
        &mut self,
        draft: &SendDraft,
        send_items: &SendItems,
    ) -> SpikeResult<SendOutcome> {
        crate::step(&mut self.report, "chat.stream");
        let result = self.send_message_items_inner(draft, send_items);
        self.note(&result);
        result
    }

    fn send_message_items_inner(
        &mut self,
        draft: &SendDraft,
        send_items: &SendItems,
    ) -> SpikeResult<SendOutcome> {
        let (params, uploads) = plan_send_params(draft, send_items)?;
        // Resolve every upload's bytes before any wire work: a
        // dangling file_ref must never ride, and a half-uploaded
        // set must not precede a local refusal.
        let mut upload_bytes: Vec<Vec<u8>> = Vec::with_capacity(uploads.len());
        for upload in &uploads {
            let attachment = &send_items.attachments[upload.attachment_index];
            let bytes = match &attachment.raw_bytes {
                Some(bytes) => Some(bytes.clone()),
                None if !attachment.data_base64.is_empty() => {
                    base64_decode(&attachment.data_base64)
                }
                None => None,
            };
            match bytes {
                Some(bytes) if bytes.len() as u64 == upload.raw_size => {
                    upload_bytes.push(bytes);
                }
                _ => {
                    return Err(SpikeError::new(
                        "send_upload_data_missing",
                        "chat.stream",
                        format!(
                            "{} attachment upload(s) outstanding without matching raw bytes; nothing sent",
                            uploads.len()
                        ),
                    ));
                }
            }
        }
        for (upload, bytes) in uploads.iter().zip(&upload_bytes) {
            let staging_id = staging_id();
            let mut call = |method: &str, params: &Value| {
                self.fs_upload_call(method, params)
            };
            execute_upload(
                &format!("/{}", upload.path),
                bytes,
                &staging_id,
                &|| false,
                &mut call,
            )?;
        }
        let mut extra = params.as_object().cloned().unwrap_or_default();
        let session_id = extra
            .remove("session_id")
            .and_then(|v| v.as_str().map(str::to_string));
        let timezone = extra
            .remove("timezone")
            .and_then(|v| v.as_str().map(str::to_string));
        let send = muse_api::groups::ChatSendParams {
            hidden_prompt: None,
            session_id,
            client_ip: None,
            timezone,
            metadata: None,
            extra,
        };
        self.send_params_inner(&send)
    }

    /// One fs call for upload execution, through the same
    /// Noise connection; errors map to the bundle `Iv` kinds.
    fn fs_upload_call(
        &mut self,
        method: &str,
        params: &Value,
    ) -> Result<Value, UploadCallError> {
        let opts = self.client.build_options(&[]);
        let text = |key: &str| params.get(key).and_then(|v| v.as_str()).unwrap_or("");
        let flag = |key: &str| params.get(key).and_then(|v| v.as_bool()).unwrap_or(false);
        let built = match method {
            "fs.write" => muse_api::groups::FsWrite {
                path: text("path").to_string(),
                data_base64: Some(text("data_base64").to_string()),
                text: None,
                overwrite: flag("overwrite"),
                append: flag("append"),
                create_parent: flag("create_parent"),
            }
            .build(&opts),
            "fs.stat" => muse_api::groups::fs_stat(text("path"), &opts),
            "fs.rename" => muse_api::groups::fs_rename(
                text("source"),
                text("destination"),
                flag("create_parent"),
                Some(flag("overwrite")),
                &opts,
            ),
            "fs.delete" => {
                muse_api::groups::fs_delete(text("path"), flag("recursive"), &opts)
            }
            _ => {
                return Err(UploadCallError {
                    kind: "unknown".to_string(),
                    message: format!("unmodelled upload method {method}"),
                })
            }
        };
        let built = built.map_err(|e| UploadCallError {
            kind: "unknown".to_string(),
            message: e.to_string(),
        })?;
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result.map_err(|e| UploadCallError {
            kind: match e.kind {
                "ws" | "http" | "reset_received" | "noise" => "network",
                _ => "unknown",
            }
            .to_string(),
            message: e.message,
        })?;
        if status != 200 || value.get("ok").and_then(|v| v.as_bool()) == Some(false) {
            let code = value
                .get("code")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            return Err(UploadCallError {
                kind: if status == 404 || code == "not_found" {
                    "not_found".to_string()
                } else {
                    "server".to_string()
                },
                message: format!("{method} status {status} code {code}"),
            });
        }
        Ok(value.get("result").cloned().unwrap_or(value))
    }

    fn send_message_inner(&mut self, draft: &SendDraft) -> SpikeResult<SendOutcome> {
        // Bundle-pinned shape (module docs): {message, node_id?,
        // capabilities, session_id?, timezone?} via chat.stream.
        // Live and mock run the identical path.
        let send = send_chat_params(draft)?;
        self.send_params_inner(&send)
    }

    fn send_params_inner(
        &mut self,
        send: &muse_api::groups::ChatSendParams,
    ) -> SpikeResult<SendOutcome> {
        let built = muse_api::groups::chat_stream(&send, &self.client.build_options(&[]))
            .map_err(|e| SpikeError::new("registry", "chat.stream", e.to_string()))?;
        let result = self
            .client
            .call_stream_body(built, &mut self.subscription, &mut self.report);
        sync_client_evidence(&mut self.report, &self.client);
        let (status, body) = result?;
        if status != 200 {
            // Body may still carry an ok:false code; parse first so
            // the rejection is named, else status + key names are
            // the evidence (never body text).
            if let Err(e) = parse_send_records(&body) {
                if e.kind == "send_rejected" {
                    return Err(e);
                }
            }
            let keys = serde_json::from_slice::<Value>(&body)
                .map(|v| crate::live::top_level_keys(&v).join(","))
                .unwrap_or_default();
            return Err(SpikeError::new(
                "send_rejected",
                "chat.stream",
                format!(
                    "chat.stream status {status} body_bytes {} top_keys {keys}",
                    body.len()
                ),
            ));
        }
        parse_send_records(&body)
    }

    /// `chat.unread_count` (GET, read-only): allowed live.
    pub fn unread_count(&mut self) -> SpikeResult<u32> {
        crate::step(&mut self.report, "chat.unread_count");
        let result = self.unread_count_inner();
        self.note(&result);
        result
    }

    fn unread_count_inner(&mut self) -> SpikeResult<u32> {
        let built = muse_api::groups::chat_unread_count(&self.client.build_options(&[]))
            .map_err(|e| SpikeError::new("registry", "chat.unread_count", e.to_string()))?;
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result?;
        let result = crate::unwrap_ok("chat.unread_count", status, value)?;
        parse_unread_count(&result).ok_or_else(|| {
            SpikeError::new(
                "unread_shape_unknown_stop",
                "chat.unread_count",
                format!(
                    "no count field recognized; top-level keys: {}",
                    crate::live::top_level_keys(&result).join(",")
                ),
            )
        })
    }

    /// `chat.mark_seen` for one thread, bundle-pinned
    /// `{thread_id}` (module docs; `"main"` = main chat).
    /// Same path live and against the mock; no app caller wires
    /// it yet, and this cycle sent nothing live.
    pub fn mark_seen(&mut self, thread_id: &str) -> SpikeResult<()> {
        crate::step(&mut self.report, "chat.mark_seen");
        let result = self.mark_seen_inner(thread_id);
        self.note(&result);
        result
    }

    fn mark_seen_inner(&mut self, thread_id: &str) -> SpikeResult<()> {
        let params = mark_seen_params(thread_id)?;
        let thread_id = params["thread_id"].as_str().unwrap_or_default();
        let built = muse_api::groups::chat_mark_seen(thread_id, &self.client.build_options(&[]))
            .map_err(|e| SpikeError::new("registry", "chat.mark_seen", e.to_string()))?;
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result?;
        crate::unwrap_ok("chat.mark_seen", status, value)?;
        Ok(())
    }

    /// Cycle 62A: one slash gateway command (/status,
    /// /compact, /clear, /usage on|off) via chat.stream in
    /// the bundle items form (see gateway_command_params).
    /// The outcome is the same record-stream parse as a send;
    /// the bundle ignores the resolved value and renders the
    /// reply from the subscription, ours hands the delta to
    /// the front. Allowlist-checked before the wire.
    pub fn send_gateway_command(
        &mut self,
        session_id: &str,
        name: &str,
        args: &str,
        node_id: Option<&str>,
    ) -> SpikeResult<SendOutcome> {
        crate::step(&mut self.report, "chat.stream");
        let result = self.send_gateway_command_inner(session_id, name, args, node_id);
        self.note(&result);
        result
    }

    fn send_gateway_command_inner(
        &mut self,
        session_id: &str,
        name: &str,
        args: &str,
        node_id: Option<&str>,
    ) -> SpikeResult<SendOutcome> {
        let wire_text = gateway_command_wire_text(name, args)?;
        let params = gateway_command_params(session_id, &wire_text, node_id)?;
        let mut extra = params.as_object().cloned().unwrap_or_default();
        let session_id = extra
            .remove("session_id")
            .and_then(|v| v.as_str().map(str::to_string));
        let send = muse_api::groups::ChatSendParams {
            hidden_prompt: None,
            session_id,
            client_ip: None,
            timezone: None,
            metadata: None,
            extra,
        };
        self.send_params_inner(&send)
    }

    /// Cycle 62A: /stop — bundle cancelStream: chat.cancel
    /// {} (main) or {session_id} (thread); returns the
    /// answer's `cancelled` boolean (absent/non-bool reads
    /// false, the bundle's truthiness check).
    pub fn cancel_chat(&mut self, session_id: &str) -> SpikeResult<bool> {
        crate::step(&mut self.report, "chat.cancel");
        let result = self.cancel_chat_inner(session_id);
        self.note(&result);
        result
    }

    fn cancel_chat_inner(&mut self, session_id: &str) -> SpikeResult<bool> {
        let session_id = session_id.trim();
        let built = muse_api::groups::chat_cancel_opt(
            if session_id.is_empty() {
                None
            } else {
                Some(session_id)
            },
            &self.client.build_options(&[]),
        )
        .map_err(|e| SpikeError::new("registry", "chat.cancel", e.to_string()))?;
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result?;
        let result = crate::unwrap_ok("chat.cancel", status, value)?;
        Ok(result
            .get("cancelled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    /// Cycle 68A: SxS pick — bundle pick hook `j` in
    /// HatchSxsColumns: `chat.sxs.select`
    /// {sxs_id, candidate_id} plus {chat_id,
    /// assistant_message_id} only for a reopened
    /// comparison (both or neither). Returns the raw
    /// result object; the front classifies changed===false
    /// vs accepted and error codes (sxs_conflict /
    /// not_found / inference_model_locked ride in the
    /// error message). Never exercised live in 68A.
    pub fn sxs_select(
        &mut self,
        sxs_id: &str,
        candidate_id: &str,
        reopened: Option<(&str, &str)>,
    ) -> SpikeResult<Value> {
        crate::step(&mut self.report, "chat.sxs.select");
        let result =
            self.sxs_select_inner(sxs_id, candidate_id, reopened);
        self.note(&result);
        result
    }

    fn sxs_select_inner(
        &mut self,
        sxs_id: &str,
        candidate_id: &str,
        reopened: Option<(&str, &str)>,
    ) -> SpikeResult<Value> {
        let (chat_id, assistant_message_id) = match reopened {
            Some((chat_id, assistant_message_id)) => {
                (Some(chat_id), Some(assistant_message_id))
            }
            None => (None, None),
        };
        let built = muse_api::groups::chat_sxs_select(
            sxs_id,
            candidate_id,
            chat_id,
            assistant_message_id,
            &self.client.build_options(&[]),
        )
        .map_err(|e| {
            SpikeError::new("registry", "chat.sxs.select", e.to_string())
        })?;
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result?;
        crate::unwrap_ok("chat.sxs.select", status, value)
    }
}
