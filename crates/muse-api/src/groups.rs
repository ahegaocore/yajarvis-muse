//! Typed builders for the main method groups, by name: `chat.*` (16),
//! `session.*` + `sessions.*` (9), `fs.*` files (15), and the streaming
//! subscriptions (14 `subscription` + 2 `records`) plus the two
//! billing `subscription.*` methods.
//!
//! Parameter keys are the bundle's call sites in client 7.19, read
//! statically (e.g. `chat.history {limit, session_id, before_seq?}`,
//! `fs.write {path, data_base64|text, overwrite, append,
//! create_parent}`, `sessions.list {include_peer_sidechats, view?}`,
//! session mutations carrying the legacy `method:/api/session/<action>`
//! body field). Where a call site passes a caller-built object whose
//! keys are not statically pinned (`chat.poke`, `chat.stream` send
//! params beyond the recorded five, `fs.search`), the builder takes
//! that object explicitly instead of inventing field names; `extra`
//! maps merge caller fields under the typed ones.
//!
//! Every builder returns a [`BuiltRequest`]; transport routing
//! (noiseOnly/streaming refusal of plain HTTP) is [`crate::call`]'s.

use crate::call::{build, ApiError, ApiResult, BuildOptions, BuiltRequest};
use serde_json::{json, Map, Value};

fn req(method: &'static str, field: &'static str, value: &str) -> ApiResult<()> {
    if value.trim().is_empty() {
        Err(ApiError::EmptyField { method, field })
    } else {
        Ok(())
    }
}

fn params(pairs: Vec<(&str, Value)>, extra: Option<Map<String, Value>>) -> Value {
    let mut map = extra.unwrap_or_default();
    for (key, value) in pairs {
        map.insert(key.to_string(), value);
    }
    Value::Object(map)
}

fn opt(map: &mut Vec<(&str, Value)>, key: &'static str, value: Option<Value>) {
    if let Some(v) = value {
        map.push((key, v));
    }
}

// ---- chat.* ----------------------------------------------------------

pub fn chat_cancel(session_id: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    req("chat.cancel", "session_id", session_id)?;
    build("chat.cancel", json!({ "session_id": session_id }), opts)
}

/// Cycle 62A: bundle cancelStream for the main route sends
/// exactly `{}` (no session_id key); a thread sends
/// `{session_id}`. `None`/blank is the main-chat form.
pub fn chat_cancel_opt(
    session_id: Option<&str>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    match session_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => build("chat.cancel", json!({ "session_id": id }), opts),
        None => build("chat.cancel", json!({}), opts),
    }
}

pub fn chat_delete_message(
    message_id: &str,
    extra: Option<Map<String, Value>>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("chat.delete_message", "message_id", message_id)?;
    build("chat.delete_message", params(vec![("message_id", json!(message_id))], extra), opts)
}

pub fn chat_delete_turn(
    message_id: &str,
    extra: Option<Map<String, Value>>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("chat.delete_turn", "message_id", message_id)?;
    build("chat.delete_turn", params(vec![("message_id", json!(message_id))], extra), opts)
}

/// `session_id` is `""` for the main chat in the bundle call site;
/// `before_seq` pages backwards. Bundle page size is 50.
pub fn chat_history(
    limit: u32,
    session_id: &str,
    before_seq: Option<i64>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    let mut pairs = vec![("limit", json!(limit)), ("session_id", json!(session_id))];
    opt(&mut pairs, "before_seq", before_seq.map(|v| json!(v)));
    build("chat.history", params(pairs, None), opts)
}

pub fn chat_history_window(
    anchor_seq: i64,
    before_limit: u32,
    after_limit: u32,
    extra: Option<Map<String, Value>>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    build(
        "chat.history_window",
        params(
            vec![
                ("anchor_seq", json!(anchor_seq)),
                ("before_limit", json!(before_limit)),
                ("after_limit", json!(after_limit)),
            ],
            extra,
        ),
        opts,
    )
}

pub fn chat_mark_seen(thread_id: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    req("chat.mark_seen", "thread_id", thread_id)?;
    build("chat.mark_seen", json!({ "thread_id": thread_id }), opts)
}

pub fn chat_message_get(message_id: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    req("chat.message_get", "message_id", message_id)?;
    build("chat.message_get", json!({ "message_id": message_id }), opts)
}

/// No statically pinned call-site params in 7.19; caller object only.
pub fn chat_poke(params: Map<String, Value>, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("chat.poke", Value::Object(params), opts)
}

pub fn chat_search(
    query: &str,
    limit: u32,
    all_sessions: bool,
    before_row_id: Option<Value>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("chat.search", "query", query)?;
    let mut pairs = vec![
        ("query", json!(query)),
        ("limit", json!(limit)),
        ("all_sessions", json!(all_sessions)),
    ];
    opt(&mut pairs, "before_row_id", before_row_id);
    build("chat.search", params(pairs, None), opts)
}

/// Recorded send parameters (inventory §2.4). The text field is
/// bundle-pinned `message` (helper BFn, live-proven 2026-12-26)
/// and rides in `extra` with capabilities/node_id — see
/// muse-spike chat_send.
#[derive(Debug, Clone, Default)]
pub struct ChatSendParams {
    pub hidden_prompt: Option<String>,
    pub session_id: Option<String>,
    pub client_ip: Option<String>,
    pub timezone: Option<String>,
    pub metadata: Option<Value>,
    pub extra: Map<String, Value>,
}

impl ChatSendParams {
    pub fn to_params(&self) -> Value {
        let mut pairs: Vec<(&str, Value)> = Vec::new();
        opt(&mut pairs, "hidden_prompt", self.hidden_prompt.clone().map(|v| json!(v)));
        opt(&mut pairs, "session_id", self.session_id.clone().map(|v| json!(v)));
        opt(&mut pairs, "client_ip", self.client_ip.clone().map(|v| json!(v)));
        opt(&mut pairs, "timezone", self.timezone.clone().map(|v| json!(v)));
        opt(&mut pairs, "metadata", self.metadata.clone());
        params(pairs, Some(self.extra.clone()))
    }
}

/// Streaming send (`streamMode: subscription`, noiseOnly).
pub fn chat_stream(send: &ChatSendParams, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("chat.stream", send.to_params(), opts)
}

pub fn chat_stream_events(
    message_id: Option<&str>,
    reply_to_message_id: Option<&str>,
    stream_lane: &str,
    limit: u32,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    if message_id.is_none() && reply_to_message_id.is_none() {
        return Err(ApiError::EmptyField {
            method: "chat.stream_events",
            field: "message_id|reply_to_message_id",
        });
    }
    let mut pairs = vec![("stream_lane", json!(stream_lane)), ("limit", json!(limit))];
    opt(&mut pairs, "message_id", message_id.map(|v| json!(v)));
    opt(&mut pairs, "reply_to_message_id", reply_to_message_id.map(|v| json!(v)));
    build("chat.stream_events", params(pairs, None), opts)
}

pub fn chat_sxs_select(
    sxs_id: &str,
    candidate_id: &str,
    chat_id: Option<&str>,
    assistant_message_id: Option<&str>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("chat.sxs.select", "sxs_id", sxs_id)?;
    req("chat.sxs.select", "candidate_id", candidate_id)?;
    let mut pairs = vec![("sxs_id", json!(sxs_id)), ("candidate_id", json!(candidate_id))];
    opt(&mut pairs, "chat_id", chat_id.map(|v| json!(v)));
    opt(&mut pairs, "assistant_message_id", assistant_message_id.map(|v| json!(v)));
    build("chat.sxs.select", params(pairs, None), opts)
}

pub fn chat_themes(opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("chat.themes", json!({}), opts)
}

pub fn chat_themes_set(theme_id: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    req("chat.themes.set", "theme_id", theme_id)?;
    build("chat.themes.set", json!({ "theme_id": theme_id }), opts)
}

pub fn chat_unread_count(opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("chat.unread_count", json!({}), opts)
}

// ---- session.* / sessions.* ------------------------------------------

/// Chat creation: registry route `POST /session/start`, but the body
/// carries the legacy `method:/api/session/start` field (recorded
/// live lesson; the registry alone is not the whole request).
pub fn session_start(
    session_id: &str,
    origin: &str,
    lifecycle: &str,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("session.start", "session_id", session_id)?;
    build(
        "session.start",
        json!({
            "method": "/api/session/start",
            "session_id": session_id,
            "params": { "origin": origin, "lifecycle": lifecycle },
        }),
        opts,
    )
}

fn session_action(
    name: &'static str,
    session_id: &str,
    extra: Option<Map<String, Value>>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req(name, "session_id", session_id)?;
    let action = name.strip_prefix("session.").unwrap_or(name);
    build(
        name,
        params(
            vec![
                ("method", json!(format!("/api/session/{action}"))),
                ("session_id", json!(session_id)),
            ],
            extra,
        ),
        opts,
    )
}

pub fn session_archive(session_id: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    session_action("session.archive", session_id, None, opts)
}
pub fn session_unarchive(session_id: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    session_action("session.unarchive", session_id, None, opts)
}
pub fn session_delete(session_id: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    session_action("session.delete", session_id, None, opts)
}
pub fn session_unpin(session_id: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    session_action("session.unpin", session_id, None, opts)
}
/// Pin/reorder (cycle 49A, bundle `Ut`): plain pin is
/// `{method:/api/session/pin, session_id}`; reorder adds
/// `position:{before_session_id|after_session_id}` naming another
/// pinned chat. Extra keys ride in `extra`.
pub fn session_pin(
    session_id: &str,
    extra: Option<Map<String, Value>>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    session_action("session.pin", session_id, extra, opts)
}

pub fn session_rename(
    session_id: &str,
    title: &str,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("session.rename", "session_id", session_id)?;
    req("session.rename", "title", title)?;
    build("session.rename", json!({ "session_id": session_id, "title": title }), opts)
}

/// Bundle default params `{include_peer_sidechats:true}`; archived
/// view adds `view:"archived"`.
pub fn sessions_list(
    include_peer_sidechats: bool,
    view: Option<&str>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    let mut pairs = vec![("include_peer_sidechats", json!(include_peer_sidechats))];
    opt(&mut pairs, "view", view.map(|v| json!(v)));
    build("sessions.list", params(pairs, None), opts)
}

pub fn sessions_get(id: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    req("sessions.get", "id", id)?;
    build("sessions.get", json!({ "id": id }), opts)
}

// ---- fs.* files -------------------------------------------------------

/// Bundle chunk sizes (inventory §9): writes 512 KiB base64 chunks
/// sequentially, reads 1 MiB `offset`/`len` windows.
pub const FS_WRITE_CHUNK_BYTES: usize = 512 * 1024;
pub const FS_READ_CHUNK_BYTES: usize = 1024 * 1024;

pub fn fs_list(path: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("fs.list", json!({ "path": path }), opts)
}

/// `path:""` is the zstd-probe form (root stat).
pub fn fs_stat(path: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("fs.stat", json!({ "path": path }), opts)
}

pub fn fs_stats(paths: &[&str], opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("fs.stats", json!({ "paths": paths }), opts)
}

pub fn fs_read(
    path: &str,
    offset: u64,
    len: u64,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("fs.read", "path", path)?;
    build("fs.read", json!({ "path": path, "offset": offset, "len": len }), opts)
}

/// Entries are caller objects each carrying at least `path`.
pub fn fs_reads(entries: Vec<Value>, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("fs.reads", json!({ "entries": entries }), opts)
}

#[derive(Debug, Clone, Default)]
pub struct FsWrite {
    pub path: String,
    /// Exactly one of `data_base64` / `text` (bundle wrapper forms).
    pub data_base64: Option<String>,
    pub text: Option<String>,
    pub overwrite: bool,
    pub append: bool,
    pub create_parent: bool,
}

impl FsWrite {
    /// One chunk of a sequential upload: first chunk overwrites and
    /// creates parents, later chunks append (inventory §9).
    pub fn chunk(path: &str, data_base64: String, first: bool) -> Self {
        FsWrite {
            path: path.to_string(),
            data_base64: Some(data_base64),
            text: None,
            overwrite: first,
            append: !first,
            create_parent: first,
        }
    }
    pub fn build(&self, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
        req("fs.write", "path", &self.path)?;
        if self.data_base64.is_some() == self.text.is_some() {
            return Err(ApiError::InvalidField {
                method: "fs.write",
                field: "data_base64|text",
                reason: "exactly one content form",
            });
        }
        let mut pairs = vec![
            ("path", json!(self.path)),
            ("overwrite", json!(self.overwrite)),
            ("append", json!(self.append)),
            ("create_parent", json!(self.create_parent)),
        ];
        opt(&mut pairs, "data_base64", self.data_base64.clone().map(|v| json!(v)));
        opt(&mut pairs, "text", self.text.clone().map(|v| json!(v)));
        build("fs.write", params(pairs, None), opts)
    }
}

pub fn fs_delete(path: &str, recursive: bool, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    req("fs.delete", "path", path)?;
    build("fs.delete", json!({ "path": path, "recursive": recursive }), opts)
}

pub fn fs_rename(
    source: &str,
    destination: &str,
    create_parent: bool,
    overwrite: Option<bool>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("fs.rename", "source", source)?;
    req("fs.rename", "destination", destination)?;
    let mut pairs = vec![
        ("source", json!(source)),
        ("destination", json!(destination)),
        ("create_parent", json!(create_parent)),
    ];
    opt(&mut pairs, "overwrite", overwrite.map(|v| json!(v)));
    build("fs.rename", params(pairs, None), opts)
}

pub fn fs_mkdir(path: &str, recursive: bool, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    req("fs.mkdir", "path", path)?;
    build("fs.mkdir", json!({ "path": path, "recursive": recursive }), opts)
}

/// Presets seen at call sites: `media`, `artifacts`, `recents`.
pub fn fs_library(
    preset: &str,
    limit: u32,
    offset: u32,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("fs.library", "preset", preset)?;
    build("fs.library", json!({ "preset": preset, "limit": limit, "offset": offset }), opts)
}

/// Caller object (query keys assembled by the search surface).
pub fn fs_search(params: Map<String, Value>, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("fs.search", Value::Object(params), opts)
}

pub fn fs_export(
    path: &str,
    format: Option<&str>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("fs.export", "path", path)?;
    let mut pairs = vec![("path", json!(path))];
    opt(&mut pairs, "format", format.map(|v| json!(v)));
    build("fs.export", params(pairs, None), opts)
}

/// Binary download over the media channel; `range` becomes the
/// `Range: bytes=start-end` extra header (bundle wrapper).
pub fn fs_raw(
    path: &str,
    range: Option<(u64, u64)>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    req("fs.raw", "path", path)?;
    let mut opts = opts.clone();
    if let Some((start, end)) = range {
        if end < start {
            return Err(ApiError::InvalidField {
                method: "fs.raw",
                field: "range",
                reason: "end before start",
            });
        }
        opts.extra_headers.push(("Range".into(), format!("bytes={start}-{end}")));
    }
    build("fs.raw", json!({ "path": path }), &opts)
}

/// `size` is the bundle's `p` param (`"lg"` / `"sm"` at call sites).
pub fn fs_thumbnail(path: &str, size: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    req("fs.thumbnail", "path", path)?;
    build("fs.thumbnail", json!({ "path": path, "p": size }), opts)
}

pub fn fs_subscribe(paths: &[&str], opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("fs.subscribe", json!({ "paths": paths }), opts)
}

// ---- subscriptions ----------------------------------------------------

/// All streaming routes in the 7.19 registry, by name.
pub const STREAM_METHODS: [&str; 16] = [
    "activity.subscribe",
    "artifacts.subscribe",
    "chat.stream",
    "chat.stream_events",
    "chat.subscribe",
    "computer.subscribe",
    "feed.infinite",
    "fs.subscribe",
    "identity.subscribe",
    "navigation.subscribe",
    "phone_call.watch",
    "shared_agents.remote.open",
    "sharing.seal",
    "spaces.subscribe",
    "tasks.subscribe",
    "theme.subscribe",
];

/// Generic streaming builder: refuses non-streaming methods so a
/// subscription call site cannot silently become unary.
pub fn subscription(
    name: &str,
    params: Value,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    let req = build(name, params, opts)?;
    if req.stream_mode.is_none() {
        return Err(ApiError::InvalidField {
            method: req.method.name,
            field: "stream_mode",
            reason: "not a streaming route",
        });
    }
    Ok(req)
}

macro_rules! stream_builder {
    ($fn_name:ident, $method:literal) => {
        pub fn $fn_name(params: Value, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
            subscription($method, params, opts)
        }
    };
}

stream_builder!(activity_subscribe, "activity.subscribe");
stream_builder!(artifacts_subscribe, "artifacts.subscribe");
stream_builder!(computer_subscribe, "computer.subscribe");
stream_builder!(feed_infinite, "feed.infinite");
stream_builder!(identity_subscribe, "identity.subscribe");
stream_builder!(navigation_subscribe, "navigation.subscribe");
stream_builder!(shared_agents_remote_open, "shared_agents.remote.open");
stream_builder!(sharing_seal, "sharing.seal");
stream_builder!(spaces_subscribe, "spaces.subscribe");
stream_builder!(tasks_subscribe, "tasks.subscribe");
stream_builder!(theme_subscribe, "theme.subscribe");

pub fn phone_call_watch(phone_call_id: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    req("phone_call.watch", "phone_call_id", phone_call_id)?;
    subscription("phone_call.watch", json!({ "phone_call_id": phone_call_id }), opts)
}

/// Recorded live idle timeout on the subscribe path (inventory §5.3).
pub const CHAT_SUBSCRIBE_IDLE_TIMEOUT_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatSubscribeTarget {
    Draft,
    Main,
    Thread(String),
}

/// `chat.subscribe` body: cursors clamped non-negative, capabilities
/// list supplied by the caller (muse-proto owns the exact 7 strings),
/// `session_id` only for a thread target; path carries
/// `?idle_timeout=300`.
pub fn chat_subscribe(
    target: &ChatSubscribeTarget,
    after_stream_seq: i64,
    after_chat_event_seq: i64,
    capabilities: &[&str],
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    let body = match target {
        ChatSubscribeTarget::Draft => json!({ "capabilities": capabilities }),
        ChatSubscribeTarget::Main => json!({
            "after_stream_seq": after_stream_seq.max(0),
            "after_chat_event_seq": after_chat_event_seq.max(0),
            "capabilities": capabilities,
        }),
        ChatSubscribeTarget::Thread(session_id) => {
            req("chat.subscribe", "session_id", session_id)?;
            json!({
                "after_stream_seq": after_stream_seq.max(0),
                "after_chat_event_seq": after_chat_event_seq.max(0),
                "capabilities": capabilities,
                "session_id": session_id,
            })
        }
    };
    let req = subscription("chat.subscribe", body, opts)?;
    Ok(req.with_query_pair("idle_timeout", &CHAT_SUBSCRIBE_IDLE_TIMEOUT_SECS.to_string()))
}

// Billing subscription.* (unary, not streaming).
pub fn subscription_callback(result: &str, opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    req("subscription.callback", "result", result)?;
    build("subscription.callback", json!({ "result": result }), opts)
}

pub fn subscription_redeem_complimentary(opts: &BuildOptions) -> ApiResult<BuiltRequest> {
    build("subscription.redeem_complimentary", json!({}), opts)
}
