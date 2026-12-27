//! Live client API for the app (owner order 2026-12-25): the same
//! chain the spike proved live — auth.check -> session ->
//! hatch/token -> Noise -> register -> subscribe — kept open, with
//! `sessions()` (sessions.list rows) and `history()` (chat.history
//! messages) as data-returning calls on the one connection.
//!
//! Boundary that does not move: [`SpikeReport`] stays counts / key
//! names / presence only. Titles, ids and message text ride ONLY in
//! the return values below, for the owner's own window; nothing here
//! logs them, and error messages carry stage names, statuses and
//! sanitized key names — never row or message content.
//!
//! Row/message shapes: the live sessions.list shape is proven only
//! to "15 rows" (2026-12-25 GREEN); field names below are the
//! recorded/mock names plus the usual camelCase alternatives, read
//! tolerantly. An unrecognized container is a named error with the
//! top-level key names, so the window can say exactly what arrived
//! instead of silently showing an empty list.

use crate::live;
use crate::{
    connect_inner, sync_client_evidence, unwrap_ok, NoiseClient, SpikeConfig, SpikeError,
    SpikeReport, SpikeResult,
};
use muse_proto::subscription::SubscriptionState;
use serde_json::Value;

/// One sessions.list row, for the sidebar. `session_id` is `""` for
/// the main chat (the bundle's chat.history call-site convention).
/// Deliberately no Debug derive: titles/ids must not land in logs
/// through a stray `{:?}`.
#[derive(Clone, PartialEq)]
pub struct SessionRow {
    pub title: String,
    pub session_id: String,
    pub updated_at_ms: Option<i64>,
    pub unread: u32,
    pub pinned: bool,
    pub archived: bool,
    /// Recorded sessions.list field (bundle mapper YVn, cycle
    /// 10D): the primary session is the main chat, shown as the
    /// static sidebar row, not listed again (cycle 24A: the
    /// duplicate primary-chat row).
    pub is_primary: bool,
    /// Cycle 34A: archived-channel rows (the original sidebar
    /// splits "Архивированные каналы" from "Чаты в архиве").
    /// Only a recognized channel marker counts; an ordinary
    /// thread kind/type never does.
    pub channel: Option<String>,
}

/// One chat.history message, text as-is. No Debug derive, same
/// reason as [`SessionRow`].
#[derive(Clone, PartialEq)]
pub struct HistoryMessage {
    /// "user" / "assistant" / whatever role name the server sent;
    /// empty when the row carried none.
    pub role: String,
    pub text: String,
    /// Recorded message id, only when the row actually carried
    /// one (cycle 9B: `message_id`/`messageId`, or `id` inside a
    /// `message` envelope). Never invented from `seq` or a bare
    /// top-level `id` (in `chat_events` that is plausibly the
    /// event id, and a wrong id would aim reactions/share at the
    /// wrong message); `None` when unrecorded.
    pub message_id: Option<String>,
    pub seq: Option<i64>,
    pub ts_ms: Option<i64>,
    /// Cycle 31D: bundle history seed (N8e) — a chat_events
    /// message row carries `reaction_emoji` (single slot,
    /// u3e-validated); absent/invalid on such a row means no
    /// reaction, known. `reaction_known` is false only when
    /// the row shape carries no seed at all (pre-live shapes),
    /// so callers never mistake unknown for empty.
    pub reaction: Option<String>,
    pub reaction_known: bool,
    /// Cycle 51A: bundle cw/v2e preservation fields.
    /// `source` is the recorded row source
    /// (`voice_call_summary` for a delta.presentation
    /// call_summary, bundle D8e); `is_streaming` is
    /// payload.metadata.streaming / a delta text event;
    /// `sort_seq_source` is "canonical" for history rows
    /// (bundle PS default) and "delta" for delta events,
    /// which O3e canonical-after-seq excludes.
    pub source: Option<String>,
    pub is_streaming: bool,
    pub sort_seq_source: Option<String>,
    /// Cycle 52A: bundle voiceover lane (R3e/X3e). `delivery`
    /// is Some("voiceover") only when a metadata candidate
    /// carries exactly that value (W3e/H3e; any other value
    /// is ignored, never stored). `companion_full_message_ids`
    /// is None when no candidate records the key with an
    /// array value, Some(ids) otherwise -- including Some([])
    /// for a recorded empty/filtered array, which G3e treats
    /// as a real value that wins over later candidates and
    /// over an existing row. Ids are U3e-sanitized: first 64
    /// entries scanned, strings of 1..=512 kept, deduped in
    /// order, capped at 16.
    pub delivery: Option<String>,
    pub companion_full_message_ids: Option<Vec<String>>,
    /// Cycle 70A: bundle history sxs field. Only a
    /// chat_events `message.assistant` row reads it:
    /// `sxs: Q3e(payload.sxs)` @18652895, Q3e-validated
    /// camelCase ({sxsId, primaryCandidateId,
    /// alternateCandidateId, alternateText,
    /// selectedCandidateId?, displayTag?}); absent or
    /// invalid is None, never carried raw.
    pub sxs: Option<Value>,
    /// Cycle 70A: `reply_to_message_id` of the history
    /// row (IS-trimmed), the reopen comparison's
    /// replyToMessageId source (dGn @20690039).
    pub reply_to_message_id: Option<String>,
}

/// Cycle 45A: one chat.history page (bundle loadOlder /
/// loadNewer: limit 80, before_seq / after_seq, has_more).
#[derive(Clone, PartialEq)]
pub struct HistoryPage {
    pub messages: Vec<HistoryMessage>,
    pub has_more: bool,
    /// Cycle 46A: raw `transcript_revision` as sent (bundle
    /// US/k1e: safe integer >= 0 is valid, a present-but-invalid
    /// value reads stale against a known revision, absent/null
    /// reads as no revision). Kept raw so the front applies
    /// the bundle rule exactly; never invented here.
    pub transcript_revision: Option<serde_json::Value>,
}

/// Cycle 45A: chat.history_window answer (bundle jumpToMessage
/// @20946589: chat_events, has_older, has_newer, newest_seq).
#[derive(Clone, PartialEq)]
pub struct HistoryWindow {
    pub messages: Vec<HistoryMessage>,
    pub has_older: bool,
    pub has_newer: bool,
    pub newest_seq: Option<i64>,
    /// Cycle 46A: raw `transcript_revision` (see HistoryPage);
    /// the bundle jump falls back to the known revision when
    /// the window answer carries none (`?? known ?? undefined`).
    pub transcript_revision: Option<serde_json::Value>,
}

/// Cycle 45A: one shared_agents.list row (bundle mfi mapper:
/// shared_agent_id/display_name/chat_session_id/state required,
/// created_at_ms defaults 0). No Debug, same reason as above.
#[derive(Clone, PartialEq)]
pub struct SharedAgentRow {
    pub shared_agent_id: String,
    pub display_name: String,
    pub chat_session_id: String,
    pub state: String,
    pub created_at_ms: i64,
}

/// A connected live client: Noise transport + open subscription,
/// unary calls multiplexed on the same connection exactly like the
/// spike's sessions.list. Blocking (the transport is blocking);
/// callers run it off their UI thread.
pub struct LiveClient {
    pub(crate) client: NoiseClient,
    /// Origin config retained for BFF reads beside Noise
    /// (cycle 36B invite page GET /api/hatch/invite). The
    /// session cookie inside is never logged; SpikeConfig's
    /// Debug redacts it and LiveClient has no Debug derive.
    pub(crate) config: SpikeConfig,
    pub(crate) subscription: SubscriptionState,
    pub(crate) report: SpikeReport,
    pub(crate) live: bool,
    calls_ok: usize,
    calls_failed: usize,
    last_error_kind: Option<&'static str>,
}

/// Counts-only connection health (cycle 1B): how many data calls
/// on this connection succeeded/failed and the last error kind.
/// No titles, ids or text — safe for evidence and for the app's
/// refresh policy (`session_health`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientHealth {
    pub calls_ok: usize,
    pub calls_failed: usize,
    pub last_error_kind: Option<&'static str>,
}

impl LiveClient {
    /// Connect: auth.check -> session -> hatch/token -> Noise ->
    /// register -> subscribe (steps 1-9 of the spike chain, shared
    /// code). On error the partial counts-only report is dropped
    /// with the client; the error itself names kind + stage.
    pub fn connect(config: &SpikeConfig) -> SpikeResult<LiveClient> {
        let mut report = SpikeReport { live: config.live, ..SpikeReport::default() };
        let (client, subscription) = connect_inner(config, &mut report).map_err(|mut e| {
            e.steps = report.steps.clone();
            e
        })?;
        Ok(LiveClient { client, config: config.clone(), subscription, report, live: config.live, calls_ok: 0, calls_failed: 0, last_error_kind: None })
    }

    /// Counts/keys-only evidence accumulated so far. Never contains
    /// titles, ids or message text.
    pub fn report(&self) -> &SpikeReport {
        &self.report
    }

    /// sessions.list rows for the sidebar. Updates the report's
    /// sessions count / first-row key names (counts-only, as the
    /// spike did) and returns the rows themselves separately.
    /// Record one data call's outcome in the health counters.
    pub(crate) fn note<T>(&mut self, result: &SpikeResult<T>) {
        match result {
            Ok(_) => self.calls_ok += 1,
            Err(e) => {
                self.calls_failed += 1;
                self.last_error_kind = Some(e.kind);
            }
        }
    }

    pub fn health(&self) -> ClientHealth {
        ClientHealth {
            calls_ok: self.calls_ok,
            calls_failed: self.calls_failed,
            last_error_kind: self.last_error_kind,
        }
    }

    pub fn sessions(&mut self) -> SpikeResult<Vec<SessionRow>> {
        self.sessions_view(None)
    }

    /// Cycle 34A: sessions.list for one bundle view; only the
    /// archived view is admitted, anything else is refused
    /// before sending.
    pub fn sessions_view(&mut self, view: Option<&str>) -> SpikeResult<Vec<SessionRow>> {
        if let Some(view) = view {
            if view != "archived" {
                return Err(SpikeError::new(
                    "mutation_bad_params",
                    "sessions.list",
                    "only view=archived is admitted; nothing sent",
                ));
            }
        }
        crate::step(&mut self.report, "sessions.list");
        let result = self.sessions_inner(view);
        self.note(&result);
        result
    }

    fn sessions_inner(&mut self, view: Option<&str>) -> SpikeResult<Vec<SessionRow>> {
        let result = self
            .client
            .call_sessions_view(view, &mut self.subscription, &mut self.report);
        sync_client_evidence(&mut self.report, &self.client);
        let (result, encoding) = result?;
        self.report.sessions_response_encoding = encoding;
        match parse_session_rows(&result) {
            Some(rows) => {
                self.report.sessions_count = rows.len();
                if let live::SessionsShape::Rows { first_keys, container, .. } =
                    live::extract_sessions(&result)
                {
                    self.report.sessions_keys = first_keys;
                    self.report.sessions_container = Some(container);
                }
                self.report.sessions_top_keys = live::top_level_keys(&result);
                Ok(rows)
            }
            None => {
                self.report.sessions_top_keys = live::top_level_keys(&result);
                Err(SpikeError::new(
                    "sessions_shape_unknown_stop",
                    "sessions.list",
                    format!(
                        "no sessions/items/data array; top-level keys: {}",
                        self.report.sessions_top_keys.join(",")
                    ),
                ))
            }
        }
    }

    /// chat.history for one chat (`session_id` `""` = main chat),
    /// newest `limit` messages as the server returns them, text
    /// as-is. Read-only: nothing is sent to the chat.
    pub fn history(
        &mut self,
        session_id: &str,
        limit: u32,
    ) -> SpikeResult<Vec<HistoryMessage>> {
        crate::step(&mut self.report, "chat.history");
        let result = self.history_inner(session_id, limit);
        self.note(&result);
        result
    }

    fn history_inner(
        &mut self,
        session_id: &str,
        limit: u32,
    ) -> SpikeResult<Vec<HistoryMessage>> {
        let built = muse_api::groups::chat_history(
            limit,
            session_id,
            None,
            &self.client.build_options(&[]),
        )
        .map_err(|e| SpikeError::new("registry", "chat.history", e.to_string()))?;
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result?;
        let result = unwrap_ok("chat.history", status, value)?;
        match parse_history_messages(&result) {
            Some(messages) if messages.iter().any(|m| !m.text.is_empty()) || messages.is_empty() => {
                Ok(messages)
            }
            Some(_) => Err(SpikeError::new(
                "history_text_empty_stop",
                "chat.history",
                format!(
                    "rows parsed but no text field recognized; first-row keys: {}",
                    first_row_keys(&result)
                ),
            )),
            None => Err(SpikeError::new(
                "history_shape_unknown_stop",
                "chat.history",
                format!(
                    "no messages/items/data array; top-level keys: {}",
                    live::top_level_keys(&result).join(",")
                ),
            )),
        }
    }

    /// Cycle 45A: chat.history page for the around-hit
    /// continuation (bundle loadOlderMessages limit 80
    /// before_seq=oldestSeq / loadNewerMessages limit 80
    /// after_seq=newestSeq). Read-only.
    pub fn history_page(
        &mut self,
        session_id: &str,
        limit: u32,
        before_seq: Option<i64>,
        after_seq: Option<i64>,
    ) -> SpikeResult<HistoryPage> {
        crate::step(&mut self.report, "chat.history");
        let result = self.history_page_inner(session_id, limit, before_seq, after_seq);
        self.note(&result);
        result
    }

    fn history_page_inner(
        &mut self,
        session_id: &str,
        limit: u32,
        before_seq: Option<i64>,
        after_seq: Option<i64>,
    ) -> SpikeResult<HistoryPage> {
        let mut params = serde_json::Map::new();
        params.insert("limit".into(), serde_json::json!(limit));
        params.insert("session_id".into(), serde_json::json!(session_id));
        if let Some(v) = before_seq {
            params.insert("before_seq".into(), serde_json::json!(v));
        }
        if let Some(v) = after_seq {
            params.insert("after_seq".into(), serde_json::json!(v));
        }
        let built = muse_api::build(
            "chat.history",
            Value::Object(params),
            &self.client.build_options(&[]),
        )
        .map_err(|e| SpikeError::new("registry", "chat.history", e.to_string()))?;
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result?;
        let result = unwrap_ok("chat.history", status, value)?;
        let has_more = result
            .get("has_more")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        match parse_history_messages(&result) {
            Some(messages) => Ok(HistoryPage {
                messages,
                has_more,
                transcript_revision: result
                    .get("transcript_revision")
                    .filter(|v| !v.is_null())
                    .cloned(),
            }),
            None => Err(SpikeError::new(
                "history_shape_unknown_stop",
                "chat.history",
                format!(
                    "no messages/items/data array; top-level keys: {}",
                    live::top_level_keys(&result).join(",")
                ),
            )),
        }
    }

    /// Cycle 45A: chat.history_window {anchor_seq,
    /// before_limit:20, after_limit:20} (+ session_id for a
    /// thread; main chat omits it, bundle Vr/Br params).
    /// Read-only: the jump loads history around a search hit
    /// that is not in the loaded transcript.
    pub fn history_window(
        &mut self,
        session_id: &str,
        anchor_seq: i64,
    ) -> SpikeResult<HistoryWindow> {
        crate::step(&mut self.report, "chat.history_window");
        let result = self.history_window_inner(session_id, anchor_seq);
        self.note(&result);
        result
    }

    fn history_window_inner(
        &mut self,
        session_id: &str,
        anchor_seq: i64,
    ) -> SpikeResult<HistoryWindow> {
        let mut extra = serde_json::Map::new();
        if !session_id.is_empty() {
            extra.insert("session_id".into(), serde_json::json!(session_id));
        }
        let built = muse_api::groups::chat_history_window(
            anchor_seq,
            20,
            20,
            Some(extra),
            &self.client.build_options(&[]),
        )
        .map_err(|e| {
            SpikeError::new("registry", "chat.history_window", e.to_string())
        })?;
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result?;
        let result = unwrap_ok("chat.history_window", status, value)?;
        parse_history_window(&result).ok_or_else(|| {
            SpikeError::new(
                "history_window_shape_unknown_stop",
                "chat.history_window",
                format!(
                    "no chat_events/has_older/has_newer; top-level keys: {}",
                    live::top_level_keys(&result).join(",")
                ),
            )
        })
    }

    /// Cycle 45A: shared-agent search rows source (bundle tn:
    /// capabilities query, gate C3, then list; a 404/not_found
    /// capabilities answer reads as unsupported, never as an
    /// empty list invented here). Read-only.
    pub fn shared_agents(&mut self) -> SpikeResult<Vec<SharedAgentRow>> {
        crate::step(&mut self.report, "shared_agents.capabilities");
        let result = self.shared_agents_inner();
        self.note(&result);
        result
    }

    fn shared_agents_inner(&mut self) -> SpikeResult<Vec<SharedAgentRow>> {
        let built = muse_api::build(
            "shared_agents.capabilities",
            serde_json::json!({}),
            &self.client.build_options(&[]),
        )
        .map_err(|e| {
            SpikeError::new("registry", "shared_agents.capabilities", e.to_string())
        })?;
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let caps = match result {
            Ok((status, value, _)) => {
                match unwrap_ok("shared_agents.capabilities", status, value) {
                    Ok(v) => v,
                    Err(e) if capabilities_missing(&e) => return Ok(Vec::new()),
                    Err(e) => return Err(e),
                }
            }
            Err(e) if capabilities_missing(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        if !shared_agents_supported(&caps) {
            return Ok(Vec::new());
        }
        crate::step(&mut self.report, "shared_agents.list");
        let built = muse_api::build(
            "shared_agents.list",
            serde_json::json!({}),
            &self.client.build_options(&[]),
        )
        .map_err(|e| {
            SpikeError::new("registry", "shared_agents.list", e.to_string())
        })?;
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result?;
        let result = unwrap_ok("shared_agents.list", status, value)?;
        parse_shared_agents(&result).ok_or_else(|| {
            SpikeError::new(
                "shared_agents_shape_unknown_stop",
                "shared_agents.list",
                format!(
                    "Invalid Shared Agent list response; top-level keys: {}",
                    live::top_level_keys(&result).join(",")
                ),
            )
        })
    }

    /// Cycle 31D: `reactions.toggle {message_id, emoji}` —
    /// the one named chat mutation beside the route catalog
    /// (like the identity save beside fs.write). Bundle call
    /// site (7.19, offset ~20951029): optimistic single-slot
    /// toggle, answer `{reactions}` normalized by d3e (first
    /// valid emoji, 1..=64 UTF-8 bytes). Validation refuses
    /// before anything is sent; an answer without a
    /// `reactions` array is a named shape stop, never read
    /// as "cleared" — the caller must reconcile by history
    /// reload because the server may have applied it.
    pub fn reactions_toggle(
        &mut self,
        message_id: &str,
        emoji: &str,
    ) -> SpikeResult<Vec<String>> {
        let result = self.reactions_toggle_inner(message_id, emoji);
        self.note(&result);
        result
    }

    fn reactions_toggle_inner(
        &mut self,
        message_id: &str,
        emoji: &str,
    ) -> SpikeResult<Vec<String>> {
        let message_id = message_id.trim();
        if message_id.is_empty() || message_id.len() > 512 {
            return Err(SpikeError::new(
                "mutation_bad_params",
                "reactions.toggle",
                "message_id is empty or oversized; nothing sent",
            ));
        }
        if !crate::mutations::valid_emoji(emoji) {
            return Err(SpikeError::new(
                "mutation_bad_params",
                "reactions.toggle",
                "emoji must be 1..=64 UTF-8 bytes; nothing sent",
            ));
        }
        let built = muse_api::groups3::reactions_toggle(
            Some(serde_json::json!(message_id)),
            Some(serde_json::json!(emoji)),
            None,
            &self.client.build_options(&[]),
        )
        .map_err(|e| SpikeError::new("registry", "reactions.toggle", e.to_string()))?;
        crate::step(&mut self.report, "reactions.toggle");
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result?;
        let result = unwrap_ok("reactions.toggle", status, value)?;
        if result.get("reactions").and_then(|v| v.as_array()).is_none() {
            return Err(SpikeError::new(
                "reaction_shape_unknown_stop",
                "reactions.toggle",
                format!(
                    "answer carries no reactions array; top-level keys: {}",
                    live::top_level_keys(&result).join(",")
                ),
            ));
        }
        Ok(crate::mutations::normalize_reactions(result.get("reactions")))
    }

    /// Cycle 34A: one chat-menu action (session.pin / unpin /
    /// archive / unarchive / rename / delete) through the typed
    /// muse-api builders. Validation refuses before sending; the
    /// answer is discarded like the bundle does (rename/delete
    /// ack fields are read when present and a false ack is a
    /// named stop, never read as success). Cycle 49A: pin
    /// reorder carries `position` (bundle Ut:
    /// {before_session_id|after_session_id}); a position on any
    /// other action, or naming the chat itself, refuses.
    pub fn session_action(
        &mut self,
        action: &str,
        session_id: &str,
        title: Option<&str>,
        position: Option<(&str, &str)>,
    ) -> SpikeResult<String> {
        let result =
            self.session_action_inner(action, session_id, title, position);
        self.note(&result);
        result
    }

    fn session_action_inner(
        &mut self,
        action: &str,
        session_id: &str,
        title: Option<&str>,
        position: Option<(&str, &str)>,
    ) -> SpikeResult<String> {
        let method = match action {
            "pin" => "session.pin",
            "unpin" => "session.unpin",
            "archive" => "session.archive",
            "unarchive" => "session.unarchive",
            "rename" => "session.rename",
            "delete" => "session.delete",
            _ => {
                return Err(SpikeError::new(
                    "mutation_bad_params",
                    "session.action",
                    "unknown chat-menu action; nothing sent",
                ))
            }
        };
        let session_id = session_id.trim();
        if session_id.is_empty() || session_id.len() > 512 {
            return Err(SpikeError::new(
                "mutation_bad_params",
                method,
                "session_id is empty or oversized; nothing sent",
            ));
        }
        let pin_extra = match (action, position) {
            ("pin", Some((edge, reference))) => {
                let reference = reference.trim();
                if !matches!(edge, "before_session_id" | "after_session_id")
                    || reference.is_empty()
                    || reference.len() > 512
                    || reference == session_id
                {
                    return Err(SpikeError::new(
                        "mutation_bad_params",
                        method,
                        "pinned reorder must move relative to another                          pinned chat; nothing sent",
                    ));
                }
                let mut extra = serde_json::Map::new();
                extra.insert(
                    "position".to_string(),
                    serde_json::json!({ edge: reference }),
                );
                Some(extra)
            }
            ("pin", None) => None,
            (_, Some(_)) => {
                return Err(SpikeError::new(
                    "mutation_bad_params",
                    method,
                    "position is only valid for session.pin;                      nothing sent",
                ));
            }
            (_, None) => None,
        };
        let opts = self.client.build_options(&[]);
        let built = match action {
            "pin" => {
                muse_api::groups::session_pin(session_id, pin_extra, &opts)
            }
            "unpin" => muse_api::groups::session_unpin(session_id, &opts),
            "archive" => muse_api::groups::session_archive(session_id, &opts),
            "unarchive" => muse_api::groups::session_unarchive(session_id, &opts),
            "delete" => muse_api::groups::session_delete(session_id, &opts),
            _ => {
                let title = title.map(str::trim).unwrap_or("");
                if title.is_empty() || title.len() > 512 {
                    return Err(SpikeError::new(
                        "mutation_bad_params",
                        method,
                        "rename title is empty or oversized; nothing sent",
                    ));
                }
                muse_api::groups::session_rename(session_id, title, &opts)
            }
        }
        .map_err(|e| SpikeError::new("registry", method, e.to_string()))?;
        crate::step(&mut self.report, method);
        let result = self.client.call_raw(
            built,
            Some(&mut self.subscription),
            Some(&mut self.report),
        );
        sync_client_evidence(&mut self.report, &self.client);
        let (status, value, _encoding) = result?;
        let result = unwrap_ok(method, status, value)?;
        // Recorded ack fields: rename reads data.updated, delete
        // reads data.deleted; a present-but-false ack is a stop.
        let ack = match action {
            "rename" => result.get("updated").and_then(|v| v.as_bool()),
            "delete" => result.get("deleted").and_then(|v| v.as_bool()),
            _ => None,
        };
        if ack == Some(false) {
            return Err(SpikeError::new(
                "session_action_refused",
                method,
                "backend ack is false; the chat was not changed",
            ));
        }
        Ok(method.to_string())
    }

    /// Cycle 65A: subscribe anchor/cursors + ack as recorded
    /// at connect and advanced by dispatched events.
    pub fn subscribe_anchor(&self) -> crate::thread_events::SubscribeAnchor {
        self.client.subscribe_anchor.clone()
    }

    pub fn subscribe_ack(&self) -> Option<crate::thread_events::SubscribeAck> {
        self.client.subscribe_ack.clone()
    }

    /// Cycle 74A: client ws-N of this socket
    /// (`nextConnectionID` @19686487). A resubscribe on
    /// the same socket keeps it; only a reconnect (new
    /// connect attempt) takes the next ws-N.
    pub fn websocket_connection_id(&self) -> String {
        self.client.websocket_connection_id.clone()
    }

    /// History for `source_key` loaded: ir starts at KC (max
    /// non-delta sortSeq), UC-monotonic (bundle anchor).
    pub fn note_history_anchor(&mut self, source_key: &str, kc: i64) {
        self.client
            .subscribe_anchor
            .note_history(source_key, kc);
    }

    /// Cycle 66A: per-thread resubscribe on route change
    /// ("" main, else thread session id) from the persisted
    /// anchor; same route is a no-op. Returns (sent, state).
    pub fn resubscribe(
        &mut self,
        source_key: &str,
    ) -> SpikeResult<(bool, crate::thread_events::ResubscribeState)> {
        let result = self.client.resubscribe_route(
            source_key,
            &mut self.subscription,
            &mut self.report,
        );
        sync_client_evidence(&mut self.report, &self.client);
        let sent = result?;
        Ok((sent, self.client.resubscribe.clone()))
    }

    pub fn resubscribe_state(
        &self,
    ) -> crate::thread_events::ResubscribeState {
        self.client.resubscribe.clone()
    }

    /// Drain queued window events without touching the socket
    /// (events that arrived interleaved with unary calls).
    pub fn drain_thread_events(&mut self) -> (Vec<Value>, usize) {
        let dropped = self.client.thread_queue.dropped;
        (self.client.thread_queue.drain(), dropped)
    }

    /// Idle poll: read the subscription stream for up to
    /// `wait_ms`, dispatch, and drain. Read-only on the wire:
    /// nothing is sent except WS keepalive pongs.
    pub fn poll_thread_events(
        &mut self,
        wait_ms: u64,
    ) -> SpikeResult<(Vec<Value>, usize)> {
        let wait = std::time::Duration::from_millis(wait_ms.clamp(10, 2_000));
        let restore = self.config.timeout;
        let result = self.client.poll_subscription(
            &mut self.subscription,
            &mut self.report,
            wait,
            restore,
        );
        sync_client_evidence(&mut self.report, &self.client);
        result?;
        Ok(self.drain_thread_events())
    }

    pub fn close(mut self) {
        self.client.channel.close();
    }

    /// True when this client was connected with `live: true`
    /// (production endpoints) rather than against the mock.
    pub fn is_live(&self) -> bool {
        self.live
    }
}

// ---- tolerant row/message parsing ------------------------------------------

const SESSION_CONTAINERS: &[&str] =
    &["sessions", "items", "data", "results", "list", "chats", "threads"];
// "chat_events" is the live container (proven 2026-12-25 on the
// owner's PC: top-level keys channel,chat_events,has_more,
// transcript_revision); the rest are the pre-live alternatives.
const HISTORY_CONTAINERS: &[&str] = &[
    "chat_events",
    "messages",
    "events",
    "items",
    "data",
    "history",
    "results",
    "list",
    "records",
];

/// Find the row array: bare array, a known container key, or one
/// `result`/`data` wrapper around either (same tolerance as
/// `live::extract_sessions`, which only counted).
fn find_rows<'a>(value: &'a Value, containers: &[&str], depth: usize) -> Option<&'a [Value]> {
    if let Some(rows) = value.as_array() {
        return Some(rows);
    }
    let obj = value.as_object()?;
    for name in containers {
        if let Some(rows) = obj.get(*name).and_then(|v| v.as_array()) {
            return Some(rows);
        }
    }
    if depth > 0 {
        for wrapper in ["result", "data"] {
            if let Some(inner) = obj.get(wrapper) {
                if inner.is_object() || inner.is_array() {
                    if let Some(rows) = find_rows(inner, containers, depth - 1) {
                        return Some(rows);
                    }
                }
            }
        }
    }
    None
}

fn first_str<'a>(obj: &'a serde_json::Map<String, Value>, names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|name| obj.get(*name).and_then(|v| v.as_str()))
}

fn first_i64(obj: &serde_json::Map<String, Value>, names: &[&str]) -> Option<i64> {
    names.iter().find_map(|name| {
        obj.get(*name).and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_f64().map(|f| f as i64))
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
    })
}

fn first_bool(obj: &serde_json::Map<String, Value>, names: &[&str]) -> bool {
    names.iter().any(|name| match obj.get(*name) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().is_some_and(|v| v != 0),
        _ => false,
    })
}

/// Epoch value that may arrive in seconds or milliseconds: anything
/// below 10^11 (year 5138 in seconds, 1973 in ms) is read as
/// seconds and scaled. Mock/live recorded names are *_ms already.
fn epoch_ms(value: i64) -> i64 {
    if value > 0 && value < 100_000_000_000 {
        value.saturating_mul(1000)
    } else {
        value
    }
}

/// Cycle 34A: recognized archived-channel marker, if any. A
/// nested channel object (name/type) or a known channel value
/// in channel/platform/source counts; generic kind/type values
/// ("thread", "chat") never do.
fn parse_channel(obj: &serde_json::Map<String, Value>) -> Option<String> {
    const KNOWN: &[&str] = &[
        "whatsapp", "telegram", "messenger", "instagram", "signal",
        "viber", "sms", "email", "channel",
    ];
    let known = |v: &str| {
        let lower = v.to_lowercase();
        KNOWN.iter().any(|k| lower.contains(k)).then(|| v.trim().to_string())
    };
    if let Some(ch) = obj.get("channel") {
        match ch {
            Value::String(v) => {
                if let Some(hit) = known(v) {
                    return Some(hit);
                }
            }
            Value::Object(inner) => {
                for key in ["name", "type", "kind", "platform"] {
                    if let Some(v) = inner.get(key).and_then(|v| v.as_str()) {
                        if let Some(hit) = known(v) {
                            return Some(hit);
                        }
                    }
                }
                return Some("channel".to_string());
            }
            Value::Bool(true) => return Some("channel".to_string()),
            _ => {}
        }
    }
    for key in ["platform", "source", "channel_kind", "channelKind"] {
        if let Some(v) = obj.get(key).and_then(|v| v.as_str()) {
            if let Some(hit) = known(v) {
                return Some(hit);
            }
        }
    }
    if first_bool(obj, &["has_channel", "hasChannel", "is_channel", "isChannel"]) {
        return Some("channel".to_string());
    }
    None
}

/// sessions.list result -> sidebar rows. `None` = no recognizable
/// container (the caller turns that into a named error). Non-object
/// rows are skipped; a row without a title falls back to a plain
/// placeholder so the chat stays clickable.
pub fn parse_session_rows(result: &Value) -> Option<Vec<SessionRow>> {
    let rows = find_rows(result, SESSION_CONTAINERS, 2)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(obj) = row.as_object() else { continue };
        let session_id = first_str(
            obj,
            &["session_id", "sessionId", "id", "thread_id", "threadId", "chat_id", "chatId"],
        )
        .unwrap_or("")
        .to_string();
        let title = first_str(obj, &["title", "name", "display_name", "displayName"])
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or("Без названия")
            .to_string();
        let updated_at_ms = first_i64(
            obj,
            &[
                "updated_at_ms",
                "updatedAtMs",
                "last_message_at_ms",
                "lastMessageAtMs",
                "updated_at",
                "updatedAt",
                "last_activity_ms",
            ],
        )
        .map(epoch_ms);
        // Tolerant count: number (negative/float clamp), numeric
        // string, or a bare boolean flag. Live field name/shape
        // unproven; anything unrecognized reads as 0, never a
        // panic and never an invented badge.
        let unread = match ["unread_count", "unreadCount", "unread", "badge_count"]
            .iter()
            .find_map(|name| obj.get(*name))
        {
            Some(Value::Number(n)) => n
                .as_i64()
                .map(|i| i.clamp(0, u32::MAX as i64) as u32)
                .or_else(|| n.as_f64().map(|f| f.clamp(0.0, u32::MAX as f64) as u32))
                .unwrap_or(0),
            Some(Value::String(s)) => {
                s.trim().parse::<i64>().map(|i| i.clamp(0, u32::MAX as i64) as u32).unwrap_or(0)
            }
            Some(Value::Bool(true)) => 1,
            _ => 0,
        };
        out.push(SessionRow {
            title,
            session_id,
            updated_at_ms,
            unread,
            pinned: first_bool(obj, &["pinned", "is_pinned", "isPinned"]),
            archived: first_bool(obj, &["archived", "is_archived", "isArchived"]),
            is_primary: first_bool(obj, &["is_primary", "isPrimary"]),
            channel: parse_channel(obj),
        });
    }
    Some(out)
}

/// Total unread across sidebar rows (saturating). Archived rows
/// still count: the server sent the count; hiding archived badges
/// is a presentation choice for the app layer, not data loss here.
pub fn unread_total(rows: &[SessionRow]) -> u32 {
    rows.iter().fold(0u32, |acc, r| acc.saturating_add(r.unread))
}

/// Sidebar/dock badge label: none at zero, exact up to 99, "99+"
/// above (the usual cap; presentation only, the count stays exact
/// in the row).
pub fn badge_label(unread: u32) -> Option<String> {
    match unread {
        0 => None,
        1..=99 => Some(unread.to_string()),
        _ => Some("99+".to_string()),
    }
}

/// Message text from the shapes a history row plausibly carries:
/// a plain string field, or a content-parts array (`{text}` /
/// `{type:"text", text}` parts joined in order). Anything else
/// yields empty text — the row still renders (role + blank), never
/// a panic and never invented content.
fn message_text(obj: &serde_json::Map<String, Value>) -> String {
    if let Some(text) = first_str(
        obj,
        &["text", "content", "body", "message", "markdown", "plain_text", "value"],
    ) {
        return text.to_string();
    }
    // content as an object: {parts: [...]} / {text: "..."}.
    if let Some(content) = obj.get("content").and_then(|v| v.as_object()) {
        let text = message_text(content);
        if !text.is_empty() {
            return text;
        }
    }
    for name in ["content", "parts", "content_parts"] {
        if let Some(parts) = obj.get(name).and_then(|v| v.as_array()) {
            let mut text = String::new();
            for part in parts {
                match part {
                    Value::String(s) => text.push_str(s),
                    Value::Object(part_obj) => {
                        if let Some(s) = first_str(part_obj, &["text", "content"]) {
                            text.push_str(s);
                        }
                    }
                    _ => {}
                }
            }
            if !text.is_empty() {
                return text;
            }
        }
    }
    // Nesting: {message|event|payload|data: {role, text}} — the
    // live chat_events row shape is only proven to the container,
    // so unwrap the plausible envelopes.
    for name in ["message", "event", "payload", "data"] {
        if let Some(inner) = obj.get(name).and_then(|v| v.as_object()) {
            let text = message_text(inner);
            if !text.is_empty() {
                return text;
            }
        }
    }
    String::new()
}

fn message_role(obj: &serde_json::Map<String, Value>) -> String {
    if let Some(role) = first_str(
        obj,
        &["role", "sender", "author", "actor", "from", "kind", "type", "event_type"],
    ) {
        // Event-type names ("message.user", "agent_message", ...)
        // normalize to the two bubble sides; anything else rides
        // as-is for the role label.
        let lower = role.to_ascii_lowercase();
        if lower.contains("user") || lower.contains("human") {
            return "user".to_string();
        }
        if lower.contains("assistant") || lower.contains("agent") {
            return "assistant".to_string();
        }
        return role.to_string();
    }
    for name in ["message", "event", "payload", "data"] {
        if let Some(inner) = obj.get(name).and_then(|v| v.as_object()) {
            let role = message_role(inner);
            if !role.is_empty() {
                return role;
            }
        }
    }
    String::new()
}

/// One recorded id value: a non-blank string of sane length
/// (512, the reactions bound), trimmed. Numbers/blanks/oversized
/// read as unrecorded, never stringified into an invented id.
fn recorded_id(
    obj: &serde_json::Map<String, Value>,
    names: &[&str],
) -> Option<String> {
    names.iter().find_map(|name| {
        obj.get(*name)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|id| !id.is_empty() && id.len() <= 512)
            .map(str::to_string)
    })
}

/// Message id of a history row, if recorded (cycle 9B): explicit
/// `message_id`/`messageId` at the top level or inside a
/// `message`/`event`/`payload`/`data` envelope, plus bare `id`
/// only inside a `message` envelope (there it can only be the
/// message's own id). A bare top-level `id` is deliberately not
/// read — see [`HistoryMessage::message_id`].
fn message_id(obj: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(id) = recorded_id(obj, &["message_id", "messageId"]) {
        return Some(id);
    }
    for name in ["message", "event", "payload", "data"] {
        if let Some(inner) = obj.get(name).and_then(|v| v.as_object()) {
            let names: &[&str] = if name == "message" {
                &["message_id", "messageId", "id"]
            } else {
                &["message_id", "messageId"]
            };
            if let Some(id) = recorded_id(inner, names) {
                return Some(id);
            }
        }
    }
    None
}

/// Sanitized key names of the first history row plus one nesting
/// level — shape evidence for the named error, never values.
fn first_row_keys(result: &Value) -> String {
    let Some(rows) = find_rows(result, HISTORY_CONTAINERS, 2) else {
        return "<no rows>".to_string();
    };
    let Some(obj) = rows.first().and_then(|r| r.as_object()) else {
        return "<first row not an object>".to_string();
    };
    let mut parts: Vec<String> = obj.keys().map(|k| live::safe_name(k)).collect();
    parts.sort();
    for name in ["message", "event", "payload", "data", "content"] {
        if let Some(inner) = obj.get(name).and_then(|v| v.as_object()) {
            let mut keys: Vec<String> = inner.keys().map(|k| live::safe_name(k)).collect();
            keys.sort();
            parts.push(format!("{name}.{{{}}}", keys.join(",")));
        }
    }
    parts.join(",")
}

/// Bundle N8e seed: only message.user / message.assistant /
/// delta.presentation chat_events rows carry the reaction
/// slot; on those, a missing/invalid `reaction_emoji` is a
/// known empty slot. Other shapes: a present valid
/// `reaction_emoji` is a known seed, absence is unknown.
fn reaction_seed(
    obj: &serde_json::Map<String, Value>,
) -> (Option<String>, bool) {
    let event_name = obj.get("event_name").and_then(|v| v.as_str());
    let slot_row = matches!(
        event_name,
        Some("message.user" | "message.assistant" | "delta.presentation")
    );
    let emoji = obj
        .get("reaction_emoji")
        .and_then(|v| v.as_str())
        .filter(|e| crate::mutations::valid_emoji(e))
        .map(str::to_string);
    let known = slot_row || obj.contains_key("reaction_emoji");
    (emoji, known)
}

/// Cycle 51A: bundle D8e delta.presentation call_summary
/// -> system/voice_call_summary canonical row, id
/// `voice-call-summary:{data.id}`, text topics[0]
/// summarySubtitle ?? summaryTitle ?? "".
fn voice_call_summary(
    obj: &serde_json::Map<String, Value>,
) -> Option<(String, Option<String>)> {
    if obj.get("event_name").and_then(|v| v.as_str())
        != Some("delta.presentation")
    {
        return None;
    }
    let data = obj
        .get("payload")
        .and_then(|v| v.as_object())
        .and_then(|payload| payload.get("data"))
        .and_then(|v| v.as_object())?;
    let kind = data
        .get("kind")
        .and_then(|v| v.as_str())
        .or_else(|| data.get("type").and_then(|v| v.as_str()));
    if kind != Some("call_summary") {
        return None;
    }
    let topic = data
        .get("topics")
        .and_then(|v| v.as_array())
        .and_then(|topics| topics.first())
        .and_then(|v| v.as_object());
    let text = topic
        .and_then(|t| {
            t.get("summarySubtitle")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    t.get("summaryTitle").and_then(|v| v.as_str())
                })
        })
        .unwrap_or("")
        .to_string();
    let id = data
        .get("id")
        .and_then(|v| v.as_str())
        .map(|id| format!("voice-call-summary:{id}"));
    Some((text, id))
}

/// Cycle 52A: bundle U3e companion id sanitizer (z3e=64
/// scanned, B3e=512 max length, V3e=16 kept). Non-array
/// reads as unrecorded (None) so G3e falls through to the
/// next metadata candidate; an array always yields Some,
/// even when every entry filters out.
fn sanitize_companion_ids(value: &Value) -> Option<Vec<String>> {
    let rows = value.as_array()?;
    let mut out: Vec<String> = Vec::new();
    for entry in rows.iter().take(64) {
        let Some(id) = entry.as_str() else { continue };
        if id.is_empty() || id.chars().count() > 512 {
            continue;
        }
        if out.iter().any(|kept| kept == id) {
            continue;
        }
        out.push(id.to_string());
        if out.len() == 16 {
            break;
        }
    }
    Some(out)
}

/// Cycle 52A: bundle W3e/G3e over ordered metadata
/// candidates. Delivery: first candidate whose `delivery`
/// is exactly "voiceover" wins; other values never clear
/// or store. Companion: first candidate that owns
/// `companion_full_message_ids` with an array value wins
/// (U3e-sanitized, possibly empty); a non-array value falls
/// through to the next candidate.
fn voiceover_fields(
    candidates: &[Option<&serde_json::Map<String, Value>>],
) -> (Option<String>, Option<Vec<String>>) {
    let delivery = candidates.iter().find_map(|candidate| {
        candidate
            .and_then(|m| m.get("delivery"))
            .and_then(|v| v.as_str())
            .filter(|d| *d == "voiceover")
            .map(str::to_string)
    });
    let companion = candidates.iter().find_map(|candidate| {
        candidate
            .and_then(|m| m.get("companion_full_message_ids"))
            .and_then(sanitize_companion_ids)
    });
    (delivery, companion)
}

/// Cycle 52A: metadata candidates in bundle order for one
/// history row. Canonical/message.assistant rows use
/// Z3e(existing, payload.metadata, event.metadata);
/// delta.message_done uses K3e/q3e on the payload:
/// payload.transcript.metadata before payload.metadata.
/// A bare row metadata is the event candidate; transcript
/// metadata outside message_done is not read (bundle has
/// no such path).
fn voiceover_candidates<'a>(
    obj: &'a serde_json::Map<String, Value>,
    payload: Option<&'a serde_json::Map<String, Value>>,
    event_name: Option<&str>,
) -> Vec<Option<&'a serde_json::Map<String, Value>>> {
    let meta = |m: Option<&'a serde_json::Map<String, Value>>| {
        m.and_then(|m| m.get("metadata"))
            .and_then(|v| v.as_object())
    };
    if event_name == Some("delta.message_done") {
        let transcript_meta = payload
            .and_then(|p| p.get("transcript"))
            .and_then(|v| v.as_object())
            .and_then(|t| t.get("metadata"))
            .and_then(|v| v.as_object());
        vec![transcript_meta, meta(payload)]
    } else {
        vec![meta(payload), meta(Some(obj))]
    }
}

/// chat.history result -> messages in server order. `None` = no
/// recognizable container.
pub fn parse_history_messages(result: &Value) -> Option<Vec<HistoryMessage>> {
    let rows = find_rows(result, HISTORY_CONTAINERS, 2)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(obj) = row.as_object() else { continue };
        let (reaction, reaction_known) = reaction_seed(obj);
        let seq = first_i64(obj, &["seq", "sequence", "message_seq"]);
        let event_name =
            obj.get("event_name").and_then(|v| v.as_str());
        let payload = obj.get("payload").and_then(|v| v.as_object());
        let summary = voice_call_summary(obj);
        let (role, text, source, is_streaming, sort_seq_source) =
            if let Some((text, _)) = &summary {
                (
                    "system".to_string(),
                    text.clone(),
                    Some("voice_call_summary".to_string()),
                    false,
                    seq.map(|_| "canonical".to_string()),
                )
            } else {
                let is_delta = event_name
                    .is_some_and(|name| name.starts_with("delta."));
                let metadata_streaming = payload
                    .and_then(|p| p.get("metadata"))
                    .and_then(|v| v.as_object())
                    .and_then(|m| m.get("streaming"))
                    .and_then(|v| v.as_bool())
                    == Some(true);
                let source = payload
                    .and_then(|p| p.get("source"))
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        obj.get("source").and_then(|v| v.as_str())
                    })
                    .map(str::to_string);
                (
                    message_role(obj),
                    message_text(obj),
                    source,
                    metadata_streaming
                        || matches!(
                            event_name,
                            Some(
                                "delta.message_start"
                                    | "delta.text_append"
                                    | "delta.placeholder"
                            )
                        ),
                    seq.map(|_| {
                        if is_delta {
                            "delta".to_string()
                        } else {
                            "canonical".to_string()
                        }
                    }),
                )
            };
        // Cycle 70A: sxs only from a message.assistant
        // payload (bundle history switch); a voice
        // summary row never carries one.
        let sxs = if summary.is_some() {
            None
        } else {
            crate::sxs::history_payload_sxs(event_name, payload)
        };
        let reply_to_message_id = obj
            .get("reply_to_message_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_string);
        let (delivery, companion_full_message_ids) =
            if summary.is_some() {
                (None, None)
            } else {
                voiceover_fields(&voiceover_candidates(
                    obj, payload, event_name,
                ))
            };
        out.push(HistoryMessage {
            reaction,
            reaction_known,
            role,
            text,
            message_id: summary
                .and_then(|(_, id)| id)
                .or_else(|| message_id(obj)),
            seq,
            ts_ms: first_i64(
                obj,
                &["ts_ms", "occurred_at_ms", "created_at_ms", "createdAtMs", "timestamp_ms", "created_at"],
            )
            .map(epoch_ms),
            source,
            is_streaming,
            sort_seq_source,
            delivery,
            companion_full_message_ids,
            sxs,
            reply_to_message_id,
        });
    }
    // chat_events mixes message rows with other event kinds; when
    // at least one row carries text, textless rows are not
    // messages and do not render as empty bubbles. All-empty is
    // kept whole so the caller can stop with key-name evidence.
    // Cycle 51A: a voice_call_summary row stays even with an
    // empty subtitle (bundle D8e keeps it; v2e needs it).
    if out.iter().any(|m| !m.text.is_empty()) {
        out.retain(|m| {
            !m.text.is_empty()
                || m.source.as_deref() == Some("voice_call_summary")
                // Cycle 70A: an sxs row stays even with an
                // empty primary text (bundle inserts the
                // message.assistant row unconditionally;
                // dGn reopen needs the row).
                || m.sxs.is_some()
        });
    }
    Some(out)
}

/// Bundle capabilities query: not_found code or HTTP 404
/// reads as unsupported (supported:false), other errors throw.
fn capabilities_missing(e: &SpikeError) -> bool {
    e.kind == "not_found"
        || e.message.contains("status 404")
        || e.message.contains("code=not_found")
}

/// Cycle 45A: bundle C3 gate — supported, version >= 1 and
/// all six features present; anything else means the list
/// query never runs (tn: enabled only when the gate passes).
pub fn shared_agents_supported(caps: &Value) -> bool {
    if caps.get("supported").and_then(|v| v.as_bool()) != Some(true) {
        return false;
    }
    let version = caps.get("version").and_then(|v| v.as_f64()).unwrap_or(0.0);
    if version < 1.0 {
        return false;
    }
    let features: Vec<&str> = caps
        .get("features")
        .and_then(|v| v.as_array())
        .map(|rows| rows.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    [
        "shared_agents",
        "canonical_sessions",
        "presentation_identity",
        "scope_manifest_v1",
        "capability_descriptors",
        "lifecycle",
    ]
    .iter()
    .all(|f| features.contains(f))
}

/// Cycle 45A: bundle hfi/mfi — shared_agents array, at most
/// 25 rows (Ldi), every row needs non-blank shared_agent_id /
/// display_name / chat_session_id and state running|archived;
/// one bad row invalidates the whole list.
pub fn parse_shared_agents(result: &Value) -> Option<Vec<SharedAgentRow>> {
    let rows = result.get("shared_agents")?.as_array()?;
    if rows.len() > 25 {
        return None;
    }
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let text = |name: &str| {
            row.get(name)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        };
        let state = text("state")?;
        if state != "running" && state != "archived" {
            return None;
        }
        out.push(SharedAgentRow {
            shared_agent_id: text("shared_agent_id")?,
            display_name: text("display_name")?,
            chat_session_id: text("chat_session_id")?,
            state,
            created_at_ms: row
                .get("created_at_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
        });
    }
    Some(out)
}

/// Cycle 45A: history_window answer; has_older/has_newer are
/// required booleans (bundle reads both), newest_seq optional.
pub fn parse_history_window(result: &Value) -> Option<HistoryWindow> {
    let has_older = result.get("has_older")?.as_bool()?;
    let has_newer = result.get("has_newer")?.as_bool()?;
    Some(HistoryWindow {
        messages: parse_history_messages(result)?,
        has_older,
        has_newer,
        newest_seq: result.get("newest_seq").and_then(|v| v.as_i64()),
        transcript_revision: result
            .get("transcript_revision")
            .filter(|v| !v.is_null())
            .cloned(),
    })
}
