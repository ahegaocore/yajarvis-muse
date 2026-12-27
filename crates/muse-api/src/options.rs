//! Registry options of client 7.19 beyond name/verb/path/noiseOnly/
//! service/streamMode/channel/binary/empty_body/aliases, extracted
//! by name from the bundle registry chunk (`tools/gen-api-cycle28.py`
//! regenerates this file; do not hand-edit). COVERAGE-7.19 §2 had
//! these as not extracted (6.27 counts); 7.19 counts are:
//! requestTimeoutMs 37, maxResponseBytes 31 (2 of them `1/0` = unlimited),
//! maxSubscriptionRecordBytes 3, responseIdleTimeoutMs 3,
//! connectionClass 2, plus one each of
//! resetsStreamOnRecordOverflow (activity.subscribe) and
//! shrinksLimitOnByteLimit (chat.history). Only methods carrying at
//! least one option are listed; the rest take bundle defaults
//! (see `crate::call::request_limits`).

/// Per-method registry options; `None`/false = bundle default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MethodOptions {
    pub request_timeout_ms: Option<u64>,
    pub max_response_bytes: Option<u64>,
    /// `maxResponseBytes:1/0` in the bundle (fs.raw, dyi.export).
    pub max_response_unlimited: bool,
    pub max_subscription_record_bytes: Option<u64>,
    pub response_idle_timeout_ms: Option<u64>,
    pub connection_class: Option<&'static str>,
    pub resets_stream_on_record_overflow: bool,
    pub shrinks_limit_on_byte_limit: bool,
}

pub const REQUEST_TIMEOUT_COUNT_7_19: usize = 37;
pub const MAX_RESPONSE_BYTES_COUNT_7_19: usize = 31;
pub const MAX_SUBSCRIPTION_RECORD_COUNT_7_19: usize = 3;
pub const RESPONSE_IDLE_TIMEOUT_COUNT_7_19: usize = 3;
pub const CONNECTION_CLASS_COUNT_7_19: usize = 2;

/// (method name, options) for every 7.19 method with any option,
/// sorted by name.
pub static METHOD_OPTIONS_7_19: &[(&str, MethodOptions)] = &[
    ("activity.subscribe", MethodOptions { request_timeout_ms: None, max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: Some(12582912), response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: true, shrinks_limit_on_byte_limit: false }),
    ("appointments.details", MethodOptions { request_timeout_ms: Some(100000), max_response_bytes: Some(262144), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("appointments.events", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(16384), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("appointments.results", MethodOptions { request_timeout_ms: Some(100000), max_response_bytes: Some(1048576), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("artifacts.slides.rebuild", MethodOptions { request_timeout_ms: Some(180000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("browser.cookies.clear", MethodOptions { request_timeout_ms: Some(310000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("browser.lease", MethodOptions { request_timeout_ms: Some(120000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("browser.lease_overrides.release", MethodOptions { request_timeout_ms: Some(120000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("browser.local_testing.get", MethodOptions { request_timeout_ms: Some(90000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("browser.local_testing.set", MethodOptions { request_timeout_ms: Some(90000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("browser_task.clipboard.copy", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(370688), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("browser_task.clipboard.paste", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(2048), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("browser_task.clipboard.readiness", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(2048), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("browser_task.end_and_release", MethodOptions { request_timeout_ms: Some(120000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("browser_task.refresh_environment", MethodOptions { request_timeout_ms: Some(150000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("bug_report_logs.create", MethodOptions { request_timeout_ms: Some(900000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("bug_report_logs.download", MethodOptions { request_timeout_ms: Some(120000), max_response_bytes: Some(7864320), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("chat.history", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(33554432), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: true }),
    ("chat.history_window", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(33554432), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("chat.stream_events", MethodOptions { request_timeout_ms: None, max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: Some(16778240), response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("chat.subscribe", MethodOptions { request_timeout_ms: Some(30000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: Some(16778240), response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("dyi.export", MethodOptions { request_timeout_ms: Some(3900000), max_response_bytes: None, max_response_unlimited: true, max_subscription_record_bytes: None, response_idle_timeout_ms: Some(3900000), connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("email.attachment.get", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(37748736), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("experiences.availability", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(2097152), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("experiences.details", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(2097152), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("experiences.events", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(16384), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("fs.raw", MethodOptions { request_timeout_ms: None, max_response_bytes: None, max_response_unlimited: true, max_subscription_record_bytes: None, response_idle_timeout_ms: Some(60000), connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("fs.thumbnail", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(614400), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("home_link_bug_reports.collect", MethodOptions { request_timeout_ms: Some(35000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("hotels.details", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(2097152), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("hotels.events", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(16384), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("hotels.results", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(2097152), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("link_preview", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(196608), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("muse_games.cover", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(4194304), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("muse_games.host_link.poll", MethodOptions { request_timeout_ms: Some(40000), max_response_bytes: Some(1048576), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("muse_games.host_link.send", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(1048576), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("peerSpaces.asset", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(8388608), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("peerSpaces.document", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(8388608), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("peerSpaces.get", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(8388608), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("peerSpaces.post", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(8388608), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("peers.connections.share", MethodOptions { request_timeout_ms: Some(200000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("peers.discretion.write", MethodOptions { request_timeout_ms: Some(360000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("peers.pairClip", MethodOptions { request_timeout_ms: None, max_response_bytes: Some(16777216), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("peers.requests.sas.confirm", MethodOptions { request_timeout_ms: Some(75000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("rv_migration.enable_export", MethodOptions { request_timeout_ms: Some(120000), max_response_bytes: Some(16384), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("rv_migration.enable_import", MethodOptions { request_timeout_ms: Some(40000), max_response_bytes: Some(16384), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("shared_agents.remote.open", MethodOptions { request_timeout_ms: None, max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: Some("shared_agent"), resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("shared_agents.remote.send", MethodOptions { request_timeout_ms: None, max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: Some("shared_agent"), resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("sharing.attempt", MethodOptions { request_timeout_ms: Some(35000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("sharing.eligibility", MethodOptions { request_timeout_ms: Some(15000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("sharing.media.copy_link", MethodOptions { request_timeout_ms: Some(8000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("sharing.prepare", MethodOptions { request_timeout_ms: Some(30000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("sharing.publish", MethodOptions { request_timeout_ms: Some(60000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("sharing.seal", MethodOptions { request_timeout_ms: Some(60000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("spaces.audience.get", MethodOptions { request_timeout_ms: Some(600000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("spaces.audience.set", MethodOptions { request_timeout_ms: Some(600000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("spaces.share", MethodOptions { request_timeout_ms: Some(600000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("spaces.share.settings.save", MethodOptions { request_timeout_ms: Some(600000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("spaces.share.template.tables", MethodOptions { request_timeout_ms: Some(110000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("spaces.sharing.settings", MethodOptions { request_timeout_ms: Some(600000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("subscription.redeem_complimentary", MethodOptions { request_timeout_ms: Some(90000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("voice.announcement", MethodOptions { request_timeout_ms: Some(3000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("voice.avatar_video.prepare", MethodOptions { request_timeout_ms: Some(8000), max_response_bytes: None, max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: None, connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
    ("voice.speak", MethodOptions { request_timeout_ms: Some(20000), max_response_bytes: Some(4194304), max_response_unlimited: false, max_subscription_record_bytes: None, response_idle_timeout_ms: Some(30000), connection_class: None, resets_stream_on_record_overflow: false, shrinks_limit_on_byte_limit: false }),
];

/// Options for one method by name (aliases do not carry options);
/// all-default when the registry entry sets none.
pub fn options_for(name: &str) -> MethodOptions {
    match METHOD_OPTIONS_7_19.binary_search_by(|(n, _)| (*n).cmp(name)) {
        Ok(i) => METHOD_OPTIONS_7_19[i].1,
        Err(_) => MethodOptions::default(),
    }
}
