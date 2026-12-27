//! Connection policy numbers from the inventory, as pure functions so replay
//! cases can pin them exactly.
//!
//! Inventory §5.1/§5.2: WS open timeout 15 s, one retry with force_refresh;
//! upgrade 502/503/504 = sleeping VM, wake then retry after 2/3/5 s;
//! incoming WS frame > 4 MiB closes with 4004; heartbeat `connection.ping`
//! every 30 s (timeout 10 s, failure closes 4002) on the web path, WS ping
//! 20 s / recv timeout 90 s on our live path; reconnect up to 50 attempts
//! primary (10 auxiliary), start 250 ms / 1 s, exponential 1.5^n with base
//! 1 s / 200 ms, ceiling 8 s, jitter +20%, then slow retry 30 s. Mutations
//! are never retried; a unary GET gets reconnect + exactly one repeat.

use std::time::Duration;

pub const WS_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_INBOUND_WS_FRAME: usize = 4 * 1024 * 1024;
pub const CLOSE_FRAME_TOO_LARGE: u16 = 4004;
pub const CLOSE_HEARTBEAT_FAILED: u16 = 4002;
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(10);
pub const WS_PING_INTERVAL: Duration = Duration::from_secs(20);
pub const RECV_TIMEOUT: Duration = Duration::from_secs(90);
pub const REQUEST_TIMEOUT_DEFAULT: Duration = Duration::from_secs(60);
pub const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_RECONNECT_PRIMARY: u32 = 50;
pub const MAX_RECONNECT_AUXILIARY: u32 = 10;
pub const SLOW_RETRY: Duration = Duration::from_secs(30);
pub const VM_ID_MAX_CHARS: usize = 255;

/// Sleeping-VM wake retries after upgrade 502/503/504.
pub const WAKE_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(3),
    Duration::from_secs(5),
];

pub fn is_sleeping_vm_upgrade(status: u16) -> bool {
    matches!(status, 502 | 503 | 504)
}

/// Reconnect delay before attempt `attempt` (1-based). `jitter_frac` in
/// [0, 1] is injected by the caller (the original adds up to +20%).
/// Returns None when the fast-reconnect budget is exhausted and the caller
/// should fall back to SLOW_RETRY cadence.
pub fn reconnect_delay(attempt: u32, auxiliary: bool, jitter_frac: f64) -> Option<Duration> {
    let budget = if auxiliary {
        MAX_RECONNECT_AUXILIARY
    } else {
        MAX_RECONNECT_PRIMARY
    };
    if attempt == 0 || attempt > budget {
        return None;
    }
    // First retry is quick (250 ms primary / 200 ms auxiliary base start),
    // then 1.5^n growth from a 1 s / 200 ms base, capped at 8 s.
    let (first_ms, base_ms) = if auxiliary { (200.0, 200.0) } else { (250.0, 1000.0) };
    let ms = if attempt == 1 {
        first_ms
    } else {
        (base_ms * 1.5f64.powi(attempt as i32 - 2)).min(8_000.0)
    };
    // Non-finite jitter is no jitter, not a zero delay (NaN
    // used to propagate into `as u64` = 0 ms, cycle 17C).
    let frac = if jitter_frac.is_finite() {
        jitter_frac.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let jitter = 1.0 + 0.20 * frac;
    Some(Duration::from_millis((ms * jitter).round() as u64))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// Anything that mutates state: never retried, ever.
    Mutation,
    UnaryGet,
    Subscription,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    Never,
    /// Reconnect with fresh tokens, repeat exactly once.
    ReconnectAndRepeatOnce,
    /// Resubscribe carrying the seq cursor.
    ResubscribeWithCursor,
}

pub fn retry_decision(kind: RequestKind, already_retried: bool) -> RetryDecision {
    match kind {
        RequestKind::Mutation => RetryDecision::Never,
        RequestKind::UnaryGet => {
            if already_retried {
                RetryDecision::Never
            } else {
                RetryDecision::ReconnectAndRepeatOnce
            }
        }
        RequestKind::Subscription => RetryDecision::ResubscribeWithCursor,
    }
}

/// Windows host rule: `wss://<vm-id>.metaaivm.com/v1/noise`, host must end in
/// `.metaaivm.com`, no userinfo (inventory §5.1). Tokens are never accepted
/// here — this validates shape only, callers append credentials themselves.
pub fn validate_noise_url(url: &str) -> Result<(), &'static str> {
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) || url.contains('#') {
        return Err("url carries whitespace or a fragment");
    }
    let rest = url.strip_prefix("wss://").ok_or("scheme must be wss")?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err("userinfo is not allowed");
    }
    // Host is case-insensitive with an optional trailing dot; a
    // present port must be a valid u16; ".metaaivm.com" (empty
    // vm label) and empty labels are not gateway hosts (17C).
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port) = port {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return Err("port is not valid");
        }
    }
    let host = host.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    let label_ok = host == "hatch.metaaivm.com"
        || host
            .strip_suffix(".metaaivm.com")
            .is_some_and(|label| !label.is_empty() && !label.contains("..") && !label.starts_with('.'));
    if !label_ok {
        return Err("host must end with .metaaivm.com");
    }
    let path = path.split('?').next().unwrap_or("");
    if path != "v1/noise" && !path.is_empty() {
        return Err("path must be /v1/noise");
    }
    Ok(())
}
