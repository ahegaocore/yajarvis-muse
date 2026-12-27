//! Reaction helpers used by `client` (vendored subset of the upstream
//! mutations module: only the two functions this plugin's call path
//! reaches, verbatim).

use serde_json::Value;

pub const MAX_EMOJI_BYTES: usize = 64;

pub fn valid_emoji(emoji: &str) -> bool {
    !emoji.is_empty() && emoji.len() <= MAX_EMOJI_BYTES
}

pub fn normalize_reactions(value: Option<&Value>) -> Vec<String> {
    let Some(rows) = value.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    for row in rows {
        let emoji = match row {
            Value::String(s) => Some(s.as_str()),
            Value::Object(obj) => obj.get("emoji").and_then(|v| v.as_str()),
            _ => None,
        };
        if let Some(emoji) = emoji.filter(|e| valid_emoji(e)) {
            return vec![emoji.to_string()];
        }
    }
    Vec::new()
}

