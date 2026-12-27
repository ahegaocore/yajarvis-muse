//! Typed builder used by this plugin (vendored subset of the upstream
//! groups3 module: only `reactions_toggle`, verbatim, plus its
//! `assemble` helper).

use crate::call::{build, ApiResult, BuildOptions, BuiltRequest};
use serde_json::{Map, Value};

fn assemble(
    typed: Vec<(&str, Value)>,
    extra: Option<Map<String, Value>>,
) -> Value {
    let mut map = extra.unwrap_or_default();
    for (key, value) in typed {
        map.insert(key.to_string(), value);
    }
    Value::Object(map)
}

/// `reactions.toggle` POST `/reactions/toggle`.
/// Call-site keys: message_id, emoji.
pub fn reactions_toggle(
    message_id: Option<Value>,
    emoji: Option<Value>,
    extra: Option<Map<String, Value>>,
    opts: &BuildOptions,
) -> ApiResult<BuiltRequest> {
    let mut typed: Vec<(&str, Value)> = Vec::new();
    if let Some(v) = message_id { typed.push(("message_id", v)); }
    if let Some(v) = emoji { typed.push(("emoji", v)); }
    build("reactions.toggle", assemble(typed, extra), opts)
}
