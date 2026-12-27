//! Cycle 67A: DS/kS per-kind widget/presentation validation,
//! Q6e/N6e/B6e entity validation in `rw`, IC transform in `iw`.
//!
//! Bundle 7.19 pins (Embed/hatch/index.html, read offline):
//! - `L$e` widget kinds (24) and `z$e` presentation kinds (17)
//!   below, in bundle order. `Uy` = hotel_results[_v2].
//! - `DS(e)` @18548091: kind `Sy` (non-empty-trim string),
//!   `browser_activity` -> `browser_task`,
//!   `scheduled_task_created_activity` -> null; widget id
//!   `wy(widget_id) ?? wy(id) ?? wy(message_id)` (wy = trimmed
//!   non-empty); supported_clients `Y$e/X$e` (payload list else
//!   data list, empty/absent ok, else some trim-lower == "web")
//!   else fallback `client_unsupported`; `json` +
//!   response_type `native_widget` + widget_type
//!   `peloton_classes` + version 1 -> peloton Z$e, other json
//!   -> fallback unknown_kind/native_widget_unsupported;
//!   direct `peloton_classes` -> fallback unknown_kind;
//!   presentation kind with valid kS -> DS null (kS wins),
//!   invalid kS -> fallback invalid_data; `node_card` needs
//!   data.type in {calendar,reminder,permission} + version 1
//!   else fallback node_card_unsupported (copyable false);
//!   non-L$e kind -> fallback unknown_kind; Z$e invalid ->
//!   fallback invalid_data (local_map typed-v2 rejection ->
//!   dropped, no fallback). Fallback entry kind `fallback`,
//!   data {markdown, copyable, fallbackReason,
//!   originWidgetKind}; fallback text is `Ty` (fallback_text
//!   chain payload then data, snake/camel) resp. `gRe` for
//!   unknown/invalid presentation; no text -> dropped.
//! - `Z$e(e)` per-kind data validators (hotel `hVe/mVe`,
//!   option `x$e`, image_options `hQe`, idea `E$e`, letter
//!   `DVe`, meeting `GVe`, payment `yUe/NUe`, shared_space
//!   `sHe`, shared_game `XHe`, navigation `D$e`, idea_group
//!   `O$e`, voice_options `TVe`, peloton `pUe`, node_card
//!   `jLe`, marketplace_map `h1e/m1e`, local_map `p1e/jze`).
//! - `kS(e)` @18555495: presentation id
//!   `wy(presentation_id) ?? wy(widget_id) ?? wy(id) ??
//!   wy(message_id)`; per-kind: space_proposal (proposal
//!   object or {}), avatar_share `SQe` (caps 512/2048,
//!   videoVariant enum/null/idle), text_with_button `Px`,
//!   complimentary_subscription `MQe` (Px + no buttonUrl),
//!   generic_list `t1e/e1e` (cap 20, title cap 512),
//!   internal_link_action_card `r1e` + `K$e`,
//!   external_link `jy` https-only + `Mze`,
//!   professional_consent exact fields, pairing_launcher
//!   `kqe`, shopping_results[_v2] `kRe`, shopping_cart
//!   `xze`, file/image/video/audio/slides `zRe/BRe`
//!   (sandbox://workspace/ path, label, cap 12 list).
//! - `rw/$6e` @18641162 with `Q6e` product, `N6e` ads entity
//!   (+ `M6e` non-ads fallback to escaped text), `B6e` place;
//!   see `product_segments`. `iw(f, IC)` @18643463 with
//!   `IC` @18622642; see `ic_transform`/`trim_segments`.
//!
//! Cycle 69A nested remainder modeled (see helpers below).
//! Cycle 71A: flight fare_options/passengers/price_breakdown/
//! displayStops-connection internals + gx/hx exact caps,
//! generic_list wze bze attribution internals + Cze exact
//! cta url, credentials_vault captureContext fragment
//! (cx/UYe/VYe/ox) internals, shopping coupon pRe internals,
//! pairing Oqe window-origin fallback modeled with an
//! explicit window-origin parameter (offline default: app
//! origins only, window origin unknown). Named remainder
//! after 71A: NDJSON envelope split beyond the recorded
//! form (no new source). Inner carry
//! verified: browser_task/phone_call data object required,
//! space_build_completed/space_proposal r??{} -- bundle
//! carries inner object as sent, no inner validation.

use serde_json::{json, Map, Value};
use std::collections::HashSet;

/// Bundle `L$e` widget kinds, bundle order (24).
pub const WIDGET_KINDS: [&str; 24] = [
    "hotel_results",
    "hotel_results_v2",
    "experience_options",
    "html",
    "local_map",
    "maps_app_navigation_link",
    "marketplace_map",
    "option",
    "image_options",
    "idea",
    "letter",
    "browser_task",
    "meeting",
    "phone_call",
    "payment_handoff",
    "payment_verification",
    "space_build_completed",
    "shared_space",
    "shared_game",
    "navigation",
    "idea_group",
    "voice_options",
    "peloton_classes",
    "node_card",
];

/// Bundle `z$e` presentation kinds, bundle order (17).
pub const PRESENTATION_KINDS: [&str; 17] = [
    "avatar_share",
    "space_proposal",
    "text_with_button",
    "complimentary_subscription",
    "generic_list",
    "internal_link_action_card",
    "external_link",
    "professional_consent",
    "pairing_launcher",
    "shopping_results",
    "shopping_results_v2",
    "shopping_cart",
    "file",
    "image",
    "video",
    "audio",
    "slides",
];

fn obj(value: Option<&Value>) -> Map<String, Value> {
    value
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default()
}

/// Bundle `xy`: object, or JSON-string object, else None.
fn xy(value: Option<&Value>) -> Option<Map<String, Value>> {
    match value {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s)
            .ok()
            .and_then(|v| v.as_object().cloned()),
        Some(Value::Object(m)) => Some(m.clone()),
        _ => None,
    }
}

/// Bundle `Sy`/`hy`: string with non-empty trim, untrimmed.
fn sy(value: Option<&Value>) -> Option<String> {
    value
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
}

/// Bundle `wy`/`IS`: trimmed non-empty string.
fn wy(value: Option<&Value>) -> Option<String> {
    value
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Bundle `Cy(v, cap)`: trimmed, sliced to cap (chars).
fn cy(value: Option<&Value>, cap: usize) -> Option<String> {
    sy(value).map(|s| s.trim().chars().take(cap).collect())
}

fn url_parts(raw: &str) -> Option<(String, String, bool)> {
    // (scheme, host, has_userinfo); JS URL approximation:
    // no whitespace/control, scheme://authority[/...].
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let host = hostport
        .rsplit_once(':')
        .filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .map(|(h, _)| h)
        .unwrap_or(hostport);
    if host.is_empty() {
        return None;
    }
    Some((
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        userinfo.map(|u| !u.is_empty()).unwrap_or(false),
    ))
}

/// Bundle `gy`: trimmed http/https URL, returned trimmed.
fn gy(value: Option<&Value>) -> Option<String> {
    let raw = value.and_then(|v| v.as_str())?.trim().to_string();
    let (scheme, _, _) = url_parts(&raw)?;
    if scheme == "http" || scheme == "https" {
        Some(raw)
    } else {
        None
    }
}

/// Bundle `jy(e, {httpsOnly})`: Sy trimmed, cap 8192, no
/// userinfo, https (or http when not httpsOnly).
fn jy(value: Option<&Value>, https_only: bool) -> Option<String> {
    let raw = sy(value)?.trim().to_string();
    if raw.len() > 8192 {
        return None;
    }
    let (scheme, _, userinfo) = url_parts(&raw)?;
    if userinfo || (scheme != "https" && (https_only || scheme != "http")) {
        return None;
    }
    Some(raw)
}

/// Bundle `_n(host)`: internal VM host suffixes.
fn internal_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    [".metaaivm.com", ".willow606.com", ".exe.xyz"]
        .iter()
        .any(|s| host.ends_with(s))
}

/// Bundle `Hze`: https, no userinfo, non-internal host,
/// returned as sent.
fn hze(raw: &str) -> Option<String> {
    let (scheme, host, userinfo) = url_parts(raw)?;
    if scheme != "https" || userinfo || internal_host(&host) {
        return None;
    }
    Some(raw.to_string())
}

fn charset(s: &str, extra: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

fn digits(s: &str, min: usize, max: usize) -> bool {
    s.len() >= min && s.len() <= max && s.chars().all(|c| c.is_ascii_digit())
}

fn safe_int(value: Option<&Value>) -> Option<i64> {
    let n = value.and_then(|v| v.as_f64())?;
    if n.is_finite() && n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0 {
        Some(n as i64)
    } else {
        None
    }
}

fn finite_num(value: Option<&Value>) -> Option<f64> {
    value.and_then(|v| v.as_f64()).filter(|n| n.is_finite())
}

fn put(map: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(v) = value {
        map.insert(key.to_string(), v);
    }
}

fn put_str(map: &mut Map<String, Value>, key: &str, value: Option<String>) {
    put(map, key, value.map(Value::String));
}

// ---- IC / iw -------------------------------------------------

/// Bundle `IC(e)`: strip `[image:...]` and
/// `[...png|jpg|jpeg|gif|webp|heic|heif|avif|svg]`
/// (case-insensitive) unless preceded by `!` or followed by
/// `(`; strip `[file:...]` always. Regexes Q4e/$4e.
pub fn ic_transform(text: &str) -> String {
    let bytes: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == '[' {
            if let Some(close) = (i + 1..bytes.len()).find(|&j| bytes[j] == ']') {
                let inner: String = bytes[i + 1..close].iter().collect();
                let lower = inner.to_ascii_lowercase();
                let is_file = lower.starts_with("file:") && inner.len() > 5;
                let is_image = (lower.starts_with("image:") && inner.len() > 6)
                    || [".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic",
                        ".heif", ".avif", ".svg"]
                        .iter()
                        .any(|ext| lower.ends_with(ext));
                let keep_image = out.ends_with('!')
                    || bytes.get(close + 1) == Some(&'(');
                if is_file || (is_image && !keep_image) {
                    i = close + 1;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Bundle `iw(f, IC)`: IC-transform text segments, trim the
/// first non-empty text segment's start and the last
/// segment's end (when text), drop empty text segments.
pub fn trim_segments(segments: Vec<Value>) -> Vec<Value> {
    let mut segs: Vec<Value> = segments
        .into_iter()
        .map(|s| {
            if s.get("type").and_then(|v| v.as_str()) == Some("text") {
                let text = s.get("text").and_then(|v| v.as_str()).unwrap_or("");
                json!({"type": "text", "text": ic_transform(text)})
            } else {
                s
            }
        })
        .collect();
    let first = segs.iter().position(|s| {
        s.get("type").and_then(|v| v.as_str()) != Some("text")
            || s.get("text").and_then(|v| v.as_str()).map(|t| !t.is_empty()).unwrap_or(false)
    });
    let Some(first) = first else {
        return Vec::new();
    };
    if segs[first].get("type").and_then(|v| v.as_str()) == Some("text") {
        let t = segs[first]["text"].as_str().unwrap_or("").trim_start().to_string();
        segs[first]["text"] = json!(t);
    }
    if let Some(last) = segs.last_mut() {
        if last.get("type").and_then(|v| v.as_str()) == Some("text") {
            let t = last["text"].as_str().unwrap_or("").trim_end().to_string();
            last["text"] = json!(t);
        }
    }
    segs.retain(|s| {
        s.get("type").and_then(|v| v.as_str()) != Some("text")
            || s.get("text").and_then(|v| v.as_str()).map(|t| !t.is_empty()).unwrap_or(false)
    });
    segs
}

// ---- Q6e / N6e / B6e / rw ------------------------------------

/// Bundle `$Le`: collapse whitespace, markdown-escape
/// punctuation except parentheses; [ ] \ become entities.
fn le_escape(text: &str) -> String {
    let collapsed: String = {
        let mut out = String::new();
        let mut space = false;
        for c in text.chars() {
            if c.is_whitespace() {
                space = true;
            } else {
                if space {
                    out.push(' ');
                    space = false;
                }
                out.push(c);
            }
        }
        if space {
            out.push(' ');
        }
        out
    };
    let mut out = String::new();
    for c in collapsed.chars() {
        match c {
            '(' | ')' => out.push(c),
            '[' => out.push_str("&#91;"),
            '\\' => out.push_str("&#92;"),
            ']' => out.push_str("&#93;"),
            '!' | '"' | '#' | '$' | '%' | '&' | '\'' | '*' | '+' | ',' | '-' | '.'
            | '/' | ':' | ';' | '<' | '=' | '>' | '?' | '@' | '^' | '_' | '`'
            | '{' | '|' | '}' | '~' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Bundle `Dy` secondary action: open_url, label <=160 UTF-8
/// bytes, no control chars, gy URL <=2048, no userinfo.
fn secondary_action(value: Option<&Value>) -> Option<Value> {
    let m = xy(value)?;
    if m.get("type").and_then(|v| v.as_str()) != Some("open_url") {
        return None;
    }
    let label = sy(m.get("label"))?;
    if label.len() > 160 || label.chars().any(|c| c.is_control()) {
        return None;
    }
    let url = gy(m.get("url"))?;
    if url.len() > 2048 || url_parts(&url).map(|p| p.2).unwrap_or(true) {
        return None;
    }
    Some(json!({"type": "open_url", "label": label, "url": url}))
}

/// Bundle `CRe/SRe` connector (id must equal provider trim).
fn connector(value: Option<&Value>, provider: Option<&str>) -> Option<Value> {
    let m = obj(value);
    let id = sy(m.get("id")).map(|s| s.trim().to_string())?;
    let name = sy(m.get("name")).map(|s| s.trim().to_string())?;
    if Some(id.as_str()) != provider.map(|p| p.trim()) {
        return None;
    }
    let mut out = Map::new();
    out.insert("id".into(), json!(id));
    out.insert("name".into(), json!(name));
    put_str(&mut out, "icon", sy(m.get("icon")).map(|s| s.trim().to_string()));
    put_str(&mut out, "iconUrl", gy(m.get("icon_url").or_else(|| m.get("iconUrl"))));
    if let Some(caps) = m.get("capabilities").filter(|v| v.is_object()) {
        let c = obj(Some(caps));
        let checkout = match c.get("checkout").and_then(|v| v.as_str()) {
            Some("handoff") => "handoff",
            Some("agentic") => "agentic",
            _ => "none",
        };
        let flag = |snake: &str, camel: &str| {
            c.get(snake).or_else(|| c.get(camel)).and_then(|v| v.as_bool()) == Some(true)
        };
        out.insert("capabilities".into(), json!({
            "productDetails": flag("product_details", "productDetails"),
            "cart": c.get("cart").and_then(|v| v.as_bool()) == Some(true),
            "checkout": checkout,
            "addToCartVariants": flag("add_to_cart_variants", "addToCartVariants"),
            "addToCartQuantity": flag("add_to_cart_quantity", "addToCartQuantity"),
            "editCart": flag("edit_cart", "editCart"),
            "directCartUpdates": flag("direct_cart_updates", "directCartUpdates"),
            "editCartConfiguration": flag("edit_cart_configuration", "editCartConfiguration"),
        }));
    }
    Some(Value::Object(out))
}

/// Bundle `ERe` highlight attribute.
fn highlight(value: Option<&Value>, product_type: Option<&str>, provider: Option<&str>) -> Option<Value> {
    let m = obj(value);
    let kind = sy(m.get("kind")).map(|s| s.trim().to_string())?;
    let text = sy(m.get("text")).map(|s| s.trim().to_string())?;
    if kind == "muse_charm"
        && (provider.is_some()
            || product_type.map(|t| t != "catalog").unwrap_or(false))
    {
        return None;
    }
    Some(json!({"kind": kind, "text": text}))
}

/// Bundle `Q6e` product entity. None = malformed (whole
/// segment list dropped by rw).
fn product_entity(value: &Value) -> Option<Value> {
    let m = obj(Some(value));
    let citation = sy(m.get("citation_id")).map(|s| s.trim().to_string())?;
    // K6e /^product-[a-z0-9-]{1,72}$/
    let suffix = citation.strip_prefix("product-")?;
    if suffix.is_empty()
        || suffix.len() > 72
        || !suffix.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return None;
    }
    let name = sy(m.get("product_name")).map(|s| s.trim().to_string())?;
    let url = gy(m.get("url"))?;
    let image_url = gy(m.get("image_url"));
    let product_id = sy(m.get("product_id")).map(|s| s.trim().to_string());
    let product_type = match m.get("product_type").and_then(|v| v.as_str()) {
        Some(t @ ("catalog" | "marketplace" | "browser")) => Some(t.to_string()),
        _ => None,
    };
    let primary = sy(m.get("primary_action"));
    let provider = sy(m.get("provider")).map(|s| s.trim().to_string());
    if primary.as_deref() == Some("add_to_cart")
        && (provider.is_none()
            || product_type.as_deref() != Some("browser")
            || product_id.is_none())
    {
        return None;
    }
    let price = sy(m.get("price")).map(|s| s.trim().to_string());
    let sale = sy(m.get("sale_price")).map(|s| s.trim().to_string());
    // Z6e: price shown for add_to_cart, or browser w/o id.
    let show_price = primary.as_deref() == Some("add_to_cart")
        || (product_type.as_deref() == Some("browser") && product_id.is_none());
    let conn = if product_type.as_deref() == Some("browser") {
        connector(m.get("connector"), provider.as_deref())
    } else {
        None
    };
    let mut out = Map::new();
    if primary.as_deref() == Some("add_to_cart") {
        out.insert("primaryAction".into(), json!("add_to_cart"));
        put_str(&mut out, "provider", provider.clone());
        put_str(&mut out, "retailerName", sy(m.get("retailer_name")));
        put_str(&mut out, "brand", sy(m.get("brand")));
    }
    if show_price {
        put_str(&mut out, "price", price.clone());
        if sale != price {
            put_str(&mut out, "salePrice", sale);
        }
    }
    if m.get("primary_action").map(|v| !v.is_null()).unwrap_or(false)
        && primary.as_deref() != Some("add_to_cart")
    {
        out.insert("primaryAction".into(), json!("view_website"));
    }
    if let Some(c) = conn {
        put_str(&mut out, "provider", provider.clone());
        out.insert("connector".into(), c);
    }
    out.insert("citationId".into(), json!(citation));
    put(&mut out, "secondaryAction", secondary_action(m.get("secondary_action")));
    out.insert("productName".into(), json!(name));
    out.insert("url".into(), json!(url));
    put_str(&mut out, "productId", product_id);
    put_str(&mut out, "productType", product_type.clone());
    if m.get("product_provenance").and_then(|v| v.as_str()) == Some("remembered_products") {
        out.insert("productProvenance".into(), json!("remembered_products"));
    }
    put_str(&mut out, "imageUrl", image_url);
    for (snake, camel) in [
        ("is_unavailable", "isUnavailable"),
        ("is_image_available", "isImageAvailable"),
        ("is_agentic_checkout_creation_enabled", "isAgenticCheckoutCreationEnabled"),
        ("is_agentic_checkout_completion_enabled", "isAgenticCheckoutCompletionEnabled"),
        ("is_tryon_eligible", "isTryonEligible"),
    ] {
        if let Some(b) = m.get(snake).and_then(|v| v.as_bool()) {
            out.insert(camel.into(), json!(b));
        }
    }
    put(
        &mut out,
        "highlightAttribute",
        highlight(m.get("highlight_attribute"), product_type.as_deref(), provider.as_deref()),
    );
    Some(Value::Object(out))
}

/// Bundle `M6e`: ads-shaped segment whose entity_type is a
/// valid non-ads type degrades to escaped display text.
fn ads_text_fallback(value: &Value) -> Option<String> {
    let m = obj(Some(value));
    let entity_type = sy(m.get("entity_type")).map(|s| s.trim().to_string())?;
    if entity_type.len() > 32
        || !entity_type.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        || ["ad_account", "campaign", "ad_set", "ad"].contains(&entity_type.as_str())
    {
        return None;
    }
    let citation = sy(m.get("citation_id")).map(|s| s.trim().to_string())?;
    // S6e /^ads-[a-z0-9_-]{1,76}$/ and prefix ads-{type}-
    let suffix = citation.strip_prefix("ads-")?;
    if suffix.is_empty()
        || suffix.len() > 76
        || !charset(suffix, "_-")
        || suffix.chars().any(|c| c.is_ascii_uppercase())
        || !citation.starts_with(&format!("ads-{entity_type}-"))
    {
        return None;
    }
    let display = sy(m.get("display_name")).map(|s| s.trim().to_string())?;
    Some(le_escape(&display))
}

/// Bundle `T6e`: ads_manager_url, facebook.com (or subdomain)
/// only, internal hosts rejected.
fn ads_manager_url(value: Option<&Value>) -> Option<String> {
    let url = gy(value)?;
    let (_, host, _) = url_parts(&url)?;
    let host = host.trim_end_matches('.');
    if internal_host(host) {
        return None;
    }
    if host == "facebook.com" || host.ends_with(".facebook.com") {
        Some(url)
    } else {
        None
    }
}

/// Bundle `N6e` ads entity.
fn ads_entity(value: &Value) -> Option<Value> {
    let m = obj(Some(value));
    let entity_type = m
        .get("entity_type")
        .and_then(|v| v.as_str())
        .filter(|t| ["ad_account", "campaign", "ad_set", "ad"].contains(t))?;
    let citation = sy(m.get("citation_id")).map(|s| s.trim().to_string())?;
    let prefix = format!("ads-{entity_type}-");
    let suffix = citation.strip_prefix(&prefix)?;
    if citation.len() > 80
        || suffix.is_empty()
        || !charset(suffix, "_-")
        || suffix.chars().any(|c| c.is_ascii_uppercase())
    {
        return None;
    }
    let entity_id = sy(m.get("entity_id")).map(|s| s.trim().to_string())?;
    let display = sy(m.get("display_name")).map(|s| s.trim().to_string())?;
    let mut out = Map::new();
    out.insert("citationId".into(), json!(citation));
    out.insert("entityType".into(), json!(entity_type));
    out.insert("entityId".into(), json!(entity_id));
    out.insert("displayName".into(), json!(display));
    put_str(&mut out, "accountId", sy(m.get("account_id")).map(|s| s.trim().to_string()));
    put_str(&mut out, "adsManagerUrl", ads_manager_url(m.get("ads_manager_url")));
    Some(Value::Object(out))
}

/// Bundle `B6e` place entity.
fn place_entity(value: &Value) -> Option<Value> {
    let m = obj(Some(value));
    let citation = sy(m.get("citation_id")).map(|s| s.trim().to_string())?;
    // P6e /^place-[0-9a-f]{16}$/
    let suffix = citation.strip_prefix("place-")?;
    if suffix.len() != 16
        || !suffix.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return None;
    }
    let place_id = sy(m.get("place_id")).map(|s| s.trim().to_string())?;
    if !digits(&place_id, 1, 20) {
        return None;
    }
    let display = sy(m.get("display_name")).map(|s| s.trim().to_string())?;
    let lat = finite_num(m.get("latitude")).filter(|n| n.abs() <= 90.0);
    let lng = finite_num(m.get("longitude")).filter(|n| n.abs() <= 180.0);
    let mut out = Map::new();
    out.insert("citationId".into(), json!(citation));
    out.insert("placeId".into(), json!(place_id));
    out.insert("displayName".into(), json!(display));
    if let (Some(lat), Some(lng)) = (lat, lng) {
        out.insert("latitude".into(), json!(lat));
        out.insert("longitude".into(), json!(lng));
    }
    put_str(&mut out, "category", sy(m.get("category")).map(|s| s.trim().to_string()));
    Some(Value::Object(out))
}

enum Segment {
    Text(String),
    Product(Value),
    Ads(Value),
    Place(Value),
}

/// Bundle `$6e` segment shape dispatch, exact order.
fn segment_shape(item: &Value) -> Option<Segment> {
    let t = obj(Some(item));
    let n = obj(t.get("segment"));
    if let Some(text) = n.get("text").and_then(|v| v.as_str()) {
        return Some(Segment::Text(text.to_string()));
    }
    if let Some(product) = n.get("product").filter(|v| !v.is_null()) {
        return Some(
            if obj(Some(product)).get("entity_kind").and_then(|v| v.as_str())
                == Some("ads_entity")
            {
                Segment::Ads(product.clone())
            } else {
                Segment::Product(product.clone())
            },
        );
    }
    if let Some(ads) = n
        .get("ads_entity")
        .or_else(|| n.get("adsEntity"))
        .filter(|v| !v.is_null())
    {
        return Some(Segment::Ads(ads.clone()));
    }
    if n.get("entity_kind").and_then(|v| v.as_str()) == Some("ads_entity") {
        let ads = n
            .get("ads_entity")
            .or_else(|| n.get("adsEntity"))
            .or_else(|| n.get("entity"))
            .cloned()
            .unwrap_or_else(|| Value::Object(n.clone()));
        return Some(Segment::Ads(ads));
    }
    if let Some(place) = n.get("place").filter(|v| !v.is_null()) {
        return Some(Segment::Place(place.clone()));
    }
    match t.get("type").and_then(|v| v.as_str()) {
        Some("text") => t
            .get("text")
            .and_then(|v| v.as_str())
            .map(|s| Segment::Text(s.to_string())),
        Some("product") => t.get("product").map(|p| {
            if obj(Some(p)).get("entity_kind").and_then(|v| v.as_str())
                == Some("ads_entity")
            {
                Segment::Ads(p.clone())
            } else {
                Segment::Product(p.clone())
            }
        }),
        Some("ads_entity") => {
            let ads = t
                .get("ads_entity")
                .or_else(|| t.get("adsEntity"))
                .or_else(|| t.get("entity"))
                .cloned()
                .unwrap_or_else(|| Value::Object(t.clone()));
            Some(Segment::Ads(ads))
        }
        _ => {
            if t.get("entity_kind").and_then(|v| v.as_str()) == Some("ads_entity") {
                let ads = t
                    .get("ads_entity")
                    .or_else(|| t.get("adsEntity"))
                    .or_else(|| t.get("entity"))
                    .cloned()
                    .unwrap_or_else(|| Value::Object(t.clone()));
                Some(Segment::Ads(ads))
            } else {
                None
            }
        }
    }
}

/// Bundle `rw(segments)`: null/empty/>512 (`q6e`) -> None;
/// invalid segment/entity -> None (whole list); empty text
/// skipped; at least one entity required; ads citation
/// conflicts (`G6e/X6e`) -> None; M6e ads degrade to text.
pub fn product_segments(value: Option<&Value>) -> Option<Vec<Value>> {
    let items = match value {
        None | Some(Value::Null) => return None,
        Some(v) => v.as_array()?,
    };
    if items.is_empty() || items.len() > 512 {
        return None;
    }
    let mut out = Vec::new();
    let mut ads_by_citation: Map<String, Value> = Map::new();
    let mut has_entity = false;
    for item in items {
        match segment_shape(item)? {
            Segment::Text(text) => {
                if !text.is_empty() {
                    out.push(json!({"type": "text", "text": text}));
                }
            }
            Segment::Ads(raw) => {
                if let Some(text) = ads_text_fallback(&raw) {
                    out.push(json!({"type": "text", "text": text}));
                    continue;
                }
                let entity = ads_entity(&raw)?;
                let citation = entity["citationId"].as_str().unwrap_or("").to_string();
                if let Some(prev) = ads_by_citation.get(&citation) {
                    if prev != &entity {
                        return None;
                    }
                } else {
                    ads_by_citation.insert(citation, entity.clone());
                }
                has_entity = true;
                out.push(json!({"type": "ads_entity", "adsEntity": entity}));
            }
            Segment::Place(raw) => {
                let entity = place_entity(&raw)?;
                has_entity = true;
                out.push(json!({"type": "place", "place": entity}));
            }
            Segment::Product(raw) => {
                let entity = product_entity(&raw)?;
                has_entity = true;
                out.push(json!({"type": "product", "product": entity}));
            }
        }
    }
    if has_entity {
        Some(out)
    } else {
        None
    }
}

// ---- hotel hVe/mVe -------------------------------------------

fn hotel_text(value: Option<&Value>) -> Option<String> {
    // Gy: non-empty trim, <= 1048576, untrimmed.
    let s = value.and_then(|v| v.as_str())?;
    if s.trim().is_empty() || s.len() > 1_048_576 {
        None
    } else {
        Some(s.to_string())
    }
}

fn hotel_opt_text(value: Option<&Value>) -> Option<String> {
    // qy: Gy when non-empty-trim string else null.
    match value.and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => hotel_text(value),
        _ => None,
    }
}

fn hotel_count(value: Option<&Value>) -> Option<i64> {
    safe_int(value).filter(|n| *n >= 0)
}

fn hotel_ref(value: Option<&Value>) -> Option<String> {
    let s = hotel_text(value)?;
    if s.len() <= 160 && charset(&s, "-") {
        Some(s)
    } else {
        None
    }
}

fn hotel_date(value: Option<&Value>) -> Option<String> {
    let s = hotel_text(value)?;
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3
        || !digits(parts[0], 4, 4)
        || !digits(parts[1], 2, 2)
        || !digits(parts[2], 2, 2)
    {
        return None;
    }
    let (y, m, d) = (
        parts[0].parse::<i64>().ok()?,
        parts[1].parse::<u32>().ok()?,
        parts[2].parse::<u32>().ok()?,
    );
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&m) || d < 1 || d > days[(m - 1) as usize] {
        return None;
    }
    Some(s)
}

fn hotel_timestamp(value: Option<&Value>) -> Option<String> {
    // Qy: contains T...Z or T...+/-HH:MM, Date.parse finite.
    let s = hotel_text(value)?;
    let t = s.find('T')?;
    let tail = &s[t..];
    let zone_ok = tail.ends_with('Z')
        || (tail.len() >= 6
            && (tail.as_bytes()[tail.len() - 6] == b'+'
                || tail.as_bytes()[tail.len() - 6] == b'-')
            && tail.as_bytes()[tail.len() - 3] == b':');
    if !zone_ok || hotel_date(Some(&json!(s[..t].to_string()))).is_none() {
        return None;
    }
    Some(s)
}

fn hotel_money(value: Option<&Value>) -> Option<Value> {
    let m = xy(value)?;
    let amount = hotel_text(m.get("amount"))?;
    let currency = hotel_text(m.get("currency"))?;
    let (int, frac) = match amount.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (amount.as_str(), None),
    };
    if !digits(int, 1, 18)
        || frac.map(|f| !digits(f, 1, 8)).unwrap_or(false)
        || currency.len() != 3
        || !currency.chars().all(|c| c.is_ascii_uppercase())
    {
        return None;
    }
    Some(json!({"amount": amount, "currency": currency}))
}

fn money_greater(a: &Value, b: &Value) -> bool {
    // Wze: same currency, a > b as decimal.
    if a["currency"] != b["currency"] {
        return false;
    }
    let parse = |v: &Value| {
        let s = v["amount"].as_str().unwrap_or("");
        let (i, f) = s.split_once('.').unwrap_or((s, ""));
        (i.trim_start_matches('0').to_string(), f.to_string())
    };
    let (ai, af) = parse(a);
    let (bi, bf) = parse(b);
    if ai.len() != bi.len() {
        return ai.len() > bi.len();
    }
    if ai != bi {
        return ai > bi;
    }
    let width = af.len().max(bf.len());
    format!("{af:0<width$}") > format!("{bf:0<width$}")
}

fn hotel_provider(value: Option<&Value>) -> Option<String> {
    let s = hotel_text(value)?;
    let first = s.chars().next()?;
    if s.len() <= 64
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        Some(s)
    } else {
        None
    }
}

fn hotel_result(value: &Value, search_ref: &str) -> Option<Value> {
    let m = obj(Some(value));
    let action = obj(m.get("detail_action"));
    let result_ref = hotel_ref(m.get("result_ref"))?;
    if action.get("type").and_then(|v| v.as_str()) != Some("open_details")
        || action.get("result_ref").and_then(|v| v.as_str()) != Some(result_ref.as_str())
        || hotel_ref(action.get("search_ref")).as_deref() != Some(search_ref)
    {
        return None;
    }
    let total = hotel_money(m.get("total_price"))?;
    let strike = hotel_money(m.get("strikethrough_total_price"))
        .filter(|s| money_greater(s, &total));
    let image = match m.get("image") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let im = obj(Some(v));
            let url = hze(&hotel_text(im.get("url"))?)?;
            let scope = im.get("scope").and_then(|v| v.as_str())?;
            if scope != "room" && scope != "property" {
                return None;
            }
            Some(json!({
                "url": url,
                "caption": hotel_opt_text(im.get("caption")),
                "scope": scope,
                "resolution": hotel_opt_text(im.get("resolution")),
            }))
        }
    };
    let location = m.get("location").and_then(|v| {
        let l = obj(Some(v));
        if l.is_empty() && !v.is_object() {
            return None;
        }
        let coords = l.get("coordinates").and_then(|c| {
            let c = obj(Some(c));
            let lat = finite_num(c.get("latitude"))?;
            let lng = finite_num(c.get("longitude"))?;
            if lat.abs() > 90.0 || lng.abs() > 180.0 || (lat == 0.0 && lng == 0.0) {
                return None;
            }
            Some(json!({"latitude": lat, "longitude": lng}))
        });
        Some(json!({
            "address_line_1": hotel_opt_text(l.get("address_line_1")),
            "address_line_2": hotel_opt_text(l.get("address_line_2")),
            "city": hotel_opt_text(l.get("city")),
            "province": hotel_opt_text(l.get("province")),
            "postal_code": hotel_opt_text(l.get("postal_code")),
            "country": hotel_opt_text(l.get("country")),
            "coordinates": coords,
        }))
    });
    let room_details: Vec<Value> = m
        .get("room_details")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .take(50)
                .filter_map(|e| {
                    let e = obj(Some(e));
                    Some(json!({
                        "name": hotel_opt_text(e.get("name"))?,
                        "scope": hotel_opt_text(e.get("scope"))?,
                    }))
                })
                .take(2)
                .collect()
        })
        .unwrap_or_default();
    let bed_options: Vec<Value> = match m.get("bed_options") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => {
            if a.len() > 1000 {
                return None;
            }
            a.iter()
                .filter_map(|e| hotel_opt_text(Some(e)).map(Value::String))
                .collect()
        }
        _ => Vec::new(),
    };
    let connector = m.get("connector").and_then(|v| {
        let c = obj(Some(v));
        Some(json!({
            "id": hotel_provider(c.get("id"))?,
            "name": hotel_text(c.get("name"))?,
        }))
    });
    Some(json!({
        "result_ref": result_ref,
        "hotel_id": hotel_text(m.get("hotel_id"))?,
        "name": hotel_text(m.get("name"))?,
        "image": image,
        "location": location,
        "total_price": total,
        "strikethrough_total_price": strike,
        "offer_id": hotel_text(m.get("offer_id"))?,
        "rate_id": hotel_text(m.get("rate_id"))?,
        "room_name": hotel_opt_text(m.get("room_name")),
        "room_details": room_details,
        "bed_options": bed_options,
        "connector": connector,
        "detail_action": {
            "type": "open_details",
            "search_ref": search_ref,
            "result_ref": result_ref,
        },
    }))
}

/// Bundle `hVe(data, kind)` = mVe with provider gate
/// (hotel_results -> expedia, v2 -> any fVe provider).
fn hotel_data(data: &Map<String, Value>, kind: &str) -> Option<Value> {
    let encoded = serde_json::to_string(&Value::Object(data.clone())).ok()?;
    if encoded.len() > 2_097_152 {
        return None;
    }
    let mut without_attribution = data.clone();
    without_attribution.remove("attribution");
    if serde_json::to_string(&Value::Object(without_attribution)).ok()?.len() > 1_048_576 {
        return None;
    }
    if data.get("schema_version").and_then(|v| v.as_i64()) != Some(1) {
        return None;
    }
    let provider = hotel_provider(data.get("provider"))?;
    if kind == "hotel_results" && provider != "expedia" {
        return None;
    }
    let search_ref = hotel_ref(data.get("search_ref"))?;
    let hotels_raw = data.get("hotels")?.as_array()?;
    if hotels_raw.len() > 50 {
        return None;
    }
    let mut hotels = Vec::new();
    let mut refs = HashSet::new();
    for h in hotels_raw {
        let parsed = hotel_result(h, &search_ref)?;
        if !refs.insert(parsed["result_ref"].as_str().unwrap_or("").to_string()) {
            return None;
        }
        hotels.push(parsed);
    }
    let returned = hotel_count(data.get("returned_count"))?;
    if returned as usize != hotels.len() {
        return None;
    }
    let see_all = match data.get("see_all_action") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let a = obj(Some(v));
            if a.get("type").and_then(|v| v.as_str()) != Some("open_results")
                || a.get("search_ref").and_then(|v| v.as_str()) != Some(search_ref.as_str())
            {
                return None;
            }
            Some(json!({"type": "open_results", "search_ref": search_ref}))
        }
    };
    // trip eVe
    let trip = obj(data.get("trip"));
    let check_in = hotel_date(trip.get("check_in"))?;
    let check_out = hotel_date(trip.get("check_out"))?;
    if check_out <= check_in {
        return None;
    }
    let rooms_raw = trip.get("rooms")?.as_array()?;
    if rooms_raw.is_empty() || rooms_raw.len() > 50 {
        return None;
    }
    let mut rooms = Vec::new();
    for room in rooms_raw {
        let room = obj(Some(room));
        let adults = hotel_count(room.get("adults"))?;
        let child_ages_raw = room.get("child_ages")?.as_array()?;
        if child_ages_raw.len() > 255 || adults < 1 || adults > 255 {
            return None;
        }
        let mut child_ages = Vec::new();
        for age in child_ages_raw {
            let age = hotel_count(Some(age))?;
            if age > 255 {
                return None;
            }
            child_ages.push(age);
        }
        rooms.push(json!({"adults": adults, "child_ages": child_ages}));
    }
    let limits = obj(data.get("limits"));
    let attribution = match data.get("attribution") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let a = obj(Some(v));
            Some(json!({
                "provider": hotel_text(a.get("provider"))?,
                "title": hotel_text(a.get("title"))?,
                "icon": hotel_text(a.get("icon"))?,
                "icon_url": a.get("icon_url").and_then(|u| hotel_text(Some(u))).and_then(|u| hze(&u)),
                "subtitle": hotel_opt_text(a.get("subtitle")),
            }))
        }
    };
    Some(json!({
        "schema_version": 1,
        "provider": provider,
        "search_ref": search_ref,
        "location": hotel_opt_text(data.get("location")),
        "hotels": hotels,
        "returned_count": returned,
        "trip": {"check_in": check_in, "check_out": check_out, "rooms": rooms},
        "captured_at": hotel_timestamp(data.get("captured_at"))?,
        "limits": {
            "provider_result_limit": hotel_count(limits.get("provider_result_limit"))?,
            "local_result_limit": match limits.get("local_result_limit") {
                None | Some(Value::Null) => None,
                Some(v) => Some(hotel_count(Some(v))?),
            },
            "locally_truncated": limits.get("locally_truncated")?.as_bool()?,
            "next_cursor": match limits.get("next_cursor") {
                None | Some(Value::Null) => None,
                Some(v) => Some(hotel_text(Some(v))?),
            },
        },
        "see_all_action": see_all,
        "attribution": attribution,
        "prices_may_change": data.get("prices_may_change").and_then(|v| v.as_bool()) == Some(true),
        "price_notice": hotel_opt_text(data.get("price_notice")),
    }))
}

// ---- widget Z$e validators -----------------------------------

fn strip_controls(s: &str, keep_newline: bool) -> String {
    s.chars()
        .filter(|c| {
            !(c.is_control() && !(keep_newline && *c == '\n'))
                && !('\u{200b}'..='\u{200f}').contains(c)
                && !('\u{202a}'..='\u{202e}').contains(c)
                && *c != '\u{feff}'
        })
        .collect()
}

fn capped_clean(value: Option<&Value>, cap: usize, keep_newline: bool) -> Option<String> {
    // Bundle Vb: strip Cc/Cf, trim, slice cap chars.
    let raw = value.and_then(|v| v.as_str())?;
    let cleaned = strip_controls(raw, keep_newline);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(cap).collect())
    }
}

fn sharing(value: Option<&Value>) -> Value {
    // Bundle OVe.
    let m = obj(value);
    let kind = m.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let target = m
        .get("targetIdeaId")
        .or_else(|| m.get("target_idea_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match (kind, target) {
        ("catalog" | "generalized" | "direct", Some(t)) => {
            json!({"kind": kind, "targetIdeaId": t})
        }
        _ => json!({"kind": "unavailable"}),
    }
}

fn idea_data(data: &Map<String, Value>) -> Option<Value> {
    // E$e/T$e/w$e (iconUrl presentation variants omitted).
    let id = wy(data.get("id"))?;
    let title = sy(data.get("title"))?;
    let items: Vec<Value> = data
        .get("items")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| {
                    let e = obj(Some(e));
                    Some(json!({
                        "id": wy(e.get("id").or_else(|| e.get("item_id")).or_else(|| e.get("itemId")))?,
                        "kind": sy(e.get("kind")).or_else(|| sy(e.get("item_kind"))).or_else(|| sy(e.get("itemKind"))).unwrap_or_else(|| "unknown".into()),
                        "title": sy(e.get("title"))?,
                        "summary": sy(e.get("summary")).unwrap_or_default(),
                        "detailDescription": sy(e.get("detail_description")).or_else(|| sy(e.get("detailDescription"))),
                        "instructions": sy(e.get("instructions")),
                        "buildPlanMarkdown": sy(e.get("build_plan_markdown")).or_else(|| sy(e.get("buildPlanMarkdown"))),
                    }))
                })
                .collect()
        })
        .unwrap_or_default();
    let tags: Vec<Value> = data
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|e| sy(Some(e)).map(Value::String)).collect())
        .unwrap_or_default();
    let idea_id = wy(data.get("idea_id"))
        .or_else(|| wy(data.get("ideaId")))
        .unwrap_or_else(|| id.clone());
    Some(json!({
        "id": id,
        "kind": sy(data.get("kind")),
        "title": title,
        "summary": sy(data.get("summary")).unwrap_or_default(),
        "rationale": sy(data.get("rationale")),
        "categoryLabel": sy(data.get("category_label")).or_else(|| sy(data.get("categoryLabel"))),
        "dateLabel": sy(data.get("date_label")).or_else(|| sy(data.get("dateLabel"))),
        "audience": sy(data.get("audience")),
        "lane": sy(data.get("lane")),
        "imagePrompt": sy(data.get("image_prompt")).or_else(|| sy(data.get("imagePrompt"))),
        "previewImageUrl": sy(data.get("preview_image_url")).or_else(|| sy(data.get("previewImageUrl"))),
        "installMarkdown": sy(data.get("install_markdown")).or_else(|| sy(data.get("installMarkdown"))),
        "createdAt": sy(data.get("created_at")).or_else(|| sy(data.get("createdAt"))),
        "updatedAt": sy(data.get("updated_at")).or_else(|| sy(data.get("updatedAt"))),
        "items": items,
        "tags": tags,
        "ideaId": idea_id,
        "showDoItButton": data.get("show_do_it_button").and_then(|v| v.as_bool()).unwrap_or(true),
        "sharing": sharing(data.get("sharing")),
    }))
}

fn navigation_data(data: &Map<String, Value>) -> Option<Value> {
    // D$e.
    let title = sy(data.get("title"))?;
    let control = obj(data.get("ui_control").or_else(|| data.get("uiControl")));
    let action = sy(control.get("action"))?;
    let target = sy(control.get("target"))?;
    let mode = sy(control.get("mode"))?;
    let params = control
        .get("params")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut out = Map::new();
    out.insert("title".into(), json!(title));
    put_str(&mut out, "summary", sy(data.get("summary")));
    put_str(&mut out, "icon", sy(data.get("icon")));
    put_str(
        &mut out,
        "imagePath",
        sy(data.get("image_path")).or_else(|| sy(data.get("imagePath"))),
    );
    if let Some(label) = sy(obj(data.get("cta")).get("label")) {
        out.insert("cta".into(), json!({"label": label}));
    }
    out.insert(
        "uiControl".into(),
        json!({"action": action, "target": target, "params": params, "mode": mode}),
    );
    Some(Value::Object(out))
}

fn scene_elements(typed: &Map<String, Value>) -> Option<Vec<Value>> {
    // p1e/d1e: schema 1, rich_place/marker elements; a
    // malformed known element discards the whole scene.
    if typed.get("schema_version").or_else(|| typed.get("schemaVersion")).and_then(|v| v.as_i64())
        != Some(1)
    {
        return None;
    }
    let elements = typed.get("elements")?.as_array()?;
    let mut out = Vec::new();
    for e in elements {
        let e = obj(Some(e));
        let coord = |v: Option<&Value>| -> Option<Value> {
            let c = obj(v);
            let lat = finite_num(c.get("latitude"))?;
            let lng = finite_num(c.get("longitude"))?;
            Some(json!({"latitude": lat, "longitude": lng}))
        };
        let ms = |v: Option<&Value>| sy(v).map(|s| s.trim().to_string());
        match e.get("kind").and_then(|v| v.as_str()) {
            Some("rich_place") => out.push(json!({
                "kind": "rich_place",
                "id": ms(e.get("id"))?,
                "placeId": ms(e.get("place_id").or_else(|| e.get("placeId")))?,
                "name": ms(e.get("name"))?,
                "coordinate": coord(e.get("coordinate"))?,
                "category": ms(e.get("category")),
                "description": ms(e.get("description")),
            })),
            Some("marker") => out.push(json!({
                "kind": "marker",
                "id": ms(e.get("id"))?,
                "coordinate": coord(e.get("coordinate"))?,
                "title": ms(e.get("title")),
                "subtitle": ms(e.get("subtitle")),
                "backgroundImageUrl": ms(e.get("background_image_url").or_else(|| e.get("backgroundImageUrl"))),
            })),
            _ => {}
        }
    }
    Some(out)
}

fn marketplace_data(data: &Map<String, Value>) -> Option<Value> {
    // h1e/m1e: typed_data schema 1, listings cap 24 scanned,
    // malformed/duplicate skipped, at least one required by Z$e.
    let typed = xy(data.get("typed_data").or_else(|| data.get("typedData")))?;
    if typed.get("schema_version").or_else(|| typed.get("schemaVersion")).and_then(|v| v.as_i64())
        != Some(1)
    {
        return None;
    }
    if let Some(kind) = sy(typed.get("kind")) {
        if kind != "marketplace_map" {
            return None;
        }
    }
    let elements = typed.get("elements")?.as_array()?;
    let mut listings = Vec::new();
    let mut seen = HashSet::new();
    for e in elements.iter().take(24) {
        let e = obj(Some(e));
        if sy(e.get("kind")).as_deref() != Some("marketplace_listing") {
            continue;
        }
        let ns = |v: Option<&Value>| sy(v).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let (Some(id), Some(listing_id), Some(name), Some(url)) = (
            ns(e.get("id")),
            ns(e.get("listing_id").or_else(|| e.get("listingId"))),
            ns(e.get("name")),
            jy(e.get("url"), false),
        ) else {
            continue;
        };
        if !seen.insert(id.clone()) {
            continue;
        }
        let coordinate = match e.get("coordinate") {
            None | Some(Value::Null) => None,
            Some(c) => {
                let c = obj(Some(c));
                let (Some(lat), Some(lng)) =
                    (finite_num(c.get("latitude")), finite_num(c.get("longitude")))
                else {
                    continue;
                };
                if lat.abs() > 90.0 || lng.abs() > 180.0 {
                    continue;
                }
                Some(json!({"latitude": lat, "longitude": lng}))
            }
        };
        let image = e.get("image_url").or_else(|| e.get("imageUrl"));
        let image_url = match image {
            None | Some(Value::Null) => None,
            Some(v) => match jy(Some(v), true) {
                Some(u) => Some(u),
                None => continue,
            },
        };
        let mut listing = Map::new();
        listing.insert("id".into(), json!(id));
        listing.insert("listingId".into(), json!(listing_id));
        listing.insert("name".into(), json!(name));
        listing.insert("coordinate".into(), coordinate.into());
        listing.insert("url".into(), json!(url));
        put_str(&mut listing, "price", ns(e.get("price")));
        put_str(&mut listing, "salePrice", ns(e.get("sale_price").or_else(|| e.get("salePrice"))));
        put_str(&mut listing, "imageUrl", image_url);
        if e.get("is_unavailable").and_then(|v| v.as_bool()) == Some(true)
            || e.get("isUnavailable").and_then(|v| v.as_bool()) == Some(true)
        {
            listing.insert("isUnavailable".into(), json!(true));
        }
        listings.push(Value::Object(listing));
    }
    if listings.is_empty() {
        return None;
    }
    let mut out = Map::new();
    out.insert("listings".into(), json!(listings));
    put_str(
        &mut out,
        "motivation",
        sy(typed.get("motivation")).map(|s| s.trim().to_string()),
    );
    Some(Value::Object(out))
}

fn node_card_data(data: &Map<String, Value>) -> Option<Value> {
    // jLe.
    if data.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return None;
    }
    let inner = xy(data.get("data"))?;
    let my = |v: Option<&Value>| {
        finite_num(v).filter(|n| n.abs() <= 864e13)
    };
    match data.get("type").and_then(|v| v.as_str()) {
        Some("calendar") => {
            let action = inner.get("action").and_then(|v| v.as_str())?;
            if action != "created" && action != "updated" {
                return None;
            }
            let events = inner.get("events")?.as_array()?;
            if events.is_empty()
                || inner
                    .get("calendar_name")
                    .map(|v| !v.is_null() && !v.is_string())
                    .unwrap_or(false)
            {
                return None;
            }
            let mut out_events = Vec::new();
            for e in events {
                let e = xy(Some(e))?;
                for key in ["title", "location", "item_id", "external_id"] {
                    if e.get(key).map(|v| !v.is_null() && !v.is_string()).unwrap_or(false) {
                        return None;
                    }
                }
                for key in ["start_time", "end_time"] {
                    if e.get(key).map(|v| !v.is_null()).unwrap_or(false)
                        && my(e.get(key)).is_none()
                    {
                        return None;
                    }
                }
                if e.get("all_day").map(|v| !v.is_null() && !v.is_boolean()).unwrap_or(false)
                    || (e.get("title").map(|v| v.is_null()).unwrap_or(true)
                        && e.get("start_time").map(|v| v.is_null()).unwrap_or(true)
                        && e.get("end_time").map(|v| v.is_null()).unwrap_or(true))
                {
                    return None;
                }
                let mut ev = Map::new();
                for key in ["title", "location", "item_id", "external_id"] {
                    put_str(&mut ev, key, e.get(key).and_then(|v| v.as_str()).map(|s| s.to_string()));
                }
                put(&mut ev, "start_time", my(e.get("start_time")).map(|n| json!(n)));
                put(&mut ev, "end_time", my(e.get("end_time")).map(|n| json!(n)));
                if e.get("all_day").and_then(|v| v.as_bool()) == Some(true) {
                    ev.insert("all_day".into(), json!(true));
                }
                out_events.push(Value::Object(ev));
            }
            let mut d = Map::new();
            d.insert("action".into(), json!(action));
            put_str(
                &mut d,
                "calendar_name",
                inner.get("calendar_name").and_then(|v| v.as_str()).map(|s| s.to_string()),
            );
            d.insert("events".into(), json!(out_events));
            Some(json!({"version": 1, "type": "calendar", "data": d}))
        }
        Some("reminder") => {
            if inner.get("action").and_then(|v| v.as_str()) != Some("set") {
                return None;
            }
            let reminders = inner.get("reminders")?.as_array()?;
            if reminders.is_empty() {
                return None;
            }
            let mut out = Vec::new();
            for r in reminders {
                let r = xy(Some(r))?;
                if r.get("label").map(|v| !v.is_null() && !v.is_string()).unwrap_or(false) {
                    return None;
                }
                let has_time = r.get("hour").map(|v| !v.is_null()).unwrap_or(false)
                    || r.get("minute").map(|v| !v.is_null()).unwrap_or(false);
                let hour = safe_int(r.get("hour"));
                let minute = safe_int(r.get("minute"));
                if has_time
                    && (hour.map(|h| !(0..=23).contains(&h)).unwrap_or(true)
                        || minute.map(|m| !(0..=59).contains(&m)).unwrap_or(true))
                {
                    return None;
                }
                if r.get("trigger_time_ms").map(|v| !v.is_null()).unwrap_or(false)
                    && my(r.get("trigger_time_ms")).is_none()
                {
                    return None;
                }
                let label = r.get("label").and_then(|v| v.as_str());
                if label.map(|s| s.is_empty()).unwrap_or(true)
                    && !has_time
                    && r.get("trigger_time_ms").map(|v| v.is_null()).unwrap_or(true)
                {
                    return None;
                }
                let mut item = Map::new();
                put_str(&mut item, "label", label.map(|s| s.to_string()));
                if let (Some(h), Some(m)) = (hour, minute) {
                    item.insert("hour".into(), json!(h));
                    item.insert("minute".into(), json!(m));
                }
                put(&mut item, "trigger_time_ms", my(r.get("trigger_time_ms")).map(|n| json!(n)));
                out.push(Value::Object(item));
            }
            Some(json!({"version": 1, "type": "reminder",
                        "data": {"action": "set", "reminders": out}}))
        }
        Some("permission") => {
            let label = inner.get("label").and_then(|v| v.as_str())?.trim().to_string();
            if label.is_empty() {
                return None;
            }
            let platform = inner.get("platform").and_then(|v| v.as_str())?;
            let (tabs, panes): (&[&str], &[&str]) = match platform {
                "macos" => (
                    &["file-system-access", "computer-use"],
                    &["contacts", "calendar", "reminders", "automation",
                      "automationMail", "automationNotes"],
                ),
                "windows" => (&["file-system-access"], &["calendar", "contacts"]),
                _ => return None,
            };
            let tab = inner.get("settings_tab").and_then(|v| v.as_str());
            if tab.map(|t| tabs.contains(&t)).unwrap_or(false)
                && inner.get("system_permission").map(|v| v.is_null()).unwrap_or(true)
            {
                let mut d = Map::new();
                d.insert("label".into(), json!(label));
                d.insert("platform".into(), json!(platform));
                d.insert("settings_tab".into(), json!(tab.unwrap()));
                if platform == "macos" && tab == Some("file-system-access") {
                    if let Some(folder) = xy(inner.get("folder")).and_then(|f| {
                        let token = f.get("token").and_then(|v| v.as_str()).filter(|s| !s.is_empty())?;
                        let name = f.get("name").and_then(|v| v.as_str())?.trim().to_string();
                        if name.is_empty() {
                            return None;
                        }
                        let path = f.get("display_path").and_then(|v| v.as_str())?;
                        Some(json!({"token": token, "name": name, "display_path": path}))
                    }) {
                        d.insert("folder".into(), folder);
                    }
                }
                return Some(json!({"version": 1, "type": "permission", "data": d}));
            }
            let pane = inner.get("system_permission").and_then(|v| v.as_str())?;
            if inner.get("settings_tab").map(|v| v.is_null()).unwrap_or(true)
                && panes.contains(&pane)
            {
                Some(json!({"version": 1, "type": "permission", "data": {
                    "label": label, "platform": platform,
                    "system_permission": pane}}))
            } else {
                None
            }
        }
        _ => None,
    }
}

// ---- Cycle 69A nested DS/kS remainder ------------------------
// Bundle pins (Embed/hatch/index.html): experience jBe/MBe
// @18390726 with OBe @18390036, kBe @18390428, SBe @18389366,
// CBe @18389555, helpers Fy/Iy/Ly/Ry/zy @18387k, caps
// Jze=4096 Zze=32768 eBe=20 tBe=50 nBe=4 vBe=yBe=500 bBe=32
// xBe=50 Yze=Xze=20; generic e1e/t1e @18553624, flight yZe
// @18512154/bZe, iQe @18522091 (car tQe/nQe/eQe, experience
// _Be/mBe, appointment RZe/LZe/IZe), wze top; internal r1e
// @18555098, KXe @18504900/qXe, BXe/zXe wallet, fYe
// reconnect/scope, kXe credentials_vault, GXe traveler, WXe
// image; pairing kqe @18472596, Hb @18472330 (Oqe/zTe origins
// Ch @18167341, aWe/xr peer paths, ur fragment), uqe
// credential_v1; shopping kRe @18360611 extras; local_map
// Aze @18381541/jze; shared_game XHe @18413247 photo FHe/PHe;
// file zRe @18365375 featured jRe + music FRe. Inner carry:
// Z$e browser_task dS / phone_call pS require data object,
// space_build_completed rS r??{}, kS space_proposal
// proposal r??{} -- no inner validation in bundle.

fn iy(value: Option<&Value>) -> Option<String> {
    // Iy: string, trim non-empty, length <= 4096, untrimmed.
    let s = value.and_then(|v| v.as_str())?;
    if s.trim().is_empty() || s.chars().count() > 4096 {
        None
    } else {
        Some(s.to_string())
    }
}

fn ly(value: Option<&Value>) -> Option<i64> {
    safe_int(value).filter(|n| *n >= 0)
}

fn money_ry(value: Option<&Value>) -> Option<Value> {
    // Ry: amount ^\d{1,18}(\.\d{1,8})?$, currency ^[A-Z]{3}$.
    let m = obj(value);
    let amount = iy(m.get("amount"))?;
    let currency = iy(m.get("currency"))?;
    let amount_ok = {
        let (int, frac) = match amount.split_once('.') {
            Some((i, f)) => (i, Some(f)),
            None => (amount.as_str(), None),
        };
        digits(int, 1, 18)
            && frac.map(|f| digits(f, 1, 8)).unwrap_or(true)
    };
    if !amount_ok
        || currency.len() != 3
        || !currency.chars().all(|c| c.is_ascii_uppercase())
    {
        return None;
    }
    Some(json!({"amount": amount, "currency": currency}))
}

fn zy_cap<T>(
    value: Option<&Value>,
    cap: usize,
    mut f: impl FnMut(&Value) -> Option<T>,
) -> Vec<T> {
    // zy(e, cap, f): scan first cap*4, keep valid until cap.
    let mut out = Vec::new();
    if let Some(items) = value.and_then(|v| v.as_array()) {
        for item in items.iter().take(cap * 4) {
            if let Some(v) = f(item) {
                out.push(v);
                if out.len() == cap {
                    break;
                }
            }
        }
    }
    out
}

fn abe_url(value: Option<&Value>) -> Option<String> {
    // aBe = Iy + Hze (https, no userinfo, non-internal).
    hze(&iy(value)?)
}

fn image_obe(value: Option<&Value>) -> Option<Value> {
    let m = obj(value);
    let url = abe_url(m.get("url"))?;
    Some(json!({"url": url, "caption": iy(m.get("caption"))}))
}

fn rating_sbe(value: Option<&Value>) -> Option<Value> {
    let m = obj(value);
    let score = iy(m.get("score"))?.trim().to_string();
    Some(json!({"score": score, "count": ly(m.get("count"))}))
}

fn duration_cbe(value: Option<&Value>) -> Option<Value> {
    let m = obj(value);
    match m.get("kind").and_then(|v| v.as_str()) {
        Some(kind @ ("fixed" | "range")) => {
            let min = ly(m.get("min_minutes")).filter(|n| *n > 0);
            let max = ly(m.get("max_minutes")).filter(|n| *n > 0);
            let (lo, hi) = if kind == "fixed" {
                (min.or(max)?, max.or(min)?)
            } else {
                (min?, max?)
            };
            if hi < lo {
                return None;
            }
            Some(json!({
                "kind": if lo == hi { kind } else { "range" },
                "min_minutes": lo, "max_minutes": hi,
            }))
        }
        Some("self_guided") => Some(json!({"kind": "self_guided"})),
        _ => None,
    }
}

fn connector_ube(value: Option<&Value>) -> Option<Value> {
    let m = obj(value);
    let name = iy(m.get("name"))?.trim().to_string();
    Some(json!({
        "id": iy(m.get("id")), "name": name,
        "icon_url": abe_url(m.get("icon_url")),
    }))
}

fn price_basis_lbe(value: Option<&Value>) -> Option<&'static str> {
    match value.and_then(|v| v.as_str()) {
        Some("per_person") => Some("per_person"),
        Some("per_group") => Some("per_group"),
        _ => None,
    }
}

fn date_sbe(value: Option<&Value>) -> Option<String> {
    // SBe: YYYY-MM-DD and a real calendar date (round-trip).
    let s = iy(value)?;
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3
        || !digits(parts[0], 4, 4)
        || !digits(parts[1], 2, 2)
        || !digits(parts[2], 2, 2)
    {
        return None;
    }
    let (y, mo, d) = (
        parts[0].parse::<i64>().ok()?,
        parts[1].parse::<u32>().ok()?,
        parts[2].parse::<u32>().ok()?,
    );
    if !(1..=12).contains(&mo) || d == 0 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30,
               31, 31, 30, 31, 30, 31][(mo - 1) as usize];
    if d > dim {
        return None;
    }
    Some(s)
}

fn travelers_cbe(value: Option<&Value>) -> Option<Value> {
    // CBe: adults Ly, child_ages zy cap 50 of Ly; adults>0 or
    // some child age.
    let m = obj(value);
    if value.map(|v| !v.is_object()).unwrap_or(true) {
        return None;
    }
    let adults = ly(m.get("adults"))?;
    let ages = zy_cap(m.get("child_ages"), 50, |v| ly(Some(v)));
    if adults == 0 && ages.is_empty() {
        return None;
    }
    Some(json!({"adults": adults, "child_ages": ages}))
}

fn slot_dbe(value: &Value) -> Option<Value> {
    // DBe: object; start_time EBe (trim, <=32), spots Ly,
    // total_price Ry; all optional inside.
    if !value.is_object() {
        return None;
    }
    let m = obj(Some(value));
    let start = iy(m.get("start_time"))
        .map(|s| s.trim().to_string())
        .filter(|s| s.chars().count() <= 32);
    Some(json!({
        "start_time": start,
        "spots_left": ly(m.get("spots_left")),
        "total_price": money_ry(m.get("total_price")),
    }))
}

fn option_obe(value: &Value, index: usize) -> Option<Value> {
    // OBe: option_id Iy, title trim, total_price Ry required.
    if !value.is_object() {
        return None;
    }
    let m = obj(Some(value));
    let option_id = iy(m.get("option_id"))?;
    let title = iy(m.get("title"))?.trim().to_string();
    let total = money_ry(m.get("total_price"))?;
    Some(json!({
        "index": ly(m.get("index")).unwrap_or(index as i64),
        "option_id": option_id,
        "title": title,
        "description": iy(m.get("description"))
            .map(|s| s.trim().to_string()),
        "price_basis": price_basis_lbe(m.get("price_basis")),
        "unit_price": money_ry(m.get("unit_price")),
        "max_group_size": ly(m.get("max_group_size"))
            .filter(|n| *n > 0),
        "total_price": total,
        "slots": zy_cap(m.get("slots"), 500, slot_dbe),
        "more_slots": ly(m.get("more_slots")).filter(|n| *n > 0),
    }))
}

fn experience_kbe(value: Option<&Value>) -> Option<Value> {
    // kBe: title trim + connector uBe required.
    if value.map(|v| !v.is_object()).unwrap_or(true) {
        return None;
    }
    let m = obj(value);
    let title = iy(m.get("title"))?.trim().to_string();
    let connector = connector_ube(m.get("connector"))?;
    Some(json!({
        "title": title,
        "image": image_obe(m.get("image")),
        "rating": rating_sbe(m.get("rating")),
        "duration": duration_cbe(m.get("duration")),
        "connector": connector,
    }))
}

fn experience_options_data(d: &Map<String, Value>) -> Option<Value> {
    // jBe + MBe (options non-empty).
    if d.get("schema_version").and_then(|v| v.as_i64()) != Some(1) {
        return None;
    }
    let options_ref = iy(d.get("options_ref"))?;
    let experience = experience_kbe(d.get("experience"))?;
    let date = date_sbe(d.get("date"))?;
    let travelers = travelers_cbe(d.get("travelers"))?;
    let raw = d
        .get("options")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut seen = HashSet::new();
    let mut options = Vec::new();
    for (i, item) in raw.iter().take(500 * 4).enumerate() {
        if let Some(opt) = option_obe(item, i) {
            let id = opt["option_id"].as_str().unwrap_or("").to_string();
            if seen.insert(id) {
                options.push(opt);
                if options.len() == 500 {
                    break;
                }
            }
        }
    }
    if options.is_empty() {
        return None;
    }
    let detail_action = if obj(d.get("detail_action"))
        .get("type")
        .and_then(|v| v.as_str())
        == Some("open_experience_detail")
    {
        json!({"type": "open_experience_detail"})
    } else {
        Value::Null
    };
    let more_action = {
        let m = obj(d.get("more_action"));
        match iy(m.get("type")) {
            Some(t) => json!({
                "type": t,
                "options_ref": iy(m.get("options_ref")),
            }),
            None => Value::Null,
        }
    };
    // TBe captured_at: Iy + Date.parse finite (ISO-ish here).
    let captured = iy(d.get("captured_at")).filter(|s| {
        date_sbe(Some(&json!(s.get(..10).unwrap_or("")))).is_some()
            || s.chars().next().map(|c| c.is_ascii_digit())
                .unwrap_or(false)
    });
    Some(json!({
        "schema_version": 1,
        "options_ref": options_ref,
        "search_ref": iy(d.get("search_ref")),
        "result_ref": iy(d.get("result_ref")),
        "detail_action": detail_action,
        "experience": experience,
        "date": date,
        "travelers": travelers,
        "options": options,
        "more_options": ly(d.get("more_options")).filter(|n| *n > 0),
        "more_action": more_action,
        "captured_at": captured,
    }))
}

/// Bundle `mBe` experience card inside generic_list iQe
/// (`_Be` gate: experience_data present, then mBe).
fn experience_card_mbe(value: &Value) -> Option<Value> {
    if !value.is_object() {
        return None;
    }
    let m = obj(Some(value));
    let search_ref = iy(m.get("search_ref"))?;
    let result_ref = iy(m.get("result_ref"))?;
    let title = iy(m.get("title"))?.trim().to_string();
    let from_price = money_ry(m.get("from_price"))?;
    let strike = money_ry(m.get("strikethrough_price")).filter(|s| {
        // Wze: same currency and strictly greater amount.
        s["currency"] == from_price["currency"]
            && money_gt(
                s["amount"].as_str().unwrap_or(""),
                from_price["amount"].as_str().unwrap_or(""),
            )
    });
    let website_action = {
        let w = obj(m.get("website_action"));
        if w.get("type").and_then(|v| v.as_str()) == Some("open_url") {
            abe_url(w.get("url"))
                .map(|u| json!({"type": "open_url", "url": u}))
        } else {
            None
        }
    };
    Some(json!({
        "search_ref": search_ref,
        "result_ref": result_ref,
        "title": title,
        "images": zy_cap(m.get("images"), 20, |v| image_obe(Some(v))),
        "rating": rating_sbe(m.get("rating")),
        "duration": duration_cbe(m.get("duration")),
        "from_price": from_price,
        "price_basis": price_basis_lbe(m.get("price_basis")),
        "strikethrough_price": strike,
        "highlights": zy_cap(m.get("highlights"), 20, |v| {
            iy(Some(v)).map(|s| s.trim().to_string())
        }),
        "connector": connector_ube(m.get("connector")),
        "website_action": website_action,
        "detail_action": if obj(m.get("detail_action"))
            .get("type").and_then(|v| v.as_str())
            == Some("open_experience_detail")
        {
            json!({"type": "open_experience_detail"})
        } else {
            Value::Null
        },
    }))
}

fn money_gt(a: &str, b: &str) -> bool {
    let norm = |s: &str| -> (String, String) {
        let (i, f) = s.split_once('.').unwrap_or((s, ""));
        (i.trim_start_matches('0').to_string(), f.to_string())
    };
    let (ai, af) = norm(a);
    let (bi, bf) = norm(b);
    if ai.len() != bi.len() {
        return ai.len() > bi.len();
    }
    if ai != bi {
        return ai > bi;
    }
    let width = af.len().max(bf.len());
    format!("{af:0<width$}") > format!("{bf:0<width$}")
}

// generic_list extras (flight/car/appointment).

fn gx_str(value: Option<&Value>, cap: usize) -> Option<String> {
    // gx(e, t=rZe=256): trim, non-empty, slice(0, cap) --
    // truncates, never rejects for length. JS slice counts
    // UTF-16 units; chars approximation as elsewhere.
    let s = value.and_then(|v| v.as_str())?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.chars().take(cap).collect())
    }
}

fn hx_str(value: Option<&Value>) -> Option<String> {
    // hx/dx: trim, 1..=rZe/XXe=256, longer rejects whole.
    let s = value.and_then(|v| v.as_str())?.trim();
    if s.is_empty() || s.chars().count() > 256 {
        None
    } else {
        Some(s.to_string())
    }
}

fn lx_str(value: Option<&Value>) -> Option<String> {
    // lx: length <= JXe=2048 and trim non-empty, untrimmed.
    let s = value.and_then(|v| v.as_str())?;
    if s.chars().count() <= 2048 && !s.trim().is_empty() {
        Some(s.to_string())
    } else {
        None
    }
}

fn fx_penalty(a: Option<&Value>, b: Option<&Value>) -> (Option<String>, bool) {
    // fx(e,t): penalty = first dx of [e,t]; unusable = some
    // present non-blank value with dx null.
    let vals = [a, b];
    let penalty = vals.iter().find_map(|v| hx_str(*v));
    let unusable = vals.iter().any(|v| match v {
        None | Some(Value::Null) => false,
        Some(Value::String(x)) => !x.trim().is_empty() && hx_str(Some(&Value::String(x.clone()))).is_none(),
        Some(_) => true,
    });
    (penalty, unusable)
}

fn px_status(a: Option<&Value>, b: Option<&Value>) -> &'static str {
    // px/mx: present non-blank values mapped none|applies|
    // unknown; all equal -> that, else unknown. Always set.
    let mapped: Vec<&str> = [a, b]
        .iter()
        .filter(|v| match v {
            None | Some(Value::Null) => false,
            Some(Value::String(x)) => !x.trim().is_empty(),
            Some(_) => true,
        })
        .map(|v| match hx_str(*v).map(|x| x.to_ascii_lowercase()).as_deref() {
            Some("none") => "none",
            Some("applies") => "applies",
            _ => "unknown",
        })
        .collect();
    if !mapped.is_empty() && mapped.iter().all(|x| *x == mapped[0]) {
        mapped[0]
    } else {
        "unknown"
    }
}

fn qxe_yes_no(value: Option<&Value>) -> &'static str {
    // QXe (fare option) / pZe (top, gx): dx/gx lower yes|no.
    match hx_str(value).map(|x| x.to_ascii_lowercase()).as_deref() {
        Some("yes") => "yes",
        Some("no") => "no",
        _ => "unknown",
    }
}

fn bags_mze(value: Option<&Value>) -> Option<Value> {
    // mZe: carry_on/carryOn + checked _x; both absent -> none.
    if !value.map(|v| v.is_object()).unwrap_or(false) {
        return None;
    }
    let b = obj(value);
    let carry = ly(b.get("carry_on").or_else(|| b.get("carryOn")));
    let checked = ly(b.get("checked"));
    if carry.is_none() && checked.is_none() {
        return None;
    }
    let mut o = Map::new();
    put(&mut o, "carryOn", carry.map(|n| json!(n)));
    put(&mut o, "checked", checked.map(|n| json!(n)));
    Some(Value::Object(o))
}

fn flight_time_vx(value: Option<&Value>) -> Option<Value> {
    // vx: short/long gx, one required; dateString hx;
    // dayOffset safe int (any sign).
    if !value.map(|v| v.is_object()).unwrap_or(false) {
        return None;
    }
    let m = obj(value);
    let short = gx_str(
        m.get("short_timestamp_string")
            .or_else(|| m.get("shortTimestampString")),
        256,
    );
    let long = gx_str(
        m.get("long_timestamp_string")
            .or_else(|| m.get("longTimestampString")),
        256,
    );
    if short.is_none() && long.is_none() {
        return None;
    }
    let mut out = Map::new();
    out.insert(
        "short".into(),
        json!(short.clone().or_else(|| long.clone()).unwrap_or_default()),
    );
    out.insert(
        "long".into(),
        json!(long.or(short).unwrap_or_default()),
    );
    put_str(
        &mut out,
        "dateString",
        hx_str(m.get("date_string").or_else(|| m.get("dateString"))),
    );
    put(
        &mut out,
        "dayOffset",
        safe_int(m.get("day_offset").or_else(|| m.get("dayOffset")))
            .map(|n| json!(n)),
    );
    Some(Value::Object(out))
}

fn segment_passengers_hze(value: Option<&Value>) -> Vec<Value> {
    // hZe: slice sZe=16, skip non-objects, cabin gx / bags
    // mZe, skip when both absent.
    let mut out = Vec::new();
    if let Some(items) = value.and_then(|v| v.as_array()) {
        for item in items.iter().take(16) {
            if !item.is_object() {
                continue;
            }
            let m = obj(Some(item));
            let cabin = gx_str(m.get("cabin"), 256);
            let bags = bags_mze(m.get("bags"));
            if cabin.is_none() && bags.is_none() {
                continue;
            }
            let mut o = Map::new();
            put_str(&mut o, "cabin", cabin);
            put(&mut o, "bags", bags);
            out.push(Value::Object(o));
        }
    }
    out
}

fn flight_segment_ze(value: &Value) -> Option<Value> {
    // _Ze: from/to gx + depart/arrive vx required; flight/
    // carrier/carrierCode/operating*/duration gx; airline
    // icon fZe (trim, <=iZe=2048 reject); passengers hZe
    // always present (possibly empty).
    if !value.is_object() {
        return None;
    }
    let m = obj(Some(value));
    let mut out = Map::new();
    out.insert("from".into(), json!(gx_str(m.get("from"), 256)?));
    out.insert("to".into(), json!(gx_str(m.get("to"), 256)?));
    out.insert("depart".into(), flight_time_vx(m.get("depart"))?);
    out.insert("arrive".into(), flight_time_vx(m.get("arrive"))?);
    for (snake, camel) in [
        ("flight", "flight"),
        ("carrier", "carrier"),
        ("carrier_code", "carrierCode"),
        ("operating_carrier", "operatingCarrier"),
        ("operating_flight", "operatingFlight"),
        ("duration", "duration"),
    ] {
        put_str(
            &mut out,
            camel,
            gx_str(m.get(snake).or_else(|| m.get(camel)), 256),
        );
    }
    put_str(
        &mut out,
        "airlineIconUrl",
        m.get("airline_icon")
            .or_else(|| m.get("airlineIcon"))
            .and_then(|v| v.as_str())
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty() && x.chars().count() <= 2048),
    );
    out.insert(
        "passengers".into(),
        json!(segment_passengers_hze(m.get("passengers"))),
    );
    Some(Value::Object(out))
}

fn flight_slice_vze(value: &Value) -> Option<Value> {
    // vZe: segments slice oZe=12, invalid dropped; complete
    // = kept == raw. from/to/depart gx/vx else first/last
    // segment (only when complete). arrive: vx else, when
    // single segment matching from/to/depart, last arrive
    // as-is, else {short,long} of last arrive (dateString/
    // dayOffset stripped); no segments -> arrive required.
    // duration gx; cabin hx gated by cabin_varies/cabinVaries
    // each null-or-boolean (else cabin dropped, varies
    // false); fareBrand hx. stops: declared _x vs
    // v=max(raw_segments-1,0): stops=max(declared??0,v),
    // displayStops=declared iff declared>=v;
    // connectionAirports iff complete, >1 segment,
    // declared==v, endpoints match slice from/to, every
    // segment from/to ^[A-Z]{3}$ and chained: tos but last.
    if !value.is_object() {
        return None;
    }
    let m = obj(Some(value));
    let raw = m
        .get("segments")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let segments: Vec<Value> = raw
        .iter()
        .take(12)
        .filter_map(flight_segment_ze)
        .collect();
    let complete = segments.len() == raw.len();
    let first = if complete { segments.first() } else { None };
    let last = if complete { segments.last() } else { None };
    let from = gx_str(m.get("from"), 256)
        .or_else(|| first.and_then(|f| f["from"].as_str().map(String::from)))?;
    let to = gx_str(m.get("to"), 256)
        .or_else(|| last.and_then(|f| f["to"].as_str().map(String::from)))?;
    let depart = flight_time_vx(m.get("depart"))
        .or_else(|| first.map(|f| f["depart"].clone()))?;
    let single_match = segments.len() == 1
        && segments.first().map(|a| {
            a["from"].as_str() == Some(from.as_str())
                && a["to"].as_str() == Some(to.as_str())
                && a["depart"]["short"] == depart["short"]
                && a["depart"]["long"] == depart["long"]
        }) == Some(true);
    let arrive_fallback = match last {
        None => None,
        Some(o) if single_match => Some(o["arrive"].clone()),
        Some(o) => Some(json!({
            "short": o["arrive"]["short"], "long": o["arrive"]["long"],
        })),
    };
    let arrive = flight_time_vx(m.get("arrive")).or(arrive_fallback)?;
    let declared = ly(m.get("stops"));
    let v = (raw.len() as i64 - 1).max(0);
    let stops = declared.unwrap_or(0).max(v);
    let iata = |x: &Value| {
        x.as_str()
            .map(|t| {
                t.len() == 3
                    && t.chars().all(|c| c.is_ascii_uppercase())
            })
            .unwrap_or(false)
    };
    let connection: Option<Vec<Value>> =
        if complete && segments.len() > 1 && declared == Some(v)
            && segments.first().map(|a| a["from"].as_str())
                == Some(Some(from.as_str()))
            && segments.last().map(|a| a["to"].as_str())
                == Some(Some(to.as_str()))
            && segments.iter().enumerate().all(|(i, e)| {
                iata(&e["from"])
                    && iata(&e["to"])
                    && (i == 0 || segments[i - 1]["to"] == e["from"])
            }) {
            Some(
                segments[..segments.len() - 1]
                    .iter()
                    .map(|e| e["to"].clone())
                    .collect(),
            )
        } else {
            None
        };
    let varies_ok = ["cabin_varies", "cabinVaries"].iter().all(|k| {
        matches!(m.get(*k), None | Some(Value::Null) | Some(Value::Bool(_)))
    });
    let mut out = Map::new();
    out.insert("from".into(), json!(from));
    out.insert("to".into(), json!(to));
    out.insert("stops".into(), json!(stops));
    if let Some(d) = declared.filter(|d| *d >= v) {
        out.insert("displayStops".into(), json!(d));
    }
    if let Some(c) = connection {
        out.insert("connectionAirports".into(), json!(c));
    }
    put_str(&mut out, "duration", gx_str(m.get("duration"), 256));
    if varies_ok {
        put_str(&mut out, "cabin", hx_str(m.get("cabin")));
    }
    out.insert(
        "cabinVaries".into(),
        json!(varies_ok
            && (m.get("cabin_varies").and_then(|x| x.as_bool())
                == Some(true)
                || m.get("cabinVaries").and_then(|x| x.as_bool())
                    == Some(true))),
    );
    put_str(
        &mut out,
        "fareBrand",
        hx_str(m.get("fare_brand").or_else(|| m.get("fareBrand"))),
    );
    out.insert("depart".into(), depart);
    out.insert("arrive".into(), arrive);
    out.insert("segments".into(), json!(segments));
    Some(Value::Object(out))
}

fn fare_slice_xze(value: &Value) -> Value {
    // $Xe: non-object or cabin_varies non-bool -> null
    // (kept in list); cabin/fareBrand dx, cabinVaries bool.
    if !value.is_object() {
        return Value::Null;
    }
    let m = obj(Some(value));
    if !["cabin_varies", "cabinVaries"].iter().all(|k| {
        matches!(m.get(*k), None | Some(Value::Null) | Some(Value::Bool(_)))
    }) {
        return Value::Null;
    }
    let mut o = Map::new();
    put_str(&mut o, "cabin", hx_str(m.get("cabin")));
    o.insert(
        "cabinVaries".into(),
        json!(m.get("cabin_varies").and_then(|x| x.as_bool())
            == Some(true)
            || m.get("cabinVaries").and_then(|x| x.as_bool())
                == Some(true)),
    );
    put_str(
        &mut o,
        "fareBrand",
        hx_str(m.get("fare_brand").or_else(|| m.get("fareBrand"))),
    );
    Value::Object(o)
}

fn fare_baggage_tze(m: &Map<String, Value>) -> Map<String, Value> {
    // tZe: defined baggage_varies/baggageVaries must all be
    // boolean and equal, else {}. true -> {baggageVaries:
    // true} (bags dropped). Else baggageVaries:false plus
    // bags via eZe (present carry_on/carryOn must agree,
    // safe int >=0; checked single).
    let defined: Vec<&Value> = ["baggage_varies", "baggageVaries"]
        .iter()
        .filter_map(|k| m.get(*k))
        .collect();
    let mut o = Map::new();
    if !defined
        .iter()
        .all(|x| x.is_boolean() && *x == defined[0])
    {
        return o;
    }
    let varies = defined.first().and_then(|x| x.as_bool()) == Some(true);
    o.insert("baggageVaries".into(), json!(varies));
    if varies {
        return o;
    }
    let bags = obj(m.get("bags"));
    let eze = |vals: Vec<Option<&Value>>| -> Option<i64> {
        let present: Vec<&Value> = vals
            .into_iter()
            .flatten()
            .filter(|x| !x.is_null())
            .collect();
        let first = ly(present.first().copied())?;
        if present.iter().all(|x| ly(Some(x)) == Some(first)) {
            Some(first)
        } else {
            None
        }
    };
    let carry = eze(vec![bags.get("carry_on"), bags.get("carryOn")]);
    let checked = eze(vec![bags.get("checked")]);
    if carry.is_some() || checked.is_some() {
        let mut b = Map::new();
        put(&mut b, "carryOn", carry.map(|n| json!(n)));
        put(&mut b, "checked", checked.map(|n| json!(n)));
        o.insert("bags".into(), Value::Object(b));
    }
    o
}

fn fare_options_nze(
    value: Option<&Value>,
    slice_count: usize,
) -> Option<Vec<Value>> {
    // nZe(e, t=raw slice count): slice(0,6), skip
    // non-objects; slices Array.from(slice(0,YXe=8), $Xe)
    // nulls kept; id/price/pricePerPassenger dx;
    // response_message lx (snake only); tZe baggage;
    // hasAlignedSliceList t>0 && len==t;
    // hasCompleteSliceList aligned && kept==raw && all
    // non-null; refundable/changeable QXe; penalties fx;
    // statuses px always. Empty -> absent.
    let items = value.and_then(|v| v.as_array())?;
    let mut out = Vec::new();
    for item in items.iter().take(6) {
        if !item.is_object() {
            continue;
        }
        let m = obj(Some(item));
        let raw_slices = m
            .get("slices")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let slices: Vec<Value> = raw_slices
            .iter()
            .take(8)
            .map(fare_slice_xze)
            .collect();
        let aligned = slice_count > 0 && raw_slices.len() == slice_count;
        let complete = aligned
            && slices.len() == raw_slices.len()
            && slices.iter().all(|x| !x.is_null());
        let (refund_pen, refund_unusable) =
            fx_penalty(m.get("refund_penalty"), m.get("refundPenalty"));
        let (change_pen, change_unusable) =
            fx_penalty(m.get("change_penalty"), m.get("changePenalty"));
        let mut o = Map::new();
        put_str(&mut o, "id", hx_str(m.get("id")));
        put_str(&mut o, "responseMessage", lx_str(m.get("response_message")));
        put_str(&mut o, "price", hx_str(m.get("price")));
        put_str(
            &mut o,
            "pricePerPassenger",
            hx_str(
                m.get("price_per_passenger")
                    .or_else(|| m.get("pricePerPassenger")),
            ),
        );
        for (k, v) in fare_baggage_tze(&m) {
            o.insert(k, v);
        }
        o.insert("slices".into(), json!(slices));
        o.insert("hasAlignedSliceList".into(), json!(aligned));
        o.insert("hasCompleteSliceList".into(), json!(complete));
        o.insert(
            "refundable".into(),
            json!(qxe_yes_no(m.get("refundable"))),
        );
        o.insert(
            "changeable".into(),
            json!(qxe_yes_no(m.get("changeable"))),
        );
        put_str(&mut o, "refundPenalty", refund_pen);
        put_str(&mut o, "changePenalty", change_pen);
        if refund_unusable {
            o.insert("hasUnusableRefundPenalty".into(), json!(true));
        }
        if change_unusable {
            o.insert("hasUnusableChangePenalty".into(), json!(true));
        }
        o.insert(
            "refundPenaltyStatus".into(),
            json!(px_status(
                m.get("refund_penalty_status"),
                m.get("refundPenaltyStatus"),
            )),
        );
        o.insert(
            "changePenaltyStatus".into(),
            json!(px_status(
                m.get("change_penalty_status"),
                m.get("changePenaltyStatus"),
            )),
        );
        out.push(Value::Object(o));
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn passengers_gze(value: Option<&Value>) -> Vec<Value> {
    // gZe: slice sZe=16, skip non-objects; type gx, age _x;
    // empty object kept as {}.
    let mut out = Vec::new();
    if let Some(items) = value.and_then(|v| v.as_array()) {
        for item in items.iter().take(16) {
            if !item.is_object() {
                continue;
            }
            let m = obj(Some(item));
            let mut o = Map::new();
            put_str(&mut o, "type", gx_str(m.get("type"), 256));
            put(&mut o, "age", ly(m.get("age")).map(|n| json!(n)));
            out.push(Value::Object(o));
        }
    }
    out
}

fn price_breakdown_dze(value: Option<&Value>) -> Option<Vec<Value>> {
    // dZe: slice cZe=16, skip non-objects; price /
    // pricePerPassenger hx, skip both absent; type hx or
    // "". Empty -> absent.
    let items = value.and_then(|v| v.as_array())?;
    let mut out = Vec::new();
    for item in items.iter().take(16) {
        if !item.is_object() {
            continue;
        }
        let m = obj(Some(item));
        let price = hx_str(m.get("price"));
        let ppp = hx_str(
            m.get("price_per_passenger")
                .or_else(|| m.get("pricePerPassenger")),
        );
        if price.is_none() && ppp.is_none() {
            continue;
        }
        let mut o = Map::new();
        o.insert(
            "type".into(),
            json!(hx_str(m.get("type")).unwrap_or_default()),
        );
        put_str(&mut o, "price", price);
        put_str(&mut o, "pricePerPassenger", ppp);
        out.push(Value::Object(o));
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn flight_data_yze(value: Option<&Value>, item: &str) -> Option<Value> {
    // yZe: object + slices array; slice(0,aZe=8) every
    // vZe valid, non-empty. Caps: rZe=256 gx-truncate /
    // hx-reject, iZe=2048 fZe flightLink, lZe=256 uZe cta
    // (trim, no CR/LF/U+2028/U+2029, <=256 code points,
    // raw trim length <=512), JXe=2048 lx responseMessage.
    // Top displayStops: complete slices only; declared
    // s>0 && s>=sum(slice stops) -> s, else every slice
    // displayStops present -> their sum, else absent;
    // s>sum(displayStops??0) first deletes slice
    // displayStops+connectionAirports. responseMessage ""
    // when cta invalid, else lx ?? "". passengers gZe +
    // hasCompletePassengerList; fareOptions nZe;
    // priceBreakdown dZe; bags mZe; baggageVaries either
    // true; refundable/changeable pZe; penalties fx +
    // unusable flags; statuses px when != unknown... (px
    // returns unknown default; bundle spreads only when
    // T!=null -- px never null, so always present).
    if !value.map(|v| v.is_object()).unwrap_or(false) {
        return None;
    }
    let m = obj(value);
    let raw = m.get("slices")?.as_array()?.clone();
    let mut slices = Vec::new();
    for sl in raw.iter().take(8) {
        slices.push(flight_slice_vze(sl)?);
    }
    if slices.is_empty() {
        return None;
    }
    let slice_stops: i64 = slices
        .iter()
        .map(|x| x["stops"].as_i64().unwrap_or(0))
        .sum();
    let declared = ly(m.get("stops"));
    let stops = declared.unwrap_or(0).max(slice_stops);
    let complete = slices.len() == raw.len();
    let display_sum: i64 = slices
        .iter()
        .map(|x| x["displayStops"].as_i64().unwrap_or(0))
        .sum();
    if let Some(sv) = declared {
        if sv > display_sum {
            for sl in slices.iter_mut() {
                if let Some(o) = sl.as_object_mut() {
                    o.remove("displayStops");
                    o.remove("connectionAirports");
                }
            }
        }
    }
    let display_stops = if complete {
        match declared {
            Some(sv) if sv > 0 && sv >= slice_stops => Some(sv),
            _ if slices.iter().all(|x| x.get("displayStops").is_some()) => {
                Some(display_sum)
            }
            _ => None,
        }
    } else {
        None
    };
    let cta_raw = m.get("cta_text").or_else(|| m.get("ctaText"));
    let cta = cta_raw.and_then(|v| v.as_str()).and_then(|x| {
        let t = x.trim();
        if t.is_empty()
            || t.chars().count() > 512
            || t.chars().any(|c| {
                c == '\r' || c == '\n' || c == '\u{2028}' || c == '\u{2029}'
            })
            || t.chars().count() > 256
        {
            None
        } else {
            Some(t.to_string())
        }
    });
    let invalid_label =
        cta_raw.map(|v| !v.is_null()).unwrap_or(false) && cta.is_none();
    let passengers = passengers_gze(m.get("passengers"));
    let complete_passengers = m
        .get("passengers")
        .and_then(|v| v.as_array())
        .map(|a| passengers.len() == a.len())
        .unwrap_or(false);
    let (refund_pen, refund_unusable) =
        fx_penalty(m.get("refund_penalty"), m.get("refundPenalty"));
    let (change_pen, change_unusable) =
        fx_penalty(m.get("change_penalty"), m.get("changePenalty"));
    let mut out = Map::new();
    out.insert(
        "id".into(),
        json!(gx_str(m.get("id"), 256).unwrap_or_else(|| item.to_string())),
    );
    out.insert("passengers".into(), json!(passengers));
    out.insert(
        "hasCompletePassengerList".into(),
        json!(complete_passengers),
    );
    put(
        &mut out,
        "fareOptions",
        fare_options_nze(
            m.get("fare_options").or_else(|| m.get("fareOptions")),
            raw.len(),
        )
        .map(|v| json!(v)),
    );
    put_str(
        &mut out,
        "expiresAt",
        gx_str(m.get("expires_at").or_else(|| m.get("expiresAt")), 256),
    );
    put_str(&mut out, "price", hx_str(m.get("price")));
    put_str(
        &mut out,
        "pricePerPassenger",
        hx_str(
            m.get("price_per_passenger")
                .or_else(|| m.get("pricePerPassenger")),
        ),
    );
    put(
        &mut out,
        "priceBreakdown",
        price_breakdown_dze(
            m.get("price_breakdown").or_else(|| m.get("priceBreakdown")),
        )
        .map(|v| json!(v)),
    );
    put_str(&mut out, "ctaText", cta);
    if invalid_label {
        out.insert("hasInvalidActionLabel".into(), json!(true));
    }
    put_str(&mut out, "currency", gx_str(m.get("currency"), 256));
    put_str(&mut out, "airline", gx_str(m.get("airline"), 256));
    out.insert("stops".into(), json!(stops));
    out.insert("nonstop".into(), json!(stops == 0));
    put(&mut out, "displayStops", display_stops.map(|n| json!(n)));
    put_str(&mut out, "duration", gx_str(m.get("duration"), 256));
    out.insert("slices".into(), json!(slices));
    out.insert("hasCompleteSliceList".into(), json!(complete));
    put(&mut out, "bags", bags_mze(m.get("bags")));
    out.insert(
        "baggageVaries".into(),
        json!(m.get("baggage_varies").and_then(|x| x.as_bool())
            == Some(true)
            || m.get("baggageVaries").and_then(|x| x.as_bool())
                == Some(true)),
    );
    out.insert(
        "refundable".into(),
        json!(qxe_yes_no(m.get("refundable"))),
    );
    out.insert(
        "changeable".into(),
        json!(qxe_yes_no(m.get("changeable"))),
    );
    put_str(&mut out, "refundPenalty", refund_pen);
    put_str(&mut out, "changePenalty", change_pen);
    if refund_unusable {
        out.insert("hasUnusableRefundPenalty".into(), json!(true));
    }
    if change_unusable {
        out.insert("hasUnusableChangePenalty".into(), json!(true));
    }
    out.insert(
        "refundPenaltyStatus".into(),
        json!(px_status(
            m.get("refund_penalty_status"),
            m.get("refundPenaltyStatus"),
        )),
    );
    out.insert(
        "changePenaltyStatus".into(),
        json!(px_status(
            m.get("change_penalty_status"),
            m.get("changePenaltyStatus"),
        )),
    );
    out.insert(
        "responseMessage".into(),
        json!(if invalid_label {
            String::new()
        } else {
            lx_str(
                m.get("response_message")
                    .or_else(|| m.get("responseMessage")),
            )
            .unwrap_or_default()
        }),
    );
    put_str(
        &mut out,
        "flightLink",
        m.get("flight_link")
            .or_else(|| m.get("flightLink"))
            .and_then(|v| v.as_str())
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty() && x.chars().count() <= 2048),
    );
    Some(Value::Object(out))
}

fn car_rental_nqe(value: &Value) -> Option<Value> {
    // eQe gate + nQe normalization.
    if !value.is_object() {
        return None;
    }
    let m = obj(Some(value));
    let tx = |v: Option<&Value>| gx_str(v, 512);
    let id = tx(m.get("rate_id"))?;
    let total = tx(m.get("total_amount"))?;
    if total.parse::<f64>().map(|n| !n.is_finite()).unwrap_or(true) {
        return None;
    }
    let currency = m.get("total_currency").and_then(|v| v.as_str())?;
    if currency.len() != 3
        || !currency.chars().all(|c| c.is_ascii_uppercase())
    {
        return None;
    }
    let car = obj(m.get("car"));
    let supplier = obj(m.get("supplier"));
    let vehicle = tx(car.get("name"))?;
    let supplier_name = tx(supplier.get("name"))?;
    let date_ok = |v: Option<&Value>| -> Option<String> {
        v.and_then(|x| x.as_str()).filter(|s| {
            s.len() == 10
                && s.chars().enumerate().all(|(i, c)| {
                    if i == 4 || i == 7 {
                        c == '-'
                    } else {
                        c.is_ascii_digit()
                    }
                })
        })
        .map(String::from)
    };
    let pickup_date = date_ok(m.get("pickup_date"))?;
    let dropoff_date = date_ok(m.get("dropoff_date"))?;
    let time_ok = |v: Option<&Value>| -> Option<String> {
        v.and_then(|x| x.as_str()).filter(|s| {
            s.len() == 5
                && s.chars().enumerate().all(|(i, c)| {
                    if i == 2 {
                        c == ':'
                    } else {
                        c.is_ascii_digit()
                    }
                })
        })
        .map(String::from)
    };
    let https = |v: Option<&Value>| {
        let s = v.and_then(|x| x.as_str())?.trim().to_string();
        if s.is_empty() || s.len() > 2048 {
            return None;
        }
        let (scheme, _, userinfo) = url_parts(&s)?;
        if scheme == "https" && !userinfo {
            Some(s)
        } else {
            None
        }
    };
    let location = |v: Option<&Value>| {
        let t = obj(v);
        let addr = obj(t.get("address"));
        let joined = ["line_one", "city_name", "region"]
            .iter()
            .filter_map(|k| tx(addr.get(*k)))
            .collect::<Vec<_>>()
            .join(", ");
        let mut o = Map::new();
        put_str(&mut o, "name", tx(t.get("name")));
        put_str(
            &mut o,
            "access",
            match t.get("access").and_then(|x| x.as_str()) {
                Some(a @ ("in_terminal" | "shuttle" | "meet_and_greet"
                | "call_for_pickup")) => Some(a.to_string()),
                _ => None,
            },
        );
        if !joined.is_empty() {
            o.insert("address".into(), json!(joined));
        }
        o.insert("openingHours".into(), json!([]));
        o.insert("info".into(), json!([]));
        Value::Object(o)
    };
    let baggage = obj(car.get("baggage"));
    let large = ly(baggage.get("large"));
    let small = ly(baggage.get("small"));
    let mut out = Map::new();
    out.insert("id".into(), json!(id));
    out.insert("totalAmount".into(), json!(total));
    out.insert("currency".into(), json!(currency));
    out.insert("supplierName".into(), json!(supplier_name));
    out.insert("vehicleName".into(), json!(vehicle));
    out.insert(
        "pickup".into(),
        json!({"date": pickup_date, "time": time_ok(m.get("pickup_time"))}),
    );
    out.insert(
        "dropoff".into(),
        json!({"date": dropoff_date, "time": time_ok(m.get("dropoff_time"))}),
    );
    out.insert("pickupLocation".into(), location(m.get("pickup_location")));
    out.insert(
        "dropoffLocation".into(),
        location(m.get("dropoff_location")),
    );
    put_str(
        &mut out,
        "paymentType",
        match m.get("payment_type").and_then(|v| v.as_str()) {
            Some(p @ ("postpaid" | "guarantee" | "prepaid")) => {
                Some(p.to_string())
            }
            _ => None,
        },
    );
    put_str(&mut out, "supplierLogoUrl", https(supplier.get("logo_url")));
    put_str(&mut out, "category", tx(car.get("category")));
    put_str(&mut out, "vehicleType", tx(car.get("type")));
    put_str(
        &mut out,
        "transmission",
        match car.get("transmission").and_then(|v| v.as_str()) {
            Some(t @ ("automatic" | "manual")) => Some(t.to_string()),
            _ => None,
        },
    );
    put(
        &mut out,
        "seats",
        ly(car.get("max_passengers")).map(|n| json!(n)),
    );
    if large.is_some() || small.is_some() {
        let mut b = Map::new();
        put(&mut b, "large", large.map(|n| json!(n)));
        put(&mut b, "small", small.map(|n| json!(n)));
        out.insert("bags".into(), Value::Object(b));
    }
    if let Some(ac) = car.get("air_conditioning").and_then(|v| v.as_bool()) {
        out.insert("airConditioning".into(), json!(ac));
    }
    put_str(
        &mut out,
        "fuel",
        tx(car.get("fuel"))
            .filter(|f| !f.starts_with("unspecified")),
    );
    let first_image = car
        .get("images")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .map(|i| obj(Some(i)));
    put_str(
        &mut out,
        "imageUrl",
        first_image.as_ref().and_then(|i| https(i.get("url"))),
    );
    Some(Value::Object(out))
}

fn xx_str(value: Option<&Value>, cap: usize) -> Option<String> {
    // xx: length<=cap chars and UTF-8 bytes, trim non-empty,
    // no Cc (except tab/newline) / DEL-C1 controls.
    let s = value.and_then(|v| v.as_str())?;
    if s.chars().count() > cap
        || s.len() > cap
        || s.trim().is_empty()
        || s.chars().any(|c| {
            (c.is_control() && c != '\t' && c != '\n')
                || ('\u{7f}'..='\u{9f}').contains(&c)
        })
    {
        None
    } else {
        Some(s.to_string())
    }
}

fn appointment_rze(value: &Value) -> Option<Value> {
    // RZe: schema 1, connector kZe, result_ref Cx, name xx.
    if !value.is_object() {
        return None;
    }
    let m = obj(Some(value));
    if m.get("schema_version").and_then(|v| v.as_i64()) != Some(1) {
        return None;
    }
    let connector = m.get("connector").and_then(|v| v.as_str())?;
    let conn_ok = !connector.is_empty()
        && connector.len() <= 64
        && connector
            .chars()
            .next()
            .map(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            .unwrap_or(false)
        && connector.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-'
        });
    let result_ref = m.get("result_ref").and_then(|v| v.as_str())?;
    let ref_ok = !result_ref.is_empty()
        && result_ref.len() <= 160
        && result_ref
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-');
    let name = xx_str(m.get("name"), 512)?;
    if !conn_ok || !ref_ok {
        return None;
    }
    let https = |v: Option<&Value>| {
        let s = v.and_then(|x| x.as_str())?;
        if s.len() > 2048 || s.chars().any(|c| c.is_whitespace()) {
            return None;
        }
        let (scheme, _, userinfo) = url_parts(s)?;
        if scheme == "https" && !userinfo {
            Some(s.to_string())
        } else {
            None
        }
    };
    let location = {
        let t = obj(m.get("location"));
        let virtual_ = t.get("is_virtual").and_then(|v| v.as_bool())
            == Some(true);
        let coords = if virtual_ {
            None
        } else {
            let c = obj(t.get("coordinates"));
            match (
                finite_num(c.get("latitude")),
                finite_num(c.get("longitude")),
            ) {
                (Some(lat), Some(lng))
                    if (-90.0..=90.0).contains(&lat)
                        && (-180.0..=180.0).contains(&lng) =>
                {
                    Some(json!({"latitude": lat, "longitude": lng}))
                }
                _ => None,
            }
        };
        json!({
            "name": xx_str(t.get("name"), 512),
            "address": xx_str(t.get("address"), 512),
            "isVirtual": virtual_,
            "distanceMiles": finite_num(t.get("distance_miles"))
                .filter(|n| *n >= 0.0 && *n <= 10000.0),
            "coordinates": coords,
        })
    };
    // LZe slots: cap 60 scan, dedup slot_ref Cx, start PZe.
    let mut seen = HashSet::new();
    let mut slots = Vec::new();
    if let Some(raw) = m.get("slots").and_then(|v| v.as_array()) {
        for item in raw.iter().take(60) {
            let s = obj(Some(item));
            let slot_ref = s.get("slot_ref").and_then(|v| v.as_str());
            let start = s.get("start").and_then(|v| v.as_str());
            if let (Some(r), Some(st)) = (slot_ref, start) {
                let ref_ok = !r.is_empty()
                    && r.len() <= 160
                    && r.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-');
                let start_ok = st.len() >= 16
                    && date_sbe(Some(&json!(st.get(..10).unwrap_or(""))))
                        .is_some()
                    && (st.ends_with('Z')
                        || st.ends_with('z')
                        || st.get(st.len().saturating_sub(6)..)
                            .map(|t| {
                                (t.starts_with('+') || t.starts_with('-'))
                                    && t.as_bytes().get(3) == Some(&b':')
                            })
                            .unwrap_or(false));
                if ref_ok && start_ok && seen.insert(r.to_string()) {
                    slots.push(json!({
                        "slotRef": r, "start": st,
                        "url": https(s.get("url")),
                        "performer": xx_str(s.get("performer"), 512),
                    }));
                }
            }
        }
    }
    Some(json!({
        "connector": connector,
        "resultRef": result_ref,
        "name": name,
        "category": xx_str(m.get("category"), 512),
        "photoUrl": https(m.get("photo_url")),
        "photoIsCircle": m.get("photo_shape").and_then(|v| v.as_str())
            == Some("circle"),
        "location": location,
        "rating": finite_num(m.get("rating"))
            .filter(|n| *n >= 0.0 && *n <= 5.0),
        "reviewCount": ly(m.get("review_count"))
            .filter(|n| *n <= 1_000_000_000),
        "slots": slots,
    }))
}

// internal_link KXe/qXe.

fn gb_connector_id(value: Option<&str>) -> Option<String> {
    // Gb: ^(?=.*[A-Za-z0-9])[A-Za-z0-9_.-]{1,64}$
    let s = value?;
    if s.is_empty()
        || s.len() > 64
        || !s.chars().any(|c| c.is_ascii_alphanumeric())
        || !s.chars().all(|c| {
            c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-'
        })
    {
        None
    } else {
        Some(s.to_string())
    }
}

fn app_origins() -> Vec<String> {
    // Ch: production hosts + localhost:3000..3005.
    let mut v: Vec<String> = [
        "hatch.ecto1.ai",
        "hatch.club",
        "hatch.meta.ai",
        "agent.meta.ai",
        "muse.ai",
        "production.museai.com",
    ]
    .iter()
    .map(|h| format!("https://{h}"))
    .collect();
    for port in 3000..=3005 {
        v.push(format!("http://localhost:{port}"));
    }
    v
}

fn url_origin_path(raw: &str) -> Option<(String, String, String)> {
    // (origin, pathname, hash-without-#); no userinfo.
    let (scheme, host, userinfo) = url_parts(raw)?;
    if userinfo {
        return None;
    }
    let rest = raw.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let after = &rest[authority.len()..];
    let (path_query, hash) = match after.split_once('#') {
        Some((p, h)) => (p, h.to_string()),
        None => (after, String::new()),
    };
    let path = path_query.split('?').next().unwrap_or("").to_string();
    let origin = format!("{scheme}://{}", authority.to_ascii_lowercase());
    let _ = host;
    Some((origin, if path.is_empty() { "/".into() } else { path }, hash))
}

fn internal_action_kxe(
    action_type: &str,
    inner: &Map<String, Value>,
    url: &str,
) -> Option<Value> {
    // KXe dispatch; qXe gate applied by caller.
    let connector_id = sy(
        inner.get("connector_id").or_else(|| inner.get("connectorId")),
    )
    .map(|s| s.trim().to_string());
    match action_type {
        "connector" | "connector_add_account" => {
            // BXe.
            let id = connector_id?;
            if action_type == "connector_add_account" {
                return Some(json!({
                    "type": action_type, "connectorId": id,
                    "url": url,
                }));
            }
            let label = inner
                .get("action_label")
                .or_else(|| inner.get("actionLabel"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| {
                    !s.is_empty()
                        && s.chars().count() <= 40
                        && !s.chars().any(|c| c.is_control())
                });
            let mut out = Map::new();
            out.insert("type".into(), json!(action_type));
            out.insert("connectorId".into(), json!(id));
            out.insert("url".into(), json!(url));
            put_str(&mut out, "actionLabel", label);
            let wallet_on = inner
                .get("wallet_setup")
                .or_else(|| inner.get("walletSetup"))
                .and_then(|v| v.as_bool())
                == Some(true);
            if wallet_on {
                // zXe: scan 10, skip ui_control except add-card
                // RXe; Gb id + https url; dedup qb (dash/underscore
                // folded, Kb lower approx).
                let raw = inner
                    .get("wallet_setup_options")
                    .or_else(|| inner.get("walletSetupOptions"))
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let fold = |s: &str| {
                    s.to_ascii_lowercase().replace('-', "_")
                };
                let add_card = |e: &Map<String, Value>| {
                    let label = e
                        .get("label")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| {
                            !s.is_empty() && s.chars().count() <= 40
                        })?;
                    let ctl = obj(
                        e.get("ui_control").or_else(|| e.get("uiControl")),
                    );
                    if ctl.get("action").and_then(|v| v.as_str())
                        == Some("navigate")
                        && ctl.get("target").and_then(|v| v.as_str())
                            == Some("wallet.add_card")
                    {
                        Some(json!({"label": label}))
                    } else {
                        None
                    }
                };
                let mut options: Vec<Value> = Vec::new();
                for item in raw.iter().take(10) {
                    let e = obj(Some(item));
                    if e.get("ui_control")
                        .or_else(|| e.get("uiControl"))
                        .map(|v| !v.is_null())
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    let oid = gb_connector_id(
                        sy(e.get("connector_id")
                            .or_else(|| e.get("connectorId")))
                        .map(|s| s.trim().to_string())
                        .as_deref(),
                    );
                    let ourl = jy(e.get("url"), true);
                    if let (Some(oid), Some(ourl)) = (oid, ourl) {
                        if options.iter().any(|o| {
                            fold(o["connectorId"].as_str().unwrap_or(""))
                                == fold(&oid)
                        }) {
                            continue;
                        }
                        if fold(&oid) == "muse_card_wallet" {
                            if let Some(card) = add_card(&e) {
                                options.push(json!({
                                    "connectorId": oid, "url": ourl,
                                    "addCard": card,
                                }));
                            }
                            continue;
                        }
                        options.push(json!({
                            "connectorId": oid, "url": ourl,
                        }));
                    }
                }
                if !options.is_empty() {
                    out.insert("walletSetup".into(), json!(true));
                    out.insert(
                        "walletSetupOptions".into(),
                        json!(options),
                    );
                    let card = raw
                        .iter()
                        .find_map(|i| add_card(&obj(Some(i))));
                    put(&mut out, "walletSetupAddCard", card);
                }
            }
            Some(Value::Object(out))
        }
        "connector_reconnect" => {
            // fYe reconnect: url path /connectors/reconnect/<id>
            // [/<account>], origin in Ch, no search/hash; data
            // account_id must match when present.
            let id = connector_id?;
            let raw_url = inner.get("url").and_then(|v| v.as_str())?;
            let (origin, path, hash) = url_origin_path(raw_url)?;
            if !app_origins().contains(&origin)
                || !hash.is_empty()
                || raw_url.contains('?')
            {
                return None;
            }
            let parts: Vec<&str> =
                path.trim_matches('/').split('/').collect();
            if parts.len() < 3
                || parts[0] != "connectors"
                || parts[1] != "reconnect"
                || gb_connector_id(Some(parts[2])).as_deref()
                    != Some(parts[2])
                || parts[2] != id
            {
                return None;
            }
            let account = if parts.len() >= 4 {
                let a = parts[3];
                if a.is_empty()
                    || a.len() > 128
                    || a == "."
                    || a == ".."
                    || !a.chars().all(|c| {
                        c.is_ascii_alphanumeric()
                            || c == '.'
                            || c == '_'
                            || c == '-'
                    })
                {
                    return None;
                }
                Some(a.to_string())
            } else {
                None
            };
            let data_account = if inner.contains_key("account_id") {
                inner.get("account_id")
            } else {
                inner.get("accountId")
            };
            if let Some(da) = data_account {
                if da.as_str().map(String::from) != account {
                    return None;
                }
            }
            let mut out = Map::new();
            out.insert("type".into(), json!("connector_reconnect"));
            out.insert("connectorId".into(), json!(id));
            out.insert("url".into(), json!(url));
            put_str(&mut out, "accountId", account);
            Some(Value::Object(out))
        }
        "connector_scope" => {
            // fYe scope + aYe: url /connectors/<id>/scope/<key>/add
            // [?account_id=<32hex>], origin in Ch, no hash/other
            // query; scope_key/account must match data.
            let id = connector_id?;
            let scope_key = sy(
                inner.get("scope_key").or_else(|| inner.get("scopeKey")),
            )
            .map(|s| s.trim().to_string())?;
            let account_raw = inner
                .get("account_id")
                .or_else(|| inner.get("accountId"));
            let account = match account_raw {
                None | Some(Value::Null) => None,
                Some(v) => Some(sy(Some(v)).map(|s| s.trim().to_string())?),
            };
            let (origin, path, hash) = url_origin_path(url)?;
            if !app_origins().contains(&origin) || !hash.is_empty() {
                return None;
            }
            let query = url
                .split_once('?')
                .map(|(_, q)| q.split('#').next().unwrap_or(""))
                .unwrap_or("");
            let mut url_account: Option<String> = None;
            if !query.is_empty() {
                for pair in query.split('&') {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    if k != "account_id" || url_account.is_some() {
                        return None;
                    }
                    if v.len() != 32
                        || !v.chars().all(|c| c.is_ascii_hexdigit())
                    {
                        return None;
                    }
                    url_account = Some(v.to_string());
                }
            }
            let parts: Vec<&str> =
                path.trim_end_matches('/').trim_matches('/').split('/').collect();
            if parts.len() != 5
                || parts[0] != "connectors"
                || parts[2] != "scope"
                || parts[4] != "add"
                || parts[1] != id
                || parts[3] != scope_key
                || url_account != account
            {
                return None;
            }
            let mut out = Map::new();
            out.insert("type".into(), json!("connector_scope"));
            out.insert("connectorId".into(), json!(id));
            out.insert("scopeKey".into(), json!(scope_key));
            put_str(&mut out, "accountId", account);
            out.insert("url".into(), json!(url));
            Some(Value::Object(out))
        }
        "credentials_vault" => Some(credentials_vault_kxe(inner, url)),
        "passkey" => Some(json!({"type": "passkey", "url": url})),
        "traveler_profile" => {
            if url.is_empty() {
                return None;
            }
            // GXe/Ub: ^[\x21-\x7e]{1,256}$
            let ub = |v: Option<&Value>| {
                let s = v.and_then(|x| x.as_str())?;
                if !s.is_empty()
                    && s.len() <= 256
                    && s.chars().all(|c| ('!'..='~').contains(&c))
                {
                    Some(s.to_string())
                } else {
                    None
                }
            };
            let request_id = ub(inner.get("request_id"))?;
            let traveler_raw = inner.get("traveler_id");
            let traveler_id = match traveler_raw {
                None | Some(Value::Null) => None,
                Some(v) => Some(ub(Some(v))?),
            };
            Some(json!({
                "type": "traveler_profile", "url": url,
                "requestId": request_id, "travelerId": traveler_id,
            }))
        }
        _ => None,
    }
}

fn credentials_vault_kxe(
    inner: &Map<String, Value>,
    url: &str,
) -> Value {
    // kXe: no secret values are read beyond ids/labels the
    // bundle itself normalizes. captureContext: EXe/VYe
    // fields vs cx/UYe url fragment (see helpers); sign_in
    // with field context exactly matching fragment context
    // keeps field context, else fragment context only when
    // no capture fields present at all.
    let capture_raw = inner
        .get("capture")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
    let create_available = inner
        .get("create_account_available")
        .and_then(|v| v.as_bool())
        == Some(true);
    let capture = match capture_raw.as_deref() {
        Some("create_password") if create_available => {
            Some("create_password")
        }
        Some(c @ ("sign_in" | "verification_code")) => Some(c),
        _ => None,
    };
    let sign_in = capture == Some("sign_in");
    let uuid = |v: Option<&Value>| {
        let s = v.and_then(|x| x.as_str())?;
        let ok = s.len() == 36
            && s.chars().enumerate().all(|(i, c)| {
                if [8, 13, 18, 23].contains(&i) {
                    c == '-'
                } else {
                    c.is_ascii_hexdigit()
                }
            });
        if ok {
            Some(s.to_string())
        } else {
            None
        }
    };
    let mut out = Map::new();
    out.insert("type".into(), json!("credentials_vault"));
    out.insert("url".into(), json!(url));
    put_str(&mut out, "capture", capture.map(String::from));
    if sign_in {
        put_str(
            &mut out,
            "authMethod",
            match inner.get("auth_method").and_then(|v| v.as_str()) {
                Some(m @ ("login" | "email" | "otp")) => {
                    Some(m.to_string())
                }
                _ => None,
            },
        );
        put_str(&mut out, "credentialId", uuid(inner.get("credential_id")));
    }
    if inner.get("grant_request_type").and_then(|v| v.as_str())
        == Some("1password")
    {
        out.insert("grantRequestType".into(), json!("1password"));
    }
    let saved = inner
        .get("credential_id")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 256);
    put_str(&mut out, "savedCredentialId", saved);
    let create = capture == Some("create_password")
        || (sign_in && create_available);
    if create {
        out.insert("createAccountAvailable".into(), json!(true));
    }
    if create {
        if let Some(hint) = inner
            .get("account_hint")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().chars().take(320).collect::<String>())
            .filter(|s| !s.is_empty())
        {
            out.insert("accountHint".into(), json!(hint));
        }
    }
    if capture == Some("create_password") {
        out.insert("newAccountCard".into(), json!(true));
        // gXe password_rules.
        let rules = obj(inner.get("password_rules"));
        if inner
            .get("password_rules")
            .map(|v| v.is_object())
            .unwrap_or(false)
        {
            let min = ly(rules.get("min_length"));
            let max = ly(rules.get("max_length"));
            if !(min.is_some() && max.is_some() && min > max) {
                let mut r = Map::new();
                put_str(
                    &mut r,
                    "recipe",
                    match rules.get("recipe").and_then(|v| v.as_str()) {
                        Some(x @ ("numeric" | "alpha" | "alphanumeric"
                        | "alphanumericspecial")) => Some(x.to_string()),
                        _ => None,
                    },
                );
                put(&mut r, "minLength", min.map(|n| json!(n)));
                put(&mut r, "maxLength", max.map(|n| json!(n)));
                put_str(
                    &mut r,
                    "useSpecial",
                    rules
                        .get("use_special")
                        .and_then(|v| v.as_str())
                        .filter(|s| {
                            !s.is_empty()
                                && s.chars().all(|c| {
                                    c.is_ascii_punctuation()
                                })
                        })
                        .map(String::from),
                );
                out.insert("passwordRules".into(), Value::Object(r));
            }
        }
        put_str(
            &mut out,
            "replacesCredentialId",
            uuid(inner.get("replaces_credential_id")),
        );
    }
    // EXe auth_providers: absent -> absent; present (even
    // non-array) -> dedup google/apple/amazon/1password.
    if inner.contains_key("auth_providers") {
        let mut providers: Vec<Value> = Vec::new();
        if let Some(list) =
            inner.get("auth_providers").and_then(|v| v.as_array())
        {
            for p in list {
                if let Some(s) = p.as_str() {
                    if ["google", "apple", "amazon", "1password"]
                        .contains(&s)
                        && !providers.iter().any(|x| x.as_str() == Some(s))
                    {
                        providers.push(json!(s));
                    }
                }
            }
        }
        out.insert("authProviders".into(), json!(providers));
    }
    // captureContext selection (kXe d/f/p).
    let field_ctx = capture_context_vye(
        inner.get("page_url"),
        inner.get("username_label"),
        inner.get("password_label"),
        inner.get("verification_code_label"),
        inner.get("capture_authorization"),
    );
    let url_ctx = capture_url_cx(url);
    let fields_present = [
        "page_url",
        "username_label",
        "password_label",
        "verification_code_label",
        "capture_authorization",
    ]
    .iter()
    .any(|k| inner.contains_key(*k));
    let matches = sign_in
        && field_ctx
            .as_ref()
            .map(|c| c.get("verificationCodeLabel").is_none())
            .unwrap_or(false)
        && url_ctx
            .as_ref()
            .map(|u| {
                u.get("verificationCodeLabel").is_none()
                    && field_ctx.as_ref().map(|c| {
                        c["pageUrl"] == u["pageUrl"]
                            && c["usernameLabel"] == u["usernameLabel"]
                            && c["passwordLabel"] == u["passwordLabel"]
                            && c.get("captureAuthorization")
                                == u.get("captureAuthorization")
                    }) == Some(true)
            })
            .unwrap_or(false);
    let chosen = if matches {
        field_ctx
    } else if !fields_present {
        url_ctx.as_ref().map(dxe_reshape)
    } else {
        None
    };
    put(&mut out, "captureContext", chosen);
    Value::Object(out)
}

fn qxe_gate(action: &Value) -> bool {
    // qXe.
    match action["type"].as_str() {
        Some("credentials_vault" | "passkey") => true,
        Some("traveler_profile") => action["requestId"]
            .as_str()
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        Some("connector_scope") => {
            action["connectorId"]
                .as_str()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
                && action["scopeKey"]
                    .as_str()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
        }
        _ => action["connectorId"]
            .as_str()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false),
    }
}


// ---- cycle 71A: coupon / captureContext / attribution ----

const INTL_CURRENCIES: [&str; 162] = [
    "AED","AFN","ALL","AMD","ANG","AOA","ARS","AUD","AWG","AZN","BAM","BBD",
    "BDT","BGN","BHD","BIF","BMD","BND","BOB","BRL","BSD","BTN","BWP","BYN",
    "BZD","CAD","CDF","CHF","CLP","CNY","COP","CRC","CUC","CUP","CVE","CZK",
    "DJF","DKK","DOP","DZD","EGP","ERN","ETB","EUR","FJD","FKP","GBP","GEL",
    "GHS","GIP","GMD","GNF","GTQ","GYD","HKD","HNL","HRK","HTG","HUF","IDR",
    "ILS","INR","IQD","IRR","ISK","JMD","JOD","JPY","KES","KGS","KHR","KMF",
    "KPW","KRW","KWD","KYD","KZT","LAK","LBP","LKR","LRD","LSL","LYD","MAD",
    "MDL","MGA","MKD","MMK","MNT","MOP","MRU","MUR","MVR","MWK","MXN","MYR",
    "MZN","NAD","NGN","NIO","NOK","NPR","NZD","OMR","PAB","PEN","PGK","PHP",
    "PKR","PLN","PYG","QAR","RON","RSD","RUB","RWF","SAR","SBD","SCR","SDG",
    "SEK","SGD","SHP","SLE","SLL","SOS","SRD","SSP","STN","SVC","SYP","SZL",
    "THB","TJS","TMT","TND","TOP","TRY","TTD","TWD","TZS","UAH","UGX","USD",
    "UYU","UZS","VES","VND","VUV","WST","XAF","XCD","XCG","XDR","XOF","XPF",
    "XSU","YER","ZAR","ZMW","ZWG","ZWL",
];

fn yy_money(value: Option<&Value>) -> Option<(i64, String)> {
    // yy: amount safe int >=0, currency ^[A-Z]{3}$ in
    // Intl.supportedValuesOf('currency') (162 codes; XXX/
    // ZZZ not in the list, pRe range checks them anyway).
    if !value.map(|v| v.is_object()).unwrap_or(false) {
        return None;
    }
    let m = obj(value);
    let amount = ly(m.get("amount"))?;
    let currency = m.get("currency").and_then(|v| v.as_str())?;
    if currency.len() == 3
        && currency.chars().all(|c| c.is_ascii_uppercase())
        && INTL_CURRENCIES.contains(&currency)
    {
        Some((amount, currency.to_string()))
    } else {
        None
    }
}

fn money_json(m: &(i64, String)) -> Value {
    json!({"amount": m.0, "currency": m.1})
}

fn num_json(n: f64) -> Value {
    if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0 {
        json!(n as i64)
    } else {
        json!(n)
    }
}

fn coupon_pre(
    value: Option<&Value>,
    product_id: Option<&str>,
    currency: Option<&str>,
) -> Option<Value> {
    // pRe(e,t,n): object; product_id hy trim required and
    // == t.trim() when t given; price_scope variant_range
    // or sku/absent/null; price/original_price yy same
    // currency, == n when given, price<original;
    // expires_at cRe (finite >0), offer_expires_at when
    // present cRe, validUntilSeconds=min; percent_off lRe
    // (finite 0< x <=100). Range: price_max/
    // original_price_max yy same currency, not XXX/ZZZ,
    // savings absent, price<=price_max,
    // original<=original_max, price_max<original_max;
    // percentOff kept iff t given (catalog path) or
    // integer <=99 and uRe both ends. Sku: price_max/
    // original_price_max absent; savings when present yy
    // same currency amount>0; percentOff as-is.
    // uRe(orig,price,pct): BigInt (orig-price)*100,
    // ((diff + orig/2)/orig)==pct and |diff-pct*orig|<=100.
    if !value.map(|v| v.is_object()).unwrap_or(false) {
        return None;
    }
    let m = obj(value);
    let pid = sy(m.get("product_id")).map(|x| x.trim().to_string())?;
    if let Some(t) = product_id {
        if pid != t.trim() {
            return None;
        }
    }
    let range = m.get("price_scope").and_then(|v| v.as_str())
        == Some("variant_range");
    if !range {
        match m.get("price_scope") {
            None | Some(Value::Null) => {}
            Some(Value::String(x)) if x == "sku" => {}
            _ => return None,
        }
    }
    let price = yy_money(m.get("price"))?;
    let original = yy_money(m.get("original_price"))?;
    if price.1 != original.1
        || currency.map(|c| c != price.1).unwrap_or(false)
        || price.0 >= original.0
    {
        return None;
    }
    let cre = |v: Option<&Value>| {
        finite_num(v).filter(|n| *n > 0.0)
    };
    let expires = cre(m.get("expires_at"))?;
    let offer = match m.get("offer_expires_at") {
        None | Some(Value::Null) => None,
        v => Some(cre(v)?),
    };
    let valid_until = offer.map(|o| expires.min(o)).unwrap_or(expires);
    let percent = finite_num(m.get("percent_off"))
        .filter(|n| *n > 0.0 && *n <= 100.0);
    let mut out = Map::new();
    out.insert("price".into(), money_json(&price));
    out.insert("originalPrice".into(), money_json(&original));
    out.insert("validUntilSeconds".into(), num_json(valid_until));
    if range {
        let price_max = yy_money(m.get("price_max"))?;
        let original_max = yy_money(m.get("original_price_max"))?;
        if price_max.1 != price.1
            || original_max.1 != price.1
            || price.1 == "XXX"
            || price.1 == "ZZZ"
            || m.get("savings").map(|v| !v.is_null()).unwrap_or(false)
            || price.0 > price_max.0
            || original.0 > original_max.0
            || price_max.0 >= original_max.0
        {
            return None;
        }
        let ure = |orig: i64, pr: i64, pct: f64| {
            let (o, d, a) = (
                orig as i128,
                (orig as i128 - pr as i128) * 100,
                pct as i128,
            );
            o > 0 && (d + o / 2) / o == a && (d - a * o).abs() <= 100
        };
        let keep = percent.filter(|d| {
            product_id.is_some()
                || (d.fract() == 0.0
                    && *d <= 99.0
                    && ure(original.0, price.0, *d)
                    && ure(original_max.0, price_max.0, *d))
        });
        if let Some(d) = keep {
            out.insert("percentOff".into(), num_json(d));
        }
        out.insert(
            "rangeMax".into(),
            json!({"price": money_json(&price_max),
                   "originalPrice": money_json(&original_max)}),
        );
        return Some(Value::Object(out));
    }
    if m.get("price_max").map(|v| !v.is_null()).unwrap_or(false)
        || m.get("original_price_max")
            .map(|v| !v.is_null())
            .unwrap_or(false)
    {
        return None;
    }
    if let Some(savings) = m.get("savings").filter(|v| !v.is_null()) {
        let sv = yy_money(Some(savings))?;
        if sv.1 != price.1 || sv.0 <= 0 {
            return None;
        }
    }
    if let Some(d) = percent {
        out.insert("percentOff".into(), num_json(d));
    }
    Some(Value::Object(out))
}

fn coupon_tre(
    value: Option<&Value>,
    product_id: Option<&str>,
    product_type: Option<&str>,
    provider: Option<&str>,
    currency: Option<&str>,
    sale_price: Option<&str>,
) -> Option<Value> {
    // TRe/wRe/dRe/fRe on pdp_coupon: browser + provider
    // absent-or-"ucp" (exact) + no salePrice -> fRe needs
    // currency, pRe without product match. Else catalog/
    // untyped + no provider + productId -> dRe pRe with
    // product match. Anything else: no coupon.
    if product_type == Some("browser")
        && (provider.is_none() || provider == Some("ucp"))
        && sale_price.is_none()
    {
        return coupon_pre(value, None, Some(currency?));
    }
    if provider.is_none()
        && product_id.is_some()
        && (product_type.is_none() || product_type == Some("catalog"))
    {
        return coupon_pre(value, product_id, currency);
    }
    None
}

fn percent_decode_strict(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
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

fn encode_uri_component(s: &str) -> String {
    // JS encodeURIComponent unreserved set.
    let mut out = String::new();
    for b in s.bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric()
            || "-_.!~*'()".contains(c)
        {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn canonical_decode(s: &str) -> Option<String> {
    // decodeURIComponent + encodeURIComponent round-trip.
    let decoded = percent_decode_strict(s)?;
    if encode_uri_component(&decoded) == s {
        Some(decoded)
    } else {
        None
    }
}

fn ox_page_url(raw: &str) -> Option<(String, String)> {
    // ox: trim, https, no userinfo -> {pageUrl: href,
    // origin}. Href normalization approximated (bare
    // origin gains "/").
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let (scheme, _host, userinfo) = url_parts(t)?;
    if scheme != "https" || userinfo {
        return None;
    }
    let (origin, path, fragment) = url_origin_path(t)?;
    let mut href = format!("{origin}{path}");
    if path.is_empty() {
        href.push('/');
    }
    if !fragment.is_empty() {
        href.push('#');
        href.push_str(&fragment);
    }
    Some((href, origin))
}

fn bye_label(value: Option<&Value>) -> Option<String> {
    // BYe: string, trim non-empty, UTF-8 bytes <=256,
    // returned untrimmed.
    let s = value.and_then(|v| v.as_str())?;
    if s.trim().is_empty() || s.len() > 256 {
        None
    } else {
        Some(s.to_string())
    }
}

fn capture_context_vye(
    page_url: Option<&Value>,
    username: Option<&Value>,
    password: Option<&Value>,
    verification: Option<&Value>,
    authorization: Option<&Value>,
) -> Option<Value> {
    // VYe + EXe reshape: page_url ox required; any present
    // (non-null) label BYe-invalid -> null; present
    // capture_authorization must be non-empty string.
    // Verification label -> {pageUrl, usernameLabel:null,
    // passwordLabel:null, verificationCodeLabel, auth?};
    // else {pageUrl, usernameLabel, passwordLabel, auth?}
    // (labels may be null). Origin dropped by EXe.
    let (href, _origin) = ox_page_url(page_url.and_then(|v| v.as_str())?)?;
    let present = |v: Option<&Value>| {
        v.map(|x| !x.is_null()).unwrap_or(false)
    };
    let user = bye_label(username);
    let pass = bye_label(password);
    let verif = bye_label(verification);
    if (present(username) && user.is_none())
        || (present(password) && pass.is_none())
        || (present(verification) && verif.is_none())
    {
        return None;
    }
    let auth = authorization
        .and_then(|v| v.as_str())
        .filter(|x| !x.is_empty())
        .map(String::from);
    if present(authorization) && auth.is_none() {
        return None;
    }
    let mut o = Map::new();
    o.insert("pageUrl".into(), json!(href));
    if let Some(v) = verif {
        o.insert("usernameLabel".into(), Value::Null);
        o.insert("passwordLabel".into(), Value::Null);
        o.insert("verificationCodeLabel".into(), json!(v));
    } else {
        o.insert(
            "usernameLabel".into(),
            user.map(Value::String).unwrap_or(Value::Null),
        );
        o.insert(
            "passwordLabel".into(),
            pass.map(Value::String).unwrap_or(Value::Null),
        );
    }
    put_str(&mut o, "captureAuthorization", auth);
    Some(Value::Object(o))
}

fn zye_label(raw: &str) -> Option<String> {
    // zYe: canonical decode, trim non-empty, bytes <=256.
    if raw.is_empty() {
        return None;
    }
    let t = canonical_decode(raw)?;
    if t.trim().is_empty() || t.len() > 256 {
        None
    } else {
        Some(t)
    }
}

fn hye_auth(raw: &str) -> Option<String> {
    // HYe: canonical decode, non-empty.
    if raw.is_empty() {
        return None;
    }
    canonical_decode(raw).filter(|t| !t.is_empty())
}

fn capture_fragment_uye(hash: &str) -> Option<Value> {
    // UYe: #page_url=<canonical>&...; duplicate page_url
    // key rejects; unknown keys ignored (DYe filter);
    // verification_code_label first (<=2 known parts,
    // optional capture_authorization second) or ordered
    // username_label? password_label?
    // capture_authorization? with no repeats/reorder.
    // Invalid label decodes to null (kept); invalid auth
    // -> hasUnusableCaptureAuthorization. Result carries
    // pageUrl+origin+labels (DXe drops origin later).
    let rest = hash.strip_prefix("#page_url=")?;
    let mut parts = rest.split('&');
    let first = parts.next().unwrap_or("");
    if first.is_empty() {
        return None;
    }
    let others: Vec<&str> = parts.collect();
    let keys: Vec<&str> = others
        .iter()
        .map(|x| x.split('=').next().unwrap_or(""))
        .collect();
    if keys.contains(&"page_url") {
        return None;
    }
    let known: Vec<&str> = others
        .iter()
        .zip(keys.iter())
        .filter(|(_, k)| {
            [
                "username_label",
                "password_label",
                "verification_code_label",
                "capture_authorization",
            ]
            .contains(k)
        })
        .map(|(x, _)| *x)
        .collect();
    let page = canonical_decode(first)?;
    let (href, origin) = ox_page_url(&page)?;
    let mut o = Map::new();
    o.insert("pageUrl".into(), json!(href));
    o.insert("origin".into(), json!(origin));
    if let Some(head) = known.first() {
        if let Some(v) = head.strip_prefix("verification_code_label=") {
            if known.len() > 2 {
                return None;
            }
            let label = zye_label(v)?;
            o.insert("verificationCodeLabel".into(), json!(label));
            if let Some(second) = known.get(1) {
                let a = second.strip_prefix("capture_authorization=")?;
                match hye_auth(a) {
                    Some(auth) => {
                        o.insert(
                            "captureAuthorization".into(),
                            json!(auth),
                        );
                    }
                    None => {
                        o.insert(
                            "hasUnusableCaptureAuthorization".into(),
                            json!(true),
                        );
                    }
                }
            }
            return Some(Value::Object(o));
        }
    }
    let (mut user, mut pass, mut auth) = (None, None, None);
    let (mut seen_u, mut seen_p, mut seen_a) = (false, false, false);
    for part in &known {
        if let Some(v) = part.strip_prefix("username_label=") {
            if seen_u || seen_p || seen_a {
                return None;
            }
            seen_u = true;
            user = zye_label(v);
        } else if let Some(v) = part.strip_prefix("password_label=") {
            if seen_p || seen_a {
                return None;
            }
            seen_p = true;
            pass = zye_label(v);
        } else if let Some(v) = part.strip_prefix("capture_authorization=") {
            if seen_a {
                return None;
            }
            seen_a = true;
            auth = hye_auth(v);
        } else {
            return None;
        }
    }
    o.insert(
        "usernameLabel".into(),
        user.map(Value::String).unwrap_or(Value::Null),
    );
    o.insert(
        "passwordLabel".into(),
        pass.map(Value::String).unwrap_or(Value::Null),
    );
    put_str(&mut o, "captureAuthorization", auth);
    if seen_a && o.get("captureAuthorization").is_none() {
        o.insert("hasUnusableCaptureAuthorization".into(), json!(true));
    }
    Some(Value::Object(o))
}

fn capture_url_cx(url: &str) -> Option<Value> {
    // cx/WYe: trimmed URL, origin in Ch() app origins or
    // https no-port *.preview.hatch.ecto1.ai (Sh), pathname
    // /connect/browser-credentials[/], no userinfo, no "?"
    // before "#"; then UYe(hash).
    let t = url.trim();
    let (scheme, host, userinfo) = url_parts(t)?;
    if userinfo {
        return None;
    }
    let (origin, path, _fragment) = url_origin_path(t)?;
    let preview = scheme == "https"
        && !origin
            .trim_start_matches("https://")
            .contains(':')
        && host.ends_with(".preview.hatch.ecto1.ai");
    if !app_origins().contains(&origin) && !preview {
        return None;
    }
    if path != "/connect/browser-credentials"
        && path != "/connect/browser-credentials/"
    {
        return None;
    }
    let pre_hash = t.split('#').next().unwrap_or("");
    if pre_hash.contains('?') {
        return None;
    }
    let hash = match t.find('#') {
        Some(i) => &t[i..],
        None => "",
    };
    capture_fragment_uye(hash)
}

fn dxe_reshape(u: &Value) -> Value {
    // DXe: fragment context -> captureContext shape
    // (origin/hasUnusable dropped).
    let mut o = Map::new();
    o.insert("pageUrl".into(), u["pageUrl"].clone());
    if u.get("verificationCodeLabel").is_some() {
        o.insert("usernameLabel".into(), Value::Null);
        o.insert("passwordLabel".into(), Value::Null);
        o.insert(
            "verificationCodeLabel".into(),
            u["verificationCodeLabel"].clone(),
        );
    } else {
        o.insert("usernameLabel".into(), u["usernameLabel"].clone());
        o.insert("passwordLabel".into(), u["passwordLabel"].clone());
    }
    if let Some(a) = u.get("captureAuthorization") {
        o.insert("captureAuthorization".into(), a.clone());
    }
    Value::Object(o)
}

fn sre_capabilities(value: Option<&Value>) -> Option<Value> {
    // SRe: non-null object (array counts, by -> {}) ->
    // capability booleans + checkout handoff|agentic|none.
    let v = value?;
    if !v.is_object() && !v.is_array() {
        return None;
    }
    let caps = obj(Some(v));
    let flag = |snake: &str, camel: &str| {
        caps.get(snake)
            .or_else(|| caps.get(camel))
            .and_then(|x| x.as_bool())
            == Some(true)
    };
    Some(json!({
        "productDetails": flag("product_details", "productDetails"),
        "cart": flag("cart", "cart"),
        "checkout": match caps.get("checkout").and_then(|x| x.as_str()) {
            Some(x @ ("handoff" | "agentic")) => x,
            _ => "none",
        },
        "addToCartVariants": flag("add_to_cart_variants", "addToCartVariants"),
        "addToCartQuantity": flag("add_to_cart_quantity", "addToCartQuantity"),
        "editCart": flag("edit_cart", "editCart"),
        "directCartUpdates": flag("direct_cart_updates", "directCartUpdates"),
        "editCartConfiguration": flag("edit_cart_configuration", "editCartConfiguration"),
    }))
}

fn dy_open_url(value: Option<&Value>) -> Option<Value> {
    // Dy: type open_url, label hy bytes<=160 no Cc, url gy
    // <=2048 no userinfo.
    if !value.map(|v| v.is_object()).unwrap_or(false) {
        return None;
    }
    let m = obj(value);
    if m.get("type").and_then(|v| v.as_str()) != Some("open_url") {
        return None;
    }
    let label = sy(m.get("label"))?;
    let url = gy(m.get("url"))?;
    if label.len() > 160
        || label.chars().any(|c| c.is_control())
        || url.len() > 2048
        || url_parts(&url).map(|(_, _, ui)| ui).unwrap_or(true)
    {
        return None;
    }
    Some(json!({"type": "open_url", "label": label, "url": url}))
}

fn attribution_bze(value: Option<&Value>) -> Option<Value> {
    // bze: provider/title hy required (untrimmed);
    // subtitle/icon hy, iconUrl gy, capabilities SRe,
    // website Dy with type forced open_url -> {label,url}.
    if !value.map(|v| v.is_object()).unwrap_or(false) {
        return None;
    }
    let m = obj(value);
    let provider = sy(m.get("provider"))?;
    let title = sy(m.get("title"))?;
    let mut o = Map::new();
    o.insert("provider".into(), json!(provider));
    o.insert("title".into(), json!(title));
    put_str(&mut o, "subtitle", sy(m.get("subtitle")));
    put_str(&mut o, "icon", sy(m.get("icon")));
    put_str(
        &mut o,
        "iconUrl",
        gy(m.get("icon_url").or_else(|| m.get("iconUrl"))),
    );
    put(&mut o, "capabilities", sre_capabilities(m.get("capabilities")));
    if let Some(website) = m.get("website").filter(|v| !v.is_null()) {
        let mut w = obj(Some(website));
        w.insert("type".into(), json!("open_url"));
        if let Some(dy) = dy_open_url(Some(&Value::Object(w))) {
            o.insert(
                "website".into(),
                json!({"label": dy["label"], "url": dy["url"]}),
            );
        }
    }
    Some(Value::Object(o))
}

// pairing Hb/uqe.

fn invitation_fragment_hb(
    raw: Option<&Value>,
    window_origin: Option<&str>,
) -> Option<String> {
    // Hb: <=8192, http/https, no userinfo, origin Oqe
    // (zTe app origins or window.location.origin; offline
    // caller passes None -- window origin unknown, app
    // origins only), pathname aWe/xr
    // (/peer/accept[/], /hatch/peer/accept[/] decoded),
    // fragment ur.
    let url = raw.and_then(|v| v.as_str())?;
    if url.len() > 8192 {
        return None;
    }
    let (scheme, _, userinfo) = url_parts(url)?;
    if (scheme != "https" && scheme != "http") || userinfo {
        return None;
    }
    let (origin, path, fragment) = url_origin_path(url)?;
    if !app_origins().contains(&origin)
        && window_origin != Some(origin.as_str())
    {
        return None;
    }
    let decoded = percent_decode(&path);
    if ![
        "/peer/accept",
        "/peer/accept/",
        "/hatch/peer/accept",
        "/hatch/peer/accept/",
    ]
    .contains(&decoded.as_str())
    {
        return None;
    }
    // ur: optional pc1. prefix, [A-Za-z0-9_-]+, len<=2048,
    // body length %4 != 1.
    let body = fragment.strip_prefix("pc1.").unwrap_or(&fragment);
    if body.is_empty()
        || fragment.len() > 2048
        || body.len() % 4 == 1
        || !body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(fragment)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hex = &s[i + 1..i + 3];
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn credential_request_uqe(d: &Map<String, Value>) -> Option<Value> {
    // uqe: request_protocol credential_v1, delivery_id Ob
    // (<=256, ^[A-Za-z0-9._:-]+$), request_id zb (uuid
    // lowercase, non-zero) equal to delivery_id, revision
    // rqe (safe int >=0, non-zero).
    if d.get("request_protocol").and_then(|v| v.as_str())
        != Some("credential_v1")
    {
        return None;
    }
    let delivery = d.get("delivery_id").and_then(|v| v.as_str())?;
    if delivery.is_empty()
        || delivery.len() > 256
        || !delivery.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || c == '.'
                || c == '_'
                || c == ':'
                || c == '-'
        })
    {
        return None;
    }
    let request = d.get("request_id").and_then(|v| v.as_str())?;
    let uuid_ok = request.len() == 36
        && request != "00000000-0000-0000-0000-000000000000"
        && request.chars().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_digit() || ('a'..='f').contains(&c)
            }
        });
    if !uuid_ok || delivery != request {
        return None;
    }
    let revision = safe_int(d.get("request_revision")).filter(|n| *n > 0)?;
    Some(json!({
        "deliveryId": delivery,
        "requestId": request,
        "requestRevision": revision,
    }))
}

fn sha256_hex(value: Option<&Value>) -> Option<String> {
    // Gn/Wn: ^[0-9a-f]{64}$
    let s = value.and_then(|v| v.as_str())?;
    if s.len() == 64
        && s.chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        Some(s.to_string())
    } else {
        None
    }
}

fn photo_sha_fhe(muse_id: &str, value: Option<&Value>) -> Option<String> {
    // FHe/PHe: /api/peers/<id>/photo/<64hex>, id must match
    // muse:<muse_id> principal (UHe passes `muse:${n}`).
    let path = value.and_then(|v| v.as_str())?;
    let rest = path.strip_prefix("/api/peers/")?;
    let (id, sha) = rest.split_once("/photo/")?;
    if format!("muse:{id}") != format!("muse:{muse_id}")
        || id.contains('/')
    {
        return None;
    }
    sha256_hex(Some(&json!(sha)))
}

fn in_game_players(value: Option<&Value>) -> Vec<Value> {
    // GHe: first 6 valid muse1 players.
    let mut out = Vec::new();
    if let Some(items) = value.and_then(|v| v.as_array()) {
        for item in items {
            if out.len() == 6 {
                break;
            }
            let p = obj(Some(item));
            if let Some(muse_id) =
                sy(p.get("muse_id")).map(|s| s.trim().to_string())
            {
                if muse_id.starts_with("muse1")
                    && muse_id.len() > 5
                    && muse_id.len() <= 132
                    && muse_id[5..].chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit()
                    })
                {
                    out.push(json!({
                        "museId": muse_id,
                        "name": capped_clean(p.get("name"), 256, false),
                        "firstName": capped_clean(
                            p.get("first_name"), 256, false),
                        "photoSha256": photo_sha_fhe(
                            &muse_id, p.get("avatar_path")),
                    }));
                }
            }
        }
    }
    out
}

// local_map Aze.

fn place_aze(value: Option<&Value>) -> Option<Value> {
    // Aze: coordinate Oze (invalid present -> null whole),
    // place_id Ay digits, address_parts kze, name/address Ay;
    // address or coordinate required.
    if value.map(|v| !v.is_object()).unwrap_or(true) {
        return None;
    }
    let m = obj(value);
    let coordinate = match m.get("coordinate") {
        None | Some(Value::Null) => None,
        Some(c) => {
            let c = obj(Some(c));
            let lat = finite_num(c.get("latitude"))?;
            let lng = finite_num(c.get("longitude"))?;
            if !(-90.0..=90.0).contains(&lat)
                || !(-180.0..=180.0).contains(&lng)
            {
                return None;
            }
            Some(json!({"latitude": lat, "longitude": lng}))
        }
    };
    let ay = |v: Option<&Value>| {
        v.and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let name = ay(m.get("name"));
    let address = ay(m.get("address"));
    if address.is_none() && coordinate.is_none() {
        return None;
    }
    let place_id = ay(m.get("place_id").or_else(|| m.get("placeId")))
        .filter(|s| s.chars().all(|c| c.is_ascii_digit()));
    let parts = {
        let p = obj(
            m.get("address_parts").or_else(|| m.get("addressParts")),
        );
        let mut o = Map::new();
        for (snake, camel) in [
            ("street_address", "streetAddress"),
            ("city", "city"),
            ("state_province", "stateProvince"),
            ("country", "country"),
            ("postal_code", "postalCode"),
        ] {
            put_str(
                &mut o,
                camel,
                ay(p.get(snake).or_else(|| p.get(camel))),
            );
        }
        if o.is_empty() {
            None
        } else {
            Some(Value::Object(o))
        }
    };
    let mut out = Map::new();
    put_str(&mut out, "name", name);
    put_str(&mut out, "address", address);
    put(&mut out, "addressParts", parts);
    put_str(&mut out, "placeId", place_id);
    put(&mut out, "coordinate", coordinate);
    Some(Value::Object(out))
}

/// Bundle `Z$e` data validation per widget kind. Returns the
/// normalized data object, or None (invalid -> DS fallback).
/// `maps_app_navigation_link` direct is always invalid in
/// Z$e (only local_map typed-v2 converts into it).
pub fn validate_widget_data(kind: &str, data: Option<&Value>) -> Option<Value> {
    let d = xy(data);
    match kind {
        "hotel_results" | "hotel_results_v2" => hotel_data(&d?, kind),
        "experience_options" => experience_options_data(&d?),
        "html" => {
            let d = d?;
            let html = sy(d.get("html"))?;
            if html.trim().is_empty() {
                return None;
            }
            let mut out = Map::new();
            out.insert("html".into(), json!(html));
            if d.get("downloadable").and_then(|v| v.as_bool()) == Some(true) {
                out.insert("downloadable".into(), json!(true));
            }
            Some(Value::Object(out))
        }
        "local_map" => {
            let d = d?;
            let typed = xy(d.get("typed_data").or_else(|| d.get("typedData")));
            if let Some(typed) = &typed {
                let schema = typed
                    .get("schema_version")
                    .or_else(|| typed.get("schemaVersion"))
                    .and_then(|v| v.as_i64());
                if schema == Some(2) {
                    // jze conversion gate (destination internals
                    // named remainder); rejection is handled by
                    // classify as dropped, signaled via marker.
                    if typed.get("kind").and_then(|v| v.as_str()) != Some("maps") {
                        return Some(json!({"__rejection": "unsupported_typed_data_kind"}));
                    }
                    let link = typed
                        .get("maps_app_navigation_link")
                        .or_else(|| typed.get("mapsAppNavigationLink"));
                    if !link.map(|v| v.is_object()).unwrap_or(false) {
                        return Some(json!({"__rejection": "missing_maps_app_navigation_link"}));
                    }
                    let trip = obj(typed.get("trip"));
                    if trip.get("kind").and_then(|v| v.as_str()) != Some("point_to_point") {
                        return Some(json!({"__rejection": "unsupported_trip_kind"}));
                    }
                    let destination = place_aze(trip.get("destination"));
                    if destination.is_none() {
                        return Some(json!({"__rejection": "invalid_destination"}));
                    }
                    let link_obj = obj(link);
                    let modes = link_obj
                        .get("travel_modes")
                        .or_else(|| link_obj.get("travelModes"))
                        .cloned();
                    if let Some(modes) = &modes {
                        let arr = modes.as_array()?;
                        if arr.iter().any(|m| {
                            !matches!(
                                m.as_str(),
                                Some("driving" | "walking" | "cycling" | "transit")
                            )
                        }) {
                            return Some(json!({"__rejection": "unsupported_travel_mode"}));
                        }
                    }
                    let source = match trip.get("source") {
                        None | Some(Value::Null) => None,
                        Some(v) => match place_aze(Some(v)) {
                            Some(src) => Some(src),
                            None => {
                                return Some(json!({"__rejection": "invalid_source"}));
                            }
                        },
                    };
                    let mut trip_out = Map::new();
                    trip_out.insert("kind".into(), json!("point_to_point"));
                    put(&mut trip_out, "source", source);
                    trip_out.insert(
                        "destination".into(),
                        destination.unwrap_or(Value::Null),
                    );
                    let mut link_out = Map::new();
                    put_str(
                        &mut link_out,
                        "title",
                        link_obj.get("title")
                            .and_then(|v| v.as_str())
                            .map(|t| t.trim().to_string())
                            .filter(|t| !t.is_empty()),
                    );
                    if let Some(modes) = &modes {
                        if let Some(arr) = modes.as_array() {
                            let mut seen_modes = HashSet::new();
                            let dedup: Vec<Value> = arr
                                .iter()
                                .filter(|m| {
                                    seen_modes.insert(
                                        m.as_str().unwrap_or("").to_string(),
                                    )
                                })
                                .cloned()
                                .collect();
                            if !dedup.is_empty() {
                                link_out.insert(
                                    "travelModes".into(),
                                    json!(dedup),
                                );
                            }
                        }
                    }
                    return Some(json!({
                        "__maps_link": true,
                        "maps": {
                            "kind": "maps", "schemaVersion": 2,
                            "trip": Value::Object(trip_out),
                            "mapsAppNavigationLink":
                                Value::Object(link_out),
                        },
                    }));
                }
            }
            let html = sy(d.get("html"));
            let scene = typed.as_ref().and_then(scene_elements).filter(|e| !e.is_empty());
            if scene.is_none() && html.as_deref().map(|h| h.trim().is_empty()).unwrap_or(true) {
                return None;
            }
            let mut out = Map::new();
            out.insert("html".into(), json!(html.unwrap_or_default()));
            if let Some(elements) = scene {
                out.insert("scene".into(), json!({"elements": elements}));
            }
            Some(Value::Object(out))
        }
        "maps_app_navigation_link" => None,
        "marketplace_map" => {
            let d = d?;
            let scene = marketplace_data(&d)?;
            Some(json!({
                "html": sy(d.get("html")).unwrap_or_default(),
                "scene": scene,
            }))
        }
        "option" => {
            // x$e/Yx.
            let d = d?;
            let options = d.get("options")?.as_array()?;
            let mut seen = HashSet::new();
            let mut out_options = Vec::new();
            for o in options {
                let raw = o.as_str()?;
                let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
                if normalized.is_empty() || !seen.insert(normalized.clone()) {
                    return None;
                }
                out_options.push(normalized);
            }
            if out_options.is_empty() {
                return None;
            }
            let mut out = Map::new();
            out.insert("options".into(), json!(out_options));
            out.insert(
                "buttonStyle".into(),
                json!(match d.get("button_style").and_then(|v| v.as_str()) {
                    Some(s @ ("dotted_lines" | "center_aligned_filled")) => s,
                    _ => "dotted_lines",
                }),
            );
            if let Some(ph) = sy(obj(d.get("custom_input")).get("placeholder")) {
                out.insert("customInput".into(), json!({"placeholder": ph}));
            }
            // S$e option_actions: index -> url, first wins.
            if let Some(actions) = d.get("option_actions").and_then(|v| v.as_array()) {
                let mut urls = Map::new();
                for a in actions {
                    let a = obj(Some(a));
                    if let (Some(idx), Some(url)) = (
                        safe_int(a.get("index")).filter(|i| *i >= 0),
                        sy(a.get("url")).map(|s| s.trim().to_string()),
                    ) {
                        if let Some(opt) = out_options.get(idx as usize) {
                            urls.entry(opt.clone()).or_insert_with(|| json!(url));
                        }
                    }
                }
                if !urls.is_empty() {
                    out.insert("actionURLs".into(), Value::Object(urls));
                }
            }
            Some(Value::Object(out))
        }
        "image_options" => {
            // hQe/Xx.
            let d = d?;
            let images = d.get("images")?.as_array()?;
            let mut out_images = Vec::new();
            for image in images {
                let image = obj(Some(image));
                let Some(path) = image
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let mut item = Map::new();
                item.insert("path".into(), json!(path));
                if let Some(id) = image
                    .get("image_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                {
                    item.insert("imageId".into(), json!(id));
                }
                out_images.push(Value::Object(item));
            }
            if out_images.is_empty() {
                return None;
            }
            let mut out = Map::new();
            out.insert("images".into(), json!(out_images));
            if d.get("multi_select").or_else(|| d.get("multiSelect")).and_then(|v| v.as_bool())
                == Some(true)
            {
                out.insert("multiSelect".into(), json!(true));
            }
            Some(Value::Object(out))
        }
        "idea" => idea_data(&d?),
        "letter" => {
            // DVe.
            let d = d?;
            let title = sy(d.get("title")).map(|s| s.trim().to_string())?;
            let emoji = sy(d.get("emoji")).map(|s| s.trim().to_string())?;
            let byline = sy(d.get("byline")).map(|s| s.trim().to_string())?;
            let content = obj(d.get("content"));
            if sy(content.get("type")).map(|s| s.trim().to_string()).as_deref()
                != Some("briefing")
            {
                return None;
            }
            let inner = obj(content.get("data"));
            let id = wy(inner.get("id"))
                .or_else(|| wy(inner.get("briefing_id")))
                .or_else(|| wy(inner.get("briefingId")))?;
            let path = sy(inner.get("path")).map(|s| s.trim().to_string())?;
            let preview = d.get("body_preview").or_else(|| d.get("bodyPreview"));
            let body_preview = match preview {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let p = obj(Some(v));
                    if sy(p.get("type")).map(|s| s.trim().to_string()).as_deref()
                        != Some("Image")
                    {
                        return None;
                    }
                    let ppath = sy(obj(p.get("data")).get("path"))
                        .map(|s| s.trim().to_string())?;
                    Some(json!({"type": "Image", "data": {"path": ppath}}))
                }
            };
            let mut out = Map::new();
            out.insert("byline".into(), json!(byline));
            put(&mut out, "bodyPreview", body_preview);
            out.insert("emoji".into(), json!(emoji));
            out.insert("title".into(), json!(title));
            out.insert(
                "content".into(),
                json!({"type": "briefing", "data": {"id": id, "path": path}}),
            );
            Some(Value::Object(out))
        }
        "browser_task" => {
            // Z$e dS: data object carried; title injected from
            // display when activity_thread_id without task id.
            let d = d?;
            Some(json!({"browserTask": Value::Object(d)}))
        }
        "meeting" => {
            // GVe: version 1, chat_id, status enum, insights/
            // questions arrays of valid items, notes shape.
            let d = d?;
            if d.get("version").and_then(|v| v.as_i64()) != Some(1) {
                return None;
            }
            let chat_id = sy(d.get("chat_id"))?;
            let status = d.get("status").and_then(|v| v.as_str())?;
            if !["joining", "waiting_room", "in_call", "wrapping_up", "ended", "failed"]
                .contains(&status)
            {
                return None;
            }
            let stamp = |v: Option<&Value>| -> Option<Option<f64>> {
                match v {
                    None | Some(Value::Null) => Some(None),
                    Some(_) => finite_num(v).map(Some),
                }
            };
            let started = stamp(d.get("started_at_ms"))?;
            let ended = stamp(d.get("ended_at_ms"))?;
            let insights_raw = d.get("insights")?.as_array()?;
            let mut insights = Vec::new();
            for i in insights_raw {
                let i = obj(Some(i));
                let in_reply = match i.get("in_reply_to") {
                    Some(Value::Null) => Some(None),
                    other => sy(other).map(Some),
                }?;
                insights.push(json!({
                    "id": sy(i.get("id"))?,
                    "text": sy(i.get("text"))?,
                    "atMs": stamp(i.get("at_ms"))?,
                    "inReplyTo": in_reply,
                    "posted": i.get("posted")?.as_bool()?,
                }));
            }
            let questions_raw = d.get("questions")?.as_array()?;
            let mut questions = Vec::new();
            for q in questions_raw {
                let q = obj(Some(q));
                questions.push(json!({
                    "id": sy(q.get("id"))?,
                    "text": sy(q.get("text"))?,
                    "atMs": stamp(q.get("at_ms"))?,
                }));
            }
            let notes = match d.get("notes") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let n = obj(Some(v));
                    let strings = |key: &str| -> Option<Vec<Value>> {
                        n.get(key)?.as_array()?.iter()
                            .map(|e| sy(Some(e)).map(Value::String))
                            .collect()
                    };
                    Some(json!({
                        "summary": strings("summary")?,
                        "followUps": strings("follow_ups")?,
                    }))
                }
            };
            Some(json!({
                "chatId": chat_id, "status": status,
                "startedAtMs": started, "endedAtMs": ended,
                "insights": insights, "questions": questions,
                "notes": notes,
            }))
        }
        "phone_call" => {
            let d = d?;
            Some(json!({"phoneCall": Value::Object(d)}))
        }
        "payment_handoff" => {
            // yUe UPI.
            let d = d?;
            if d.get("version").and_then(|v| v.as_i64()) != Some(1)
                || d.get("rail").and_then(|v| v.as_str()) != Some("upi")
            {
                return None;
            }
            let checkout_id = sy(d.get("checkout_id")).map(|s| s.trim().to_string())?;
            let merchant = obj(d.get("merchant"));
            let merchant_name =
                sy(merchant.get("display_name")).map(|s| s.trim().to_string())?;
            let amount = obj(d.get("amount"));
            let minor = safe_int(amount.get("minor")).filter(|n| *n > 0)?;
            if amount.get("currency").and_then(|v| v.as_str()) != Some("INR") {
                return None;
            }
            let expires = safe_int(d.get("expires_at_ms")).filter(|n| *n > 0)?;
            let upi = obj(d.get("upi"));
            let qr = upi.get("qr_link").and_then(|v| v.as_str())?;
            if qr.len() > 2953
                || !qr.starts_with("upi://pay?")
                || qr.len() <= 10
                || !qr.chars().all(|c| (' '..='~').contains(&c))
                || qr.contains('#')
            {
                return None;
            }
            // TUe query parse.
            let mut params: Map<String, Value> = Map::new();
            for pair in qr[10..].split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphabetic()) {
                    return None;
                }
                let lower = key.to_ascii_lowercase();
                if params.contains_key(&lower) {
                    return None;
                }
                params.insert(lower, json!(value));
            }
            let pa = params.get("pa").and_then(|v| v.as_str()).filter(|s| !s.is_empty())?;
            let am = params.get("am").and_then(|v| v.as_str())?;
            let am_minor = {
                let (i, f) = am.split_once('.').unwrap_or((am, ""));
                if !digits(i, 1, 9) || (!f.is_empty() && !digits(f, 1, 2)) {
                    return None;
                }
                i.parse::<i64>().ok()? * 100
                    + format!("{f:0<2}").parse::<i64>().unwrap_or(0)
            };
            if am_minor != minor
                || params.get("cu").map(|v| v.as_str() != Some("INR")).unwrap_or(false)
                || params.get("cc").map(|v| v.as_str() != Some("IN")).unwrap_or(false)
                || params.contains_key("bcurr")
            {
                return None;
            }
            let payee = sy(upi.get("payee_vpa")).map(|s| s.trim().to_string());
            if payee.as_deref().map(|p| p != pa).unwrap_or(false) {
                return None;
            }
            let apps: Vec<Value> = upi
                .get("apps")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .take(16)
                        .filter_map(|app| {
                            let app = obj(Some(app));
                            let id = sy(app.get("id")).map(|s| s.trim().to_string())?;
                            let label = sy(app.get("label")).map(|s| s.trim().to_string())?;
                            let prefix = |v: Option<&Value>| -> Option<Option<String>> {
                                match v {
                                    None | Some(Value::Null) => Some(None),
                                    Some(_) => {
                                        let raw = sy(v).map(|s| s.trim().to_string())?;
                                        let scheme = raw.split("://upi/").next()?;
                                        if raw.ends_with("://upi/")
                                            && !scheme.is_empty()
                                            && scheme.chars().all(|c| c.is_ascii_lowercase() || c == '-')
                                            && !["upi", "http", "https"].contains(&scheme)
                                        {
                                            Some(Some(raw))
                                        } else {
                                            None
                                        }
                                    }
                                }
                            };
                            let ios = prefix(app.get("ios_link_prefix"))?;
                            let android = prefix(app.get("android_link_prefix"))?;
                            let package = sy(app.get("android_package"))
                                .map(|s| s.trim().to_string())
                                .filter(|p| charset(p, "_."));
                            Some(json!({
                                "id": id, "label": label,
                                "iosLinkPrefix": ios,
                                "androidPackage": package,
                                "androidLinkPrefix": android,
                            }))
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some(json!({
                "rail": "upi", "checkoutId": checkout_id,
                "merchantName": merchant_name,
                "merchantIconUrl": merchant.get("icon_url")
                    .and_then(|v| v.as_str())
                    .and_then(|u| jy(Some(&json!(u)), true)),
                "amountMinor": minor, "currency": "INR",
                "expiresAtMs": expires, "qrLink": qr,
                "payeeVpa": payee.filter(|p| p.chars().all(|c| (' '..='~').contains(&c))),
                "apps": apps,
            }))
        }
        "payment_verification" => {
            // NUe.
            let d = d?;
            if d.get("version").and_then(|v| v.as_i64()) != Some(1) {
                return None;
            }
            let provider = obj(d.get("provider"));
            Some(json!({
                "checkoutId": sy(d.get("checkout_id")).map(|s| s.trim().to_string())?,
                "approvalId": sy(d.get("approval_id")).map(|s| s.trim().to_string())?,
                "providerId": sy(provider.get("id")).map(|s| s.trim().to_string())?,
                "paymentLabel": sy(provider.get("payment_label")).map(|s| s.trim().to_string())?,
                "readyText": sy(d.get("ready_text")).map(|s| s.trim().to_string())?,
            }))
        }
        "space_build_completed" => Some(json!({
            "spaceBuildCompleted": d.map(Value::Object).unwrap_or_else(|| json!({})),
        })),
        "shared_space" => {
            // sHe.
            let d = d?;
            if d.get("version").and_then(|v| v.as_i64()) != Some(1) {
                return None;
            }
            let share_id = sy(d.get("share_id"))?;
            if share_id.len() > 64 {
                return None;
            }
            let host = sy(d.get("host_muse"))?;
            let space = sy(d.get("space_id"))?.to_ascii_lowercase();
            // nb: muse1[a-z0-9]+ : uuid
            let host_ok = host.starts_with("muse1")
                && host.len() > 5
                && host[5..].chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
            let uuid_ok = space.len() == 36
                && space.chars().enumerate().all(|(i, c)| {
                    if [8, 13, 18, 23].contains(&i) {
                        c == '-'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                });
            if !host_ok || !uuid_ok {
                return None;
            }
            let clean = |v: Option<&Value>| {
                sy(v).map(|s| {
                    strip_controls(&s, false).trim().chars().take(256).collect::<String>()
                }).filter(|s| !s.is_empty())
            };
            Some(json!({
                "shareId": share_id,
                "space": {"hostMuseId": host, "spaceId": space},
                "title": clean(d.get("title"))?,
                "senderName": clean(d.get("sender_name"))?,
            }))
        }
        "shared_game" => {
            // XHe + UHe/GHe/KHe photo sha (FHe/PHe).
            let d = d?;
            let game = sy(d.get("game")).map(|s| s.trim().to_string())?;
            let first = game.chars().next()?;
            if game.len() > 128
                || !(first.is_ascii_lowercase() || first.is_ascii_digit())
                || !game.chars().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-'
                })
            {
                return None;
            }
            let title = capped_clean(d.get("title"), 256, false)?;
            let variant = d.get("variant").and_then(|v| v.as_str());
            let live = if variant == Some("play") {
                None
            } else {
                let state = d.get("state").and_then(|v| v.as_str());
                let share = sy(d.get("share_id"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| {
                        s.len() == 36
                            && s.chars().enumerate().all(|(i, c)| {
                                if [8, 13, 18, 23].contains(&i) {
                                    c == '-'
                                } else {
                                    c.is_ascii_hexdigit()
                                }
                            })
                    });
                match state {
                    Some(s @ ("live" | "empty" | "ended")) => Some(json!({
                        "shareId": share, "state": s,
                        "inGame": in_game_players(d.get("in_game")),
                        "endedWhy": if s == "ended" {
                            d.get("ended_why").and_then(|v| v.as_str())
                                .filter(|w| ["stopped", "expired", "withdrawn"].contains(w))
                        } else { None },
                        "playerCount": finite_num(d.get("player_count"))
                            .filter(|n| *n > 0.0).map(|n| n.floor() as i64).unwrap_or(0),
                        "full": d.get("full").and_then(|v| v.as_bool()) == Some(true),
                    })),
                    _ => Some(json!({
                        "shareId": share, "state": "unknown",
                        "endedWhy": Value::Null, "inGame": [],
                        "playerCount": 0, "full": false,
                    })),
                }
            };
            let inviter = d
                .get("players")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|p| {
                    let p = obj(Some(p));
                    let muse_id = sy(p.get("muse_id")).map(|s| s.trim().to_string())?;
                    if !muse_id.starts_with("muse1")
                        || muse_id.len() > 132
                        || !muse_id[5..]
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                    {
                        return None;
                    }
                    Some(json!({
                        "museId": muse_id,
                        "name": capped_clean(p.get("name"), 256, false),
                        "photoSha256": photo_sha_fhe(
                            &muse_id, p.get("avatar_path")),
                    }))
                });
            let mut out = Map::new();
            put(&mut out, "live", live);
            out.insert("game".into(), json!(game));
            out.insert("title".into(), json!(title));
            out.insert(
                "variant".into(),
                if variant == Some("play") { json!("play") } else { Value::Null },
            );
            out.insert(
                "senderName".into(),
                capped_clean(d.get("sender_name"), 256, false).into(),
            );
            out.insert("inviter".into(), inviter.into());
            out.insert(
                "expiresAtMs".into(),
                finite_num(d.get("expires_at_ms"))
                    .filter(|n| *n > 0.0)
                    .map(|n| json!(n))
                    .unwrap_or(Value::Null),
            );
            Some(Value::Object(out))
        }
        "navigation" => navigation_data(&d?),
        "idea_group" => {
            // O$e/FVe.
            let d = d?;
            let ideas: Vec<Value> = d
                .get("ideas")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|e| {
                            let e = obj(Some(e));
                            let idea_id = wy(e.get("idea_id"))
                                .or_else(|| wy(e.get("ideaId")))?;
                            let mut item = Map::new();
                            item.insert("ideaId".into(), json!(idea_id));
                            item.insert(
                                "showDoItButton".into(),
                                json!(e.get("show_do_it_button")
                                    .or_else(|| e.get("showDoItButton"))
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(true)),
                            );
                            item.insert("sharing".into(), sharing(e.get("sharing")));
                            if e.get("summary_hidden").and_then(|v| v.as_bool()) == Some(true)
                                || e.get("summaryHidden").and_then(|v| v.as_bool()) == Some(true)
                            {
                                item.insert("summaryHidden".into(), json!(true));
                            }
                            Some(Value::Object(item))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let navigation = xy(d.get("navigation")).and_then(|n| navigation_data(&n));
            if ideas.is_empty() && navigation.is_none() {
                return None;
            }
            let mut out = Map::new();
            out.insert("ideas".into(), json!(ideas));
            put(&mut out, "navigation", navigation);
            Some(Value::Object(out))
        }
        "voice_options" => {
            // TVe/wVe: cap scan 20, keep 5, dedup voiceId.
            let d = d?;
            let mut options = Vec::new();
            let mut seen = HashSet::new();
            if let Some(raw) = d.get("options").and_then(|v| v.as_array()) {
                for e in raw.iter().take(20) {
                    if options.len() >= 5 {
                        break;
                    }
                    let e = obj(Some(e));
                    let (Some(voice_id), Some(name)) = (
                        sy(e.get("voice_id")).or_else(|| sy(e.get("voiceId"))),
                        sy(e.get("name")),
                    ) else {
                        continue;
                    };
                    let voice_id = voice_id.trim().to_string();
                    let name = name.trim().to_string();
                    let first = voice_id.chars().next().unwrap_or(' ');
                    if voice_id.is_empty()
                        || voice_id.len() > 267
                        || voice_id.chars().any(|c| c.is_control())
                        || !(first.is_ascii_alphanumeric()
                            && voice_id.chars().all(|c| {
                                c.is_ascii_alphanumeric() || "_.:-".contains(c)
                            }))
                        || name.is_empty()
                        || name.len() > 80
                        || name.chars().any(|c| c.is_control())
                        || !seen.insert(voice_id.clone())
                    {
                        continue;
                    }
                    let mut item = Map::new();
                    item.insert("voiceId".into(), json!(voice_id));
                    item.insert("name".into(), json!(name));
                    if let Some(label) = e
                        .get("label")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| {
                            !s.is_empty()
                                && s.len() <= 40
                                && !s.chars().any(|c| c.is_control())
                        })
                    {
                        item.insert("label".into(), json!(label));
                    }
                    options.push(Value::Object(item));
                }
            }
            let browse_all = d.get("browse_all").and_then(|v| v.as_bool()) == Some(true)
                || d.get("browseAll").and_then(|v| v.as_bool()) == Some(true);
            if options.is_empty() && !browse_all {
                return None;
            }
            let mut out = Map::new();
            out.insert("options".into(), json!(options));
            out.insert("browseAll".into(), json!(browse_all));
            put_str(
                &mut out,
                "sampleLine",
                sy(d.get("sample_line")).or_else(|| sy(d.get("sampleLine"))),
            );
            Some(Value::Object(out))
        }
        "peloton_classes" => {
            // pUe/fUe: title <=120, classes dedup cap 10.
            let d = d?;
            let title = sy(d.get("title"))?;
            if title.len() > 120 {
                return None;
            }
            let classes = d.get("classes")?.as_array()?;
            let mut seen = HashSet::new();
            let mut out_classes = Vec::new();
            let (mut thumbs, mut rejected) = (0, 0);
            for e in classes {
                if out_classes.len() >= 10 {
                    break;
                }
                let e = obj(Some(e));
                let (Some(class_id), Some(ctitle)) = (
                    sy(e.get("class_id")).or_else(|| sy(e.get("classId"))),
                    sy(e.get("title")),
                ) else {
                    continue;
                };
                if class_id.len() > 128
                    || !class_id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._~-".contains(c))
                    || ctitle.len() > 200
                    || !seen.insert(class_id.clone())
                {
                    continue;
                }
                let thumb_raw = e.get("thumbnail_url").or_else(|| e.get("thumbnailUrl"));
                let thumb = sy(thumb_raw).filter(|u| u.len() <= 2048).and_then(|u| {
                    let (scheme, host, _) = url_parts(&u)?;
                    let ok = scheme == "https"
                        && (host == "onepeloton.com"
                            || host.ends_with(".onepeloton.com")
                            || (host == "s3.amazonaws.com"
                                && u.split("://").nth(1)
                                    .and_then(|r| r.split('/').nth(1))
                                    == Some("peloton-ride-images")));
                    if ok { Some(u) } else { None }
                });
                match (&thumb, thumb_raw.map(|v| !v.is_null()).unwrap_or(false)) {
                    (Some(_), _) => thumbs += 1,
                    (None, true) => {
                        thumbs += 1;
                        rejected += 1;
                    }
                    _ => {}
                }
                let mut item = Map::new();
                item.insert("classId".into(), json!(class_id));
                item.insert("title".into(), json!(ctitle));
                put_str(
                    &mut item,
                    "instructorName",
                    sy(e.get("instructor_name")).or_else(|| sy(e.get("instructorName"))),
                );
                put(
                    &mut item,
                    "durationMinutes",
                    finite_num(
                        e.get("duration_minutes").or_else(|| e.get("durationMinutes")),
                    )
                    .filter(|n| *n > 0.0 && *n <= 1440.0)
                    .map(|n| json!(n)),
                );
                put_str(&mut item, "thumbnailUrl", thumb);
                out_classes.push(Value::Object(item));
            }
            if out_classes.is_empty() {
                return None;
            }
            let mut out = Map::new();
            out.insert("title".into(), json!(title));
            put_str(
                &mut out,
                "subtitle",
                sy(d.get("subtitle")).filter(|s| s.len() <= 240),
            );
            out.insert("classes".into(), json!(out_classes));
            out.insert("thumbnailCount".into(), json!(thumbs));
            out.insert("rejectedThumbnailCount".into(), json!(rejected));
            Some(Value::Object(out))
        }
        "node_card" => node_card_data(&d?),
        _ => None,
    }
}

// ---- presentation kS validators ------------------------------

fn text_with_button(data: &Map<String, Value>) -> Option<Value> {
    // Px/AQe/jQe.
    let text = data
        .get("text")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let button = |v: Option<&Value>| -> Option<Value> {
        let b = obj(v);
        let label = b
            .get("label")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let mut out = Map::new();
        out.insert("buttonLabel".into(), json!(label));
        put_str(
            &mut out,
            "buttonUrl",
            b.get("url")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        );
        put_str(
            &mut out,
            "buttonValue",
            b.get("value")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        );
        out.insert(
            "buttonDisabled".into(),
            json!(b.get("disabled").and_then(|v| v.as_bool()) == Some(true)),
        );
        out.insert(
            "buttonStyle".into(),
            json!(if b.get("style").and_then(|v| v.as_str()) == Some("primary") {
                "primary"
            } else {
                "secondary"
            }),
        );
        Some(Value::Object(out))
    };
    let main = button(data.get("button"))?;
    let secondary: Vec<Value> = data
        .get("secondary_buttons")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|b| button(Some(b))).collect())
        .unwrap_or_default();
    let header = {
        let h = obj(data.get("header"));
        let field = |key: &str| {
            h.get(key)
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        match (field("title"), field("subtitle"), field("icon")) {
            (Some(t), Some(s), Some(i)) => {
                Some(json!({"title": t, "subtitle": s, "icon": i}))
            }
            _ => None,
        }
    };
    let mut out = main.as_object().cloned().unwrap_or_default();
    out.insert("text".into(), json!(text));
    out.insert(
        "textFormat".into(),
        json!(if data
            .get("text_format")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
            == Some("markdown")
        {
            "markdown"
        } else {
            "plain"
        }),
    );
    put(&mut out, "header", header);
    let mut buttons = vec![main];
    buttons.extend(secondary);
    out.insert("buttons".into(), json!(buttons));
    Some(Value::Object(out))
}

fn media_file(value: Option<&Value>) -> Option<Value> {
    // zRe + jRe featured_products + FRe music.
    let m = obj(value);
    let path = sy(m.get("path"))?;
    if !path.starts_with("sandbox://workspace/") || path.len() == 20 {
        return None;
    }
    let label = sy(m.get("label")).map(|s| s.trim().to_string())?;
    if m.get("missing").map(|v| !v.is_null() && !v.is_boolean()).unwrap_or(false) {
        return None;
    }
    let mut out = Map::new();
    out.insert("path".into(), json!(path));
    out.insert("label".into(), json!(label));
    if let Some(id) = m.get("publication_id").and_then(|v| v.as_str()).filter(|s| {
        s.len() == 36
            && *s != "00000000-0000-0000-0000-000000000000"
            && s.chars().enumerate().all(|(i, c)| {
                if [8, 13, 18, 23].contains(&i) {
                    c == '-'
                } else {
                    c.is_ascii_digit() || ('a'..='f').contains(&c)
                }
            })
    }) {
        out.insert("publicationId".into(), json!(id));
    }
    out.insert(
        "missing".into(),
        json!(m.get("missing").and_then(|v| v.as_bool()) == Some(true)),
    );
    put_str(&mut out, "mime", sy(m.get("mime")).map(|s| s.trim().to_string()));
    for (snake, camel, alt) in [
        ("byte_len", "byteLen", "byteLen"),
        ("width", "width", "width"),
        ("height", "height", "height"),
        ("duration_ms", "durationMs", "durationMs"),
    ] {
        put(
            &mut out,
            camel,
            safe_int(m.get(snake).or_else(|| m.get(alt)))
                .filter(|n| *n >= 0)
                .map(|n| json!(n)),
        );
    }
    put_str(
        &mut out,
        "mediaHandle",
        sy(m.get("media_handle").or_else(|| m.get("mediaHandle")))
            .map(|s| s.trim().to_string()),
    );
    if let Some(original) =
        sy(obj(m.get("variants")).get("original")).map(|s| s.trim().to_string())
    {
        out.insert("variants".into(), json!({"original": original}));
    }
    // FRe music attribution: licensed gate, cluster id NRe
    // (u64 decimal), title/artist Sy, cover PRe https.
    {
        let audio = obj(m.get("audio"));
        let cluster = audio
            .get("audio_cluster_id")
            .or_else(|| m.get("audioClusterId"))
            .and_then(|v| v.as_str())
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 20
                    && s.chars().all(|c| c.is_ascii_digit())
                    && !s.starts_with('0')
                    && (s.len() < 20
                        || *s <= "18446744073709551615")
            })
            .map(String::from);
        let licensed = m.get("hasLicensedSong").and_then(|v| v.as_bool())
            == Some(true)
            || sy(audio.get("audio_cluster_id")).is_some()
            || cluster.is_some();
        if licensed {
            out.insert("hasLicensedSong".into(), json!(true));
            put_str(&mut out, "audioClusterId", cluster);
            let src = if m.get("audio").map(|v| v.is_null()).unwrap_or(true)
            {
                obj(m.get("musicAttribution"))
            } else {
                audio.clone()
            };
            let title = sy(src.get("title"));
            let artist = sy(src.get("artist"));
            if title.is_some() || artist.is_some() {
                let cover = src
                    .get("cover_art")
                    .or_else(|| src.get("coverArt"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| {
                        !s.is_empty()
                            && s.len() <= 2048
                            && url_parts(s)
                                .map(|(scheme, host, userinfo)| {
                                    scheme == "https"
                                        && !userinfo
                                        && !internal_host(&host)
                                })
                                .unwrap_or(false)
                    });
                let mut attr = Map::new();
                attr.insert("title".into(), title.into());
                attr.insert("artist".into(), artist.into());
                put_str(&mut attr, "coverArt", cover);
                out.insert(
                    "musicAttribution".into(),
                    Value::Object(attr),
                );
            }
        }
    }
    // jRe featured_products: scan 50, citation ARe (trim,
    // <=512 UTF-8 bytes) required, product_type xRe,
    // product_id ARe.
    if let Some(items) = m
        .get("featured_products")
        .or_else(|| m.get("featuredProducts"))
        .and_then(|v| v.as_array())
    {
        let are = |v: Option<&Value>| {
            sy(v)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s.len() <= 512)
        };
        let featured: Vec<Value> = items
            .iter()
            .take(50)
            .filter_map(|item| {
                let e = obj(Some(item));
                let citation = are(
                    e.get("citation_id").or_else(|| e.get("citationId")),
                )?;
                let mut o = Map::new();
                o.insert("citationId".into(), json!(citation));
                put_str(
                    &mut o,
                    "productType",
                    match e
                        .get("product_type")
                        .or_else(|| e.get("productType"))
                        .and_then(|v| v.as_str())
                    {
                        Some(t @ ("catalog" | "marketplace" | "browser")) => {
                            Some(t.to_string())
                        }
                        _ => None,
                    },
                );
                put_str(
                    &mut o,
                    "productId",
                    are(e.get("product_id")
                        .or_else(|| e.get("productId"))),
                );
                Some(Value::Object(o))
            })
            .collect();
        if !featured.is_empty() {
            out.insert("featuredProducts".into(), json!(featured));
        }
    }
    Some(Value::Object(out))
}

fn media_list(value: Option<&Value>) -> Option<Vec<Value>> {
    // BRe: 1..=12, every item valid.
    let items = value.and_then(|v| v.as_array())?;
    if items.is_empty() || items.len() > 12 {
        return None;
    }
    items.iter().map(|e| media_file(Some(e))).collect()
}

/// Bundle `kS` data validation per presentation kind.
/// `payload` is the whole presentation payload (fallback_text
/// and state gates read it).
pub fn validate_presentation_data(
    kind: &str,
    payload: &Map<String, Value>,
    data: Option<&Value>,
) -> Option<Value> {
    let d = xy(data);
    match kind {
        "space_proposal" => Some(json!({
            "proposal": d.map(Value::Object).unwrap_or_else(|| json!({})),
        })),
        "avatar_share" => {
            // SQe/xQe.
            let fallback = d
                .as_ref()
                .and_then(|d| cy(d.get("fallback_text"), 2048).or_else(|| cy(d.get("fallbackText"), 2048)))
                .or_else(|| cy(payload.get("fallback_text"), 2048));
            let variant_raw = d.as_ref().and_then(|d| {
                if d.contains_key("video_variant") {
                    d.get("video_variant").cloned()
                } else {
                    d.get("videoVariant").cloned()
                }
            });
            let variant = match &variant_raw {
                Some(Value::Null) => Value::Null,
                _ => {
                    let s = variant_raw.as_ref().and_then(|v| sy(Some(v)));
                    match s.as_deref() {
                        Some(v @ ("idle" | "connecting" | "working"
                        | "making_something" | "waiting_for_subagents"
                        | "milestone_achievement" | "milestone_level_up")) => json!(v),
                        _ => json!("idle"),
                    }
                }
            };
            Some(json!({
                "buttonText": d.as_ref().and_then(|d| cy(d.get("button_text"), 512).or_else(|| cy(d.get("buttonText"), 512))),
                "title": d.as_ref().and_then(|d| cy(d.get("title"), 512)),
                "subtitle": d.as_ref().and_then(|d| cy(d.get("subtitle"), 2048)).or_else(|| fallback.clone()),
                "fallbackText": fallback,
                "videoVariant": variant,
            }))
        }
        "text_with_button" => {
            let parsed = text_with_button(&d?)?;
            Some(json!({"textWithButton": parsed}))
        }
        "complimentary_subscription" => {
            // MQe: Px without buttonUrl.
            let parsed = text_with_button(&d?)?;
            if parsed.get("buttonUrl").map(|v| !v.is_null()).unwrap_or(false) {
                return None;
            }
            Some(json!({"textWithButton": parsed}))
        }
        "generic_list" => {
            // t1e/e1e + flight yZe + iQe extras + wze top.
            let d = d?;
            let items_raw = d.get("items")?.as_array()?.clone();
            if items_raw.is_empty() {
                return None;
            }
            let item = |e: &Value, index: usize| -> Option<Value> {
                let e = obj(Some(e));
                let title = cy(e.get("title"), 512)?;
                let raw_type = sy(e.get("type"))
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "generic".into());
                let inner = obj(e.get("data"));
                let link = if raw_type == "link" {
                    jy(inner.get("url"), false)
                } else {
                    None
                };
                let send = if raw_type == "send_message" {
                    inner
                        .get("text")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.to_string())
                } else {
                    None
                };
                let kind = match raw_type.as_str() {
                    "generic" | "calendar" | "email" | "flight"
                    | "file" => raw_type.clone(),
                    "link" if link.is_some() => "link".into(),
                    "send_message" if send.is_some() => {
                        "send_message".into()
                    }
                    _ => "unknown".into(),
                };
                let known = kind != "unknown";
                let mut out = Map::new();
                out.insert("title".into(), json!(title));
                out.insert("kind".into(), json!(kind));
                if !known {
                    out.insert("wireKind".into(), json!(raw_type));
                }
                put_str(&mut out, "subtitle", cy(e.get("subtitle"), 2048));
                if known {
                    put_str(
                        &mut out,
                        "tertiaryTitle",
                        cy(
                            e.get("tertiary_title")
                                .or_else(|| e.get("tertiaryTitle")),
                            2048,
                        ),
                    );
                    // Vze image: https jy, or send_message
                    // idea-cards media path.
                    let image_raw =
                        e.get("image_url").or_else(|| e.get("imageUrl"));
                    let image = jy(image_raw, true).or_else(|| {
                        if raw_type != "send_message" {
                            return None;
                        }
                        let r = sy(image_raw)?.trim().to_string();
                        if r.len() > 8192
                            || !r.starts_with('/')
                            || r.starts_with("//")
                        {
                            return None;
                        }
                        let path = r.split(['?', '#']).next().unwrap_or("");
                        if path.starts_with("/idea-cards/media/")
                            || path.starts_with("/api/idea-cards/media/")
                        {
                            Some(r)
                        } else {
                            None
                        }
                    });
                    put_str(&mut out, "imageUrl", image);
                }
                put_str(&mut out, "url", link);
                put_str(&mut out, "sendText", send);
                if kind == "flight" {
                    put(
                        &mut out,
                        "flight",
                        flight_data_yze(
                            inner
                                .get("flight_data")
                                .or_else(|| inner.get("flightData")),
                            &format!("item-{index}"),
                        ),
                    );
                }
                // iQe: only generic kind carries car/experience/
                // appointment extras.
                if kind == "generic" {
                    if let Some(car) = inner
                        .get("car_rental_data")
                        .or_else(|| inner.get("carRentalData"))
                    {
                        put(&mut out, "carRental", car_rental_nqe(car));
                    }
                    if let Some(exp) = inner.get("experience_data") {
                        if !exp.is_null() {
                            put(
                                &mut out,
                                "experience",
                                experience_card_mbe(exp),
                            );
                        }
                    }
                    if let Some(appt) = inner.get("appointment_data") {
                        if !appt.is_null() {
                            put(
                                &mut out,
                                "appointment",
                                appointment_rze(appt),
                            );
                        }
                    }
                }
                Some(Value::Object(out))
            };
            let head_raw: Vec<Value> =
                items_raw.iter().take(20).cloned().collect();
            let head: Vec<Value> = head_raw
                .iter()
                .enumerate()
                .filter_map(|(i, e)| item(e, i))
                .collect();
            if head.is_empty() {
                return None;
            }
            let more_raw = d.get("more_items").or_else(|| d.get("moreItems"));
            let more: Option<Vec<Value>> =
                more_raw.and_then(|v| v.as_array()).map(|a| {
                    a.iter()
                        .take(20usize.saturating_sub(head_raw.len()))
                        .enumerate()
                        .filter_map(|(i, e)| item(e, head_raw.len() + i))
                        .collect()
                });
            let mut out = Map::new();
            out.insert("items".into(), json!(head));
            if let Some(more) = more {
                out.insert("moreItems".into(), json!(more));
            }
            // wze: title/subtitle/provider/attribution/cta/
            // appointmentSeeAll.
            put_str(&mut out, "title", cy(d.get("title"), 512));
            put_str(&mut out, "subtitle", cy(d.get("subtitle"), 2048));
            let provider = sy(d.get("provider"))
                .map(|s| s.trim().to_string())
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.chars()
                            .next()
                            .map(|c| {
                                c.is_ascii_lowercase() || c.is_ascii_digit()
                            })
                            .unwrap_or(false)
                        && s.chars().all(|c| {
                            c.is_ascii_lowercase()
                                || c.is_ascii_digit()
                                || c == '_'
                                || c == '-'
                        })
                });
            put_str(&mut out, "provider", provider.clone());
            // bze attribution internals; wze keeps only
            // {provider, title Cy512, iconUrl} when bze
            // provider exactly equals wze provider and title
            // survives Cy. subtitle/icon/capabilities/website
            // are computed by bze and dropped here.
            if let Some(provider) = &provider {
                if let Some(attr) = attribution_bze(d.get("attribution")) {
                    if attr["provider"].as_str() == Some(provider.as_str()) {
                        if let Some(title) =
                            cy(attr.get("title"), 512)
                        {
                            let mut a = Map::new();
                            a.insert(
                                "provider".into(),
                                json!(provider),
                            );
                            a.insert("title".into(), json!(title));
                            if let Some(icon) = attr.get("iconUrl") {
                                a.insert("iconUrl".into(), icon.clone());
                            }
                            out.insert(
                                "attribution".into(),
                                Value::Object(a),
                            );
                        }
                    }
                }
            }
            // Tze/Cze: label Cy512, url Sy trim exactly
            // "hatch://connectors/catalog".
            let cta = obj(d.get("cta"));
            if let Some(label) = cy(cta.get("label"), 512) {
                if sy(cta.get("url"))
                    .map(|x| x.trim().to_string())
                    .as_deref()
                    == Some("hatch://connectors/catalog")
                {
                    out.insert(
                        "cta".into(),
                        json!({"label": label,
                               "destination": "connectors_catalog"}),
                    );
                }
            }
            if d.get("appointment_see_all").and_then(|v| v.as_str())
                == Some("live")
                || d.get("appointmentSeeAll").and_then(|v| v.as_bool())
                    == Some(true)
            {
                out.insert("appointmentSeeAll".into(), json!(true));
            }
            Some(Value::Object(out))
        }
        "internal_link_action_card" => {
            // r1e + KXe/qXe + WXe image.
            let d = d?;
            let title = cy(d.get("title"), 512)?;
            let action_type =
                sy(d.get("type")).map(|s| s.trim().to_ascii_lowercase())?;
            let inner = obj(d.get("data"));
            let url = match action_type.as_str() {
                "passkey" => {
                    "https://accountscenter.meta.com/passkey/management/"
                        .to_string()
                }
                _ => match jy(inner.get("url"), true) {
                    Some(u) => u,
                    None if action_type == "credentials_vault" => {
                        String::new()
                    }
                    None => return None,
                },
            };
            let action =
                internal_action_kxe(&action_type, &inner, &url)?;
            if !qxe_gate(&action) {
                return None;
            }
            let mut out = Map::new();
            out.insert("title".into(), json!(title));
            out.insert("action".into(), action);
            put_str(&mut out, "subtitle", cy(d.get("subtitle"), 2048));
            // WXe: data:image png/jpeg/webp base64 <=48KiB
            // (not credentials_vault), else https <=8192.
            let image_raw =
                d.get("image_url").or_else(|| d.get("imageUrl"));
            let image = image_raw
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .and_then(|n| {
                    let data_ok = action_type != "credentials_vault"
                        && n.len() <= 48 * 1024
                        && ["data:image/png;base64,",
                            "data:image/jpeg;base64,",
                            "data:image/webp;base64,"]
                            .iter()
                            .any(|prefix| {
                                n.strip_prefix(prefix)
                                    .map(|b| {
                                        !b.is_empty()
                                            && b.trim_end_matches('=')
                                                .chars()
                                                .all(|c| {
                                                    c.is_ascii_alphanumeric()
                                                        || c == '+'
                                                        || c == '/'
                                                })
                                            && b.len()
                                                - b.trim_end_matches('=')
                                                    .len()
                                                <= 2
                                    })
                                    .unwrap_or(false)
                            });
                    if data_ok {
                        return Some(n);
                    }
                    if n.is_empty() || n.len() > 8192 {
                        return None;
                    }
                    let (scheme, _, userinfo) = url_parts(&n)?;
                    if scheme == "https" && !userinfo {
                        Some(n)
                    } else {
                        None
                    }
                });
            put_str(&mut out, "imageUrl", image);
            Some(Value::Object(out))
        }
        "external_link" => {
            let d = d?;
            let url = jy(d.get("url"), true)?;
            // Mze shopping_checkout gate.
            let checkout = obj(d.get("shopping_checkout"));
            let flow = sy(checkout.get("checkout_flow_id")).filter(|s| s.len() <= 128);
            let provider = sy(checkout.get("provider")).filter(|s| s.len() <= 64);
            let entry = checkout.get("entry_point").and_then(|v| v.as_str());
            let mut out = Map::new();
            out.insert("url".into(), json!(url));
            put_str(&mut out, "title", sy(d.get("title")));
            if let (Some(flow), Some(provider), Some(entry)) = (flow, provider, entry) {
                if entry == "cart_assistant_button" || entry == "chat" {
                    out.insert(
                        "shoppingCheckout".into(),
                        json!({"checkoutFlowId": flow, "provider": provider,
                               "entryPoint": entry}),
                    );
                }
            }
            Some(Value::Object(out))
        }
        "professional_consent" => {
            let d = d?;
            if d.get("schema_version").and_then(|v| v.as_i64()) != Some(1) {
                return None;
            }
            let status = d.get("status").and_then(|v| v.as_str())?;
            if status != "needs_consent" && status != "allowed" {
                return None;
            }
            let tool = d.get("tool_family").and_then(|v| v.as_str())?;
            if tool != "ads" && tool != "mso" {
                return None;
            }
            Some(json!({
                "schemaVersion": 1,
                "status": status,
                "consentScope": sy(d.get("consent_scope"))?,
                "entryPoint": sy(d.get("entry_point"))?,
                "toolFamily": tool,
                "correlationId": sy(d.get("correlation_id"))?,
            }))
        }
        "pairing_launcher" => {
            // kqe + Hb invitation + uqe credential request.
            let d = d?;
            let action = d.get("action").and_then(|v| v.as_str())?;
            if !["invite", "accept", "confirm"].contains(&action) {
                return None;
            }
            let version = d.get("version").and_then(|v| v.as_i64())?;
            if version != 1
                && !(version == 2
                    && action == "accept"
                    && d.get("space_only").and_then(|v| v.as_bool())
                        == Some(true))
            {
                return None;
            }
            let credential = credential_request_uqe(&d);
            if d.contains_key("request_protocol") && credential.is_none() {
                return None;
            }
            if credential.is_some() && action != "accept" {
                return None;
            }
            let title = capped_clean(d.get("title"), 512, false);
            let body = capped_clean(d.get("body"), 2048, true);
            let button = capped_clean(d.get("button_label"), 120, false)?;
            if title.is_none() && body.is_none() {
                return None;
            }
            let fragment = if action == "accept" && credential.is_none() {
                Some(invitation_fragment_hb(d.get("invitation_url"), None)?)
            } else {
                None
            };
            let space_only = action == "accept"
                && d.get("space_only").and_then(|v| v.as_bool())
                    == Some(true);
            let muse_id = if action != "invite" {
                d.get("muse_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| {
                        !s.is_empty()
                            && s.chars().count() <= 128
                            && !s.chars().any(|c| {
                                c.is_whitespace() || c.is_control()
                            })
                    })
                    .map(String::from)
            } else {
                None
            };
            let delivery_id = if action == "accept" {
                d.get("delivery_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| {
                        !s.is_empty()
                            && s.len() <= 256
                            && s.chars().all(|c| {
                                c.is_ascii_alphanumeric()
                                    || c == '.'
                                    || c == '_'
                                    || c == ':'
                                    || c == '-'
                            })
                    })
                    .map(String::from)
            } else {
                None
            };
            let relationship = if action == "confirm"
                && d.get("space_grant").and_then(|v| v.as_bool())
                    == Some(true)
            {
                d.get("relationship_generation_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| {
                        s.len() == 36
                            && s.chars().enumerate().all(|(i, c)| {
                                if [8, 13, 18, 23].contains(&i) {
                                    c == '-'
                                } else {
                                    c.is_ascii_digit()
                                        || ('a'..='f').contains(&c)
                                }
                            })
                    })
                    .map(String::from)
            } else {
                None
            };
            let mut out = Map::new();
            out.insert("version".into(), json!(version));
            out.insert("action".into(), json!(action));
            out.insert("title".into(), title.into());
            out.insert("body".into(), body.into());
            out.insert("buttonLabel".into(), json!(button));
            out.insert(
                "personName".into(),
                capped_clean(d.get("person_name"), 256, false).into(),
            );
            out.insert(
                "level".into(),
                if action == "invite" {
                    match d.get("level").and_then(|v| v.as_str()) {
                        Some("collaborator") => json!("trusted"),
                        Some(l @ ("restricted" | "trusted")) => json!(l),
                        _ => Value::Null,
                    }
                } else {
                    Value::Null
                },
            );
            out.insert("invitationFragment".into(), fragment.into());
            out.insert("museId".into(), muse_id.into());
            out.insert("deliveryId".into(), delivery_id.into());
            put(&mut out, "credentialRequest", credential);
            out.insert(
                "personPhotoSha256".into(),
                if action == "accept" {
                    sha256_hex(d.get("person_photo_sha256")).into()
                } else {
                    Value::Null
                },
            );
            out.insert("spaceOnly".into(), json!(space_only));
            out.insert(
                "spaceRequestName".into(),
                if space_only {
                    capped_clean(d.get("space_request_name"), 256, false)
                        .into()
                } else {
                    Value::Null
                },
            );
            out.insert(
                "spaceIconSha256".into(),
                if space_only {
                    sha256_hex(d.get("space_icon_sha256")).into()
                } else {
                    Value::Null
                },
            );
            out.insert(
                "relationshipGenerationId".into(),
                relationship.into(),
            );
            Some(Value::Object(out))
        }
        "shopping_results" | "shopping_results_v2" => {
            // kRe gate + product extras + coupon TRe/pRe.
            let d = d?;
            let products = d.get("products")?.as_array()?.clone();
            if products.is_empty() {
                return None;
            }
            let mut out_products = Vec::new();
            for (wire_index, p) in products.iter().enumerate() {
                let p = obj(Some(p));
                let name = sy(p
                    .get("product_name")
                    .or_else(|| p.get("productName"))
                    .or_else(|| p.get("name")));
                let result_kind = p
                    .get("result_kind")
                    .or_else(|| p.get("resultKind"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("product");
                if !["product", "merchant", "menu_item"]
                    .contains(&result_kind)
                {
                    continue;
                }
                let merchant = result_kind != "product";
                let merchant_id =
                    sy(p.get("merchant_id").or_else(|| p.get("merchantId")));
                let product_id =
                    sy(p.get("product_id").or_else(|| p.get("productId")));
                let product_type = match p
                    .get("type")
                    .or_else(|| p.get("productType"))
                    .and_then(|v| v.as_str())
                {
                    Some(t @ ("catalog" | "marketplace" | "browser")) => {
                        Some(t)
                    }
                    _ => None,
                };
                let provider = sy(p.get("provider"));
                if merchant
                    && (product_type != Some("browser")
                        || provider.is_none()
                        || merchant_id.is_none())
                {
                    continue;
                }
                if result_kind == "merchant"
                    && p.get("product_id")
                        .or_else(|| p.get("productId"))
                        .map(|v| !v.is_null())
                        .unwrap_or(false)
                {
                    continue;
                }
                if result_kind == "menu_item" && product_id.is_none() {
                    continue;
                }
                // CRe connector: id==provider trim, name, icon,
                // icon_url gy, capabilities SRe.
                let connector = {
                    let c = obj(p.get("connector"));
                    let cid = sy(c.get("id")).map(|s| s.trim().to_string());
                    let cname =
                        sy(c.get("name")).map(|s| s.trim().to_string());
                    match (cid, cname) {
                        (Some(cid), Some(cname))
                            if provider
                                .as_deref()
                                .map(|s| s.trim())
                                == Some(cid.as_str()) =>
                        {
                            let caps = obj(c.get("capabilities"));
                            let checkout = match caps
                                .get("checkout")
                                .and_then(|v| v.as_str())
                            {
                                Some(x @ ("handoff" | "agentic")) => x,
                                _ => "none",
                            };
                            let mut o = Map::new();
                            o.insert("id".into(), json!(cid));
                            o.insert("name".into(), json!(cname));
                            put_str(
                                &mut o,
                                "icon",
                                sy(c.get("icon"))
                                    .map(|s| s.trim().to_string()),
                            );
                            put_str(
                                &mut o,
                                "iconUrl",
                                gy(c.get("icon_url")
                                    .or_else(|| c.get("iconUrl"))),
                            );
                            if p.get("connector")
                                .map(|v| {
                                    obj(Some(v))
                                        .contains_key("capabilities")
                                })
                                .unwrap_or(false)
                            {
                                o.insert(
                                    "capabilities".into(),
                                    json!({
                                        "productDetails": caps.get("product_details").or_else(|| caps.get("productDetails")).and_then(|v| v.as_bool()) == Some(true),
                                        "cart": caps.get("cart").and_then(|v| v.as_bool()) == Some(true),
                                        "checkout": checkout,
                                        "addToCartVariants": caps.get("add_to_cart_variants").or_else(|| caps.get("addToCartVariants")).and_then(|v| v.as_bool()) == Some(true),
                                        "addToCartQuantity": caps.get("add_to_cart_quantity").or_else(|| caps.get("addToCartQuantity")).and_then(|v| v.as_bool()) == Some(true),
                                        "editCart": caps.get("edit_cart").or_else(|| caps.get("editCart")).and_then(|v| v.as_bool()) == Some(true),
                                        "directCartUpdates": caps.get("direct_cart_updates").or_else(|| caps.get("directCartUpdates")).and_then(|v| v.as_bool()) == Some(true),
                                        "editCartConfiguration": caps.get("edit_cart_configuration").or_else(|| caps.get("editCartConfiguration")).and_then(|v| v.as_bool()) == Some(true),
                                    }),
                                );
                            }
                            Some(Value::Object(o))
                        }
                        _ => None,
                    }
                };
                let details_ok = !merchant
                    && product_id.is_some()
                    && product_type == Some("browser")
                    && connector
                        .as_ref()
                        .map(|c| {
                            c["capabilities"]["productDetails"]
                                .as_bool()
                                == Some(true)
                                && c["id"].as_str()
                                    == provider.as_deref()
                        })
                        .unwrap_or(false);
                let image_raw =
                    p.get("image_url").or_else(|| p.get("imageUrl"));
                let image_url = if (merchant || details_ok)
                    && image_raw
                        .map(|v| v.is_null() || v.as_str() == Some(""))
                        .unwrap_or(true)
                {
                    Some(String::new())
                } else {
                    gy(image_raw)
                };
                let url = if (merchant || details_ok)
                    && p.get("url")
                        .map(|v| v.is_null() || v.as_str() == Some(""))
                        .unwrap_or(true)
                {
                    Some(String::new())
                } else {
                    gy(p.get("url"))
                };
                let (Some(name), Some(url)) = (name, url) else {
                    continue;
                };
                let mut item = Map::new();
                item.insert("name".into(), json!(name));
                item.insert("productName".into(), json!(name));
                if merchant {
                    item.insert("resultKind".into(), json!(result_kind));
                    item.insert(
                        "requiresConfiguration".into(),
                        json!(
                            p.get("requires_configuration")
                                .or_else(|| p.get("requiresConfiguration"))
                                .and_then(|v| v.as_bool())
                                == Some(true)
                        ),
                    );
                } else {
                    item.insert("resultKind".into(), json!(result_kind));
                }
                put_str(&mut item, "merchantId", merchant_id);
                // bRe rating (not menu_item).
                if result_kind != "menu_item" {
                    let r = obj(p.get("rating"));
                    let label = sy(r.get("label"));
                    let value = finite_num(r.get("value"));
                    let count = safe_int(r.get("count"));
                    let lower = r
                        .get("count_is_lower_bound")
                        .or_else(|| r.get("countIsLowerBound"))
                        .and_then(|v| v.as_bool())
                        == Some(true);
                    if let (Some(label), Some(value), Some(count)) =
                        (label, value, count)
                    {
                        if value > 0.0
                            && value <= 5.0
                            && count >= 1
                            && (!lower || result_kind == "merchant")
                        {
                            item.insert(
                                "rating".into(),
                                json!({"value": value, "count": count,
                                       "countIsLowerBound": lower,
                                       "label": label}),
                            );
                        }
                    }
                }
                if result_kind == "merchant" {
                    let fulfillment = obj(p.get("fulfillment_summary"));
                    put_str(
                        &mut item,
                        "ratingLabel",
                        sy(obj(p.get("rating")).get("label"))
                            .or_else(|| sy(p.get("ratingLabel"))),
                    );
                    put_str(
                        &mut item,
                        "arrivalLabel",
                        if fulfillment
                            .get("arrival_is_estimate")
                            .and_then(|v| v.as_bool())
                            == Some(true)
                        {
                            sy(fulfillment.get("arrival_label"))
                        } else {
                            sy(p.get("arrivalLabel"))
                        },
                    );
                    put_str(
                        &mut item,
                        "deliveryFeeLabel",
                        sy(fulfillment.get("delivery_fee_label"))
                            .or_else(|| sy(p.get("deliveryFeeLabel"))),
                    );
                }
                item.insert(
                    "imageUrl".into(),
                    json!(image_url.unwrap_or_default()),
                );
                item.insert("url".into(), json!(url));
                item.insert("wireIndex".into(), json!(wire_index));
                put_str(
                    &mut item,
                    "citationId",
                    sy(p.get("citation_id")
                        .or_else(|| p.get("citationId"))),
                );
                put_str(&mut item, "productId", product_id.clone());
                put_str(
                    &mut item,
                    "productType",
                    product_type.map(String::from),
                );
                // GLe selected_sku: plain object, JSON <=8KiB.
                if let Some(sku) =
                    p.get("selected_sku").or_else(|| p.get("selectedSku"))
                {
                    if sku.is_object()
                        && serde_json::to_string(sku)
                            .map(|s| s.len() <= 8 * 1024)
                            .unwrap_or(false)
                    {
                        item.insert("selectedSku".into(), sku.clone());
                    }
                }
                put_str(&mut item, "provider", provider.clone());
                put(&mut item, "connector", connector.clone());
                if connector.is_some() {
                    put_str(
                        &mut item,
                        "discoverySource",
                        match p
                            .get("discovery_source")
                            .or_else(|| p.get("discoverySource"))
                            .and_then(|v| v.as_str())
                        {
                            Some(x @ ("search"
                            | "product_recommendation" | "assistant"
                            | "feed")) => Some(x.to_string()),
                            _ => None,
                        },
                    );
                }
                put_str(
                    &mut item,
                    "retailerName",
                    sy(p.get("retailer_name")
                        .or_else(|| p.get("retailerName"))),
                );
                if !merchant {
                    put_str(
                        &mut item,
                        "primaryAction",
                        sy(p.get("primary_action")
                            .or_else(|| p.get("primaryAction"))),
                    );
                }
                // Dy secondary open_url.
                {
                    let sec = obj(p.get("secondary_action")
                        .or_else(|| p.get("secondaryAction")));
                    if sec.get("type").and_then(|v| v.as_str())
                        == Some("open_url")
                    {
                        let label = sy(sec.get("label"));
                        let surl = gy(sec.get("url"));
                        if let (Some(label), Some(surl)) = (label, surl) {
                            if label.len() <= 160
                                && !label.chars().any(|c| c.is_control())
                                && surl.len() <= 2048
                            {
                                item.insert(
                                    "secondaryAction".into(),
                                    json!({"type": "open_url",
                                           "label": label,
                                           "url": surl}),
                                );
                            }
                        }
                    }
                }
                put_str(&mut item, "brand", sy(p.get("brand")));
                put_str(
                    &mut item,
                    "sellerName",
                    sy(p.get("seller_name")
                        .or_else(|| p.get("sellerName"))),
                );
                put_str(
                    &mut item,
                    "sellerType",
                    match p
                        .get("seller_type")
                        .or_else(|| p.get("sellerType"))
                        .and_then(|v| v.as_str())
                    {
                        Some(x @ ("first_party" | "second_party"
                        | "third_party")) => Some(x.to_string()),
                        _ => None,
                    },
                );
                // vRe seller_info.
                {
                    let info = obj(p.get("seller_info")
                        .or_else(|| p.get("sellerInfo")));
                    let clean200 = |v: Option<&Value>| {
                        sy(v)
                            .map(|s| s.trim().to_string())
                            .filter(|s| {
                                s.chars().count() <= 200
                                    && !s.chars().any(|c| c.is_control())
                            })
                    };
                    if let Some(page) =
                        clean200(info.get("attribution_text"))
                    {
                        let mut o = Map::new();
                        o.insert("pageAttributionText".into(), json!(page));
                        put_str(
                            &mut o,
                            "rowAttributionText",
                            clean200(info.get("row_attribution_text")),
                        );
                        put_str(
                            &mut o,
                            "sellerName",
                            clean200(info.get("seller_name")),
                        );
                        put_str(
                            &mut o,
                            "fulfillmentText",
                            clean200(info.get("fulfillment_text")),
                        );
                        put_str(
                            &mut o,
                            "link",
                            jy(info.get("link"), true)
                                .filter(|s| s.len() <= 2048),
                        );
                        item.insert(
                            "sellerInfo".into(),
                            Value::Object(o),
                        );
                    }
                }
                put_str(&mut item, "merchant", sy(p.get("merchant")));
                let price = sy(p.get("price"));
                put_str(&mut item, "price", price.clone());
                let sale_raw = sy(p
                    .get("sale_price")
                    .or_else(|| p.get("salePrice")));
                // A: sale trim == price trim -> null.
                let sale = if sale_raw.as_deref().map(|x| x.trim())
                    == price.as_deref().map(|x| x.trim())
                    && sale_raw.is_some()
                {
                    None
                } else {
                    sale_raw
                };
                put_str(&mut item, "salePrice", sale.clone());
                // JLe currency: trim, non-empty.
                let currency = p
                    .get("currency")
                    .or_else(|| p.get("price_currency"))
                    .or_else(|| p.get("currency_code"))
                    .and_then(|v| v.as_str())
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty());
                put_str(&mut item, "currency", currency.clone());
                // TRe coupon from pdp_coupon (snake only).
                put(
                    &mut item,
                    "coupon",
                    coupon_tre(
                        p.get("pdp_coupon"),
                        product_id.as_deref(),
                        product_type,
                        provider.as_deref(),
                        currency.as_deref(),
                        sale.as_deref(),
                    ),
                );
                // ERe highlight (muse_charm gate).
                {
                    let h = obj(p.get("highlight_attribute")
                        .or_else(|| p.get("highlightAttribute")));
                    let hkind = sy(h.get("kind"))
                        .map(|s| s.trim().to_string());
                    let htext = sy(h.get("text"))
                        .map(|s| s.trim().to_string());
                    if let (Some(hkind), Some(htext)) = (hkind, htext) {
                        let charm_blocked = hkind == "muse_charm"
                            && (provider.is_some()
                                || (product_type.is_some()
                                    && product_type != Some("catalog")));
                        if !charm_blocked {
                            item.insert(
                                "highlightAttribute".into(),
                                json!({"kind": hkind, "text": htext}),
                            );
                        }
                    }
                }
                if p.get("is_unavailable").and_then(|v| v.as_bool())
                    == Some(true)
                    || p.get("isUnavailable").and_then(|v| v.as_bool())
                        == Some(true)
                {
                    item.insert("isUnavailable".into(), json!(true));
                }
                if p.get("is_image_available")
                    .or_else(|| p.get("isImageAvailable"))
                    .and_then(|v| v.as_bool())
                    == Some(false)
                {
                    item.insert("isImageAvailable".into(), json!(false));
                }
                for (snake, camel) in [
                    (
                        "is_agentic_checkout_creation_enabled",
                        "isAgenticCheckoutCreationEnabled",
                    ),
                    (
                        "is_agentic_checkout_completion_enabled",
                        "isAgenticCheckoutCompletionEnabled",
                    ),
                ] {
                    let v = if merchant {
                        Some(false)
                    } else {
                        p.get(snake)
                            .or_else(|| p.get(camel))
                            .and_then(|x| x.as_bool())
                    };
                    put(&mut item, camel, v.map(|b| json!(b)));
                }
                if p.get("is_tryon_eligible").and_then(|v| v.as_bool())
                    == Some(true)
                {
                    item.insert("isTryonEligible".into(), json!(true));
                }
                out_products.push(Value::Object(item));
            }
            if out_products.is_empty() {
                return None;
            }
            Some(json!({"products": out_products}))
        }
        "shopping_cart" => {
            // xze top/items gate.
            let d = d?;
            let captured = sy(d.get("captured_at").or_else(|| d.get("capturedAt")))?;
            let items = d.get("items")?.as_array()?;
            if items.len() > 200 {
                return None;
            }
            let mut seen = HashSet::new();
            let mut out_items = Vec::new();
            for e in items {
                let e = obj(Some(e));
                let id = sy(e.get("id"))?;
                let name = sy(e.get("name"))?;
                let quantity = finite_num(e.get("quantity")).filter(|n| *n > 0.0)?;
                if !seen.insert(id.clone()) {
                    return None;
                }
                if let Some(summary) =
                    e.get("selection_summary").or_else(|| e.get("selectionSummary"))
                {
                    if !summary.is_null() {
                        let arr = summary.as_array()?;
                        if arr.len() > 256
                            || arr.iter().any(|s| {
                                s.as_str().map(|s| s.is_empty() || s.len() > 512).unwrap_or(true)
                            })
                        {
                            return None;
                        }
                    }
                }
                let editable = e.get("quantity_editable").or_else(|| e.get("quantityEditable"));
                if editable.map(|v| !v.is_null() && !v.is_boolean()).unwrap_or(false) {
                    return None;
                }
                out_items.push(json!({
                    "id": id, "name": name, "quantity": quantity,
                    "quantityEditable": editable.and_then(|v| v.as_bool()),
                    "productId": sy(e.get("product_id").or_else(|| e.get("productId"))),
                    "merchantId": sy(e.get("merchant_id").or_else(|| e.get("merchantId"))),
                    "brand": sy(e.get("brand")),
                    "imageUrl": gy(e.get("image_url").or_else(|| e.get("imageUrl"))),
                    "linePrice": sy(e.get("line_price").or_else(|| e.get("linePrice"))),
                    "unitPrice": sy(e.get("unit_price").or_else(|| e.get("unitPrice"))),
                }));
            }
            Some(json!({
                "items": out_items,
                "capturedAt": captured,
                "cartId": sy(d.get("cart_id").or_else(|| d.get("cartId"))),
                "revision": sy(d.get("revision")),
                "retailerName": sy(d.get("retailer_name")),
            }))
        }
        "file" => Some(json!({"file": media_file(d.as_ref().map(|_| data).unwrap_or(data))?})),
        "image" => Some(json!({"images": media_list(d.as_ref()?.get("images"))?})),
        "video" => Some(json!({"videos": media_list(d.as_ref()?.get("videos"))?})),
        "audio" => Some(json!({"audio": media_file(d.as_ref()?.get("audio"))?})),
        "slides" => {
            let d = d?;
            let deck = media_file(d.get("deck"))?;
            let slug = sy(d.get("slug")).map(|s| s.trim().to_string())?;
            Some(json!({"deck": deck, "slug": slug}))
        }
        _ => None,
    }
}

// ---- DS/kS classification (_In) ------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Classified {
    /// "widget" | "presentation" | "fallback"
    pub entry_type: &'static str,
    pub kind: String,
    pub origin_kind: Option<String>,
    pub fallback_reason: Option<String>,
    pub copyable: Option<bool>,
    pub entry_id: String,
    pub data: Value,
    pub display_text: Option<String>,
    pub reply_to_text: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PresentationClass {
    Entry(Box<Classified>),
    Dropped(&'static str),
}

fn supported_clients_ok(payload: &Map<String, Value>, data: Option<&Map<String, Value>>) -> bool {
    // Y$e/X$e.
    let list = payload
        .get("supported_clients")
        .and_then(|v| v.as_array())
        .or_else(|| data.and_then(|d| d.get("supported_clients")).and_then(|v| v.as_array()));
    match list {
        None => true,
        Some(items) => {
            let clients: Vec<String> = items
                .iter()
                .filter_map(|e| {
                    e.as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.to_string())
                })
                .collect();
            clients.is_empty()
                || clients.iter().any(|c| c.trim().eq_ignore_ascii_case("web"))
        }
    }
}

fn fallback_text(payload: &Map<String, Value>, data: Option<&Map<String, Value>>) -> Option<String> {
    // Ty.
    sy(payload.get("fallback_text"))
        .or_else(|| sy(payload.get("fallbackText")))
        .or_else(|| data.and_then(|d| sy(d.get("fallback_text"))))
        .or_else(|| data.and_then(|d| sy(d.get("fallbackText"))))
}

fn gre_text(payload: &Map<String, Value>, data: Option<&Map<String, Value>>) -> Option<String> {
    // gRe.
    fallback_text(payload, data)
        .or_else(|| sy(payload.get("display_text")))
        .or_else(|| sy(payload.get("reply_to_text")))
        .or_else(|| data.and_then(|d| sy(d.get("display_text"))))
        .or_else(|| data.and_then(|d| sy(d.get("reply_to_text"))))
}

fn es_text(kind: &str, text: Option<String>) -> Option<String> {
    // ES/VQe: browser_task strips trailing " (beta)".
    text.map(|t| {
        if kind == "browser_task" {
            let trimmed = t.trim_end();
            trimmed
                .strip_suffix("(beta)")
                .map(|s| s.trim_end().to_string())
                .unwrap_or_else(|| t.clone())
        } else {
            t
        }
    })
}

/// Bundle `_In` + `DS` + `kS` classification of one
/// delta.presentation payload (surface/call kinds are the
/// caller's, as in the bundle handler).
pub fn classify_presentation(payload: &Map<String, Value>) -> PresentationClass {
    let data = xy(payload.get("data"));
    let raw_kind = sy(payload.get("kind"));
    if raw_kind.as_deref() == Some("scheduled_task_created_activity") {
        return PresentationClass::Dropped("scheduled_task_created_activity");
    }
    let kind = match raw_kind.as_deref() {
        Some("browser_activity") => Some("browser_task".to_string()),
        other => other.map(|s| s.to_string()),
    };
    let widget_id = wy(payload.get("widget_id"))
        .or_else(|| wy(payload.get("id")))
        .or_else(|| wy(payload.get("message_id")));
    let presentation_id = wy(payload.get("presentation_id"))
        .or_else(|| wy(payload.get("widget_id")))
        .or_else(|| wy(payload.get("id")))
        .or_else(|| wy(payload.get("message_id")));

    let fallback = |reason: &'static str,
                    copyable: bool,
                    text: Option<String>|
     -> PresentationClass {
        let Some(entry_id) = widget_id.clone() else {
            return PresentationClass::Dropped("missing_id");
        };
        let Some(text) = text else {
            return PresentationClass::Dropped(reason);
        };
        let text = es_text(kind.as_deref().unwrap_or(""), Some(text)).unwrap_or_default();
        PresentationClass::Entry(Box::new(Classified {
            entry_type: "fallback",
            kind: "fallback".into(),
            origin_kind: Some(kind.clone().unwrap_or_else(|| "unknown".into())),
            fallback_reason: Some(reason.into()),
            copyable: Some(copyable),
            entry_id,
            data: json!({
                "markdown": text,
                "copyable": copyable,
                "fallbackReason": reason,
                "originWidgetKind": kind.clone().unwrap_or_else(|| "unknown".into()),
            }),
            display_text: Some(text.clone()),
            reply_to_text: Some(text),
        }))
    };

    // kS attempt for presentation kinds (DS returns null when
    // kS is valid; client gate is inside both).
    let kind_str = kind.as_deref().unwrap_or("");
    if PRESENTATION_KINDS.contains(&kind_str)
        && supported_clients_ok(payload, data.as_ref())
    {
        if let (Some(entry_id), Some(normalized)) = (
            presentation_id.clone(),
            validate_presentation_data(kind_str, payload, payload.get("data")),
        ) {
            let mut display = sy(payload.get("display_text"))
                .or_else(|| sy(payload.get("reply_to_text")))
                .or_else(|| data.as_ref().and_then(|d| sy(d.get("title"))))
                .or_else(|| data.as_ref().and_then(|d| sy(d.get("name"))));
            let mut reply = sy(payload.get("reply_to_text")).or_else(|| display.clone());
            // Per-kind display overrides in kS.
            match kind_str {
                "avatar_share" => {
                    display = cy(payload.get("display_text"), 2048)
                        .or_else(|| normalized["fallbackText"].as_str().map(|s| s.to_string()));
                    reply = cy(payload.get("reply_to_text"), 2048)
                        .or_else(|| normalized["title"].as_str().map(|s| s.to_string()))
                        .or_else(|| normalized["fallbackText"].as_str().map(|s| s.to_string()));
                }
                "generic_list" | "internal_link_action_card" => {
                    display = display.or_else(|| {
                        normalized["title"].as_str().map(|s| s.to_string())
                    });
                    reply = reply.or_else(|| display.clone());
                }
                "external_link" => {
                    display = display
                        .or_else(|| normalized["url"].as_str().map(|s| s.to_string()));
                    reply = reply.or_else(|| display.clone());
                }
                "pairing_launcher" => {
                    let t = normalized["title"]
                        .as_str()
                        .or_else(|| normalized["body"].as_str())
                        .or_else(|| normalized["buttonLabel"].as_str())
                        .map(|s| s.to_string());
                    display = t.clone();
                    reply = t;
                }
                "file" => {
                    display = display.or_else(|| {
                        normalized["file"]["label"].as_str().map(|s| s.to_string())
                    });
                    reply = reply.or_else(|| display.clone());
                }
                "image" => {
                    display = display.or_else(|| {
                        normalized["images"][0]["label"].as_str().map(|s| s.to_string())
                    });
                    reply = reply.or_else(|| display.clone());
                }
                "video" => {
                    display = display.or_else(|| {
                        normalized["videos"][0]["label"].as_str().map(|s| s.to_string())
                    });
                    reply = reply.or_else(|| display.clone());
                }
                "audio" => {
                    display = display.or_else(|| {
                        normalized["audio"]["label"].as_str().map(|s| s.to_string())
                    });
                    reply = reply.or_else(|| display.clone());
                }
                "slides" => {
                    display = display.or_else(|| {
                        normalized["deck"]["label"].as_str().map(|s| s.to_string())
                    });
                    reply = reply.or_else(|| display.clone());
                }
                _ => {}
            }
            return PresentationClass::Entry(Box::new(Classified {
                entry_type: "presentation",
                kind: kind_str.to_string(),
                origin_kind: None,
                fallback_reason: None,
                copyable: None,
                entry_id,
                data: normalized,
                display_text: display,
                reply_to_text: reply,
            }));
        }
    }

    // DS path.
    if widget_id.is_none() {
        return PresentationClass::Dropped("missing_id");
    }
    if !supported_clients_ok(payload, data.as_ref()) {
        return fallback(
            "client_unsupported",
            true,
            fallback_text(payload, data.as_ref()),
        );
    }
    if kind_str == "json" {
        let response_type = data.as_ref().and_then(|d| sy(d.get("response_type")));
        if response_type.as_deref() != Some("native_widget") {
            return fallback("unknown_kind", true, fallback_text(payload, data.as_ref()));
        }
        let widget_type = data.as_ref().and_then(|d| sy(d.get("widget_type")));
        let version = data
            .as_ref()
            .and_then(|d| d.get("version"))
            .and_then(|v| v.as_i64());
        if widget_type.as_deref() != Some("peloton_classes") || version != Some(1) {
            return fallback(
                "native_widget_unsupported",
                false,
                fallback_text(payload, data.as_ref()),
            );
        }
        let inner = data.as_ref().and_then(|d| d.get("payload").cloned());
        return match validate_widget_data("peloton_classes", inner.as_ref()) {
            Some(normalized) => PresentationClass::Entry(Box::new(Classified {
                entry_type: "widget",
                kind: "peloton_classes".into(),
                origin_kind: None,
                fallback_reason: None,
                copyable: None,
                entry_id: widget_id.unwrap(),
                display_text: sy(payload.get("display_text"))
                    .or_else(|| fallback_text(payload, data.as_ref()))
                    .or_else(|| normalized["title"].as_str().map(|s| s.to_string())),
                reply_to_text: sy(payload.get("reply_to_text")),
                data: normalized,
            })),
            None => fallback("invalid_data", true, fallback_text(payload, data.as_ref())),
        };
    }
    if kind_str == "peloton_classes" {
        return fallback("unknown_kind", true, fallback_text(payload, data.as_ref()));
    }
    let is_presentation_kind = PRESENTATION_KINDS.contains(&kind_str);
    if kind_str == "node_card" {
        let node_type = data.as_ref().and_then(|d| sy(d.get("type")));
        let version = data
            .as_ref()
            .and_then(|d| d.get("version"))
            .and_then(|v| v.as_i64());
        if version != Some(1)
            || !matches!(
                node_type.as_deref(),
                Some("calendar" | "reminder" | "permission")
            )
        {
            return fallback(
                "node_card_unsupported",
                false,
                fallback_text(payload, data.as_ref()),
            );
        }
    }
    if !WIDGET_KINDS.contains(&kind_str) {
        return fallback(
            if is_presentation_kind { "invalid_data" } else { "unknown_kind" },
            true,
            gre_text(payload, data.as_ref()),
        );
    }
    match validate_widget_data(kind_str, payload.get("data")) {
        Some(normalized) => {
            if let Some(rejection) = normalized.get("__rejection").and_then(|v| v.as_str()) {
                // local_map typed-v2 rejection: dropped, no fallback.
                let _ = rejection;
                return PresentationClass::Dropped("invalid_data");
            }
            let (entry_kind, entry_data) =
                if normalized.get("__maps_link").and_then(|v| v.as_bool()) == Some(true) {
                    (
                        "maps_app_navigation_link".to_string(),
                        json!({"maps": normalized["maps"].clone()}),
                    )
                } else {
                    (kind_str.to_string(), normalized)
                };
            // Z$e displayText/replyToText/title chain.
            let q_text = if entry_kind == "html" {
                fallback_text(payload, data.as_ref())
                    .or_else(|| data.as_ref().and_then(|d| sy(d.get("name"))))
            } else {
                es_text(
                    &entry_kind,
                    data.as_ref()
                        .and_then(|d| sy(d.get("title")))
                        .or_else(|| data.as_ref().and_then(|d| sy(d.get("name"))))
                        .or_else(|| fallback_text(payload, data.as_ref())),
                )
            };
            let mut display = es_text(
                &entry_kind,
                sy(payload.get("display_text"))
                    .or_else(|| sy(payload.get("reply_to_text")))
                    .or(q_text),
            );
            if display.is_none() {
                display = entry_data["title"].as_str().map(|s| s.to_string());
            }
            let reply = es_text(
                &entry_kind,
                sy(payload.get("reply_to_text")).or_else(|| display.clone()),
            );
            PresentationClass::Entry(Box::new(Classified {
                entry_type: "widget",
                kind: entry_kind,
                origin_kind: None,
                fallback_reason: None,
                copyable: None,
                entry_id: widget_id.unwrap(),
                data: entry_data,
                display_text: display,
                reply_to_text: reply,
            }))
        }
        None => {
            let text = if kind_str == "marketplace_map" {
                fallback_text(payload, data.as_ref())
                    .or_else(|| sy(payload.get("display_text")))
                    .or_else(|| data.as_ref().and_then(|d| sy(d.get("display_text"))))
            } else {
                fallback_text(payload, data.as_ref())
            };
            fallback("invalid_data", true, text)
        }
    }
}
