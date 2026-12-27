//! i18n model (cycle 35): the 47-language package surface and the
//! bundle locale machinery, as recorded in client 7.19.
//!
//! Three recorded layers, kept distinct because they disagree:
//! - **Manifest/catalog**: 52 `<Resource Language>` rows
//!   ([`MANIFEST_RESOURCES`]), summed by the Store catalog as
//!   **47 languages** (EN/ES/PT/ZH variants are separate rows).
//! - **Bundle language preference** (`os` map): 55 locales / 50
//!   primary languages with native names ([`BUNDLE_LOCALES`]),
//!   `en_US` the fbt source locale. Every manifest resource maps
//!   onto a bundle locale ([`manifest_resource_locale`]); three
//!   bundle locales have no manifest resource (ml_IN, mt_MT, pa_IN)
//!   and FIL-PH is tl_PH in the bundle.
//! - **Translation assets**: `i18n/` 100 JSON = 54 root + 46 `app/`,
//!   43 965 849 bytes — measured on the 6.33 package
//!   (docs/PACKAGE-7.19.md; 7.19 ru/uk grew ~+102 KB each, exact
//!   7.19 sizes unrecorded). 54 root files = 55 bundle locales minus
//!   the en_US source, which the provider never loads (frozen `{}`).
//!   fbt `{hk}` keys: 10 309 occurrences / 9 507 distinct in the
//!   7.19 bundle (generator-measured); the web-capture inventory
//!   recorded 5 620 distinct in captured chunks, 5 398 in ru_RU.
//!
//! Behaviour modelled from the bundle by name: provider load
//! (`__HATCH_I18N__` embedded vs `translationsUrl` fetch with one
//! retry, then embedded fallback), document lang/dir (RTL set
//! ar/he/fa/ur), `Accept-Language` (`es-la` → `es-419`, empty →
//! `en-US`), the settings language-preference page (native
//! `setLanguagePreference` bridge call, 15 s timeout, validated
//! against the 55-locale map + account session; web cookie write +
//! verify + reload; radiogroup arrow keys), and the Meta help-link
//! locale resolver (`fdn` 99 locales). Translation *content* is not
//! ported: no locale JSON ships in this crate, and the port's own
//! UI strings stay as they are until a recorded asset set exists.

use crate::i18n_tables::{
    BUNDLE_LOCALES, HELP_LOCALES, HELP_NO_LOCALE_PARAM, HELP_NO_META_PATH, MANIFEST_RESOURCES,
};

pub use crate::i18n_tables::{HK_DISTINCT_7_19, HK_OCCURRENCES_7_19};

/// fbt source locale: provider loads no translations for it.
pub const SOURCE_LOCALE: &str = "en_US";
/// Locale context default (`locale`/`translationLocale` en_US,
/// explicit preference null).
pub const DEFAULT_LOCALE: &str = "en_US";
/// `Accept-Language` fallback when no locale is known (`Htn`).
pub const ACCEPT_LANGUAGE_DEFAULT: &str = "en-US";
/// Native `setLanguagePreference` bridge timeout (15 s, result
/// `{ok:false}` on timeout).
pub const SET_LANGUAGE_PREFERENCE_TIMEOUT_MS: u64 = 15_000;

/// Translation asset census, 6.33 package measurement (7.19 exact
/// sizes unrecorded; see module docs).
pub const I18N_FILES_TOTAL_6_33: usize = 100;
pub const I18N_FILES_ROOT_6_33: usize = 54;
pub const I18N_FILES_APP_6_33: usize = 46;
pub const I18N_BYTES_6_33: u64 = 43_965_849;
pub const I18N_RU_ROOT_BYTES_6_33: u64 = 934_448;
pub const I18N_RU_APP_BYTES_6_33: u64 = 60_323;
pub const I18N_UK_ROOT_BYTES_6_33: u64 = 918_903;
pub const I18N_UK_APP_BYTES_6_33: u64 = 56_876;
/// Web-capture inventory: distinct hk keys in captured chunks and
/// how many of them exist in ru_RU (different corpus than the
/// generator-measured 7.19 bundle counts).
pub const HK_DISTINCT_CAPTURED_CHUNKS: usize = 5_620;
pub const HK_IN_RU_RU_CAPTURED: usize = 5_398;

/// Primary language subtag of a manifest resource (`ZH-HANT-HK` →
/// `ZH`, `FIL-PH` → `FIL`).
fn manifest_primary(resource: &str) -> &str {
    resource.split('-').next().unwrap_or(resource)
}

/// Distinct primary languages among the 52 manifest resources: 47,
/// the catalog's language count.
pub fn manifest_language_count() -> usize {
    let mut primaries: Vec<&str> = MANIFEST_RESOURCES.iter().map(|r| manifest_primary(r)).collect();
    primaries.sort_unstable();
    primaries.dedup();
    primaries.len()
}

/// Distinct primary languages among the 55 bundle locales: 50.
pub fn bundle_language_count() -> usize {
    let mut primaries: Vec<&str> =
        BUNDLE_LOCALES.iter().map(|(c, _)| c.split('_').next().unwrap_or(c)).collect();
    primaries.sort_unstable();
    primaries.dedup();
    primaries.len()
}

/// Native name for a bundle locale, `None` outside the 55-map
/// (the preference page and the native bridge both gate on this).
pub fn bundle_locale_name(code: &str) -> Option<&'static str> {
    BUNDLE_LOCALES.iter().find(|(c, _)| *c == code).map(|(_, n)| *n)
}

pub fn is_supported_preference(code: &str) -> bool {
    bundle_locale_name(code).is_some()
}

/// Bundle locale a manifest resource corresponds to. The neutral
/// rows take the bundle's default variant (ES → es_LA, PT → pt_BR,
/// as in the help resolver's primary map); ZH script rows map
/// HANS → zh_CN, HANT → zh_TW, HANT-HK → zh_HK; FIL-PH is tl_PH.
/// Every one of the 52 resources maps; ml_IN/mt_MT/pa_IN are the
/// bundle locales with no manifest resource.
pub fn manifest_resource_locale(resource: &str) -> Option<&'static str> {
    let special = match resource {
        "EN-US" => "en_US",
        "EN-GB" => "en_GB",
        "ES" => "es_LA",
        "ES-ES" => "es_ES",
        "PT" => "pt_BR",
        "PT-PT" => "pt_PT",
        "ZH-HANS" => "zh_CN",
        "ZH-HANT" => "zh_TW",
        "ZH-HANT-HK" => "zh_HK",
        "FIL-PH" => "tl_PH",
        _ => {
            let primary = manifest_primary(resource).to_ascii_lowercase();
            return BUNDLE_LOCALES
                .iter()
                .find(|(c, _)| c.split('_').next() == Some(primary.as_str()))
                .map(|(c, _)| *c);
        }
    };
    Some(special)
}

/// Bundle locales with no manifest resource: ml_IN, mt_MT, pa_IN.
pub fn bundle_locales_without_manifest_resource() -> Vec<&'static str> {
    BUNDLE_LOCALES
        .iter()
        .map(|(c, _)| *c)
        .filter(|code| {
            !MANIFEST_RESOURCES
                .iter()
                .any(|r| manifest_resource_locale(r) == Some(code))
        })
        .collect()
}

/// Text direction for a locale (bundle `CPe`/`SPe`: Intl textInfo
/// first, then the recorded RTL primary set ar/he/fa/ur).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Ltr,
    Rtl,
}

impl Direction {
    pub fn name(self) -> &'static str {
        match self {
            Direction::Ltr => "ltr",
            Direction::Rtl => "rtl",
        }
    }
}

pub const RTL_PRIMARIES: [&str; 4] = ["ar", "he", "fa", "ur"];

pub fn direction(locale: &str) -> Direction {
    let primary = locale.split(['_', '-']).next().unwrap_or("").to_ascii_lowercase();
    if RTL_PRIMARIES.contains(&primary.as_str()) {
        Direction::Rtl
    } else {
        Direction::Ltr
    }
}

/// `document.documentElement.lang` value: locale with `_` → `-`.
pub fn document_lang(locale: &str) -> String {
    locale.replace('_', "-")
}

/// Bundle `qtn`: request locale, else document lang; trimmed empty
/// → `en-US`; `es-la` (any case) → `es-419`; otherwise verbatim.
pub fn accept_language(request_locale: Option<&str>, document_lang: Option<&str>) -> String {
    let raw = request_locale.or(document_lang).unwrap_or("").trim();
    if raw.is_empty() {
        ACCEPT_LANGUAGE_DEFAULT.to_string()
    } else if raw.eq_ignore_ascii_case("es-la") {
        "es-419".to_string()
    } else {
        raw.to_string()
    }
}

/// Where the fbt provider gets translations for a locale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranslationLoad {
    /// Source locale: frozen empty object, no load at all.
    Source,
    /// `window.__HATCH_I18N__[locale] ?? {}` (embedded asset; the
    /// Windows embed path, translationsUrl null).
    Embedded,
    /// Fetch `translationsUrl` (priority high); the JSON must carry
    /// an own key equal to the locale. One retry, then
    /// onLoadError + embedded fallback.
    Url { url: String, retries: u8 },
}

pub fn translation_load(
    locale: &str,
    translations_url: Option<&str>,
    has_window: bool,
) -> TranslationLoad {
    if locale == SOURCE_LOCALE {
        TranslationLoad::Source
    } else if has_window {
        match translations_url {
            Some(url) => TranslationLoad::Url { url: url.to_string(), retries: 1 },
            None => TranslationLoad::Embedded,
        }
    } else {
        // No window (SSR): embedded loader directly.
        TranslationLoad::Embedded
    }
}

/// URL payload acceptance (bundle `ybt`): HTTP ok and an own key
/// equal to the locale, else the load fails into retry/fallback.
pub fn url_payload_accepted(locale: &str, http_ok: bool, own_keys: &[&str]) -> bool {
    http_ok && own_keys.contains(&locale)
}

/// Settings language-preference change decision (page + native
/// bridge wrapper, by name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreferenceChange {
    /// Same locale as current, or a change already in flight:
    /// the page does nothing.
    Noop,
    /// Native embed: `setLanguagePreference` bridge call with
    /// `{locale, accountSession}`, 15 s timeout; `ok !== true`
    /// reverts the radio and warns.
    Native { locale: String, timeout_ms: u64 },
    /// Native embed but the wrapper refuses before the call:
    /// locale outside the 55-map or no account session
    /// (resolves false, page reverts).
    NativeRefused,
    /// Web: write the theme cookie `{locale}`, verify the
    /// persisted locale equals the choice (else revert + warn),
    /// then `window.location.reload()`.
    CookieReload { locale: String },
}

pub fn preference_change(
    current: &str,
    chosen: &str,
    saving: bool,
    native_embed: bool,
    has_account_session: bool,
) -> PreferenceChange {
    if chosen == current || saving {
        return PreferenceChange::Noop;
    }
    if native_embed {
        if !is_supported_preference(chosen) || !has_account_session {
            PreferenceChange::NativeRefused
        } else {
            PreferenceChange::Native {
                locale: chosen.to_string(),
                timeout_ms: SET_LANGUAGE_PREFERENCE_TIMEOUT_MS,
            }
        }
    } else {
        PreferenceChange::CookieReload { locale: chosen.to_string() }
    }
}

/// Radiogroup arrow-key navigation on the preference page:
/// ArrowDown/Right +1, ArrowUp/Left −1, wrapping; disabled radios
/// are excluded from the list by the caller (all disabled while
/// saving), so `len` is the enabled count. `None` = not an arrow
/// key / no enabled radios / current not in the list.
pub fn radio_arrow_target(current: usize, len: usize, key: &str) -> Option<usize> {
    let delta: i64 = match key {
        "ArrowDown" | "ArrowRight" => 1,
        "ArrowUp" | "ArrowLeft" => -1,
        _ => return None,
    };
    if len == 0 || current >= len {
        return None;
    }
    Some((current as i64 + delta).rem_euclid(len as i64) as usize)
}

/// Meta help-link locale resolver (bundle `ydn` over the 99-locale
/// `fdn` list; not the UI preference map). Input is a BCP-47-ish
/// tag; parsing mirrors the recorded rules without Intl: language
/// aliases ceb→cx, ckb→cb, fil→tl, no→nb; pseudo-regions
/// XA/XB/XC refuse; zh by script (Hant + HK/MO → zh_HK, Hant →
/// zh_TW, else zh_CN); recorded region overrides; then the
/// primary-language map with en→en_US, es→es_LA, fr→fr_FR,
/// pt→pt_BR, zh→zh_CN defaults. Unparseable/unknown → `None`.
pub fn resolve_help_locale(tag: Option<&str>) -> Option<&'static str> {
    let tag = tag?.trim();
    if tag.is_empty() {
        return None;
    }
    let parts: Vec<&str> = tag.split(['-', '_']).filter(|p| !p.is_empty()).collect();
    let language_raw = parts.first()?.to_ascii_lowercase();
    if language_raw.len() < 2 || !language_raw.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let mut script: Option<String> = None;
    let mut region: Option<String> = None;
    for part in &parts[1..] {
        if part.len() == 4 && part.chars().all(|c| c.is_ascii_alphabetic()) {
            let mut s = part.to_ascii_lowercase();
            s.replace_range(0..1, &s[0..1].to_ascii_uppercase());
            script = Some(s);
        } else if (part.len() == 2 && part.chars().all(|c| c.is_ascii_alphabetic()))
            || (part.len() == 3 && part.chars().all(|c| c.is_ascii_digit()))
        {
            region = Some(part.to_ascii_uppercase());
        }
    }
    if let Some(r) = &region {
        if ["XA", "XB", "XC"].contains(&r.as_str()) {
            return None;
        }
    }
    let language = match language_raw.as_str() {
        "ceb" => "cx",
        "ckb" => "cb",
        "fil" => "tl",
        "no" => "nb",
        other => other,
    };
    if language == "zh" {
        // Intl maximize: explicit script wins; TW/HK/MO imply Hant.
        let hant = match script.as_deref() {
            Some("Hant") => true,
            Some(_) => false,
            None => matches!(region.as_deref(), Some("TW" | "HK" | "MO")),
        };
        return Some(if hant {
            if matches!(region.as_deref(), Some("HK" | "MO")) {
                "zh_HK"
            } else {
                "zh_TW"
            }
        } else {
            "zh_CN"
        });
    }
    if let Some(r) = &region {
        let key = format!("{language}-{r}");
        let override_locale = match key.as_str() {
            "en-AU" | "en-CA" | "en-GB" | "en-IE" | "en-NZ" => Some("en_GB"),
            "es-ES" => Some("es_ES"),
            "fr-CA" => Some("fr_CA"),
            "pt-PT" => Some("pt_PT"),
            _ => None,
        };
        if let Some(locale) = override_locale {
            return Some(locale);
        }
    }
    match language {
        "en" => Some("en_US"),
        "es" => Some("es_LA"),
        "fr" => Some("fr_FR"),
        "pt" => Some("pt_BR"),
        _ => HELP_LOCALES
            .iter()
            .find(|l| l.split('_').next() == Some(language))
            .copied(),
    }
}

/// Whether a resolved help locale gets a meta.com path prefix
/// (bundle `pdn` exclusion + en_US stays unprefixed on /help).
pub fn help_locale_has_meta_path(locale: &str) -> bool {
    locale != "en_US" && !HELP_NO_META_PATH.contains(&locale)
}

/// Whether a resolved help locale gets `?locale=` on
/// facebook/muse legal links (bundle `mdn` exclusion).
pub fn help_locale_has_locale_param(locale: &str) -> bool {
    !HELP_NO_LOCALE_PARAM.contains(&locale)
}
