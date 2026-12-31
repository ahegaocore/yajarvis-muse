//! Плагин «Muse» для YaJarvis 1.3.5: провайдер текстовой модели (llm)
//! для режима «Свой пайплайн STT→LLM→TTS»:
//! описание «текстовая модель для Своего пайплайна,
//! выберите на шаге 2», действия «Как включить… / Проверить… / Выбрать…»,
//! API-ключа нет: вход в Muse кнопками и выбор чата, модель — Muse Spark 1.3.
//!
//! llm.chat: команды колонке и дому (громкость, умный дом, музыка,
//! погода, таймеры) детерминированно уходят в инструменты ядра
//! tool_calls; всё остальное — агенту Muse напрямую (модуль
//! muse_client: нативный логин из панели, выбранный чат), ответ —
//! текст для озвучки. Ядро ждёт llm.chat 30 с: потолок внутри — 27 с,
//! приписка агенту на скорость сохраняется.
//!
//! Контракт llm.chat частичный текст не принимает (один вызов — один
//! финальный ответ), поэтому отдельной настройки стриминга нет:
//! предложения всегда готовятся очередью внутри плагина по мере дельт
//! (модуль sentences: номера, дедуп, сверка с финалом), длинный ответ
//! отдаётся сутью первой фразой с деталями по «дальше», на потолке —
//! только завершённые предложения.
//!
//! Объявление голосом: действие «Объявить текст голосом» в карточке
//! плагина зовёт host dialog.start (право dialog.start, согласие
//! владельца «Начинать голосовой диалог» в панели, YaJarvis 0.11.9+):
//! колонка произносит заданный текст и слушает ответ. То же умеет
//! любой агент Muse: сообщение ассистента в выбранном чате,
//! начинающееся с метки `[announce] `, плагин перехватывает из
//! подписки и объявляет (настройка «Объявления по метке», дедуп
//! по message_id).


use jarvis_plugin_sdk::{Map, Plugin, Response, Value, json, process};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

mod muse_client;
mod sentences;
mod router;
use muse_client::Muse;
use router::{Route, VolumeCommand};

/// Служебная приписка агенту: голосовой ответ должен быть быстрым не
/// только по тексту, но и по раздумьям — без проверок памяти/файлов на
/// простых вопросах. Короткая, чтобы сама не тормозила.
const AGENT_SPEED_PREFIX: &str = "[Голосовой запрос. Отвечай быстро: первая фраза — суть одним предложением, дальше детали, всего 1–3 коротких предложения, без списков и markdown, числа словами. На простых вопросах не проверяй память и файлы и не уточняй — отвечай по тому, что знаешь. Детали только если попросят. Приписку не упоминай.] ";
const AGENT_NORMAL_PREFIX: &str = "[Голосовой запрос. Отвечай для озвучки: без списков и markdown, числа словами. Приписку не упоминай.] ";
const AGENT_DETAILED_PREFIX: &str = "[Голосовой запрос. Можно подробнее, но для озвучки: без списков и markdown, числа словами. Приписку не упоминай.] ";

/// Потолок llm.chat: ядро ждёт 30 с, оставляем запас на дорогу.
const LLM_CAP: Duration = Duration::from_secs(27);

/// Остатки RHVoice прежних версий (до 1.3.0 озвучка жила внутри muse):
/// данные языка/голоса и копия helper в data-папке. С 1.3.0 RHVoice —
/// отдельный плагин со своей data-папкой, здесь это мёртвый груз
/// (~18 МБ). Удаляем только эти известные пути; сессию
/// (muse-session.json), состояние и настройки не трогаем.
const LEGACY_RHVOICE_PATHS: [&str; 3] = ["rhvoice-data", "rhvoice-tts-helper", "rhvoice-tts"];

fn path_size(path: &std::path::Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else { return 0 };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return meta.len();
    }
    std::fs::read_dir(path)
        .map(|entries| entries.flatten().map(|e| path_size(&e.path())).sum())
        .unwrap_or(0)
}

fn cleanup_legacy_rhvoice(data_dir: &std::path::Path) -> u64 {
    let mut freed = 0u64;
    for name in LEGACY_RHVOICE_PATHS {
        let path = data_dir.join(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        let size = path_size(&path);
        let removed = if meta.is_dir() && !meta.file_type().is_symlink() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match removed {
            Ok(()) => freed += size,
            Err(e) => eprintln!("[muse] legacy rhvoice cleanup {name}: {e}"),
        }
    }
    if freed > 0 {
        eprintln!("[muse] legacy rhvoice data removed, freed {} bytes", freed);
    }
    freed
}

/// Режим молчания объявлений: либо тихие часы, либо яркость часов.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SilenceMode { QuietHours, Brightness }

#[derive(Clone)]
struct Settings {
    /// Название чата Muse из настройки (пусто — выбранный кнопкой/«Колонка»).
    chat: String,
    /// Краткость ответов: brief | normal | detailed.
    brevity: String,
    /// Объявления по метке [announce] от агента (по умолчанию вкл).
    announce: bool,
    /// Громкость объявлений 1–10; None — как у колонки (dialog.start,
    /// колонка слушает ответ). Явная громкость — dialog.announce
    /// (ядро не даёт громкость в dialog.start), ответ не слушается.
    announce_volume: Option<u8>,
    quiet_start: String,
    quiet_end: String,
    /// В тихие часы: true — выключены, false — своя громкость.
    quiet_off: bool,
    quiet_volume: u8,
    silence_mode: SilenceMode,
    /// Порог яркости часов, %: выше — озвучивать объявления,
    /// на пороге и ниже — молчать (ночь, все спят). 0 — выключено.
    brightness_threshold: u8,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { chat: String::new(), brevity: String::new(), announce: true,
            announce_volume: None, quiet_start: "23:00".into(), quiet_end: "08:00".into(),
            quiet_off: true, quiet_volume: 2,
            // Дефолт прежний — тихие часы; яркость включается переключателем.
            silence_mode: SilenceMode::QuietHours, brightness_threshold: 10 }
    }
}

impl Settings {
    fn from_map(m: &Map<String, Value>) -> Self {
        let get = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        Settings {
            chat: get("chat"),
            brevity: get("brevity"),
            announce: !get("announce").starts_with("Выключено"),
            announce_volume: parse_volume(&get("announce_volume")),
            quiet_start: { let v=get("quiet_start"); if v.is_empty(){"23:00".into()}else{v} },
            quiet_end: { let v=get("quiet_end"); if v.is_empty(){"08:00".into()}else{v} },
            quiet_off: !get("quiet_mode").starts_with("Своя"),
            quiet_volume: parse_volume(&get("quiet_volume")).unwrap_or(2),
            silence_mode: if get("silence_mode").to_lowercase().contains("яркост") {
                SilenceMode::Brightness
            } else { SilenceMode::QuietHours },
            // range-настройка приходит числом, но принимаем и строку.
            brightness_threshold: m.get("brightness_threshold")
                .and_then(|v| v.as_f64().or_else(|| v.as_str()?.trim().parse().ok()))
                .map(|v| v.round().clamp(0.0, 100.0) as u8)
                .unwrap_or(10),
        }
    }
    fn agent_text(&self, user_text: &str) -> String {
        let prefix = if self.brevity.starts_with("Подробно") {
            AGENT_DETAILED_PREFIX
        } else if self.brevity.starts_with("Обычно") {
            AGENT_NORMAL_PREFIX
        } else {
            AGENT_SPEED_PREFIX
        };
        format!("{prefix}{user_text}")
    }
}

fn parse_volume(s: &str) -> Option<u8> {
    s.trim().parse::<u8>().ok().filter(|v| (1..=10).contains(v))
}
fn parse_hm(s: &str) -> Option<u16> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}
fn in_quiet(now: u16, start: u16, end: u16) -> bool {
    if start == end { return false; }
    if start < end { now >= start && now < end } else { now >= start || now < end }
}
fn local_minutes() -> u16 {
    // Локальное время колонки через libc localtime_r, без крейтов.
    #[repr(C)]
    struct Tm { tm_sec: i32, tm_min: i32, tm_hour: i32, tm_mday: i32, tm_mon: i32,
        tm_year: i32, tm_wday: i32, tm_yday: i32, tm_isdst: i32,
        tm_gmtoff: i64, tm_zone: *const u8 }
    unsafe extern "C" { fn time(t: *mut i64) -> i64; fn localtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm; }
    unsafe {
        let mut t: i64 = 0; time(&mut t);
        let mut tm = Tm { tm_sec:0, tm_min:0, tm_hour:0, tm_mday:0, tm_mon:0, tm_year:0,
            tm_wday:0, tm_yday:0, tm_isdst:0, tm_gmtoff:0, tm_zone: std::ptr::null() };
        if localtime_r(&t, &mut tm).is_null() { return 12 * 60; }
        (tm.tm_hour as u16) * 60 + tm.tm_min as u16
    }
}


// ---------- яркость часов Мини 2 ----------
// Контракт плагинов освещённость не отдаёт, но Rust-плагин бежит от
// root и читает железо напрямую, как clock-fx и график света: сегменты
// /sys/class/leds/mini2:white:clock*/brightness, максимум raw/max по
// горящим сегментам — системная автояркость ядра по датчику света, %.
// В комнате светло (день или горит свет) — процент выше, ночью ниже.
const LED_DIR: &str = "/sys/class/leds";

fn brightness_percent_in(dir: &std::path::Path) -> Option<u8> {
    let mut found = false;
    let mut best = 0.0f64;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        if !entry.file_name().to_string_lossy().starts_with("mini2:white:clock") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(entry.path().join("brightness")) else { continue };
        let Ok(raw) = raw.trim().parse::<f64>() else { continue };
        let max = std::fs::read_to_string(entry.path().join("max_brightness"))
            .ok().and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|m| *m > 0.0).unwrap_or(255.0);
        found = true;
        best = best.max(raw / max * 100.0);
    }
    // Сегменты есть, но все погашены — честные 0%, а не «нет данных».
    found.then_some(best.round().clamp(0.0, 100.0) as u8)
}

fn clock_brightness_percent() -> Option<u8> {
    brightness_percent_in(std::path::Path::new(LED_DIR))
}

/// Озвучивать ли объявление при текущей яркости. Порог 0 — выключено.
/// Яркость не читается (нет часов Мини 2) — не блокируем: молча
/// потерять все объявления хуже, чем сказать лишнее.
fn brightness_allows(current: Option<u8>, threshold: u8) -> bool {
    threshold == 0 || current.map_or(true, |c| c > threshold)
}

fn brightness_text(current: Option<u8>, threshold: u8, mode: SilenceMode) -> String {
    if mode == SilenceMode::QuietHours {
        return match current {
            Some(c) => format!("Яркость часов сейчас {c}%, но режим молчания — по тихим часам, порог яркости не работает."),
            None => "Яркость часов не читается; режим молчания — по тихим часам.".into(),
        };
    }
    match (current, threshold) {
        (Some(c), 0) => format!("Яркость часов сейчас {c}%, порог выключен — объявления озвучиваются."),
        (Some(c), t) if c > t => format!("Яркость часов сейчас {c}%, порог {t}% — объявления озвучиваются."),
        (Some(c), t) => format!("Яркость часов сейчас {c}%, порог {t}% — объявления молчат, темно."),
        (None, _) => "Яркость часов не читается — объявления по яркости не блокируются.".into(),
    }
}

/// Решение по объявлению: (молчать ли, громкость). Работает только
/// выбранный режим: тихие часы ИЛИ яркость, не оба сразу. В режиме
/// яркости тихие часы и их громкость не применяются — обычная.
fn announce_decision(st: &Settings, now_mins: u16, brightness: Option<u8>)
    -> (Option<String>, Option<u8>) {
    match st.silence_mode {
        SilenceMode::QuietHours => {
            let quiet = match (parse_hm(&st.quiet_start), parse_hm(&st.quiet_end)) {
                (Some(a), Some(b)) => in_quiet(now_mins, a, b),
                _ => false,
            };
            if quiet && st.quiet_off {
                (Some(format!("quiet hours {}-{}", st.quiet_start, st.quiet_end)), None)
            } else if quiet {
                (None, Some(st.quiet_volume))
            } else {
                (None, st.announce_volume)
            }
        }
        SilenceMode::Brightness => {
            if brightness_allows(brightness, st.brightness_threshold) {
                (None, st.announce_volume)
            } else {
                (Some(format!("brightness {}% <= threshold {}%",
                    brightness.unwrap_or(0), st.brightness_threshold)), None)
            }
        }
    }
}

struct MusePlugin {
    settings: Arc<Mutex<Settings>>,
    muse: Arc<Muse>,
    /// Обратные вызовы в ядро (dialog.start для объявлений).
    host: process::HostLink,
    announce_flag: Arc<AtomicBool>,
}

/// Последняя фраза пользователя из messages ядра
/// (system, история, user; после tool_calls — assistant + tool).
fn last_user_text(messages: &[Value]) -> Option<String> {
    messages.iter().rev().find(|m| m["role"] == "user")
        .and_then(|m| m["content"].as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Результаты инструментов в хвосте messages: ядро выполнило наш
/// tool_calls и зовёт llm.chat ещё раз — ответом будет текст результата,
/// а не новый поход к агенту.
fn trailing_tool_results(messages: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    for m in messages.iter().rev() {
        if m["role"] == "tool" {
            if let Some(text) = m["content"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                out.push(text.to_string());
            }
        } else {
            break;
        }
    }
    out.reverse();
    out
}

/// Текст результата инструмента для озвучки: служебные хвосты ядра
/// («Скажи коротко.», «Не повторяй…») не произносим.
fn speakable_tool_result(text: &str) -> String {
    let mut out = text.trim().to_string();
    for tail in [
        " Скажи коротко.", " Скажи это коротко.", " Продолжай отвечать, о подсветке не говори.",
        " Не повторяй действие и не озвучивай подтверждение.",
    ] {
        if let Some(stripped) = out.strip_suffix(tail) {
            out = stripped.trim().to_string();
        }
    }
    out
}

fn tool_calls_reply(name: &str, arguments: &Value) -> Value {
    json!({"text": "", "tool_calls": [{
        "id": "call_1",
        "name": name,
        "arguments": arguments.to_string(),
    }]})
}

impl MusePlugin {
    fn llm_chat(&self, params: Value) -> Response<'_> {
        let muse = self.muse.clone();
        let settings = self.settings.lock().unwrap().clone();
        // Относительная громкость («громче/тише») между двумя ходами.
        let pending = PENDING_VOLUME.lock().unwrap().take();
        Box::pin(async move {
            let messages: Vec<Value> = params["messages"].as_array().cloned().unwrap_or_default();
            let tools: Vec<Value> = params["tools"].as_array().cloned().unwrap_or_default();

            // Второй ход после tool_calls: результат инструмента — ответ.
            let results = trailing_tool_results(&messages);
            if !results.is_empty() {
                // Относительная громкость: узнали текущий уровень — ставим новый.
                if let Some(delta) = pending {
                    if let Some(level) = results.iter().find_map(|r| router::parse_volume_level(r)) {
                        let target = (level + delta).clamp(0, 10);
                        eprintln!("[muse] volume relative {level} {delta:+} -> {target}");
                        return Ok(tool_calls_reply("set_speaker_volume", &json!({"level": target})));
                    }
                }
                let text = results.iter().map(|r| speakable_tool_result(r))
                    .filter(|r| !r.is_empty()).collect::<Vec<_>>().join(" ");
                eprintln!("[muse] llm.chat tool result chars={}", text.len());
                return Ok(json!(if text.is_empty() { "Готово.".to_string() } else { text }));
            }

            let Some(phrase) = last_user_text(&messages) else {
                return Ok(json!("Не расслышал вопрос, повторите, пожалуйста."));
            };
            eprintln!("[muse] llm.chat phrase_len={} tools={}", phrase.len(), tools.len());

            if is_continue_phrase(&phrase) {
                if let Some(details) = PENDING_DETAILS.lock().unwrap().take() {
                    eprintln!("[muse] llm.chat -> pending details chars={}", details.len());
                    return Ok(json!(details));
                }
            }
            match router::route(&tools, &phrase) {
                Route::Tool { name, arguments } => {
                    eprintln!("[muse] llm.chat -> tool {name}");
                    if name == "set_speaker_volume" {
                        if let Some(VolumeCommand::Relative(delta)) = router::parse_volume_command(&phrase) {
                            // Запоминаем для второго хода с результатом.
                            *PENDING_VOLUME.lock().unwrap() = Some(delta);
                        }
                    }
                    Ok(tool_calls_reply(&name, &arguments))
                }
                Route::Agent => {
                    let text = settings.agent_text(&phrase);
                    let chat_setting = settings.chat.clone();
                    let answer = tokio::task::spawn_blocking(move || {
                        muse.ask_blocking_capped(&text, LLM_CAP, &chat_setting)
                    })
                    .await
                    .unwrap_or_else(|e| {
                        eprintln!("[muse] llm.chat ask task failed: {e}");
                        "Muse не ответил из-за внутренней ошибки плагина.".into()
                    });
                    {
                        if let Some((essence, details)) = split_essence(&answer) {
                            *PENDING_DETAILS.lock().unwrap() = Some(details);
                            eprintln!("[muse] llm.chat essence first, details pending");
                            return Ok(json!(format!("{essence} Скажи «дальше» — расскажу детали.")));
                        }
                    }
                    Ok(json!(answer))
                }
            }
        })
    }

    fn panel_action(&self, params: Value) -> Response<'_> {
        let muse = self.muse.clone();
        let host = self.host.clone();
        let settings = self.settings.lock().unwrap().clone();
        Box::pin(async move {
            if params["action"].as_str() == Some("brightness") {
                return Ok(json!({"message": brightness_text(
                    clock_brightness_percent(), settings.brightness_threshold,
                    settings.silence_mode)}));
            }
            // Объявление голосом: dialog.start ядра (0.11.9+, право
            // dialog.start и согласие владельца в панели).
            if params["action"].as_str() == Some("announce") {
                let step = params["step"].as_str().unwrap_or("");
                if step != "announce-text" {
                    return Ok(json!({"message": "Текст прозвучит на колонке, затем она послушает ответ. Для этого на странице плагина должно быть включено «Начинать голосовой диалог».",
                                     "prompt": {"step": "announce-text", "type": "text",
                                                "label": "Текст объявления"}}));
                }
                let text = params["value"].as_str().unwrap_or("").trim().to_string();
                if text.is_empty() {
                    return Ok(json!({"message": "Пустой текст не объявляю."}));
                }
                let text: String = text.chars().take(600).collect();
                return Ok(match host.call("dialog.start", json!({"text": text}), Duration::from_secs(10)).await {
                    Ok(reply) if reply["ok"].as_bool() == Some(true) =>
                        json!({"message": "Объявление запущено на колонке."}),
                    Ok(reply) => {
                        let reason = reply["reason"].as_str().unwrap_or("ядро отказало");
                        json!({"message": format!("Колонка не начала объявление: {reason}")})
                    }
                    Err(e) => json!({"message": format!("Объявление недоступно: {e}. Нужно ядро 0.11.9+ и включённое «Начинать голосовой диалог» на странице плагина.")}),
                });
            }
            let action = params["action"].as_str().unwrap_or("").to_string();
            let step = params["step"].as_str().unwrap_or("").to_string();
            let value = params["value"].as_str().unwrap_or("").to_string();
            // Логин и список чатов ходят в сеть блокирующе; ядро ждёт 21 с.
            let result = tokio::task::spawn_blocking(move || match action.as_str() {
                "how-to" => json!({"message": HOWTO}),
                "login" => {
                    if step == "otp" {
                        if let Some(prompt) = muse_client::otp_choice_prompt(&value) {
                            return prompt;
                        }
                        let step = match value.as_str() {
                            "password" => "otp_password",
                            "resend" => "otp_resend",
                            _ => "otp",
                        };
                        return muse.login_step(step, &value);
                    }
                    muse.login_step(&step, &value)
                }
                "check" => json!({"message": check_message(&muse)}),
                "select-chat" => chat_action(&muse, &step, &value),
                "logout" => json!({"message": muse.logout()}),
                _ => json!({"message": "Неизвестное действие."}),
            })
            .await;
            match result {
                Ok(value) => Ok(muse_client::sanitize_panel_reply(value)),
                Err(e) => {
                    eprintln!("[muse] panel.action task failed: {e}");
                    Ok(json!({"message": "Внутренняя ошибка плагина, попробуйте ещё раз."}))
                }
            }
        })
    }
}

/// Отложенная относительная громкость между двумя вызовами llm.chat:
/// первый ход спрашивает текущий уровень, второй ставит новый.
static PENDING_VOLUME: Mutex<Option<i64>> = Mutex::new(None);
/// Детали длинного ответа вторым ходом: ядро принимает только финальный
/// ответ целиком, поэтому первая фраза (суть) отдаётся сразу, остальное
/// произносится по «дальше» без нового похода к агенту.
static PENDING_DETAILS: Mutex<Option<String>> = Mutex::new(None);

fn split_essence(answer: &str) -> Option<(String, String)> {
    let mut q = crate::sentences::SentenceQueue::new();
    q.push_delta(answer);
    let ready = q.ready();
    if ready.len() < 3 || answer.chars().count() < 200 {
        return None;
    }
    let first = ready[0].text.clone();
    let rest: Vec<String> = ready[1..].iter().map(|s| s.text.clone()).collect();
    let mut details = rest.join(" ");
    if !q.tail().is_empty() {
        details.push(' ');
        details.push_str(q.tail());
    }
    Some((first, details))
}

fn is_continue_phrase(phrase: &str) -> bool {
    let t = phrase.trim().to_lowercase();
    matches!(t.trim_end_matches(['.', '!', '?']), "дальше" | "подробнее" | "продолжай" | "детали" | "расскажи дальше")
}

const HOWTO: &str = "Muse — для «Своего пайплайна (STT → LLM → TTS)», модель Muse Spark 1.3. Нажмите «Войти в Muse». Затем профиль ассистента → «Модель» → «Свой пайплайн»: шаг 2 (LLM) — Muse, поле «Модель (необязательно)» пусто или Muse Spark 1.3. Шаг TTS — любой провайдер озвучки (например, плагин RHVoice TTS). STT — любой. В живых режимах Muse движок не заменяет.";

/// Состояние + напоминание про шаг пайплайна.
fn check_message(muse: &Muse) -> String {
    if muse.logged_in() {
        format!("Вход в Muse работает. Чат для колонки: «{}». Модель: Muse Spark 1.3. Muse становится основным мозгом только в режиме «Свой пайплайн (STT → LLM → TTS)» — выберите его на шаге «2. Текстовая модель (LLM)».", muse.chat_title())
    } else {
        "Вход в Muse не выполнен. Нажмите «Войти в Muse» в этой карточке, затем выберите Muse в профиле ассистента → «Свой пайплайн (STT → LLM → TTS)» → «2. Текстовая модель (LLM)».".into()
    }
}

fn chat_action(muse: &Muse, step: &str, value: &str) -> Value {
    match step {
        "" => match muse.list_chats_blocking() {
            Ok(chats) => {
                // Текущий чат первым, с пометкой «(сейчас)».
                let current = muse.chat_title();
                let mut ordered: Vec<&(String, String)> = chats.iter()
                    .filter(|(_, title)| *title == current).collect();
                ordered.extend(chats.iter().filter(|(_, title)| *title != current));
                let mut options: Vec<Value> = ordered.iter().map(|(id, title)| {
                    // Пустой id — главный чат; панели нужен непустой value.
                    let value = if id.is_empty() { "__main__".to_string() } else { id.clone() };
                    let label = if *title == current { format!("{title} (сейчас)") } else { title.clone() };
                    json!({"value": value, "label": label})
                }).collect();
                options.push(json!({"value": "__new__", "label": "Новый отдельный чат «Колонка»"}));
                json!({"message": format!("Текущий чат: {current}. Выберите чат Muse для «Своего пайплайна (STT → LLM → TTS)»:"),
                       "prompt": {"step": "chat", "type": "select",
                                  "label": "Чат Muse", "options": options}})
            }
            Err(e) => json!({"message": e}),
        },
        "chat" => {
            // Название берём из списка заново: value — только id.
            if value == "__new__" {
                return json!({"message": muse.select_chat("__new__", "Колонка")});
            }
            let id = if value == "__main__" { "" } else { value };
            let title = muse.list_chats_blocking().ok()
                .and_then(|chats| chats.into_iter().find(|(cid, _)| cid == id).map(|(_, t)| t))
                .unwrap_or_else(|| if id.is_empty() { "Главный чат".into() } else { "Выбранный чат".into() });
            json!({"message": format!("{} Он применяется в «Своём пайплайне (STT → LLM → TTS)» на шаге LLM.", muse.select_chat(id, &title))})
        }
        _ => json!({"message": "Неизвестный шаг выбора чата."}),
    }
}

impl Plugin for MusePlugin {
    fn configure(&self, settings: Map<String, Value>) {
        let settings = Settings::from_map(&settings);
        self.announce_flag.store(settings.announce, Ordering::Relaxed);
        *self.settings.lock().unwrap() = settings;
        eprintln!("[muse] configure");
    }

    fn request(&self, method: &str, params: Value) -> Response<'_> {
        match method {
            "llm.chat" => self.llm_chat(params),
            "panel.action" => self.panel_action(params),
            // Ядро рассылает нормализованную фразу плагинам с командами;
            // своих команд у нас нет — фраза не наша, пропускаем дальше.
            "command" => Box::pin(async move { Ok(Value::Null) }),
            "voice.command" => Box::pin(async move { Ok(json!({"status": "declined"})) }),
            other => {
                eprintln!("[muse] unknown method {other}");
                Box::pin(async move { Ok(Value::Null) })
            }
        }
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> std::io::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    eprintln!("[muse] starting (llm provider for custom pipeline)");
    process::serve_rpc(|init, host| {
        // Рабочая директория плагина = его data (сохраняется при обновлениях).
        let data_dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
        cleanup_legacy_rhvoice(&data_dir);
        let muse = Arc::new(Muse::new(data_dir.clone()));
        let announce_flag = muse.announce_flag();
        announce_flag.store(
            Settings::from_map(&init.settings).announce,
            Ordering::Relaxed,
        );
        // Объявления по метке [announce]: muse_client шлёт текст в канал,
        // здесь зовём host dialog.start (async), как кнопка в карточке.
        let (announce_tx, announce_rx) = mpsc::channel::<String>();
        muse.set_announce_sink(announce_tx, announce_flag.clone());
        let announce_host = host.clone();
        let shared_settings = Arc::new(Mutex::new(Settings::from_map(&init.settings)));
        let task_settings = shared_settings.clone();
        tokio::spawn(async move {
            while let Ok(text) = announce_rx.recv() {
                let st = task_settings.lock().unwrap().clone();
                let brightness = clock_brightness_percent();
                let (blocked, volume) =
                    announce_decision(&st, local_minutes(), brightness);
                if let Some(reason) = blocked {
                    eprintln!("[muse] announce skipped: {reason}");
                    continue;
                }
                let (method, params, timeout) = match volume {
                    Some(v) => ("dialog.announce",
                        json!({ "text": text, "volume": v, "respect_night": false }), 45),
                    None => ("dialog.start", json!({ "text": text }), 10),
                };
                match announce_host.call(method, params, Duration::from_secs(timeout)).await {
                    Ok(reply) if reply["ok"].as_bool() == Some(true) || reply.as_bool() == Some(true) => {
                        eprintln!("[muse] announce {method} ok volume={volume:?} mode={:?} brightness={brightness:?}", st.silence_mode)
                    }
                    Ok(reply) => eprintln!(
                        "[muse] announce {method} refused: {}",
                        reply["reason"].as_str().unwrap_or("ядро отказало")
                    ),
                    Err(e) => eprintln!("[muse] announce {method} failed: {e}"),
                }
            }
        });
        // Постоянный коннект к Muse: подключаемся заранее и держим живым,
        // чтобы вопрос не ждал подключение. Отдельный поток: клиент блокирующий.
        let keeper = muse.clone();
        let keeper_announce = announce_flag.clone();
        std::thread::spawn(move || loop {
            keeper.keepalive_blocking();
            // Объявления по метке: история чата опрашивается в
            // keepalive, поэтому при включённом announce тик чаще —
            // задержка ~3 с вместо ~10+ с. Выключен — прежние 10 с.
            let secs = if keeper_announce.load(Ordering::Relaxed) { 3 } else { 10 };
            std::thread::sleep(Duration::from_secs(secs));
        });
        Ok(Box::new(MusePlugin {
            settings: shared_settings,
            muse,
            host,
            announce_flag,
        }))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_user_and_tool_results() {
        let messages = vec![
            json!({"role": "system", "content": "инструкции"}),
            json!({"role": "user", "content": "включи ёлку"}),
        ];
        assert_eq!(last_user_text(&messages).as_deref(), Some("включи ёлку"));
        assert!(trailing_tool_results(&messages).is_empty());

        // Второй ход ядра после tool_calls.
        let messages = vec![
            json!({"role": "system", "content": "инструкции"}),
            json!({"role": "user", "content": "включи ёлку"}),
            json!({"role": "assistant", "content": "", "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "alice_command", "arguments": "{}"}}]}),
            json!({"role": "tool", "tool_call_id": "call_1", "content": "Ёлка включена. Скажи коротко."}),
        ];
        assert_eq!(trailing_tool_results(&messages), vec!["Ёлка включена. Скажи коротко."]);
        assert_eq!(speakable_tool_result("Ёлка включена. Скажи коротко."), "Ёлка включена.");
    }

    #[test]
    fn tool_calls_reply_shape_matches_core() {
        // ask_plugin ядра: {text, tool_calls:[{id,name,arguments:строка-JSON-объект}]}
        let reply = tool_calls_reply("set_speaker_volume", &json!({"level": 5}));
        assert_eq!(reply["tool_calls"][0]["id"], "call_1");
        assert_eq!(reply["tool_calls"][0]["name"], "set_speaker_volume");
        let args: Value = serde_json::from_str(reply["tool_calls"][0]["arguments"].as_str().unwrap()).unwrap();
        assert_eq!(args, json!({"level": 5}));
    }


    #[test]
    fn agent_speed_prefix_is_short_and_complete() {
        assert!(AGENT_SPEED_PREFIX.chars().count() < 380);
        for needle in ["первая фраза — суть", "без списков и markdown", "числа словами",
                       "не проверяй память и файлы", "Детали только если попросят"] {
            assert!(AGENT_SPEED_PREFIX.contains(needle), "{needle}");
        }
        let brief = Settings::default();
        assert!(brief.agent_text("Какая погода?").ends_with("Какая погода?"));
        let detailed = Settings { brevity: "Подробно".into(), ..Settings::default() };
        assert!(detailed.agent_text("x").starts_with("[Голосовой запрос. Можно подробнее"));
    }

    #[test]
    fn essence_split_and_continue() {
        let long = "Суть в одном предложении. Деталь номер один с подробностями и пояснениями для слушателя, чтобы ответ был длинным. Вторая деталь тоже с пояснениями и примерами для полноты картины. Ещё одна деталь в конце ответа агента для завершения.".to_string();
        let (first, details) = split_essence(&long).unwrap();
        assert_eq!(first, "Суть в одном предложении.");
        assert!(details.contains("Деталь номер один"));
        assert!(split_essence("Коротко. И всё.").is_none());
        assert!(is_continue_phrase("Дальше!"));
        assert!(!is_continue_phrase("дальше по проектам"));
    }

    #[test]
    fn howto_mentions_pipeline_steps() {
        for needle in ["Своего пайплайна (STT → LLM → TTS)", "шаг 2 (LLM)", "Войти в Muse", "Muse Spark 1.3"] {
            assert!(HOWTO.contains(needle), "{needle}");
        }
        assert!(HOWTO.chars().count() <= 500, "message панели <= 500 знаков");
    }
    #[test]
    fn legacy_rhvoice_cleanup_keeps_session_and_settings() {
        let dir = std::env::temp_dir().join(format!("muse-cleanup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("rhvoice-data/voices/irina/24000")).unwrap();
        std::fs::create_dir_all(dir.join("rhvoice-data/languages/Russian")).unwrap();
        std::fs::write(dir.join("rhvoice-data/voices/irina/24000/voice.data"), vec![0u8; 1000]).unwrap();
        std::fs::write(dir.join("rhvoice-data/languages/Russian/language.info"), b"x").unwrap();
        std::fs::write(dir.join("rhvoice-tts-helper"), vec![0u8; 500]).unwrap();
        std::fs::write(dir.join("rhvoice-tts"), vec![0u8; 10]).unwrap();
        std::fs::write(dir.join("muse-session.json"), b"{}").unwrap();
        std::fs::write(dir.join("muse-state.json"), b"{}").unwrap();
        let freed = cleanup_legacy_rhvoice(&dir);
        assert!(freed >= 1511);
        assert!(!dir.join("rhvoice-data").exists());
        assert!(!dir.join("rhvoice-tts-helper").exists());
        assert!(!dir.join("rhvoice-tts").exists());
        assert!(dir.join("muse-session.json").exists());
        assert!(dir.join("muse-state.json").exists());
        // Повторный старт: удалять нечего, ошибок нет.
        assert_eq!(cleanup_legacy_rhvoice(&dir), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn brightness_silence_mode_switch() {
        // Выше порога озвучиваем, на пороге и ниже молчим.
        assert!(brightness_allows(Some(11), 10));
        assert!(!brightness_allows(Some(10), 10));
        assert!(!brightness_allows(Some(3), 10));
        assert!(brightness_allows(Some(0), 0));
        assert!(brightness_allows(None, 10));
        assert!(brightness_text(Some(10), 10, SilenceMode::Brightness).contains("молчат"));
        assert!(brightness_text(Some(40), 10, SilenceMode::Brightness).contains("озвучиваются"));

        // Дефолт прежний — тихие часы; переключатель на яркость.
        assert_eq!(Settings::default().silence_mode, SilenceMode::QuietHours);
        assert_eq!(Settings::default().brightness_threshold, 10);
        let mut m = Map::new();
        m.insert("silence_mode".into(), json!("По яркости часов"));
        m.insert("brightness_threshold".into(), json!(15));
        let st = Settings::from_map(&m);
        assert_eq!(st.silence_mode, SilenceMode::Brightness);
        assert_eq!(st.brightness_threshold, 15);

        // Либо-либо: в режиме яркости тихие часы (23:30) не блокируют
        // при свете и не дают тихую громкость; в темноте молчим и днём.
        let bright = Settings { silence_mode: SilenceMode::Brightness,
            announce_volume: None, ..Settings::default() };
        assert_eq!(announce_decision(&bright, 23 * 60 + 30, Some(40)), (None, None));
        assert!(announce_decision(&bright, 12 * 60, Some(5)).0.is_some());
        // В режиме тихих часов яркость не блокирует днём, ночью — тихо.
        let quiet = Settings::default();
        assert_eq!(announce_decision(&quiet, 12 * 60, Some(0)), (None, None));
        assert!(announce_decision(&quiet, 23 * 60 + 30, Some(90)).0.is_some());
        // Своя громкость в тихие часы сохранена.
        let own = Settings { quiet_off: false, quiet_volume: 2, ..Settings::default() };
        assert_eq!(announce_decision(&own, 23 * 60 + 30, Some(0)), (None, Some(2)));
    }

    #[test]
    fn brightness_reads_clock_leds() {
        let dir = std::env::temp_dir().join(format!("muse-led-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (seg, raw, max) in [("mini2:white:clockB1", "25", "255"),
                                ("mini2:white:clockPLUS1", "10", "100"),
                                ("other:led", "255", "255")] {
            std::fs::create_dir_all(dir.join(seg)).unwrap();
            std::fs::write(dir.join(seg).join("brightness"), raw).unwrap();
            std::fs::write(dir.join(seg).join("max_brightness"), max).unwrap();
        }
        assert_eq!(brightness_percent_in(&dir), Some(10));
        std::fs::write(dir.join("mini2:white:clockB1/brightness"), "0").unwrap();
        std::fs::write(dir.join("mini2:white:clockPLUS1/brightness"), "0").unwrap();
        assert_eq!(brightness_percent_in(&dir), Some(0));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(brightness_percent_in(&dir), None);
    }
}
