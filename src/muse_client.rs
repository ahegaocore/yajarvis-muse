//! Контур Muse: нативный логин (muse-auth NativeLogin поверх HTTPS-транспорта
//! muse-spike) и ask_muse через LiveClient (сессия -> Noise -> chat.stream,
//! ответ собирается из delta-событий подписки).
//!
//! Секреты: hatch_sess и native credentials лежат только в data-директории
//! плагина файлами 0600, в логи не попадают никогда. Пароли/коды из панели
//! передаются драйверу и нигде не сохраняются.

use muse_auth::hatch_auth::{HatchAuthApi, HatchAuthCredentials, VecEventSink};
use muse_auth::native_login::{
    live_environment, LoginError, LoginHost, LoginView, NativeLogin, ProvisionConfig,
    ProvisionedSession,
};
use muse_spike::auth_transport::{new_guid, password_encryptor, HttpsAuthTransport};
use muse_spike::{fresh_nonce, fresh_request_id, LiveClient, SendDraft, SpikeConfig, SpikeError};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

pub const NOT_CONNECTED: &str =
    "Muse ещё не подключён, войдите в Muse в настройках плагина.";

const SESSION_FILE: &str = "muse-session.json";
const STATE_FILE: &str = "muse-state.json";
/// Финальный текст уже пришёл (message.assistant), но message_done нет:
/// короткая пауза без событий — и отдаём ответ, не ждём потолок.
/// Раньше здесь было 25 с: ответ мог висеть почти до капа llm.chat.
const IDLE_DONE: Duration = Duration::from_secs(3);
/// Только delta-текст без message_done/final: пауза агента на инструментах
/// может быть длинной, частичный текст финалом не отдаём рано.
const IDLE_DONE_DELTA_ONLY: Duration = Duration::from_secs(60);
/// Дельты подписки не пришли столько после отправки — проверяем ответ
/// через chat.history (живой тест 0.3.1: ack есть, событий подписки нет,
/// ответ в чате есть). Дальше история перечитывается с этим интервалом.
const HISTORY_FALLBACK_AFTER: Duration = Duration::from_secs(8);
const HISTORY_POLL_EVERY: Duration = Duration::from_secs(5);
/// Ответ из истории отдаём только стабильным: тот же текст на опросах
/// в течение этого времени и без признака streaming. Живой тест 0.3.4:
/// история схватила растущий ответ («Ответ дви», 9 знаков) как финал,
/// дельты пришли позже.
const HISTORY_STABLE_FOR: Duration = Duration::from_secs(10);
/// Keepalive-события подписки (model_lock/agent.status и т.п.) в лог
/// по одному батчу не пишем: тик каждые 3 с при включённом announce
/// забивал диагностику десятками одинаковых строк. Копим счётчики и
/// раз в это окно пишем одну сводку (только если события были);
/// падения и переподключения логируются сразу, как раньше.
const KEEPALIVE_SUMMARY_EVERY: Duration = Duration::from_secs(30 * 60);
/// Потолок различных имён событий в сводке: имена приходят с сервера,
/// карта счётчиков не должна расти безгранично.
const KEEPALIVE_SUMMARY_MAX_NAMES: usize = 32;
/// Обычный опрос истории ради [announce]: последние сообщения чата.
const ANNOUNCE_HISTORY_LIMIT: u32 = 10;
/// Повторное чтение истории после обрыва keepalive или неудачного
/// опроса: окно шире обычного, чтобы объявление, пришедшее во время
/// disconnect, не вытеснили из последних ANNOUNCE_HISTORY_LIMIT
/// сообщений более новые сообщения чата до успешного перечитывания
/// (живой лог 2026-12-31: keepalive умирал трижды, announce history
/// failed — объявления в окне обрыва могли потеряться).
const ANNOUNCE_HISTORY_RETRY_LIMIT: u32 = 50;
/// Сколько id объявлений держим в дедупе. Не меньше окна повторного
/// чтения: иначе объявление из окна, чей id вытеснили, произнеслось
/// бы второй раз при перечитывании после reconnect.
const ANNOUNCE_DEDUP_KEEP: usize = 100;

fn announce_history_limit(retry_pending: bool) -> u32 {
    if retry_pending {
        ANNOUNCE_HISTORY_RETRY_LIMIT
    } else {
        ANNOUNCE_HISTORY_LIMIT
    }
}

/// Дедуп объявлений по message_id в порядке произношения: вытесняются
/// самые старые id, только что добавленный — никогда. Раньше был
/// HashSet с обрезкой в произвольном порядке итерации: при широком
/// окне перечитывания это могло выбросить id объявления, всё ещё
/// видимого в истории, и оно звучало бы повторно.
#[derive(Default)]
struct AnnouncedIds {
    ids: VecDeque<String>,
}

impl AnnouncedIds {
    fn from_saved(saved: Vec<String>) -> Self {
        let mut announced = AnnouncedIds::default();
        for id in saved {
            announced.insert(id);
        }
        announced
    }

    /// true — id новый (объявление ещё не звучало) и теперь учтён.
    fn insert(&mut self, id: String) -> bool {
        if self.ids.contains(&id) {
            return false;
        }
        self.ids.push_back(id);
        while self.ids.len() > ANNOUNCE_DEDUP_KEEP {
            self.ids.pop_front();
        }
        true
    }

    /// Снять учёт: отправка в канал объявления не удалась, следующее
    /// перечитывание истории должно попробовать ещё раз, а не считать
    /// объявление уже произнесённым.
    fn remove(&mut self, id: &str) {
        self.ids.retain(|seen| seen != id);
    }

    fn as_vec(&self) -> Vec<String> {
        self.ids.iter().cloned().collect()
    }
}

#[derive(Default)]
struct KeepaliveLog {
    window_start: Option<Instant>,
    batches: u64,
    events: u64,
    names: BTreeMap<String, u64>,
}

impl KeepaliveLog {
    /// Учесть один poll keepalive. Возвращает строку сводки, когда
    /// окно истекло и в нём были события; иначе None (тишина).
    fn observe(&mut self, event_names: &[Option<&str>], now: Instant) -> Option<String> {
        let start = *self.window_start.get_or_insert(now);
        if !event_names.is_empty() {
            self.batches += 1;
            self.events += event_names.len() as u64;
            for name in event_names {
                let name = name.unwrap_or("<unnamed>");
                if !self.names.contains_key(name)
                    && self.names.len() >= KEEPALIVE_SUMMARY_MAX_NAMES
                {
                    *self.names.entry("<other>".to_string()).or_default() += 1;
                } else {
                    *self.names.entry(name.to_string()).or_default() += 1;
                }
            }
        }
        if now.duration_since(start) >= KEEPALIVE_SUMMARY_EVERY {
            let summary = self.take_summary();
            self.window_start = Some(now);
            summary
        } else {
            None
        }
    }

    /// Сбросить накопленное одной строкой (перед переподключением,
    /// чтобы счётчики не переживали смерть коннекта молча).
    fn flush(&mut self) -> Option<String> {
        let summary = self.take_summary();
        self.window_start = None;
        summary
    }

    fn take_summary(&mut self) -> Option<String> {
        if self.events == 0 {
            return None;
        }
        let names: Vec<String> = self
            .names
            .iter()
            .map(|(name, count)| format!("{name}x{count}"))
            .collect();
        let summary = format!(
            "[muse] muse keepalive summary batches={} events={} names=[{}]",
            self.batches,
            self.events,
            names.join(", ")
        );
        self.batches = 0;
        self.events = 0;
        self.names.clear();
        Some(summary)
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Атомарная запись файла 0600 (staging + rename), как seal в muse-spike.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let staging = path.with_extension(format!("staging-{}", std::process::id()));
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&staging).map_err(|e| format!("write_{:?}", e.kind()))?;
        f.write_all(bytes).map_err(|e| format!("write_{:?}", e.kind()))?;
        f.sync_all().ok();
    }
    std::fs::rename(&staging, path).map_err(|e| {
        let _ = std::fs::remove_file(&staging);
        format!("rename_{:?}", e.kind())
    })
}

fn read_json(path: &Path) -> Option<Value> {
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Durable device id плагина (GUID в state-файле), как auth/device-id оригинала.
fn device_id(state_path: &Path) -> String {
    if let Some(id) = read_json(state_path)
        .and_then(|v| v["device_id"].as_str().map(str::to_string))
        .filter(|s| s.len() == 36)
    {
        return id;
    }
    let id = new_guid().to_ascii_uppercase();
    save_state(state_path, |v| v["device_id"] = json!(id));
    id
}

fn save_state(state_path: &Path, edit: impl FnOnce(&mut Value)) {
    let mut value = read_json(state_path).unwrap_or_else(|| json!({}));
    if !value.is_object() {
        value = json!({});
    }
    edit(&mut value);
    let _ = write_private(state_path, value.to_string().as_bytes());
}

pub struct Muse {
    data_dir: PathBuf,
    client: Mutex<Option<LiveClient>>,
    login: Mutex<Option<LoginDriver>>,
    /// Объявления по метке [announce]: канал в main (host dialog.start),
    /// переключатель настройки и дедуп по message_id (переживает рестарт).
    announce_tx: Mutex<Option<mpsc::Sender<String>>>,
    announce_enabled: Arc<AtomicBool>,
    announced: Mutex<AnnouncedIds>,
    announce_baseline_done: AtomicBool,
    /// История ради [announce] должна быть перечитана широким окном:
    /// опрос истории упал, keepalive умер (объявление могло прийти во
    /// время disconnect) или объявление не ушло в канал. Снимается
    /// только успешным чтением истории; до этого каждый reconnect и
    /// каждый тик keepalive повторяют чтение, а не теряют объявление.
    announce_history_pending: AtomicBool,
    /// Счётчики keepalive-событий для сводки раз в 30 мин вместо
    /// строки на каждый батч.
    keepalive_log: Mutex<KeepaliveLog>,
}

/// Метка объявления в начале сообщения ассистента: `[announce] текст`.
/// Любой агент Muse, написавший такое сообщение в выбранный чат,
/// заставит колонку произнести текст и слушать ответ.
pub const ANNOUNCE_MARKER: &str = "[announce]";

pub fn parse_announce(text: &str) -> Option<String> {
    let rest = text.trim_start().strip_prefix(ANNOUNCE_MARKER)?;
    // После метки — пробел или перевод строки, иначе это не метка.
    if !rest.is_empty() && !rest.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    let text: String = rest.trim().chars().take(600).collect();
    if text.is_empty() { None } else { Some(text) }
}

/// Из событий подписки: финальные сообщения ассистента с меткой.
/// Только delta.message_done / message.assistant — сообщения
/// пользователя (message.user) и дельты не считаются.
pub fn announce_candidates(events: &[Value]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for event in events {
        let (name, payload) = (event["event"].as_str().unwrap_or(""), &event["payload"]);
        let text = match name {
            "delta.message_done" => payload["content"].as_str(),
            "message.assistant" => payload["text"].as_str().or_else(|| payload["content"].as_str()),
            _ => None,
        };
        let Some(text) = text else { continue };
        let Some(announce) = parse_announce(text) else { continue };
        let id = event["message_id"].as_str()
            .or_else(|| payload["message_id"].as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("text:{text}"));
        out.push((id, announce));
    }
    out
}

type LoginDriver = NativeLogin<HttpsAuthTransport, VecEventSink>;

impl Muse {
    pub fn new(data_dir: PathBuf) -> Self {
        let announced = read_json(&data_dir.join(STATE_FILE))
            .and_then(|v| v["announced_ids"].as_array().cloned())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default();
        Muse {
            data_dir,
            client: Mutex::new(None),
            login: Mutex::new(None),
            announce_tx: Mutex::new(None),
            announce_enabled: Arc::new(AtomicBool::new(true)),
            announced: Mutex::new(AnnouncedIds::from_saved(announced)),
            announce_baseline_done: AtomicBool::new(false),
            announce_history_pending: AtomicBool::new(false),
            keepalive_log: Mutex::new(KeepaliveLog::default()),
        }
    }

    pub fn set_announce_sink(&self, tx: mpsc::Sender<String>, enabled: Arc<AtomicBool>) {
        // Общий флаг с main: настройка меняется через configure.
        self.announce_enabled.store(enabled.load(Ordering::Relaxed), Ordering::Relaxed);
        *self.announce_tx.lock().unwrap() = Some(tx);
        // main держит тот же Arc через announce_flag().
    }

    pub fn announce_flag(&self) -> Arc<AtomicBool> {
        self.announce_enabled.clone()
    }

    fn scan_announce(&self, events: &[Value]) {
        self.emit_announces(announce_candidates(events), true);
    }

    /// Подписка в фоне не доставляет сообщения чата (живой тест 1.3.1:
    /// только model_lock/agent.status), поэтому keepalive опрашивает
    /// историю выбранного чата. Первый успешный опрос — базовая линия:
    /// старые метки помечаются виденными и не произносятся.
    ///
    /// Неудачный опрос и смерть keepalive ставят announce_history_pending:
    /// чтение повторяется широким окном на следующем тике и сразу после
    /// reconnect (warmup_blocking), пока не удастся, — объявление из
    /// окна обрыва не теряется. Уже произнесённые отсекает дедуп по
    /// message_id, поэтому перечитывание повторов не даёт.
    fn scan_announce_history(&self, client: &mut LiveClient) {
        if !self.announce_enabled.load(Ordering::Relaxed) { return; }
        let Some(chat_id) = self.chat_id() else { return };
        let retry_pending = self.announce_history_pending.load(Ordering::Relaxed);
        let messages = match client.history(&chat_id, announce_history_limit(retry_pending)) {
            Ok(m) => m,
            Err(e) => {
                self.announce_history_pending.store(true, Ordering::Relaxed);
                eprintln!(
                    "[muse] announce history failed kind={}, will re-read after reconnect",
                    e.kind
                );
                return;
            }
        };
        // История прочитана: долг перечитывания закрыт. Если ниже
        // объявление не уйдёт в канал, emit_announces вернёт долг.
        self.announce_history_pending.store(false, Ordering::Relaxed);
        let baseline = !self.announce_baseline_done.swap(true, Ordering::Relaxed);
        let candidates: Vec<(String,String)> = messages.iter()
            .filter(|m| m.role=="assistant" && !m.is_streaming)
            .filter_map(|m| parse_announce(&m.text).map(|t| (m.message_id.clone().unwrap_or_else(|| format!("text:{}", m.text)), t)))
            .collect();
        if baseline && !candidates.is_empty() {
            eprintln!("[muse] announce baseline: {} old marker(s) skipped", candidates.len());
        } else if retry_pending {
            eprintln!(
                "[muse] announce history re-read ok candidates={}",
                candidates.len()
            );
        }
        self.emit_announces(candidates, !baseline);
    }

    fn emit_announces(&self, candidates: Vec<(String,String)>, speak: bool) {
        if !self.announce_enabled.load(Ordering::Relaxed) {
            return;
        }
        for (id, text) in candidates {
            {
                let mut seen = self.announced.lock().unwrap();
                if !seen.insert(id.clone()) {
                    continue;
                }
                let keep = seen.as_vec();
                save_state(&self.state_path(), |v| v["announced_ids"] = json!(keep));
            }
            if !speak { continue; }
            eprintln!("[muse] announce marker chars={}", text.len());
            let sent = match self.announce_tx.lock().unwrap().as_ref() {
                Some(tx) => tx.send(text).is_ok(),
                None => false,
            };
            if !sent {
                // Не помечаем произнесённым то, что не ушло в канал:
                // снимаем id из дедупа и ставим долг перечитывания
                // истории, следующий опрос попробует ещё раз.
                eprintln!("[muse] announce channel closed, will retry from history");
                let mut seen = self.announced.lock().unwrap();
                seen.remove(&id);
                let keep = seen.as_vec();
                save_state(&self.state_path(), |v| v["announced_ids"] = json!(keep));
                self.announce_history_pending.store(true, Ordering::Relaxed);
            }
        }
    }

    fn session_path(&self) -> PathBuf {
        self.data_dir.join(SESSION_FILE)
    }
    fn state_path(&self) -> PathBuf {
        self.data_dir.join(STATE_FILE)
    }

    pub fn logged_in(&self) -> bool {
        read_json(&self.session_path())
            .and_then(|v| v["hatch_sess"].as_str().map(|s| !s.is_empty()))
            .unwrap_or(false)
    }

    pub fn chat_title(&self) -> String {
        read_json(&self.state_path())
            .and_then(|v| v["chat_title"].as_str().map(str::to_string))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Колонка".into())
    }


    /// Список чатов аккаунта для кнопки «Выбрать чат» (блокирующе).
    /// Главный чат — с пустым id, как в sessions.list.
    pub fn list_chats_blocking(&self) -> Result<Vec<(String, String)>, String> {
        let cookie = self.cookie().ok_or("Сначала войдите в Muse кнопкой «Войти в Muse».")?;
        let mut guard = self.client.lock().unwrap();
        if guard.is_none() {
            *guard = Some(self.connect(cookie).map_err(|e| connect_error_text(&e))?);
        }
        let rows = guard.as_mut().unwrap().sessions().map_err(|e| {
            *guard = None;
            format!("Не удалось получить список чатов: {} на этапе {}.", e.kind, e.stage)
        })?;
        let mut out: Vec<(String, String)> = Vec::new();
        if rows.iter().any(|r| r.is_primary) {
            out.push((String::new(), "Главный чат".into()));
        }
        for row in rows.iter().filter(|r| !r.is_primary && !r.archived && !r.session_id.is_empty()) {
            let title = if row.title.trim().is_empty() { "Без названия".into() } else { row.title.clone() };
            out.push((row.session_id.clone(), title));
            if out.len() >= 98 {
                break;
            }
        }
        Ok(out)
    }

    /// Сохранить выбор чата. Пустой id = главный чат; "__new__" = новый
    /// отдельный чат (создастся при первом обращении).
    pub fn select_chat(&self, id: &str, title: &str) -> String {
        if id == "__new__" {
            save_state(&self.state_path(), |v| {
                if let Some(obj) = v.as_object_mut() {
                    obj.remove("chat_session_id");
                    obj.remove("chat_title");
                    obj.remove("chat_setting_title");
                }
            });
            return "Выбран новый отдельный чат «Колонка»: создастся при первом обращении.".into();
        }
        save_state(&self.state_path(), |v| {
            v["chat_session_id"] = json!(id);
            v["chat_title"] = json!(title);
            if let Some(obj) = v.as_object_mut() {
                obj.remove("chat_setting_title");
            }
        });
        format!("Чат выбран: «{title}». Вопросы с колонки будут уходить в него.")
    }

    pub fn logout(&self) -> String {
        *self.client.lock().unwrap() = None;
        *self.login.lock().unwrap() = None;
        let _ = std::fs::remove_file(self.session_path());
        save_state(&self.state_path(), |v| {
            if let Some(obj) = v.as_object_mut() {
                obj.remove("chat_session_id");
                obj.remove("chat_title");
                obj.remove("chat_setting_title");
            }
        });
        eprintln!("[muse] muse logout");
        "Вышли из Muse, сессия удалена с колонки.".into()
    }

    // ---------------------------------------------------------- логин

    fn new_driver(&self) -> LoginDriver {
        let session_path = self.session_path();
        let device = device_id(&self.state_path());
        // live_environment строит UA Windows-клиента 7.19 — тот же путь,
        // что доказан живьём в MuseRustApp; колонка представляется им же.
        let env = live_environment(device, 10, 0, 26100, "uk_UA");
        let provision = ProvisionConfig {
            user_agent: Some(env.user_agent.clone()),
            ..ProvisionConfig::default()
        };
        let mut api = HatchAuthApi::new(env, HttpsAuthTransport, VecEventSink::default());
        // Панельный шаг ограничен 21 с ядром: ужимаем per-request таймауты
        // драйвера (дефолты 15/30 с в один шаг с несколькими запросами не влезут).
        api.environment.timeouts.start = Duration::from_secs(8);
        api.environment.timeouts.standard = Duration::from_secs(10);
        api.environment.timeouts.sso_account_info = Duration::from_secs(8);
        api.password_encryptor = password_encryptor();
        let host = LoginHost {
            seal_session: Box::new(move |session: &ProvisionedSession| {
                if session.cookie_name != "hatch_sess"
                    || session.cookie_value.is_empty()
                    || session.cookie_value.chars().any(|c| c == ';' || c.is_whitespace() || c.is_control())
                {
                    return Err("session_cookie_shape".to_string());
                }
                let body = json!({
                    "hatch_sess": session.cookie_value,
                    "strategy": session.strategy,
                    "saved_at_ms": now_ms(),
                });
                write_private(&session_path, body.to_string().as_bytes())
            }),
            store_credentials: Box::new(|credentials: &HatchAuthCredentials| {
                // Refresh-лестница пока не wired; credentials не сохраняем,
                // чтобы не держать лишние секреты на колонке.
                let _ = credentials;
                Ok(())
            }),
            new_guid: Box::new(new_guid),
            now_ms: Box::new(now_ms),
        };
        NativeLogin::new(api, host, provision, Some("UA".to_string()))
    }

    /// Один шаг panel.action логина. step/value — из промпта панели;
    /// пустой step = первый клик «Войти в Muse» (новый драйвер).
    /// Возвращает JSON ответа панели: {message} и/или {prompt}.
    pub fn login_step(&self, step: &str, value: &str) -> Value {
        let mut guard = self.login.lock().unwrap();
        if step.is_empty() || guard.is_none() {
            *guard = Some(self.new_driver());
            if step.is_empty() {
                return view_prompt(&guard.as_ref().unwrap().view(), None);
            }
        }
        let driver = guard.as_mut().unwrap();
        let result: Result<LoginView, LoginError> = match step {
            "contact" => driver.submit_contact(value.trim()),
            "otp" => driver.submit_otp(value.trim()),
            "otp_password" => driver.use_password_instead(),
            "otp_resend" => driver.resend_otp(),
            "password" => driver.submit_password(value),
            "two-factor-select" => {
                driver.choose_two_factor_method(value.trim().parse().unwrap_or(usize::MAX))
            }
            "two-factor-code" => driver.submit_two_factor_code(value.trim()),
            "two-factor-resend" => driver.resend_two_factor_code(),
            "select-account" => {
                driver.choose_account(value.trim().parse().unwrap_or(usize::MAX))
            }
            _ => return json!({"message": "Неизвестный шаг входа, начните заново кнопкой «Войти в Muse»."}),
        };
        match result {
            Ok(view) => {
                eprintln!("[muse] muse login step={}", view.step_name());
                if matches!(view, LoginView::Done { .. }) {
                    *guard = None;
                    *self.client.lock().unwrap() = None;
                }
                view_prompt(&view, None)
            }
            Err(error) => {
                eprintln!("[muse] muse login error step={} category={}", error.step, error.category);
                let note = login_error_text(&error);
                view_prompt(&driver.view(), Some(&note))
            }
        }
    }

    // ---------------------------------------------------------- ask

    fn connect(&self, cookie: String) -> Result<LiveClient, SpikeError> {
        let nonce = fresh_nonce().map_err(|e| SpikeError {
            kind: "randomness",
            stage: "connect",
            message: e.to_string(),
            steps: Vec::new(),
        })?;
        let request_id = fresh_request_id().map_err(|e| SpikeError {
            kind: "randomness",
            stage: "connect",
            message: e.to_string(),
            steps: Vec::new(),
        })?;
        let config = SpikeConfig {
            bff_base: muse_spike::live::LIVE_BFF_BASE.to_string(),
            session_cookie: cookie,
            live: true,
            nonce,
            request_id,
            any_host: false,
            sleep_mode: muse_spike::SleepMode::Real,
            now_ms: now_ms(),
            // Read-таймаут на кадр: агент может думать долго, но кадры
            // подписки/tool-событий идут; 120 с тишины = мёртвый транспорт.
            timeout: Duration::from_secs(120),
            ..SpikeConfig::default()
        };
        LiveClient::connect(&config)
    }

    fn cookie(&self) -> Option<String> {
        read_json(&self.session_path())
            .and_then(|v| v["hatch_sess"].as_str().map(str::to_string))
            .filter(|s| !s.is_empty())
    }

    fn chat_id(&self) -> Option<String> {
        read_json(&self.state_path())
            .and_then(|v| v["chat_session_id"].as_str().map(str::to_string))
            .filter(|s| !s.is_empty())
    }

    /// Постоянный коннект: подключиться заранее (старт плагина, после
    /// логина), чтобы вопрос не ждал подключение (живьём 16 с).
    /// Блокирующий, вызывать из отдельного потока/spawn_blocking.
    pub fn warmup_blocking(&self) {
        let Some(cookie) = self.cookie() else { return };
        let mut guard = self.client.lock().unwrap();
        if guard.is_some() {
            return;
        }
        let started = Instant::now();
        match self.connect(cookie) {
            Ok(mut client) => {
                if let Some(chat_id) = self.chat_id() {
                    match client.resubscribe(&chat_id) {
                        Ok((sent, _)) => eprintln!("[muse] muse warmup resubscribe sent={sent}"),
                        Err(e) => eprintln!("[muse] muse warmup resubscribe failed kind={}", e.kind),
                    }
                }
                eprintln!("[muse] muse warmup connected in {} ms", started.elapsed().as_millis());
                // Сразу после (пере)подключения перечитываем историю
                // ради [announce], не дожидаясь следующего тика
                // keepalive: объявление, пришедшее во время обрыва или
                // при упавшем опросе истории, произносится сейчас
                // (широкое окно при announce_history_pending, дедуп
                // отсекает уже произнесённые). На первом подключении
                // это же чтение — базовая линия старых меток.
                self.scan_announce_history(&mut client);
                *guard = Some(client);
            }
            Err(e) => {
                eprintln!("[muse] muse warmup failed kind={} stage={}", e.kind, e.stage);
            }
        }
    }

    /// Один тик держателя коннекта: нет клиента — подключиться; есть —
    /// короткий poll подписки (keepalive + проверка живости), умер —
    /// сбросить и переподключиться сразу. Во время ask ждёт на мьютексе.
    pub fn keepalive_blocking(&self) {
        {
            let mut guard = self.client.lock().unwrap();
            if let Some(client) = guard.as_mut() {
                match client.poll_thread_events(300) {
                    Ok((events, _)) => {
                        self.scan_announce(&events);
                        self.scan_announce_history(client);
                        // Не строка на батч: счётчики + сводка раз в
                        // 30 мин (см. KeepaliveLog).
                        let names: Vec<Option<&str>> =
                            events.iter().map(|e| e["event"].as_str()).collect();
                        if let Some(summary) = self
                            .keepalive_log
                            .lock()
                            .unwrap()
                            .observe(&names, Instant::now())
                        {
                            eprintln!("{summary}");
                        }
                        return;
                    }
                    Err(e) => {
                        if let Some(summary) = self.keepalive_log.lock().unwrap().flush() {
                            eprintln!("{summary}");
                        }
                        eprintln!("[muse] muse keepalive dead kind={} stage={}, reconnect", e.kind, e.stage);
                        // Окно обрыва: [announce] мог прийти, пока
                        // коннекта не было. Долг перечитывания истории
                        // широким окном — warmup ниже закроет его сразу
                        // после reconnect, а если reconnect или чтение
                        // упадут, долг останется до следующего тика.
                        self.announce_history_pending.store(true, Ordering::Relaxed);
                        *guard = None;
                    }
                }
            }
        }
        self.warmup_blocking();
    }

    /// Блокирующий roundtrip. Вызывать только из spawn_blocking.
    /// Возвращает текст для произношения (ошибки — тоже честным текстом).
    /// Как ask_blocking, но с потолком ожидания (llm.chat ядра — 30 с)
    /// и необязательным названием чата из настройки плагина: если задано
    /// и отличается от выбранного кнопкой, чат ищется по названию.
    pub fn ask_blocking_capped(&self, text: &str, cap: Duration, chat_setting: &str) -> String {
        let started = Instant::now();
        let Some(cookie) = read_json(&self.session_path())
            .and_then(|v| v["hatch_sess"].as_str().map(str::to_string))
            .filter(|s| !s.is_empty())
        else {
            return NOT_CONNECTED.into();
        };
        // Отдельный чат «Колонка»: id генерируем при первом обращении
        // (draft-сессия), серверный id из outcome сохраняем поверх.
        let state_path = self.state_path();
        // Ключ есть и пустой = главный чат; ключа нет = новый отдельный чат.
        let mut chat_id = match read_json(&state_path).and_then(|v| v["chat_session_id"].as_str().map(str::to_string)) {
            Some(id) => id,
            None => {
                let id = new_guid();
                save_state(&state_path, |v| v["chat_session_id"] = json!(id));
                id
            }
        };

        let mut guard = self.client.lock().unwrap();
        // Название чата из настройки: резолвим по списку один раз и кэшируем.
        let wanted = chat_setting.trim();
        if !wanted.is_empty()
            && read_json(&state_path).and_then(|v| v["chat_setting_title"].as_str().map(str::to_string)).as_deref() != Some(wanted)
        {
            if guard.is_none() {
                if let Ok(client) = self.connect(cookie.clone()) {
                    *guard = Some(client);
                }
            }
            if let Some(client) = guard.as_mut() {
                if let Ok(rows) = client.sessions() {
                    if let Some(row) = rows.iter().find(|r| r.title.trim().eq_ignore_ascii_case(wanted)) {
                        chat_id = row.session_id.clone();
                        let title = row.title.clone();
                        save_state(&state_path, |v| {
                            v["chat_session_id"] = json!(chat_id);
                            v["chat_title"] = json!(title);
                            v["chat_setting_title"] = json!(wanted);
                        });
                    } else {
                        eprintln!("[muse] chat from setting not found by title");
                    }
                }
            }
        }
        for attempt in 0..2 {
            if guard.is_none() {
                match self.connect(cookie.clone()) {
                    Ok(client) => {
                        eprintln!("[muse] muse connected in {} ms", started.elapsed().as_millis());
                        *guard = Some(client);
                    }
                    Err(e) => {
                        eprintln!("[muse] muse connect failed kind={} stage={}", e.kind, e.stage);
                        return connect_error_text(&e);
                    }
                }
            }
            let client = guard.as_mut().unwrap();
            match ask_once(self, client, &chat_id, text, &state_path, started, cap) {
                Ok(answer) => return answer,
                Err(e) => {
                    eprintln!(
                        "[muse] muse ask failed attempt={attempt} kind={} stage={} msg={}",
                        e.kind, e.stage, e.message
                    );
                    *guard = None;
                    if attempt == 1 || !is_transport_error(&e) {
                        return ask_error_text(&e);
                    }
                    // Транспорт умер (сессия/сокет) — один реконнект и повтор.
                    // Если сообщение успело уйти, повтор даст дубль в чате;
                    // ask_once различает это по флагу sent в kind.
                    if e.kind == "ask_sent_unknown" {
                        return "Сообщение ушло в Muse, но ответ не дошёл. Спросите ещё раз.".into();
                    }
                    chat_id = read_json(&state_path)
                        .and_then(|v| v["chat_session_id"].as_str().map(str::to_string))
                        .unwrap_or(chat_id);
                }
            }
        }
        "Muse не ответил.".into()
    }
}

fn is_transport_error(e: &SpikeError) -> bool {
    matches!(e.kind, "ws" | "http" | "noise" | "reset_received" | "ask_sent_unknown" | "foreign_frame_flood_stop")
}

fn connect_error_text(e: &SpikeError) -> String {
    if e.message.contains("401") || e.kind.contains("auth") || e.stage.contains("auth") {
        "Сессия Muse истекла. Войдите заново в настройках плагина.".into()
    } else {
        format!("Не удалось подключиться к Muse: {} на этапе {}.", e.kind, e.stage)
    }
}

fn ask_error_text(e: &SpikeError) -> String {
    format!("Muse не ответил: {} на этапе {}.", e.kind, e.stage)
}

fn login_error_text(error: &LoginError) -> String {
    match error.category {
        "network" => "Сеть недоступна, попробуйте ещё раз.".into(),
        _ if error.retryable_by_owner => {
            "Не подошло, проверьте ввод и попробуйте ещё раз.".into()
        }
        other => format!("Вход не удался ({other}). Начните заново кнопкой «Войти в Muse»."),
    }
}

/// Привести ответ panel.action к форме, которую принимает ядро
/// (checked_reply в jarvis/core/src/plugins/card.rs): message <= 500 знаков,
/// prompt.step — valid_id (2..=32, [a-z0-9-], подчёркивания запрещены),
/// prompt.label и label опций <= 120 знаков, options только у select.
pub fn sanitize_panel_reply(mut value: Value) -> Value {
    fn trunc(s: &str, max: usize) -> String {
        s.chars().take(max).collect()
    }
    if let Some(message) = value.get("message").and_then(Value::as_str) {
        let message = trunc(message, 500);
        value["message"] = json!(message);
    }
    if let Some(prompt) = value.get_mut("prompt") {
        if let Some(step) = prompt.get("step").and_then(Value::as_str) {
            let step: String = step
                .chars()
                .map(|c| if c == '_' { '-' } else { c })
                .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                .take(32)
                .collect();
            prompt["step"] = json!(step);
        }
        if let Some(label) = prompt.get("label").and_then(Value::as_str) {
            let label = trunc(label, 120);
            prompt["label"] = json!(label);
        }
        let is_select = prompt.get("type").and_then(Value::as_str) == Some("select");
        if is_select {
            if let Some(options) = prompt.get_mut("options").and_then(Value::as_array_mut) {
                options.truncate(100);
                for option in options.iter_mut() {
                    if let Some(label) = option.get("label").and_then(Value::as_str) {
                        let label = trunc(label, 120);
                        option["label"] = json!(label);
                    }
                }
            }
        } else if let Some(obj) = prompt.as_object_mut() {
            obj.remove("options");
        }
    }
    value
}

/// LoginView -> ответ панели {message?, prompt?}.
fn view_prompt(view: &LoginView, note: Option<&str>) -> Value {
    let prompt = |step: &str, kind: &str, label: String| {
        json!({"prompt": {"step": step, "type": kind, "label": label}})
    };
    let mut out = match view {
        LoginView::Contact => prompt("contact", "text", "Email или телефон аккаунта Muse".into()),
        LoginView::Otp { password_login_available, .. } => {
            if *password_login_available {
                json!({"prompt": {"step": "otp", "type": "select",
                    "label": "Код отправлен на почту. Введите его следующим шагом или выберите пароль",
                    "options": [
                        {"value": "code", "label": "Ввести код"},
                        {"value": "password", "label": "Войти по паролю"},
                        {"value": "resend", "label": "Отправить код ещё раз"}
                    ]}})
            } else {
                prompt("otp", "password", "Код из письма на почту".into())
            }
        }
        LoginView::Password => prompt("password", "password", "Пароль аккаунта Muse".into()),
        LoginView::TwoFactorSelect { methods } => {
            let options: Vec<Value> = methods
                .iter()
                .enumerate()
                .map(|(i, m)| {
                    // Все способы сервера: SMS, TOTP, recovery code, admin, ключ.
                    let base = match m.method_type {
                        "Sms" => "Код из SMS".to_string(),
                        "Totp" => "Код из приложения-аутентификатора".to_string(),
                        "RecoveryCodes" => "Резервный код (recovery code)".to_string(),
                        "AdminCodes" => "Код администратора".to_string(),
                        "SecurityKey" => "Ключ безопасности".to_string(),
                        _ => m.label.clone(),
                    };
                    let label = match &m.display_contact_point {
                        Some(contact) => format!("{base} ({contact})"),
                        None => base,
                    };
                    json!({"value": i.to_string(), "label": label})
                })
                .collect();
            json!({"prompt": {"step": "two-factor-select", "type": "select",
                "label": "Способ подтверждения", "options": options}})
        }
        LoginView::TwoFactorCode { method_type, label, .. } => {
            prompt("two-factor-code", "password", match *method_type {
                "RecoveryCodes" => "Резервный код (recovery code)".to_string(),
                "Sms" => format!("Код из SMS: {label}"),
                "Totp" => "Код из приложения-аутентификатора".to_string(),
                _ => format!("Код подтверждения: {label}"),
            })
        }
        LoginView::SelectAccount { labels } => {
            let options: Vec<Value> = labels
                .iter()
                .enumerate()
                .map(|(i, label)| json!({"value": i.to_string(), "label": label}))
                .collect();
            json!({"prompt": {"step": "select-account", "type": "select",
                "label": "Выберите аккаунт", "options": options}})
        }
        LoginView::Done { .. } => {
            json!({"message": "Готово, вход в Muse выполнен. Теперь выберите Muse в «Своём пайплайне» (шаг 2) — кнопка «Как включить в Своём пайплайне» подскажет."})
        }
        LoginView::Stopped(stop) => {
            json!({"message": format!("Вход остановлен: {}. Попробуйте ещё раз или войдите с телефона/ПК.", stop.name())})
        }
    };
    if let Some(note) = note {
        out["message"] = json!(note);
    }
    sanitize_panel_reply(out)
}

/// OTP-шаг с выбором: панельный select возвращает code/password/resend,
/// дальше нужен отдельный промпт ввода. Обрабатывается в main до драйвера.
pub fn otp_choice_prompt(choice: &str) -> Option<Value> {
    match choice {
        "code" => Some(sanitize_panel_reply(json!({"prompt": {"step": "otp", "type": "password", "label": "Код из письма на почту"}}))),
        _ => None,
    }
}

struct Collector {
    /// Предложения по мере дельт: номера, дедуп, сверка с финалом.
    queue: crate::sentences::SentenceQueue,
    first_sentence_at: Option<Duration>,
    text: String,
    final_text: Option<String>,
    assistant_id: Option<String>,
    first_token_at: Option<Duration>,
    done: bool,
    events: usize,
}

impl Collector {
    fn new() -> Self {
        Collector { queue: crate::sentences::SentenceQueue::new(), first_sentence_at: None, text: String::new(), final_text: None, assistant_id: None, first_token_at: None, done: false, events: 0 }
    }

    fn feed(&mut self, events: &[Value], started: Instant) {
        for event in events {
            let name = event["event"].as_str().unwrap_or("");
            let payload = &event["payload"];
            match name {
                "delta.message_start" => {
                    if self.assistant_id.is_none() {
                        self.assistant_id = event["message_id"].as_str().map(str::to_string);
                    }
                }
                "delta.text_append" => {
                    if let Some(delta) = payload["text"].as_str().filter(|s| !s.is_empty()) {
                        if self.first_token_at.is_none() {
                            self.first_token_at = Some(started.elapsed());
                            eprintln!("[muse] muse first token {} ms", started.elapsed().as_millis());
                        }
                        self.text.push_str(delta);
                        self.events += 1;
                        let fresh = self.queue.push_delta(delta);
                        if self.first_sentence_at.is_none() && !fresh.is_empty() {
                            self.first_sentence_at = Some(started.elapsed());
                            eprintln!(
                                "[muse] muse first sentence ready {} ms seq={}",
                                started.elapsed().as_millis(),
                                fresh[0].seq
                            );
                        }
                    }
                }
                "delta.message_done" => {
                    if let Some(content) = payload["content"].as_str().filter(|s| !s.trim().is_empty()) {
                        self.queue.reconcile_final(&speech_text(content));
                        self.final_text = Some(content.to_string());
                    }
                    self.done = true;
                }
                "message.assistant" => {
                    if let Some(content) = payload["text"].as_str().filter(|s| !s.trim().is_empty()) {
                        if self.first_token_at.is_none() {
                            self.first_token_at = Some(started.elapsed());
                        }
                        self.queue.reconcile_final(&speech_text(content));
                        self.final_text = Some(content.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    fn answer(&self) -> String {
        let raw = self.final_text.clone().unwrap_or_else(|| self.text.clone());
        speech_text(&raw)
    }

    /// На потолке ожидания: только завершённые предложения из очереди,
    /// без обрезка посреди слова. None — завершённых предложений нет.
    fn complete_sentences_answer(&self) -> Option<String> {
        if self.queue.ready().is_empty() || !self.queue.is_contiguous() {
            return None;
        }
        let joined = self.queue.joined();
        if self.queue.tail().is_empty() {
            Some(speech_text(&joined))
        } else {
            Some(format!("{} Дальше — в чате «Колонка».", speech_text(&joined)))
        }
    }
}

/// Текст для произношения: срезать markdown-шум, ограничить длину.
pub fn speech_text(raw: &str) -> String {
    let mut out = String::new();
    let mut in_fence = false;
    for line in raw.lines() {
        let line = line.trim_end();
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let cleaned = line
            .trim_start_matches(['#', '>', '-', '*', ' '])
            .replace("**", "")
            .replace('`', "");
        if !cleaned.trim().is_empty() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(cleaned.trim());
        }
    }
    let out = out.trim().to_string();
    if out.chars().count() > 3500 {
        let cut: String = out.chars().take(3500).collect();
        format!("{cut}… Дальше — в чате «Колонка».")
    } else if out.is_empty() {
        "Muse ответил пустым сообщением.".into()
    } else {
        out
    }
}

fn ask_once(
    muse: &Muse,
    client: &mut LiveClient,
    chat_id: &str,
    text: &str,
    state_path: &Path,
    started: Instant,
    cap: Duration,
) -> Result<String, SpikeError> {
    // Подписка на наш чат (route = session_id), старые события сбросить.
    // Свежий draft-чат сервер ещё не знает: resubscribe падает protocol,
    // history baseline — call_http_error_stop (живой лог 0.5.0, первый
    // вопрос после смены id плагина). Чат создаётся отправкой, поэтому
    // после send подписку повторяем — иначе дельт не будет и ответ
    // пойдёт медленным путём через историю.
    let mut subscribed = match client.resubscribe(chat_id) {
        Ok((sent, state)) => {
            eprintln!(
                "[muse] muse resubscribe sent={sent} generation={} ack_session={}",
                state.generation,
                client.subscribe_ack().and_then(|a| a.session_id).is_some()
            );
            true
        }
        Err(e) => {
            eprintln!("[muse] muse resubscribe failed kind={} stage={}", e.kind, e.stage);
            false
        }
    };
    let _ = client.drain_thread_events();
    // База для запасного пути через историю: какие ответы ассистента уже были.
    let baseline = assistant_baseline(client, chat_id);
    let sent_at_ms = now_ms();

    let draft = SendDraft {
        session_id: chat_id.to_string(),
        // Фраза пользователя уходит агенту как есть, без служебных приписок:
        // эмоцию для дисплея плагин определяет эвристикой по тексту ответа.
        text: text.to_string(),
        timezone: Some("Europe/Kyiv".into()),
        node_id: Some(device_id(state_path)),
    };
    let outcome = client.send_message(&draft).map_err(|mut e| {
        // Ошибка после отправки: повтор мог бы продублировать сообщение.
        if is_transport_error(&e) && e.kind != "foreign_frame_flood_stop" {
            e.kind = "ask_sent_unknown";
        }
        e
    })?;
    eprintln!(
        "[muse] muse sent acked={} done={} records={} events={:?} delta_len={} session_id={} message_id={} {} ms",
        outcome.acked,
        outcome.done,
        outcome.records,
        outcome.event_names,
        outcome.delta_text.len(),
        outcome.session_id.is_some(),
        outcome.message_id.is_some(),
        started.elapsed().as_millis()
    );
    let mut effective_chat_id = chat_id.to_string();
    if let Some(server_id) = outcome.session_id.clone().filter(|s| !s.is_empty()) {
        if server_id != chat_id {
            save_state(state_path, |v| v["chat_session_id"] = json!(server_id));
            effective_chat_id = server_id;
            subscribed = false;
        }
    }
    if !subscribed {
        // Чат теперь существует на сервере — подписка должна встать,
        // дельты ответа пойдут стримом, а не через историю.
        match client.resubscribe(&effective_chat_id) {
            Ok((sent, _)) => eprintln!("[muse] muse resubscribe after send sent={sent}"),
            Err(e) => eprintln!(
                "[muse] muse resubscribe after send failed kind={} stage={}",
                e.kind, e.stage
            ),
        }
    }

    let mut collector = Collector::new();
    if !outcome.delta_text.trim().is_empty() {
        collector.queue.push_delta(&outcome.delta_text);
        collector.text = outcome.delta_text.clone();
        collector.first_token_at = Some(started.elapsed());
    }
    if outcome.done && !collector.text.trim().is_empty() {
        eprintln!("[muse] muse answer from stream body {} ms", started.elapsed().as_millis());
        return Ok(collector.answer());
    }

    // Ответ агента приходит delta-событиями подписки; поллим до message_done.
    // Если событий нет, запасной путь — chat.history: ответ в чате есть
    // даже когда подписка молчит (живой тест 0.3.1).
    let mut last_event_at = Instant::now();
    let mut last_history_at: Option<Instant> = None;
    let mut history_stability = HistoryStability::new();
    let mut seen_event_names: Vec<String> = Vec::new();
    loop {
        if started.elapsed() > cap {
            eprintln!("[muse] muse ask cap reached text_len={}", collector.text.len());
            if collector.text.trim().is_empty() && collector.final_text.is_none() {
                return Ok("Muse не успел ответить вовремя, задача продолжается в чате. Спросите ещё раз чуть позже.".into());
            }
            {
                if let Some(answer) = collector.complete_sentences_answer() {
                    eprintln!(
                        "[muse] muse cap: complete sentences={} first_sentence_ms={:?}",
                        collector.queue.ready().len(),
                        collector.first_sentence_at.map(|d| d.as_millis())
                    );
                    return Ok(answer);
                }
            }
            return Ok(collector.answer());
        }
        let (events, _dropped) = client.poll_thread_events(500)?;
        muse.scan_announce(&events);
        if !events.is_empty() {
            last_event_at = Instant::now();
            for event in &events {
                if let Some(name) = event["event"].as_str() {
                    if !seen_event_names.iter().any(|n| n == name) {
                        seen_event_names.push(name.to_string());
                        eprintln!("[muse] muse event {name}");
                    }
                }
            }
            collector.feed(&events, started);
            if collector.done {
                eprintln!(
                    "[muse] muse answer done first_token_ms={:?} first_sentence_ms={:?} sentences={} total_ms={} text_len={}",
                    collector.first_token_at.map(|d| d.as_millis()),
                    collector.first_sentence_at.map(|d| d.as_millis()),
                    collector.queue.ready().len(),
                    started.elapsed().as_millis(),
                    collector.answer().len()
                );
                return Ok(collector.answer());
            }
        } else if (collector.final_text.is_some() && last_event_at.elapsed() > IDLE_DONE)
            || (!collector.text.trim().is_empty()
                && last_event_at.elapsed() > IDLE_DONE_DELTA_ONLY)
        {
            eprintln!("[muse] muse answer idle-done total_ms={}", started.elapsed().as_millis());
            return Ok(collector.answer());
        }
        // Запасной путь — только когда дельт подписки нет вообще: если
        // дельты пошли, финал определяют они (message_done/idle), история
        // растущий текст не перехватывает.
        let history_due = started.elapsed() > HISTORY_FALLBACK_AFTER
            && last_history_at.is_none_or(|at| at.elapsed() > HISTORY_POLL_EVERY);
        if history_due && !collector.done && collector.first_token_at.is_none() {
            last_history_at = Some(Instant::now());
            if let Some(candidate) =
                history_answer(client, &effective_chat_id, &baseline, sent_at_ms)
            {
                if candidate.is_streaming {
                    eprintln!(
                        "[muse] muse history streaming text_len={}, wait",
                        candidate.text.len()
                    );
                }
                if let Some(answer) = history_stability.observe(&candidate, Instant::now()) {
                    eprintln!(
                        "[muse] muse answer from history total_ms={} text_len={}",
                        started.elapsed().as_millis(),
                        answer.len()
                    );
                    return Ok(speech_text(&answer));
                }
            } else {
                history_stability.reset();
            }
        }
    }
}

/// Id и тексты ответов ассистента до отправки — чтобы история не отдала
/// прошлый ответ за новый.
fn assistant_baseline(client: &mut LiveClient, chat_id: &str) -> Vec<String> {
    match client.history(chat_id, 10) {
        Ok(messages) => messages
            .iter()
            .filter(|m| m.role == "assistant")
            .map(|m| m.message_id.clone().unwrap_or_else(|| m.text.clone()))
            .collect(),
        Err(e) => {
            eprintln!("[muse] muse history baseline failed kind={}", e.kind);
            Vec::new()
        }
    }
}

struct HistoryCandidate {
    text: String,
    is_streaming: bool,
}

/// Стабилизация ответа из истории: финал — только тот же не-streaming
/// текст, продержавшийся HISTORY_STABLE_FOR на повторных опросах.
struct HistoryStability {
    text: Option<String>,
    since: Option<Instant>,
}

impl HistoryStability {
    fn new() -> Self {
        HistoryStability { text: None, since: None }
    }
    fn reset(&mut self) {
        self.text = None;
        self.since = None;
    }
    fn observe(&mut self, candidate: &HistoryCandidate, now: Instant) -> Option<String> {
        if candidate.is_streaming {
            self.reset();
            return None;
        }
        if self.text.as_deref() == Some(candidate.text.as_str()) {
            if self.since.is_some_and(|since| now.duration_since(since) >= HISTORY_STABLE_FOR) {
                return Some(candidate.text.clone());
            }
            return None;
        }
        self.text = Some(candidate.text.clone());
        self.since = Some(now);
        None
    }
}

/// Новый ответ ассистента из истории: не из базы и не старше отправки.
fn history_answer(
    client: &mut LiveClient,
    chat_id: &str,
    baseline: &[String],
    sent_at_ms: i64,
) -> Option<HistoryCandidate> {
    let messages = match client.history(chat_id, 10) {
        Ok(messages) => messages,
        Err(e) => {
            eprintln!("[muse] muse history failed kind={} stage={}", e.kind, e.stage);
            return None;
        }
    };
    pick_new_assistant(&messages, baseline, sent_at_ms)
}

fn pick_new_assistant(
    messages: &[muse_spike::HistoryMessage],
    baseline: &[String],
    sent_at_ms: i64,
) -> Option<HistoryCandidate> {
    messages
        .iter()
        .filter(|m| m.role == "assistant" && !m.text.trim().is_empty())
        .find(|m| {
            let key = m.message_id.clone().unwrap_or_else(|| m.text.clone());
            !baseline.contains(&key)
                && m.ts_ms.is_none_or(|ts| ts >= sent_at_ms - 10_000)
        })
        .map(|m| HistoryCandidate { text: m.text.clone(), is_streaming: m.is_streaming })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_log_summarizes_instead_of_logging_every_batch() {
        let mut log = KeepaliveLog::default();
        let t0 = Instant::now();
        // Батчи внутри окна — тишина, как бы много их ни было.
        for i in 0..63 {
            let at = t0 + Duration::from_secs(i * 3);
            assert!(log.observe(&[Some("agent.status")], at).is_none());
        }
        assert!(log
            .observe(&[Some("model_lock"), None], t0 + Duration::from_secs(200))
            .is_none());
        // Окно истекло — одна сводка со всеми счётчиками.
        let summary = log
            .observe(&[], t0 + KEEPALIVE_SUMMARY_EVERY)
            .expect("summary after window");
        assert!(summary.contains("batches=64"), "{summary}");
        assert!(summary.contains("events=65"), "{summary}");
        assert!(summary.contains("agent.statusx63"), "{summary}");
        assert!(summary.contains("model_lockx1"), "{summary}");
        assert!(summary.contains("<unnamed>x1"), "{summary}");
        // Следующее пустое окно — снова тишина, сводки без событий нет.
        assert!(log
            .observe(&[], t0 + KEEPALIVE_SUMMARY_EVERY * 2)
            .is_none());
    }

    #[test]
    fn keepalive_log_flush_on_reconnect() {
        let mut log = KeepaliveLog::default();
        let t0 = Instant::now();
        assert!(log.observe(&[Some("agent.status")], t0).is_none());
        let summary = log.flush().expect("flush with pending events");
        assert!(summary.contains("batches=1 events=1"), "{summary}");
        // Повторный flush и flush пустого лога молчат.
        assert!(log.flush().is_none());
        assert!(KeepaliveLog::default().flush().is_none());
    }

    #[test]
    fn speech_text_strips_markdown_and_fences() {
        let raw = "## Заголовок\n**Жирно** и `код`.\n```rust\nlet x = 1;\n```\n- пункт";
        assert_eq!(speech_text(raw), "Заголовок Жирно и код. пункт");
    }

    /// Живой тест 0.5.1: середина ответа пропала из озвучки. Стриминг
    /// обязан отдать каждое предложение ровно один раз и в порядке,
    /// как бы дельты ни резали текст, включая финальный остаток.

    #[test]
    fn collector_joins_deltas_and_final_wins() {
        let mut c = Collector::new();
        let started = Instant::now();
        c.feed(
            &[
                json!({"event": "delta.text_append", "payload": {"text": "При"}}),
                json!({"event": "delta.text_append", "payload": {"text": "вет"}}),
            ],
            started,
        );
        assert_eq!(c.answer(), "Привет");
        assert!(c.first_token_at.is_some());
        c.feed(
            &[json!({"event": "delta.message_done", "payload": {"content": "Привет!"}})],
            started,
        );
        assert!(c.done);
        assert_eq!(c.answer(), "Привет!");
    }

    /// Форма ответа panel.action по checked_reply ядра: step — valid_id
    /// ([a-z0-9-], без подчёркиваний), label <= 120, message <= 500,
    /// options только у select.
    #[test]
    fn panel_reply_matches_core_checked_reply() {
        fn valid_id(id: &str) -> bool {
            let b = id.as_bytes();
            (2..=32).contains(&b.len())
                && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
                && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        }
        fn check(value: &Value) {
            let message = value["message"].as_str().unwrap_or("");
            assert!(message.chars().count() <= 500);
            if let Some(prompt) = value.get("prompt") {
                assert!(valid_id(prompt["step"].as_str().unwrap()), "step: {prompt}");
                let label = prompt["label"].as_str().unwrap();
                assert!(!label.trim().is_empty() && label.chars().count() <= 120);
                let options = prompt.get("options").and_then(Value::as_array);
                if prompt["type"] == "select" {
                    let options = options.expect("select needs options");
                    assert!(!options.is_empty() && options.len() <= 100);
                    for o in options {
                        assert!(!o["value"].as_str().unwrap().is_empty());
                        assert!(o["label"].as_str().unwrap().chars().count() <= 120);
                    }
                } else {
                    assert!(options.is_none_or(|o| o.is_empty()));
                }
            } else {
                assert!(!message.trim().is_empty());
            }
        }
        // Все виды логина.
        check(&view_prompt(&LoginView::Contact, None));
        check(&view_prompt(&LoginView::Otp { password_login_available: true, code_sent: Some(true) }, None));
        check(&view_prompt(&LoginView::Otp { password_login_available: false, code_sent: Some(true) }, None));
        check(&view_prompt(&LoginView::Password, None));
        check(&view_prompt(&LoginView::SelectAccount { labels: vec!["a".into(), "б".repeat(200)] }, None));
        check(&otp_choice_prompt("code").unwrap());
        // Санитайзер чинит подчёркивания и длинные тексты.
        let fixed = sanitize_panel_reply(json!({
            "message": "я".repeat(600),
            "prompt": {"step": "two_factor_code", "type": "password",
                       "label": "я".repeat(200), "options": [{"value": "1", "label": "x"}]}
        }));
        check(&fixed);
        assert_eq!(fixed["prompt"]["step"], "two-factor-code");
    }

    #[test]
    fn history_fallback_skips_baseline_and_old() {
        let msg = |role: &str, text: &str, id: &str, ts: i64| muse_spike::HistoryMessage {
            role: role.into(),
            text: text.into(),
            message_id: Some(id.into()),
            seq: None,
            ts_ms: Some(ts),
            reaction: None,
            reaction_known: false,
            source: None,
            is_streaming: false,
            sort_seq_source: None,
            delivery: None,
            companion_full_message_ids: None,
            sxs: None,
            reply_to_message_id: None,
        };
        let baseline = vec!["old".to_string()];
        let messages = vec![
            msg("assistant", "новый ответ", "new", 100_000),
            msg("assistant", "старый ответ", "old", 90_000),
            msg("user", "вопрос", "u1", 99_000),
        ];
        assert_eq!(
            pick_new_assistant(&messages, &baseline, 95_000).map(|c| c.text).as_deref(),
            Some("новый ответ")
        );
        // Только старый ответ из базы — ничего.
        assert!(pick_new_assistant(&messages[1..], &baseline, 95_000).is_none());
        // Ответ старше отправки — не наш.
        assert!(pick_new_assistant(&messages, &baseline, 200_000).is_none());
    }

    #[test]
    fn history_partial_text_is_not_final() {
        // Живой тест 0.3.4: растущий ответ из истории не отдаётся финалом.
        let mut stability = HistoryStability::new();
        let t0 = Instant::now();
        let partial = HistoryCandidate { text: "Ответ дви".into(), is_streaming: false };
        assert_eq!(stability.observe(&partial, t0), None);
        // Текст вырос на следующем опросе — отсчёт стабильности заново.
        let grown = HistoryCandidate { text: "Ответ движется, циклы идут.".into(), is_streaming: false };
        assert_eq!(stability.observe(&grown, t0 + Duration::from_secs(5)), None);
        assert_eq!(stability.observe(&grown, t0 + Duration::from_secs(10)), None);
        assert_eq!(
            stability.observe(&grown, t0 + Duration::from_secs(15)).as_deref(),
            Some("Ответ движется, циклы идут.")
        );
        // Streaming-кандидат не финал и сбрасывает стабильность.
        let streaming = HistoryCandidate { text: grown.text.clone(), is_streaming: true };
        assert_eq!(stability.observe(&streaming, t0 + Duration::from_secs(20)), None);
        assert_eq!(stability.observe(&grown, t0 + Duration::from_secs(25)), None);
    }

    #[test]
    fn announce_marker_only_assistant_final() {
        assert_eq!(parse_announce("[announce] Привет!").as_deref(), Some("Привет!"));
        assert_eq!(parse_announce("  [announce]\nТекст").as_deref(), Some("Текст"));
        assert_eq!(parse_announce("[announce]без пробела"), None);
        assert_eq!(parse_announce("текст [announce] привет"), None);
        assert_eq!(parse_announce("[announce]   "), None);
        assert_eq!(parse_announce(&format!("[announce] {}", "я".repeat(700))).unwrap().chars().count(), 600);
        let events = vec![
            json!({"event": "message.user", "message_id": "u1", "payload": {"text": "[announce] от пользователя"}}),
            json!({"event": "delta.text_append", "message_id": "a1", "payload": {"text": "[announce] дельта"}}),
            json!({"event": "delta.message_done", "message_id": "a1", "payload": {"content": "[announce] Готово, слушаю."}}),
            json!({"event": "message.assistant", "message_id": "a1", "payload": {"text": "[announce] Готово, слушаю."}}),
            json!({"event": "message.assistant", "message_id": "a2", "payload": {"text": "обычный ответ"}}),
        ];
        let found = announce_candidates(&events);
        // message_done и message.assistant одного id — дедуп в scan_announce.
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|(id, t)| id == "a1" && t == "Готово, слушаю."));
    }

    /// Перечитывание истории после reconnect не должно повторять уже
    /// произнесённое: дедуп вытесняет самые старые id и никогда —
    /// только что добавленный, а окно перечитывания шире обычного.
    #[test]
    fn announce_dedup_evicts_oldest_and_retry_window_is_wider() {
        assert_eq!(announce_history_limit(false), ANNOUNCE_HISTORY_LIMIT);
        assert_eq!(announce_history_limit(true), ANNOUNCE_HISTORY_RETRY_LIMIT);
        assert!(ANNOUNCE_HISTORY_RETRY_LIMIT > ANNOUNCE_HISTORY_LIMIT);
        // Дедуп держит не меньше окна перечитывания, иначе объявление
        // из окна звучало бы повторно.
        assert!(ANNOUNCE_DEDUP_KEEP as u32 >= ANNOUNCE_HISTORY_RETRY_LIMIT);

        let mut seen = AnnouncedIds::default();
        for i in 0..ANNOUNCE_DEDUP_KEEP + 5 {
            assert!(seen.insert(format!("id-{i}")));
        }
        assert_eq!(seen.as_vec().len(), ANNOUNCE_DEDUP_KEEP);
        // Вытеснены пять самых старых, свежие на месте.
        assert!(seen.insert("id-0".into()));
        assert!(!seen.insert(format!("id-{}", ANNOUNCE_DEDUP_KEEP + 4)));
        // Повтор того же id — не новый.
        assert!(!seen.insert(format!("id-{}", ANNOUNCE_DEDUP_KEEP + 4)));
        // Снятие учёта (канал закрыт) позволяет повторить объявление.
        seen.remove(&format!("id-{}", ANNOUNCE_DEDUP_KEEP + 4));
        assert!(seen.insert(format!("id-{}", ANNOUNCE_DEDUP_KEEP + 4)));
    }

    /// Объявление, не ушедшее в канал, не помечается произнесённым:
    /// следующее перечитывание истории (pending) произнесёт его, а
    /// успешная отправка после этого повторов не даст.
    #[test]
    fn announce_undelivered_is_retried_not_marked_spoken() {
        let dir = std::env::temp_dir()
            .join(format!("muse-announce-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let muse = Muse::new(dir.clone());
        let candidate = vec![("a1".to_string(), "Ужин готов".to_string())];

        // Канал закрыт (приёмник брошен): объявление не доставлено,
        // долг перечитывания выставлен, id в дедуп не попал.
        let (tx, rx) = mpsc::channel::<String>();
        drop(rx);
        muse.set_announce_sink(tx, Arc::new(AtomicBool::new(true)));
        muse.emit_announces(candidate.clone(), true);
        assert!(muse.announce_history_pending.load(Ordering::Relaxed));
        assert!(muse.announced.lock().unwrap().as_vec().is_empty());

        // Перечитывание после reconnect с живым каналом: звучит один раз.
        let (tx, rx) = mpsc::channel::<String>();
        muse.set_announce_sink(tx, Arc::new(AtomicBool::new(true)));
        muse.emit_announces(candidate.clone(), true);
        assert_eq!(rx.try_recv().as_deref(), Ok("Ужин готов"));
        // То же объявление из широкого окна ещё раз — дедуп молчит.
        muse.emit_announces(candidate, true);
        assert!(rx.try_recv().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn private_file_is_0600() {
        let dir = std::env::temp_dir().join(format!("muse-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.json");
        write_private(&path, b"{}").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

}
