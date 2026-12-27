//! Детерминированная маршрутизация llm.chat: команды колонке и дому —
//! в инструменты ядра (tool_calls), всё остальное — агенту Muse.
//! Как раньше в realtime-версии: громкость, умный дом, музыка, погода,
//! таймеры, Bluetooth, вывод звука — инструментами ядра напрямую,
//! сомнение в пользу инструмента ядра, но только при явной команде:
//! вопрос про проект агенту не перехватываем.

use jarvis_plugin_sdk::{Value, json};

#[derive(Debug, PartialEq)]
pub enum Route {
    Tool { name: String, arguments: Value },
    Agent,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum VolumeCommand {
    Query,
    Set(i64),
    Relative(i64),
}

pub fn norm(text: &str) -> String {
    text.to_lowercase().replace('ё', "е")
}

/// Срезать обращение в начале («Джарвис, …», «Матильда, …»): маршрутизацию
/// слово активации не меняет.
fn strip_lead(t: &str) -> &str {
    let t = t.trim().trim_start_matches([',', ' ']);
    for wake in ["джарвис", "матильда", "алиса"] {
        if let Some(rest) = t.strip_prefix(wake) {
            let rest = rest.trim_start_matches([',', ' ', '!']);
            if !rest.is_empty() {
                return rest;
            }
        }
    }
    t
}

/// Инструменты ядра приходят как {type:function, function:{name,...}}
/// (ask_plugin в ядре), но принимаем и плоскую форму.
pub fn tool_name(tool: &Value) -> Option<&str> {
    tool["function"]["name"].as_str().or_else(|| tool["name"].as_str())
}

fn tool_params(tool: &Value) -> &Value {
    if tool["function"]["parameters"].is_object() {
        &tool["function"]["parameters"]
    } else {
        &tool["parameters"]
    }
}

fn tool_desc(tool: &Value) -> String {
    norm(tool["function"]["description"].as_str().or_else(|| tool["description"].as_str()).unwrap_or(""))
}

fn find<'a>(tools: &'a [Value], names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|n| tools.iter().find(|t| tool_name(t) == Some(n)))
}

fn find_contains<'a>(tools: &'a [Value], needle: &str) -> Option<&'a Value> {
    tools.iter().find(|t| tool_name(t).is_some_and(|n| n.to_lowercase().contains(needle)))
}

fn call(tool: &Value, arguments: Value) -> Route {
    Route::Tool { name: tool_name(tool).unwrap_or_default().to_string(), arguments }
}

/// Заполнить обязательные строковые параметры инструмента фразой,
/// где это осмысленно (command/query/text/phrase/request).
fn fill_required(tool: &Value, phrase: &str, mut args: Value) -> Value {
    let params = tool_params(tool);
    if let Some(required) = params["required"].as_array() {
        for key in required.iter().filter_map(Value::as_str) {
            if args.get(key).is_some() {
                continue;
            }
            let prop = &params["properties"][key];
            if matches!(key, "command" | "query" | "text" | "phrase" | "request") {
                args[key] = json!(phrase);
            } else if let Some(first) = prop["enum"].as_array().and_then(|e| e.first()) {
                args[key] = first.clone();
            } else if prop["type"] == "string" {
                args[key] = json!("");
            }
        }
    }
    args
}

/// Команда громкости колонки. Только явные команды; вопросы про громкость
/// в проектах не трогаем (длинная фраза — не команда).
pub fn parse_volume_command(text: &str) -> Option<VolumeCommand> {
    let t = norm(text);
    let t = strip_lead(t.trim().trim_end_matches(['.', '!', '?']));
    if t.split_whitespace().count() > 8 {
        return None;
    }
    if t.contains("какая громкость") || t == "громкость" || t.contains("на сколько стоит звук") {
        return Some(VolumeCommand::Query);
    }
    if t.contains("громче") || t.contains("прибавь звук") || t.contains("добавь звук") || t.contains("прибавь громкость") {
        return Some(VolumeCommand::Relative(2));
    }
    if t.contains("тише") || t.contains("убавь звук") || t.contains("уменьши звук") || t.contains("убавь громкость") {
        return Some(VolumeCommand::Relative(-2));
    }
    if t.contains("громкость") || t.contains("звук на") || t.contains("звук до") {
        if t.contains("максимум") || t.contains("полную") {
            return Some(VolumeCommand::Set(10));
        }
        if t.contains("минимум") {
            return Some(VolumeCommand::Set(1));
        }
        if t.contains("выключи звук") || t.contains("без звука") || t.contains("звук выключи") {
            return Some(VolumeCommand::Set(0));
        }
        if t.contains("половину") || t.contains("половина") {
            return Some(VolumeCommand::Set(5));
        }
        if let Some(n) = first_number(t) {
            let level = if t.contains("процент") { (n / 10).clamp(0, 10) } else { n.clamp(0, 10) };
            return Some(VolumeCommand::Set(level));
        }
    }
    None
}

/// Первое число фразы: цифры или русское слово (ноль..шестьдесят).
pub fn first_number(t: &str) -> Option<i64> {
    for w in t.split(|c: char| !c.is_alphanumeric()) {
        if w.is_empty() {
            continue;
        }
        if let Ok(n) = w.parse::<i64>() {
            return Some(n);
        }
        if let Some(n) = number_word(w) {
            return Some(n);
        }
    }
    None
}

fn number_word(w: &str) -> Option<i64> {
    Some(match w {
        "ноль" | "нуль" => 0,
        "один" | "одну" | "одна" | "первый" => 1,
        "два" | "две" => 2,
        "три" => 3,
        "четыре" => 4,
        "пять" => 5,
        "шесть" => 6,
        "семь" => 7,
        "восемь" => 8,
        "девять" => 9,
        "десять" => 10,
        "одиннадцать" => 11,
        "двенадцать" => 12,
        "тринадцать" => 13,
        "четырнадцать" => 14,
        "пятнадцать" => 15,
        "шестнадцать" => 16,
        "семнадцать" => 17,
        "восемнадцать" => 18,
        "девятнадцать" => 19,
        "двадцать" => 20,
        "тридцать" => 30,
        "сорок" => 40,
        "пятьдесят" => 50,
        "шестьдесят" => 60,
        _ => return None,
    })
}

/// Длительность из фразы: «через полчаса», «на 10 минут», «через час»,
/// «на пять секунд», «через полтора часа». Возвращает (часы, минуты, секунды).
fn parse_duration(t: &str) -> Option<(i64, i64, i64)> {
    if t.contains("полтора часа") {
        return Some((1, 30, 0));
    }
    if t.contains("полчаса") || t.contains("пол часа") {
        return Some((0, 30, 0));
    }
    if t.contains("четверть часа") {
        return Some((0, 15, 0));
    }
    let n = first_number(t);
    if t.contains("секунд") {
        return Some((0, 0, n.unwrap_or(30)));
    }
    if t.contains("минут") {
        return Some((0, n.unwrap_or(5), 0));
    }
    if t.contains("час") {
        return Some((n.unwrap_or(1), 0, 0));
    }
    None
}

/// Время «в 7:30», «в семь утра», «в 23 часа» -> "ЧЧ:ММ".
fn parse_clock(t: &str) -> Option<String> {
    for w in t.split_whitespace() {
        let w = w.trim_matches(|c: char| !c.is_alphanumeric() && c != ':');
        if let Some((h, m)) = w.split_once(':') {
            if let (Ok(h), Ok(m)) = (h.parse::<i64>(), m.parse::<i64>()) {
                if (0..24).contains(&h) && (0..60).contains(&m) {
                    return Some(format!("{h:02}:{m:02}"));
                }
            }
        }
    }
    if t.contains("утра") || t.contains("вечера") || t.contains("ночи") || t.contains("дня") {
        if let Some(mut h) = first_number(t) {
            if t.contains("вечера") && h < 12 {
                h += 12;
            }
            if t.contains("дня") && h < 12 {
                h += 12;
            }
            if (0..24).contains(&h) {
                return Some(format!("{h:02}:00"));
            }
        }
    }
    None
}

fn schedule_route(tools: &[Value], t: &str, phrase: &str) -> Option<Route> {
    let tool = find(tools, &["schedule"])?;
    let is_timer = t.contains("таймер") || t.contains("засеки") || t.contains("засечь");
    let is_alarm = t.contains("будильник") || t.contains("разбуди");
    let is_reminder = t.contains("напомни") || t.contains("напоминание");
    if !is_timer && !is_alarm && !is_reminder {
        return None;
    }
    let kind = if is_alarm { "alarm" } else if is_timer { "timer" } else { "reminder" };
    let mut args = json!({});
    if t.contains("сколько осталось") || t.contains("сколько еще") {
        args = json!({"action": "remaining", "kind": kind});
    } else if t.contains("выключи") || t.contains("отключи") || t.contains("отмени") || t.contains("убери") {
        args = json!({"action": "cancel", "kind": kind});
    } else if t.contains("пауза") || t.contains("на паузу") {
        args = json!({"action": "pause", "kind": kind});
    } else if t.contains("продолжи") || t.contains("возобнови") {
        args = json!({"action": "resume", "kind": kind});
    } else if t.contains("отложи") || t.contains("еще пять минут") || t.contains("ещё пять") {
        let (_, m, _) = parse_duration(t).unwrap_or((0, 5, 0));
        args = json!({"action": "snooze", "minutes": if m > 0 { m } else { 5 }});
    } else if t.contains("список") || t.contains("какие") && (is_timer || is_alarm) {
        args = json!({"action": "list"});
    } else {
        let action = if is_alarm { "set_alarm" } else if is_timer { "set_timer" } else { "set_reminder" };
        args["action"] = json!(action);
        if let Some(clock) = parse_clock(t) {
            args["time"] = json!(clock);
        } else if let Some((h, m, s)) = parse_duration(t) {
            if h > 0 { args["hours"] = json!(h); }
            if m > 0 { args["minutes"] = json!(m); }
            if s > 0 { args["seconds"] = json!(s); }
        } else if is_timer {
            args["minutes"] = json!(5);
        }
        if is_reminder {
            args["label"] = json!(phrase);
            if args.get("time").is_none() && args.get("minutes").is_none() && args.get("hours").is_none() {
                args["in_minutes"] = json!(30);
            }
        }
    }
    Some(call(tool, args))
}

const HOME_NOUNS: &[&str] = &[
    "свет", "елку", "ёлку", "гирлянд", "розетк", "штор", "жалюзи", "кондиционер",
    "телевизор", "пылесос", "ламп", "обогреватель", "вентилятор", "увлажнитель",
    "сценари", "ночник", "торшер", "бра ", "люстр", "чайник", "колонк", "вентиляц",
    "вытяжк", "бойлер", "радиатор", "теплый пол", "тёплый пол",
];
const HOME_VERBS: &[&str] = &[
    "включи", "выключи", "отключи", "запусти", "останови", "закрой", "открой",
    "задерни", "раздвинь", "подними", "опусти", "поставь", "сделай", "переключи",
];

fn home_route(tools: &[Value], t: &str, phrase: &str) -> Option<Route> {
    let has_noun = HOME_NOUNS.iter().any(|n| t.contains(&norm(n)));
    let has_verb = HOME_VERBS.iter().any(|v| t.contains(v));
    let brightness = t.contains("яркость") || t.contains("ярче") || t.contains("приглуши свет");
    if !(has_noun && has_verb || brightness) {
        return None;
    }
    // Отсрочка — delayed_action, если ядро его дало.
    if (t.contains(" через ") || t.contains(" в ") && parse_clock(t).is_some())
        && !t.contains("таймер") && !t.contains("будильник")
    {
        if let Some(tool) = find(tools, &["delayed_action"]) {
            if let Some((h, m, s)) = parse_duration(t) {
                let mut args = json!({"action": "set", "command": phrase});
                if h > 0 { args["hours"] = json!(h); }
                if m > 0 { args["minutes"] = json!(m); }
                if s > 0 { args["seconds"] = json!(s); }
                return Some(call(tool, args));
            }
        }
    }
    let on = !(t.contains("выключи") || t.contains("отключи") || t.contains("закрой") || t.contains("задерни") || t.contains("останови"));
    // Алиса выполняет команду целиком по тексту — самый надёжный путь.
    if let Some(tool) = find(tools, &["alice_command"]) {
        return Some(call(tool, json!({"command": phrase})));
    }
    // Инструменты с текстовой командой.
    for name in ["home_assistant", "smart_life", "xiaomi_home"] {
        if let Some(tool) = find(tools, &[name]) {
            let params = tool_params(tool);
            if params["properties"].get("command").is_some() {
                let args = fill_required(tool, phrase, json!({"command": phrase}));
                return Some(call(tool, args));
            }
        }
    }
    if let Some(tool) = find(tools, &["home_control", "smart_home"]) {
        return Some(call(tool, json!({"on": on})));
    }
    if let Some(tool) = find_contains(tools, "yandex_home").or_else(|| find_contains(tools, "home")) {
        let args = fill_required(tool, phrase, json!({"on": on, "command": phrase}));
        return Some(call(tool, args));
    }
    None
}

fn music_route(tools: &[Value], t: &str, phrase: &str) -> Option<Route> {
    let control_words = [
        "пауза", "на паузу", "продолжи музыку", "продолжай", "следующий трек",
        "следующая песня", "следующее", "дальше", "предыдущий трек", "перемотай",
        "что играет", "что сейчас играет", "выключи музыку", "останови музыку",
        "стоп музыку", "поставь лайк", "убери лайк", "включи повтор", "выключи повтор",
        "сначала", "похожее",
    ];
    let short_control = t.split_whitespace().count() <= 6
        && control_words.iter().any(|w| t == *w || t.starts_with(&format!("{w} ")));
    if short_control {
        if let Some(tool) = find(tools, &["music_control"]) {
            return Some(call(tool, json!({"command": phrase})));
        }
    }
    let play_verb = ["включи", "поставь", "запусти", "играй", "вруби"].iter().any(|v| t.contains(v));
    let music_noun = ["музык", "песн", "трек", "плейлист", "радио", "волну", "волна", "подкаст", "лайки", "избранное"]
        .iter().any(|n| t.contains(n));
    if play_verb && music_noun {
        if let Some(tool) = find(tools, &["play_music"]) {
            // Query: фраза без глагола; «включи музыку» -> «музыка» (подборка ядра).
            let mut query = t.to_string();
            for v in ["включи мне", "включи", "поставь мне", "поставь", "запусти", "играй", "вруби"] {
                if let Some(rest) = query.strip_prefix(v) {
                    query = rest.trim().to_string();
                    break;
                }
            }
            if query.is_empty() || query == "музыку" || query == "мне музыку" {
                query = "музыка".to_string();
            }
            if t.contains("плейлист") && !query.starts_with("плейлист") {
                query = format!("плейлист {query}");
            }
            let mut args = json!({"query": query});
            if t.contains("в очередь") || t.contains("потом включи") {
                args["queue"] = json!(true);
            }
            if t.contains("youtube") || t.contains("ютуб") {
                args["source"] = json!("youtube");
            }
            return Some(call(tool, args));
        }
        // Нет play_music, но есть Алиса — музыку ей.
        if let Some(tool) = find(tools, &["alice_command"]) {
            return Some(call(tool, json!({"command": phrase})));
        }
    }
    None
}

fn weather_route(tools: &[Value], t: &str, phrase: &str) -> Option<Route> {
    let is_weather = t.contains("погод")
        || t.contains("сколько градусов")
        || t.contains("температура на улице")
        || t.contains("будет дождь") || t.contains("будет снег")
        || t.contains("дождь будет") || t.contains("снег будет")
        || t.contains("холодно на улице") || t.contains("тепло на улице");
    // Длинная задача агенту с упоминанием погоды — не команда погоде.
    if !is_weather || t.split_whitespace().count() > 9 {
        return None;
    }
    let tool = find(tools, &["get_weather", "weather"])
        .or_else(|| find_contains(tools, "weather"))
        .or_else(|| tools.iter().find(|tool| tool_desc(tool).contains("погод")))?;
    // Память ядра погодой не считается.
    if matches!(tool_name(tool), Some("recall_conversation" | "edit_memory")) {
        return None;
    }
    Some(call(tool, fill_required(tool, phrase, json!({}))))
}

/// Главная маршрутизация. `phrase` — последняя фраза пользователя как есть.
pub fn route(tools: &[Value], phrase: &str) -> Route {
    if tools.is_empty() || phrase.trim().is_empty() {
        return Route::Agent;
    }
    let t_full = norm(phrase);
    let t = strip_lead(t_full.trim().trim_end_matches(['.', '!', '?'])).to_string();
    let clean_phrase = phrase.trim();

    // Громкость — первой, как детерминированный перехват раньше.
    if let Some(cmd) = parse_volume_command(&t) {
        if let Some(tool) = find(tools, &["set_speaker_volume"]) {
            let args = match cmd {
                VolumeCommand::Set(n) => json!({"level": n}),
                // Query и Relative: сначала текущий уровень; относительную
                // команду main докрутит вторым вызовом по результату.
                _ => json!({}),
            };
            return call(tool, args);
        }
    }
    if t.contains("заряд колонки") || t.contains("заряд батареи") || t.contains("сколько заряда") {
        if let Some(tool) = find(tools, &["get_battery_status"]) {
            return call(tool, json!({}));
        }
    }
    if t.contains("bluetooth") || t.contains("блютуз") || t.contains("блютус") {
        if let Some(tool) = find(tools, &["bluetooth"]) {
            let action = if t.contains("выключи") || t.contains("отключи") {
                "off"
            } else if t.contains("сопря") || t.contains("подключи") {
                "pair"
            } else {
                "status"
            };
            return call(tool, json!({"action": action}));
        }
    }
    if (t.contains("звук на") || t.contains("вывод звука") || t.contains("оба выхода"))
        && !t.contains("громкость")
    {
        if let Some(tool) = find(tools, &["audio_output"]) {
            return call(tool, fill_required(tool, clean_phrase, json!({"command": clean_phrase})));
        }
    }
    if let Some(r) = schedule_route(tools, &t, clean_phrase) {
        return r;
    }
    if let Some(r) = weather_route(tools, &t, clean_phrase) {
        return r;
    }
    if let Some(r) = music_route(tools, &t, clean_phrase) {
        return r;
    }
    if let Some(r) = home_route(tools, &t, clean_phrase) {
        return r;
    }
    Route::Agent
}

/// Уровень громкости из результата инструмента («Сейчас громкость колонки 5 из 10.»).
pub fn parse_volume_level(result: &str) -> Option<i64> {
    let t = norm(result);
    let pos = t.find("громкость")?;
    first_number(&t[pos..]).filter(|n| (0..=10).contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tools() -> Vec<Value> {
        vec![
            json!({"type":"function","function":{"name":"set_speaker_volume","description":"громкость","parameters":{"type":"object","properties":{"level":{"type":"integer"}}}}}),
            json!({"type":"function","function":{"name":"alice_command","description":"Алиса","parameters":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}}}),
            json!({"type":"function","function":{"name":"play_music","description":"музыка","parameters":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}}}),
            json!({"type":"function","function":{"name":"music_control","description":"управление","parameters":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}}}),
            json!({"type":"function","function":{"name":"schedule","description":"таймеры","parameters":{"type":"object","properties":{"action":{"type":"string"}},"required":["action"]}}}),
            json!({"type":"function","function":{"name":"get_weather","description":"погода","parameters":{"type":"object","properties":{}}}}),
            json!({"type":"function","function":{"name":"recall_conversation","description":"память","parameters":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}}}),
        ]
    }

    fn tool_route(phrase: &str) -> (String, Value) {
        match route(&tools(), phrase) {
            Route::Tool { name, arguments } => (name, arguments),
            Route::Agent => panic!("ожидался инструмент для «{phrase}»"),
        }
    }

    #[test]
    fn volume_commands() {
        assert_eq!(tool_route("Матильда, сделай громче").0, "set_speaker_volume");
        assert_eq!(tool_route("громкость на 5").1, json!({"level": 5}));
        assert_eq!(tool_route("громкость на 50 процентов").1, json!({"level": 5}));
        assert_eq!(tool_route("какая громкость?").1, json!({}));
        assert_eq!(parse_volume_command("Что у нас с проектом?"), None);
        assert_eq!(parse_volume_level("Сейчас громкость колонки 5 из 10."), Some(5));
    }

    #[test]
    fn home_music_weather_timer() {
        assert_eq!(tool_route("Матильда, включи ёлку").0, "alice_command");
        assert_eq!(tool_route("выключи свет в спальне").1["command"], "выключи свет в спальне");
        let (name, args) = tool_route("включи музыку");
        assert_eq!((name.as_str(), args["query"].as_str()), ("play_music", Some("музыка")));
        assert_eq!(tool_route("поставь плейлист В дорогу").1["query"], "плейлист в дорогу");
        assert_eq!(tool_route("пауза").0, "music_control");
        assert_eq!(tool_route("какая погода завтра?").0, "get_weather");
        let (name, args) = tool_route("поставь таймер на 10 минут");
        assert_eq!(name, "schedule");
        assert_eq!(args, json!({"action": "set_timer", "minutes": 10}));
        let (_, args) = tool_route("разбуди меня в семь утра");
        assert_eq!(args, json!({"action": "set_alarm", "time": "07:00"}));
        let (_, args) = tool_route("напомни через полчаса про звонок");
        assert_eq!(args["action"], "set_reminder");
        assert_eq!(args["minutes"], 30);
    }

    #[test]
    fn agent_questions_are_not_intercepted() {
        for phrase in [
            "Что у нас там с нашим проектом?",
            "Расскажи, как в проекте устроена громкость уведомлений и что с ней делать дальше",
            "привет, как дела?",
            "Алексей, конечно, постоянно",
            "включи в отчёт таблицу с погодой за неделю и отправь мне",
        ] {
            assert_eq!(route(&tools(), phrase), Route::Agent, "{phrase}");
        }
        // Без инструментов всё агенту.
        assert_eq!(route(&[], "включи ёлку"), Route::Agent);
    }
}
