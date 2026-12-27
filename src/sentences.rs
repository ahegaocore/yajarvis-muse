//! Очередь предложений ответа агента по мере delta-стрима.
//!
//! Контракт ядра YaJarvis `llm.chat` частичный текст не принимает:
//! один вызов — один финальный ответ (строка или `{text, tool_calls}`,
//! таймаут 30 с), промежуточный `text` при tool_calls ядро не озвучивает,
//! а `host say` во время разговора ядро пропускает (`say_text`:
//! «идёт разговор, пропускаю»). Поэтому предложения готовятся внутри
//! плагина по мере генерации: порядковые номера, дедуп при сверке с
//! финальным текстом, ранняя готовность первого предложения в логе,
//! на потолке ожидания отдаются только завершённые предложения,
//! а не обрезок посреди слова.

/// Одно завершённое предложение с порядковым номером (с 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sentence {
    pub seq: usize,
    pub text: String,
}

/// Очередь: дельты дописываются в буфер, завершённые предложения
/// вырезаются по терминаторам `. ! ? …` с защитой от десятичных
/// чисел и сокращений вида «т. д.».
#[derive(Default)]
pub struct SentenceQueue {
    buffer: String,
    ready: Vec<Sentence>,
    /// Сколько предложений уже отдано наружу (drain) — для дедупа.
    drained: usize,
    /// Финальный текст сверен: повторная сверка не плодит дубли.
    reconciled: bool,
}

impl SentenceQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Дописать дельту; вернуть вновь завершённые предложения.
    pub fn push_delta(&mut self, delta: &str) -> Vec<Sentence> {
        self.buffer.push_str(delta);
        let mut fresh = Vec::new();
        while let Some(end) = sentence_end(&self.buffer) {
            let raw: String = self.buffer.drain(..end).collect();
            let text = raw.trim().to_string();
            if text.is_empty() {
                continue;
            }
            // Дедуп: то же предложение подряд второй раз не ставим.
            if self.ready.last().is_some_and(|s| s.text == text) {
                continue;
            }
            let sentence = Sentence { seq: self.ready.len() + 1, text };
            self.ready.push(sentence.clone());
            fresh.push(sentence);
        }
        fresh
    }

    /// Все завершённые предложения по порядку, без дублей и пропусков.
    pub fn ready(&self) -> &[Sentence] {
        &self.ready
    }

    /// Незавершённый хвост буфера (предложение ещё генерируется).
    pub fn tail(&self) -> &str {
        self.buffer.trim()
    }

    /// Отдать предложения с номером больше уже отданных; повторный
    /// drain тех же номеров не возвращает (дедуп по seq).
    pub fn drain_new(&mut self) -> Vec<Sentence> {
        let out: Vec<Sentence> =
            self.ready.iter().filter(|s| s.seq > self.drained).cloned().collect();
        if let Some(last) = out.last() {
            self.drained = last.seq;
        }
        out
    }

    /// Сверка с финальным текстом ответа. Если финал начинается с уже
    /// собранных предложений — добавляется только недостающий хвост.
    /// Если финал другой (агент переписал ответ) — очередь заменяется
    /// финалом целиком, старые предложения не дублируются.
    /// Повторная сверка тем же финалом ничего не меняет.
    pub fn reconcile_final(&mut self, final_text: &str) {
        if self.reconciled {
            return;
        }
        self.reconciled = true;
        let final_text = final_text.trim();
        if final_text.is_empty() {
            return;
        }
        let joined = self.joined();
        if !joined.is_empty() && final_text.starts_with(joined.trim_end()) {
            let rest = final_text[joined.trim_end().len()..].trim_start();
            if !rest.is_empty() {
                self.buffer.clear();
                self.push_delta(rest);
                self.flush_tail();
            }
            return;
        }
        // Финал не совпал с дельтами: доверяем финалу, очередь с нуля.
        self.ready.clear();
        self.buffer.clear();
        self.drained = 0;
        self.push_delta(final_text);
        self.flush_tail();
    }

    /// Хвост без терминатора считать последним предложением.
    pub fn flush_tail(&mut self) {
        let text = self.buffer.trim().to_string();
        self.buffer.clear();
        if text.is_empty() {
            return;
        }
        if self.ready.last().is_some_and(|s| s.text == text) {
            return;
        }
        let seq = self.ready.len() + 1;
        self.ready.push(Sentence { seq, text });
    }

    /// Собранный текст завершённых предложений.
    pub fn joined(&self) -> String {
        self.ready.iter().map(|s| s.text.as_str()).collect::<Vec<_>>().join(" ")
    }

    /// Номера идут подряд с 1 без пропусков и дублей.
    pub fn is_contiguous(&self) -> bool {
        self.ready.iter().enumerate().all(|(i, s)| s.seq == i + 1)
    }
}

/// Индекс конца первого завершённого предложения в буфере (байт после
/// терминатора и закрывающих кавычек/скобок), если оно завершено:
/// после терминатора должен быть пробел/перенос либо конец буфера с
/// уже видимым следующим знаком — иначе предложение ещё может расти
/// («3.» + «14» завтра станет десятичным числом).
fn sentence_end(buf: &str) -> Option<usize> {
    let chars: Vec<(usize, char)> = buf.char_indices().collect();
    for (i, (pos, c)) in chars.iter().enumerate() {
        if !matches!(c, '.' | '!' | '?' | '…') {
            continue;
        }
        // Многоточие из точек: терминатор — последняя точка серии.
        if *c == '.' && chars.get(i + 1).is_some_and(|(_, n)| *n == '.') {
            continue;
        }
        // Десятичное число: цифра . цифра.
        if *c == '.'
            && i > 0
            && chars[i - 1].1.is_ascii_digit()
            && chars.get(i + 1).is_some_and(|(_, n)| n.is_ascii_digit())
        {
            continue;
        }
        // Сокращение «т. д.», «г.», инициал: одна буква перед точкой.
        if *c == '.' && i > 0 && chars[i - 1].1.is_alphabetic() {
            let prev_word_len = {
                let mut n = 0;
                let mut j = i;
                while j > 0 && chars[j - 1].1.is_alphabetic() {
                    n += 1;
                    j -= 1;
                }
                n
            };
            // «т. д.» — дальше строчная; «…сказал я. Потом» — заглавная,
            // это настоящий конец предложения.
            let next_alpha = chars[i + 1..].iter().map(|(_, n)| *n)
                .find(|n| !n.is_whitespace());
            if prev_word_len == 1 && next_alpha.is_some_and(|n| n.is_lowercase()) {
                continue;
            }
        }
        // Закрывающие кавычки/скобки после терминатора — часть предложения.
        let mut end = pos + c.len_utf8();
        let mut j = i + 1;
        while let Some((p, n)) = chars.get(j) {
            if matches!(n, '"' | '»' | ')' | ']' | '\'') {
                end = p + n.len_utf8();
                j += 1;
            } else {
                break;
            }
        }
        // Предложение завершено, только если дальше пробел и за ним
        // уже есть следующий знак (иначе дельта ещё не договорила).
        let rest = &buf[end..];
        if rest.starts_with(char::is_whitespace) && !rest.trim().is_empty() {
            return Some(end);
        }
        // Терминатор в самом конце буфера: ждём следующую дельту,
        // кроме явных ! ? … — они предложение не продлят в число.
        if rest.is_empty() && matches!(c, '!' | '?' | '…') {
            return Some(end);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(q: &SentenceQueue) -> Vec<&str> {
        q.ready().iter().map(|s| s.text.as_str()).collect()
    }

    #[test]
    fn deltas_split_into_numbered_sentences() {
        let mut q = SentenceQueue::new();
        assert!(q.push_delta("Привет, Алек").is_empty());
        let fresh = q.push_delta("сей. Как дела? Всё хор");
        assert_eq!(fresh.len(), 2);
        assert_eq!(fresh[0], Sentence { seq: 1, text: "Привет, Алексей.".into() });
        assert_eq!(fresh[1], Sentence { seq: 2, text: "Как дела?".into() });
        assert_eq!(q.tail(), "Всё хор");
        q.push_delta("ошо!");
        assert_eq!(texts(&q), vec!["Привет, Алексей.", "Как дела?", "Всё хорошо!"]);
        assert!(q.is_contiguous());
    }

    #[test]
    fn decimals_and_abbreviations_do_not_split() {
        let mut q = SentenceQueue::new();
        q.push_delta("Цена 3.14 рубля, т. д. и т. п. Дальше текст. ");
        q.flush_tail();
        assert_eq!(texts(&q), vec!["Цена 3.14 рубля, т. д. и т. п.", "Дальше текст."]);
    }

    #[test]
    fn drain_never_repeats_sentences() {
        let mut q = SentenceQueue::new();
        // Точка в конце буфера ещё не завершает предложение: завершает
        // начало следующего (иначе «3.» могло стать «3.14»).
        q.push_delta("Раз. Два. Три");
        assert_eq!(q.drain_new().len(), 2);
        assert!(q.drain_new().is_empty(), "повторный drain — без дублей");
        q.push_delta(" предложение. Четыре");
        let fresh = q.drain_new();
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].seq, 3);
    }

    #[test]
    fn duplicate_sentence_in_a_row_is_deduped() {
        let mut q = SentenceQueue::new();
        q.push_delta("Готово. Готово. Дальше. Ещё");
        assert_eq!(texts(&q), vec!["Готово.", "Дальше."]);
        assert!(q.is_contiguous());
    }

    #[test]
    fn reconcile_final_adds_only_missing_tail() {
        let mut q = SentenceQueue::new();
        q.push_delta("Первое предложение. Второе предло");
        q.reconcile_final("Первое предложение. Второе предложение. Третье.");
        assert_eq!(
            texts(&q),
            vec!["Первое предложение.", "Второе предложение.", "Третье."]
        );
        assert!(q.is_contiguous());
        // Повторная сверка тем же финалом дублей не плодит.
        q.reconcile_final("Первое предложение. Второе предложение. Третье.");
        assert_eq!(q.ready().len(), 3);
    }

    #[test]
    fn reconcile_divergent_final_replaces_queue() {
        let mut q = SentenceQueue::new();
        q.push_delta("Черновик ответа. Ещё черновик. ");
        q.reconcile_final("Финальный ответ целиком.");
        assert_eq!(texts(&q), vec!["Финальный ответ целиком."]);
        assert!(q.is_contiguous());
    }

    #[test]
    fn no_missing_sentences_across_delta_boundaries() {
        let full = "Раз предложение. Два предложение! Три предложение? Четыре… Пять.";
        let mut q = SentenceQueue::new();
        // Дельты по одному знаку — худший случай границ.
        for ch in full.chars() {
            q.push_delta(&ch.to_string());
        }
        q.flush_tail();
        assert_eq!(q.joined(), full);
        assert_eq!(q.ready().len(), 5);
        assert!(q.is_contiguous());
    }
}
