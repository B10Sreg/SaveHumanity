use std::sync::OnceLock;

use regex::Regex;
use shared_types::PiiRedactionStats;

struct PiiPatterns {
    card: Regex,
    phone: Regex,
    snils: Regex,
    passport_labeled: Regex,
    passport_bare: Regex,
    inn: Regex,
    email: Regex,
    fio: Regex,
}

fn patterns() -> Option<&'static PiiPatterns> {
    static PATTERNS: OnceLock<Option<PiiPatterns>> = OnceLock::new();
    PATTERNS
        .get_or_init(|| {
            Some(PiiPatterns {
                // 16..19 digits separated by optional spaces or dashes
                card: Regex::new(r"\b(?:\d[ \-]?){15,18}\d\b").ok()?,
                // Russian phone numbers (+7 / 8 followed by 10 digits with optional punctuation)
                phone: Regex::new(
                    r"(?:\+7|8)[\s\-\(\)]*\d{3}[\s\-\(\)]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}\b",
                )
                .ok()?,
                // SNILS: XXX-XXX-XXX XX or XXX-XXX-XXX-XX
                snils: Regex::new(r"\b\d{3}-\d{3}-\d{3}[\s\-]\d{2}\b").ok()?,
                // Labeled Russian passport: серия 4510 № 123456
                passport_labeled: Regex::new(
                    r"(?i)(?:паспорт|серия|с\.)[^\d]{0,12}\d{2}\s?\d{2}\s*(?:№|номер|N)?\s*\d{6}\b",
                )
                .ok()?,
                // Bare Russian passport: 4 digits + space + 6 digits
                passport_bare: Regex::new(r"\b\d{4}\s+\d{6}\b").ok()?,
                // Labeled INN: ИНН 7707083893 or 12 digits
                inn: Regex::new(r"(?i)инн[\s:№]*\d{10,12}\b").ok()?,
                // Emails
                email: Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b").ok()?,
                // Russian full name (Surname Firstname Patronymic ending in common patronymic suffixes)
                fio: Regex::new(
                    r"\b[А-ЯЁ][а-яё]{2,24}\s+[А-ЯЁ][а-яё]{2,20}\s+[А-ЯЁ][а-яё]{3,24}(?:вич|вна|ич|ична|ович|евна|ьевич|ьевна)\b",
                )
                .ok()?,
            })
        })
        .as_ref()
}

/// Strictly redacts personally identifiable information (PII) client-side before any text
/// leaves the browser (Privacy-by-Design).
pub fn redact_pii(input: &str) -> (String, PiiRedactionStats) {
    let mut stats = PiiRedactionStats::default();
    let Some(p) = patterns() else {
        return (input.to_string(), stats);
    };

    let mut text = input.to_string();

    // 1. Bank cards (verify digit count 16..=19 so we don't redact unrelated long text)
    let mut cards_found = 0u32;
    text = p
        .card
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let digits_count = caps[0].chars().filter(|c| c.is_ascii_digit()).count();
            if (16..=19).contains(&digits_count) {
                cards_found = cards_found.saturating_add(1);
                "[КАРТА_СКРЫТА]".to_string()
            } else {
                caps[0].to_string()
            }
        })
        .into_owned();
    stats.cards_redacted = cards_found;

    // 2. SNILS (must run before phone/passport to keep exact counters)
    let snils_count = p.snils.find_iter(&text).count() as u32;
    if snils_count > 0 {
        stats.inn_snils_redacted = stats.inn_snils_redacted.saturating_add(snils_count);
        text = p.snils.replace_all(&text, "[СНИЛС_СКРЫТ]").into_owned();
    }

    // 3. INN
    let inn_count = p.inn.find_iter(&text).count() as u32;
    if inn_count > 0 {
        stats.inn_snils_redacted = stats.inn_snils_redacted.saturating_add(inn_count);
        text = p.inn.replace_all(&text, "ИНН [ИНН_СКРЫТ]").into_owned();
    }

    // 4. Russian phones
    let phone_count = p.phone.find_iter(&text).count() as u32;
    if phone_count > 0 {
        stats.phones_redacted = phone_count;
        text = p.phone.replace_all(&text, "[ТЕЛЕФОН_СКРЫТ]").into_owned();
    }

    // 5. Passports (labeled first, then bare)
    let pass_labeled = p.passport_labeled.find_iter(&text).count() as u32;
    if pass_labeled > 0 {
        stats.passports_redacted = stats.passports_redacted.saturating_add(pass_labeled);
        text = p
            .passport_labeled
            .replace_all(&text, "[ПАСПОРТ_СКРЫТ]")
            .into_owned();
    }
    let pass_bare = p.passport_bare.find_iter(&text).count() as u32;
    if pass_bare > 0 {
        stats.passports_redacted = stats.passports_redacted.saturating_add(pass_bare);
        text = p
            .passport_bare
            .replace_all(&text, "[ПАСПОРТ_СКРЫТ]")
            .into_owned();
    }

    // 6. Emails
    let email_count = p.email.find_iter(&text).count() as u32;
    if email_count > 0 {
        stats.emails_redacted = email_count;
        text = p.email.replace_all(&text, "[EMAIL_СКРЫТ]").into_owned();
    }

    // 7. Full Russian names (ФИО)
    let fio_count = p.fio.find_iter(&text).count() as u32;
    if fio_count > 0 {
        stats.names_redacted = fio_count;
        text = p.fio.replace_all(&text, "[ФИО_СКРЫТО]").into_owned();
    }

    (text, stats)
}

/// Merges two `PiiRedactionStats` accumulators.
pub fn merge_stats(target: &mut PiiRedactionStats, delta: &PiiRedactionStats) {
    target.cards_redacted = target.cards_redacted.saturating_add(delta.cards_redacted);
    target.phones_redacted = target.phones_redacted.saturating_add(delta.phones_redacted);
    target.passports_redacted = target
        .passports_redacted
        .saturating_add(delta.passports_redacted);
    target.emails_redacted = target.emails_redacted.saturating_add(delta.emails_redacted);
    target.names_redacted = target.names_redacted.saturating_add(delta.names_redacted);
    target.inn_snils_redacted = target
        .inn_snils_redacted
        .saturating_add(delta.inn_snils_redacted);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_card_phone_passport_snils_and_fio() {
        let raw = "Клиент Иванов Пётр Сергеевич, паспорт 4510 678912, СНИЛС 123-456-789 01, тел. +7 (999) 123-45-67, карта 2202 2006 1234 5678, почта petr@example.ru. Оферта: 1990 ₽ каждые 7 дней.";
        let (clean, stats) = redact_pii(raw);

        assert!(!clean.contains("Иванов"));
        assert!(!clean.contains("4510 678912"));
        assert!(!clean.contains("123-456-789 01"));
        assert!(!clean.contains("999"));
        assert!(!clean.contains("2202"));
        assert!(!clean.contains("petr@example.ru"));
        // Financial offer terms must remain intact for analysis!
        assert!(clean.contains("1990 ₽ каждые 7 дней"));

        assert_eq!(stats.cards_redacted, 1);
        assert_eq!(stats.phones_redacted, 1);
        assert_eq!(stats.passports_redacted, 1);
        assert_eq!(stats.inn_snils_redacted, 1);
        assert_eq!(stats.emails_redacted, 1);
        assert_eq!(stats.names_redacted, 1);
        assert_eq!(stats.total_redacted(), 6);
    }
}
