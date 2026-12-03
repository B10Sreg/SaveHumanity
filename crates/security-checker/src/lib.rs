use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use psl::Psl;
use shared_types::{DomainSecurityChecker, DomainSecurityReport, ShieldError, ShieldResult};
use strsim::damerau_levenshtein;
use url::Url;

#[derive(Debug, Clone)]
struct ProtectedBrand {
    brand_name_ru: &'static str,
    official_domains: &'static [&'static str],
    domain_keywords: &'static [&'static str],
    title_keywords: &'static [&'static str],
}

const PROTECTED_BRANDS: &[ProtectedBrand] = &[
    ProtectedBrand {
        brand_name_ru: "Госуслуги",
        official_domains: &["gosuslugi.ru", "esia.gosuslugi.ru"],
        domain_keywords: &["gosuslug", "gos-uslug", "g0suslug", "socvyplat", "vyplaty"],
        title_keywords: &["госуслуг", "единый портал соцвыплат", "социальная выплата"],
    },
    ProtectedBrand {
        brand_name_ru: "Сбербанк",
        official_domains: &["sberbank.ru", "sber.ru"],
        domain_keywords: &["sberbank", "sber-online", "sberpay", "sberbonus"],
        title_keywords: &["сбербанк", "сбер онлайн"],
    },
    ProtectedBrand {
        brand_name_ru: "ВТБ",
        official_domains: &["vtb.ru"],
        domain_keywords: &["vtb-online", "vtb24", "vtb-bank"],
        title_keywords: &["втб банк", "втб онлайн"],
    },
    ProtectedBrand {
        brand_name_ru: "Т-Банк (Тинькофф)",
        official_domains: &["tbank.ru", "tinkoff.ru"],
        domain_keywords: &["tinkoff", "t-bank", "tbank-pay"],
        title_keywords: &["тинькофф", "т-банк"],
    },
    ProtectedBrand {
        brand_name_ru: "Альфа-Банк",
        official_domains: &["alfabank.ru"],
        domain_keywords: &["alfabank", "alfa-bank", "alfa-online"],
        title_keywords: &["альфа-банк", "альфа банк"],
    },
    ProtectedBrand {
        brand_name_ru: "Социальный фонд / ФНС / ЦБ РФ",
        official_domains: &["sfr.gov.ru", "nalog.gov.ru", "cbr.ru", "pfr.gov.ru"],
        domain_keywords: &["pfr-", "sfr-", "nalog-vyplat", "pensia-vyplat"],
        title_keywords: &["пенсионный фонд", "социальный фонд", "единовременная выплата"],
    },
];

const SUSPICIOUS_TLDS: &[&str] = &[
    "xyz", "top", "click", "loan", "buzz", "cfd", "icu", "tk", "ml", "ga", "cf", "gq", "work",
    "monster", "sbs",
];

/// Thread-safe registry-backed domain security & typosquatting checker.
/// Supports live runtime updates from ML-moderated crowdsourced reports and systemic DNS/AdBlock export.
#[derive(Debug, Clone)]
pub struct RegistrySecurityChecker {
    whitelist: Arc<RwLock<HashSet<String>>>,
    blacklist: Arc<RwLock<HashSet<String>>>,
}

impl Default for RegistrySecurityChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistrySecurityChecker {
    pub fn new() -> Self {
        let mut whitelist = HashSet::new();
        for brand in PROTECTED_BRANDS {
            for d in brand.official_domains {
                whitelist.insert((*d).to_string());
            }
        }
        for d in [
            "pochtabank.ru",
            "gazprombank.ru",
            "raiffeisen.ru",
            "sovcombank.ru",
            "ozon.ru",
            "wildberries.ru",
            "yandex.ru",
            "vk.com",
            "mail.ru",
            "rbc.ru",
            "github.com",
            "google.com",
            "google.ru",
            "wikipedia.org",
            "ya.ru",
            "duckduckgo.com",
            "bing.com",
            "youtube.com",
            "habr.com",
            "stackoverflow.com",
        ] {
            whitelist.insert(d.to_string());
        }

        let mut blacklist = HashSet::new();
        for d in [
            "gosuslugi-vyplaty-2026.xyz",
            "gosuslugi-socvyplata.top",
            "sber-bonus-2026.click",
            "zaym-podbor-24.xyz",
            "kredit-podbor-online.top",
        ] {
            blacklist.insert(d.to_string());
        }

        Self {
            whitelist: Arc::new(RwLock::new(whitelist)),
            blacklist: Arc::new(RwLock::new(blacklist)),
        }
    }

    pub fn add_blacklisted_domain(&self, domain: impl Into<String>) {
        let d = domain.into().trim().to_lowercase();
        if d.is_empty() {
            return;
        }
        if let Ok(wl) = self.whitelist.read() {
            if wl.contains(&d) {
                return;
            }
        }
        if let Ok(mut bl) = self.blacklist.write() {
            bl.insert(d);
        }
    }

    pub fn add_whitelisted_domain(&self, domain: impl Into<String>) {
        let d = domain.into().trim().to_lowercase();
        if d.is_empty() {
            return;
        }
        if let Ok(mut wl) = self.whitelist.write() {
            wl.insert(d);
        }
    }

    /// Exports all blacklisted domains sorted alphabetically (for AdGuard / Pi-hole / Hosts systemic filters).
    pub fn blacklisted_domains(&self) -> Vec<String> {
        let mut list: Vec<String> = self
            .blacklist
            .read()
            .map(|bl| bl.iter().cloned().collect())
            .unwrap_or_default();
        list.sort();
        list
    }

    fn extract_registrable_domain(host: &str) -> String {
        let lower = host.trim().trim_end_matches('.').to_lowercase();
        if lower.is_empty() {
            return lower;
        }
        if let Some(domain) = psl::List.domain(lower.as_bytes()) {
            if let Ok(s) = std::str::from_utf8(domain.as_bytes()) {
                return s.to_string();
            }
        }
        lower
    }

    fn primary_label(registrable: &str) -> &str {
        registrable.split('.').next().unwrap_or(registrable)
    }

    fn normalize_leetspeak(s: &str) -> String {
        s.chars()
            .map(|c| match c {
                '0' => 'o',
                '1' | 'l' => 'i',
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                _ => c,
            })
            .collect()
    }
}

impl DomainSecurityChecker for RegistrySecurityChecker {
    fn check_url(&self, raw_url: &str, page_title: &str) -> ShieldResult<DomainSecurityReport> {
        let normalized_input = if raw_url.contains("://") {
            raw_url.to_string()
        } else {
            format!("https://{raw_url}")
        };

        let parsed = Url::parse(&normalized_input)
            .map_err(|e| ShieldError::InvalidUrl(format!("{raw_url}: {e}")))?;

        let host = parsed
            .host_str()
            .ok_or_else(|| ShieldError::InvalidUrl(format!("Missing host in URL: {raw_url}")))?
            .to_lowercase();

        let registrable = Self::extract_registrable_domain(&host);
        let is_local = host == "localhost"
            || host == "127.0.0.1"
            || host.ends_with(".local")
            || host.ends_with(".localhost");

        let is_whitelisted = self
            .whitelist
            .read()
            .map(|wl| wl.contains(&registrable) || wl.contains(&host))
            .unwrap_or(false);
        let is_blacklisted = self
            .blacklist
            .read()
            .map(|bl| bl.contains(&registrable) || bl.contains(&host))
            .unwrap_or(false);

        let tld = registrable.rsplit('.').next().unwrap_or("");
        let suspicious_tld = SUSPICIOUS_TLDS.contains(&tld);

        let mut is_typosquatting = false;
        let mut imitated_brand: Option<String> = None;
        let mut best_distance: Option<usize> = None;
        let mut phishing_score: f32 = 0.0;
        let mut notes_ru: Vec<String> = Vec::new();

        if is_blacklisted {
            phishing_score = 0.96;
            notes_ru.push(format!(
                "Домен «{registrable}» внесён в чёрный список опасных сайтов."
            ));
        }

        if is_whitelisted {
            notes_ru.push(format!(
                "Официальный проверенный домен из белого списка ({registrable})."
            ));
            return Ok(DomainSecurityReport {
                domain: host,
                registrable_domain: registrable,
                is_whitelisted: true,
                is_blacklisted: false,
                is_typosquatting: false,
                imitated_brand: None,
                edit_distance: None,
                suspicious_tld: false,
                phishing_score: 0.0,
                notes_ru,
            });
        }

        if host.contains("xn--") {
            phishing_score = phishing_score.max(0.75);
            notes_ru.push("Обнаружен Punycode (возможна подмена букв похожими символами).".to_string());
        }

        if suspicious_tld {
            phishing_score = phishing_score.max(0.35);
            notes_ru.push(format!("Подозрительная доменная зона «.{tld}»."));
        }

        let host_label = Self::primary_label(&registrable);
        let norm_host_label = Self::normalize_leetspeak(host_label);
        let title_lower = page_title.to_lowercase();

        for brand in PROTECTED_BRANDS {
            // 1. Damerau-Levenshtein typosquatting distance against official brand domains
            for official in brand.official_domains {
                let official_label = Self::primary_label(official);
                let dist = damerau_levenshtein(host_label, official_label);
                let norm_dist = damerau_levenshtein(&norm_host_label, official_label);
                let effective_dist = dist.min(norm_dist);

                if official_label.len() >= 5 && (1..=2).contains(&effective_dist) {
                    is_typosquatting = true;
                    imitated_brand = Some(brand.brand_name_ru.to_string());
                    best_distance = Some(
                        best_distance.map_or(effective_dist, |prev| prev.min(effective_dist)),
                    );
                    phishing_score = phishing_score.max(0.92);
                    notes_ru.push(format!(
                        "Тайпсквоттинг! Адрес «{registrable}» похож на официальный сайт «{official}» (отличие: {effective_dist} симв.)."
                    ));
                }
            }

            // 2. Brand keyword embedded in non-official hostname (e.g. gosuslugi-vyplaty-2026.xyz)
            if brand.domain_keywords.iter().any(|kw| host.contains(kw)) {
                is_typosquatting = true;
                imitated_brand = Some(brand.brand_name_ru.to_string());
                phishing_score = phishing_score.max(if suspicious_tld { 0.95 } else { 0.88 });
                notes_ru.push(format!(
                    "Подмена бренда «{}» в адресе неофициального сайта «{host}».",
                    brand.brand_name_ru
                ));
            }

            // 3. Page title impersonates official brand on non-official domain
            if !is_local && brand.title_keywords.iter().any(|kw| title_lower.contains(kw)) {
                imitated_brand.get_or_insert_with(|| brand.brand_name_ru.to_string());
                phishing_score = phishing_score.max(if suspicious_tld { 0.90 } else { 0.78 });
                notes_ru.push(format!(
                    "Страница маскируется под «{}», но открыта на стороннем домене «{registrable}».",
                    brand.brand_name_ru
                ));
            }
        }

        // Extra bump if suspicious TLD combines with brand impersonation
        if suspicious_tld && imitated_brand.is_some() {
            phishing_score = (phishing_score + 0.05).min(0.99);
        }

        Ok(DomainSecurityReport {
            domain: host,
            registrable_domain: registrable,
            is_whitelisted,
            is_blacklisted,
            is_typosquatting,
            imitated_brand,
            edit_distance: best_distance,
            suspicious_tld,
            phishing_score,
            notes_ru,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_gosuslugi_is_whitelisted() {
        let checker = RegistrySecurityChecker::new();
        let report = checker
            .check_url("https://www.gosuslugi.ru/help", "Госуслуги")
            .expect("valid url");
        assert!(report.is_whitelisted);
        assert!(!report.is_typosquatting);
        assert_eq!(report.phishing_score, 0.0);
    }

    #[test]
    fn detects_levenshtein_typosquatting() {
        let checker = RegistrySecurityChecker::new();
        let report = checker
            .check_url("https://g0suslugi.ru/login", "Вход")
            .expect("valid url");
        assert!(!report.is_whitelisted);
        assert!(report.is_typosquatting);
        assert_eq!(report.imitated_brand.as_deref(), Some("Госуслуги"));
        assert!(report.phishing_score >= 0.85);
    }

    #[test]
    fn detects_phishing_domain_with_suspicious_tld() {
        let checker = RegistrySecurityChecker::new();
        let report = checker
            .check_url(
                "https://gosuslugi-vyplaty-2026.xyz/",
                "Госуслуги — Срочная соцвыплата 15 000 ₽",
            )
            .expect("valid url");
        assert!(report.is_blacklisted);
        assert!(report.suspicious_tld);
        assert!(report.phishing_score >= 0.95);
    }

    #[test]
    fn neutral_domain_has_zero_phishing_score() {
        let checker = RegistrySecurityChecker::new();
        let report = checker
            .check_url("https://city-library.ru/schedule", "Городская библиотека")
            .expect("valid url");
        assert!(!report.is_typosquatting);
        assert_eq!(report.phishing_score, 0.0);
    }
}
