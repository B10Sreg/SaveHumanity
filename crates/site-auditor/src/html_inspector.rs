use std::sync::OnceLock;

use regex::Regex;
use scraper::{Html, Selector};
use shared_types::{DomHeuristicSignals, ShieldError, ShieldResult};

#[derive(Debug, Clone)]
pub struct ExtractedPage {
    pub effective_url: String,
    pub page_title: String,
    pub text_fragments: Vec<String>,
    pub dom_signals: DomHeuristicSignals,
    pub engine_used: &'static str,
}

/// Inspects raw HTML in Pure Rust using `scraper` to extract dark-pattern DOM/CSS signals,
/// pre-checked add-ons, fine-print disclosures, sensitive forms, and fake UI triggers.
pub fn inspect_html(url: &str, html: &str, engine_used: &'static str) -> ShieldResult<ExtractedPage> {
    let document = Html::parse_document(html);

    let title_sel = Selector::parse("title")
        .map_err(|e| ShieldError::Audit(format!("Selector parse error: {e}")))?;
    let meta_sim_sel = Selector::parse("meta[name='shield-demo-simulated-host']")
        .map_err(|e| ShieldError::Audit(format!("Selector parse error: {e}")))?;
    let checkbox_sel = Selector::parse("input[type='checkbox']")
        .map_err(|e| ShieldError::Audit(format!("Selector parse error: {e}")))?;
    let input_sel = Selector::parse("input")
        .map_err(|e| ShieldError::Audit(format!("Selector parse error: {e}")))?;
    let text_sel = Selector::parse("p, span, div, small, label, h1, h2, h3, li")
        .map_err(|e| ShieldError::Audit(format!("Selector parse error: {e}")))?;
    let style_sel = Selector::parse("style")
        .map_err(|e| ShieldError::Audit(format!("Selector parse error: {e}")))?;
    let clickable_sel = Selector::parse("a, button")
        .map_err(|e| ShieldError::Audit(format!("Selector parse error: {e}")))?;

    let page_title = document
        .select(&title_sel)
        .next()
        .map(|el| el.text().collect::<String>().trim().to_string())
        .unwrap_or_default();

    let effective_url = document
        .select(&meta_sim_sel)
        .next()
        .and_then(|el| el.value().attr("content"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|sim| format!("https://{sim}/"))
        .unwrap_or_else(|| url.to_string());

    let mut signals = DomHeuristicSignals::default();
    let mut fragments: Vec<String> = Vec::new();

    // Inspect <style> sheets for tiny font-size (< 11.5px) or high z-index traps
    let all_css: String = document
        .select(&style_sel)
        .map(|el| el.text().collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");

    let css_has_tiny_font = detect_tiny_font_px(&all_css);
    if let Some(fs) = css_has_tiny_font {
        signals.min_offer_font_size_px = Some(fs);
    }

    // 1. Pre-checked checkboxes
    for input in document.select(&checkbox_sel) {
        if input.value().attr("checked").is_none() {
            continue;
        }
        let parent_text = input
            .parent()
            .and_then(scraper::ElementRef::wrap)
            .map(|p| p.text().collect::<String>())
            .unwrap_or_default();
        let clean = normalize_ws(&parent_text);
        let lower = clean.to_lowercase();
        if is_addon_keyword(&lower) {
            signals.prechecked_addons_count = signals.prechecked_addons_count.saturating_add(1);
            if !clean.is_empty() {
                signals.prechecked_addon_labels.push(truncate(&clean, 120));
                fragments.push(clean);
            }
        }
    }

    // 2. Sensitive forms
    for input in document.select(&input_sel) {
        let attrs = format!(
            "{} {} {}",
            input.value().attr("name").unwrap_or(""),
            input.value().attr("id").unwrap_or(""),
            input.value().attr("placeholder").unwrap_or("")
        )
        .to_lowercase();

        if attrs.contains("card")
            || attrs.contains("cvv")
            || attrs.contains("cvc")
            || attrs.contains("passport")
            || attrs.contains("snils")
            || attrs.contains("карт")
            || attrs.contains("паспорт")
        {
            signals.sensitive_form_detected = true;
        }
    }

    // 3. Text fragments, fine-print disclosures, and urgency timers
    for el in document.select(&text_sel).take(400) {
        if el.child_elements().count() > 3 {
            continue;
        }
        let clean = normalize_ws(&el.text().collect::<String>());
        if clean.len() < 8 || clean.len() > 1400 {
            continue;
        }
        let lower = clean.to_lowercase();

        if !fragments.iter().any(|f| f == &clean) && fragments.len() < 60 {
            fragments.push(clean.clone());
        }

        if is_urgency_text(&lower) {
            signals.urgency_timer_detected = true;
        }

        let inline_style = el.value().attr("style").unwrap_or("");
        let class_attr = el.value().attr("class").unwrap_or("").to_lowercase();
        let inline_tiny = detect_tiny_font_px(inline_style);
        let looks_fine_print = inline_tiny.is_some()
            || class_attr.contains("fine-print")
            || class_attr.contains("disclaimer")
            || (css_has_tiny_font.is_some() && has_billing_terms(&lower));

        if has_billing_terms(&lower) && looks_fine_print {
            signals.fine_print_blocks_count = signals.fine_print_blocks_count.saturating_add(1);
            if let Some(fs) = inline_tiny.or(css_has_tiny_font) {
                signals.min_offer_font_size_px = Some(
                    signals
                        .min_offer_font_size_px
                        .map_or(fs, |prev| prev.min(fs)),
                );
            }
        }
    }

    // 4. Fake Close / Download buttons
    for el in document.select(&clickable_sel).take(250) {
        let text = normalize_ws(&el.text().collect::<String>()).to_lowercase();
        let has_fake_attr = el.value().attr("data-fake-close").is_some();
        let is_close_link = el.value().name() == "a"
            && (text.contains("закрыть") || text == "x" || text == "✕" || text == "×")
            && el
                .value()
                .attr("href")
                .is_some_and(|h| !h.is_empty() && !h.starts_with('#') && !h.starts_with("javascript:"));

        if has_fake_attr || is_close_link {
            signals.fake_ui_elements_count = signals.fake_ui_elements_count.saturating_add(1);
        }
    }

    Ok(ExtractedPage {
        effective_url,
        page_title,
        text_fragments: fragments,
        dom_signals: signals,
        engine_used,
    })
}

fn detect_tiny_font_px(css: &str) -> Option<f32> {
    static FONT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = FONT_RE
        .get_or_init(|| Regex::new(r"(?i)font-size\s*:\s*(\d+(?:\.\d+)?)\s*px").ok())
        .as_ref()?;
    let mut min_px: Option<f32> = None;
    for cap in re.captures_iter(css) {
        if let Some(px) = cap.get(1).and_then(|m| m.as_str().parse::<f32>().ok()) {
            if px <= 11.5 {
                min_px = Some(min_px.map_or(px, |prev| prev.min(px)));
            }
        }
    }
    min_px
}

fn is_addon_keyword(lower: &str) -> bool {
    [
        "страхов",
        "подбор займа",
        "подбора займа",
        "смс-информ",
        "автопродлен",
        "рекуррент",
        "подписк",
        "теледоктор",
        "юридическая защита",
        "дополнительная услуга",
        "автосписан",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn has_billing_terms(lower: &str) -> bool {
    [
        "рекуррент",
        "автосписан",
        "автопродлен",
        "подписк",
        "подбор займа",
        "подбора займа",
        "каждые 5 дн",
        "каждые 7 дн",
        "еженедельно",
        "пробный период",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_urgency_text(lower: &str) -> bool {
    [
        "только сегодня",
        "предложение сгорит",
        "акция закончится через",
        "успейте получить",
        "выплата сгорит",
        "мгновенный приз",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}
