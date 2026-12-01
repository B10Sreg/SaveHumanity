#![cfg(target_arch = "wasm32")]

use shared_types::{AnalyzeRequest, DomHeuristicSignals, ExtensionSettings, PiiRedactionStats};
use wasm_bindgen::JsCast;
use web_sys::{Document, Element, Event, HtmlAnchorElement, HtmlElement, HtmlInputElement, Window};

use crate::heuristics::{
    contains_billing_keywords, effective_contrast_ratio, is_dangerous_addon_label,
    is_urgency_timer_text,
};
use crate::pii::{merge_stats, redact_pii};

pub struct DomScanOutput {
    pub effective_host: String,
    pub request: AnalyzeRequest,
}

/// Scans the live page DOM for dark patterns, neutralizes pre-checked add-ons,
/// highlights dangerous blocks, and produces a strictly PII-redacted `AnalyzeRequest`.
pub fn scan_document(
    window: &Window,
    document: &Document,
    settings: &ExtensionSettings,
) -> DomScanOutput {
    let mut signals = DomHeuristicSignals::default();
    let mut pii_stats = PiiRedactionStats::default();
    let mut fragments: Vec<String> = Vec::new();

    let raw_url = document
        .location()
        .and_then(|loc| loc.href().ok())
        .unwrap_or_default();

    // Support sandbox demo simulated host metadata for safe local phishing tests
    let simulated_host = document
        .query_selector("meta[name='shield-demo-simulated-host']")
        .ok()
        .flatten()
        .and_then(|el| el.get_attribute("content"))
        .filter(|s| !s.trim().is_empty());

    let actual_host = document
        .location()
        .and_then(|loc| loc.hostname().ok())
        .unwrap_or_else(|| "localhost".to_string());

    let effective_host = simulated_host.clone().unwrap_or(actual_host);
    let analysis_url = match simulated_host {
        Some(sim) => format!("https://{sim}/"),
        None => strip_query_secrets(&raw_url),
    };

    let (redacted_title, title_stats) = redact_pii(&document.title());
    merge_stats(&mut pii_stats, &title_stats);

    // 1. Inspect checkboxes & automatically uncheck pre-checked paid add-ons
    if let Ok(nodes) = document.query_selector_all("input[type='checkbox']") {
        for idx in 0..nodes.length() {
            let Some(node) = nodes.get(idx) else {
                continue;
            };
            let Ok(input) = node.dyn_into::<HtmlInputElement>() else {
                continue;
            };

            let label_text = extract_checkbox_label(document, &input);
            let (clean_label, label_pii) = redact_pii(&label_text);
            merge_stats(&mut pii_stats, &label_pii);

            if !clean_label.is_empty() && fragments.len() < 40 {
                fragments.push(clean_label.clone());
            }

            let is_prechecked = input.checked();
            if is_prechecked && is_dangerous_addon_label(&clean_label) {
                signals.prechecked_addons_count =
                    signals.prechecked_addons_count.saturating_add(1);
                signals.prechecked_addon_labels.push(truncate_str(&clean_label, 120));

                if settings.auto_uncheck_addons {
                    input.set_checked(false);
                    if let Ok(ev) = Event::new("change") {
                        let _ = input.dispatch_event(&ev);
                    }
                    mark_element_highlighted(
                        input.parent_element().as_ref().unwrap_or(input.as_ref()),
                        "data-shield-unchecked",
                        "Снято Щитом: навязанная услуга",
                        "#d97706",
                    );
                }
            }
        }
    }

    // 2. Detect sensitive payment/identity inputs (card, CVV, passport, SNILS)
    if let Ok(inputs) = document.query_selector_all("input") {
        for idx in 0..inputs.length() {
            let Some(node) = inputs.get(idx) else {
                continue;
            };
            let Ok(el) = node.dyn_into::<HtmlInputElement>() else {
                continue;
            };

            let attrs = format!(
                "{} {} {} {}",
                el.name(),
                el.id(),
                el.placeholder(),
                el.get_attribute("autocomplete").unwrap_or_default()
            )
            .to_lowercase();

            if attrs.contains("card")
                || attrs.contains("cvv")
                || attrs.contains("cvc")
                || attrs.contains("passport")
                || attrs.contains("паспорт")
                || attrs.contains("snils")
                || attrs.contains("снилс")
                || attrs.contains("карт")
            {
                signals.sensitive_form_detected = true;
            }

            // Redact any prefilled value so stats reflect client-side protection
            let val = el.value();
            if !val.trim().is_empty() {
                let (_, val_pii) = redact_pii(&val);
                merge_stats(&mut pii_stats, &val_pii);
            }
        }
    }

    // 3. Scan text blocks for fine print, low contrast, billing terms, and urgency timers
    if let Ok(blocks) = document.query_selector_all("p, span, div, small, label, h1, h2, h3, li") {
        let max_nodes = blocks.length().min(450);
        for idx in 0..max_nodes {
            let Some(node) = blocks.get(idx) else {
                continue;
            };
            let Ok(el) = node.dyn_into::<Element>() else {
                continue;
            };

            // Skip our own shadow host
            if el.id() == "shield-antidark-root" {
                continue;
            }

            // Prefer leaf-ish text containers to avoid duplicating whole body text
            if el.children().length() > 4 {
                continue;
            }

            let raw_text = el.text_content().unwrap_or_default();
            let trimmed = raw_text.trim();
            if trimmed.len() < 8 || trimmed.len() > 1400 {
                continue;
            }

            let (clean_text, text_pii) = redact_pii(trimmed);
            merge_stats(&mut pii_stats, &text_pii);

            let has_billing = contains_billing_keywords(&clean_text);
            if has_billing || is_urgency_timer_text(&clean_text) || fragments.len() < 20 {
                if !fragments.iter().any(|f| f == &clean_text) && fragments.len() < 50 {
                    fragments.push(clean_text.clone());
                }
            }

            if is_urgency_timer_text(&clean_text) {
                signals.urgency_timer_detected = true;
                mark_element_highlighted(
                    &el,
                    "data-shield-urgency",
                    "Таймер ложной срочности",
                    "#dc2626",
                );
            }

            if has_billing {
                if let Ok(Some(style)) = window.get_computed_style(&el) {
                    let font_size_px = style
                        .get_property_value("font-size")
                        .ok()
                        .and_then(|s| s.trim_end_matches("px").parse::<f32>().ok());

                    let fg_color = style.get_property_value("color").ok().unwrap_or_default();
                    let bg_color = style
                        .get_property_value("background-color")
                        .ok()
                        .unwrap_or_default();
                    let ratio = effective_contrast_ratio(&fg_color, &bg_color);

                    let is_tiny = font_size_px.is_some_and(|fs| fs <= 11.5);
                    let is_low_contrast = ratio.is_some_and(|r| r < 3.5);

                    if let Some(fs) = font_size_px {
                        signals.min_offer_font_size_px = Some(
                            signals
                                .min_offer_font_size_px
                                .map_or(fs, |prev| prev.min(fs)),
                        );
                    }
                    if let Some(r) = ratio {
                        signals.min_offer_contrast_ratio = Some(
                            signals
                                .min_offer_contrast_ratio
                                .map_or(r, |prev| prev.min(r)),
                        );
                    }

                    if is_tiny || is_low_contrast {
                        signals.fine_print_blocks_count =
                            signals.fine_print_blocks_count.saturating_add(1);
                        mark_element_highlighted(
                            &el,
                            "data-shield-fine-print",
                            "Скрытый мелкий шрифт оферты",
                            "#dc2626",
                        );
                        // Make hidden fine print readable for elderly users!
                        if let Ok(html_el) = el.clone().dyn_into::<HtmlElement>() {
                            let _ = html_el.style().set_property("font-size", "16px");
                            let _ = html_el.style().set_property("color", "#111827");
                            let _ = html_el.style().set_property("background-color", "#fef3c7");
                            let _ = html_el.style().set_property("padding", "10px");
                        }
                    }
                }
            }
        }
    }

    // 4. Detect manipulative fake Close/Download buttons & high z-index traps
    if let Ok(clickables) = document.query_selector_all("a, button, [role='button']") {
        let max_nodes = clickables.length().min(300);
        for idx in 0..max_nodes {
            let Some(node) = clickables.get(idx) else {
                continue;
            };
            let Ok(el) = node.dyn_into::<Element>() else {
                continue;
            };
            let text = el.text_content().unwrap_or_default().to_lowercase();
            let has_fake_attr = el.get_attribute("data-fake-close").is_some();

            let is_close_label = text.contains("закрыть")
                || text.trim() == "x"
                || text.trim() == "✕"
                || text.trim() == "×";

            let is_suspicious_close_link = is_close_label
                && el
                    .clone()
                    .dyn_into::<HtmlAnchorElement>()
                    .ok()
                    .is_some_and(|a| {
                        let href = a.href();
                        !href.is_empty() && !href.ends_with('#') && !href.starts_with("javascript:")
                    });

            let has_high_z_trap = el.parent_element().is_some_and(|parent| {
                window
                    .get_computed_style(&parent)
                    .ok()
                    .flatten()
                    .and_then(|s| s.get_property_value("z-index").ok())
                    .and_then(|z| z.parse::<i32>().ok())
                    .is_some_and(|z| z >= 9000)
            }) && (text.contains("скачать") || text.contains("получить приз"));

            if has_fake_attr || is_suspicious_close_link || has_high_z_trap {
                signals.fake_ui_elements_count = signals.fake_ui_elements_count.saturating_add(1);
                mark_element_highlighted(
                    &el,
                    "data-shield-fake-ui",
                    "Подозрительная фейковая кнопка",
                    "#dc2626",
                );
            }
        }
    }

    let guardian_channel_id = if settings.guardian_channel_id.trim().is_empty() {
        None
    } else {
        Some(settings.guardian_channel_id.trim().to_string())
    };

    let request = AnalyzeRequest {
        url: analysis_url,
        page_title: redacted_title,
        redacted_text_fragments: fragments,
        dom_signals: signals,
        pii_stats,
        local_threats: Vec::new(),
        guardian_channel_id,
    };

    DomScanOutput {
        effective_host,
        request,
    }
}

/// Locks payment/checkout/submit buttons during the cooling-off period.
pub fn set_payment_buttons_locked(document: &Document, locked: bool, remaining_secs: u32) {
    let Ok(nodes) = document.query_selector_all("button, input[type='submit'], a.pay-btn, a.submit-btn") else {
        return;
    };

    for idx in 0..nodes.length() {
        let Some(node) = nodes.get(idx) else {
            continue;
        };
        let Ok(el) = node.dyn_into::<HtmlElement>() else {
            continue;
        };

        let text = el
            .text_content()
            .unwrap_or_default()
            .to_lowercase();
        let is_submit = el
            .get_attribute("type")
            .is_some_and(|t| t.eq_ignore_ascii_case("submit"));

        let is_payment_cta = is_submit
            || text.contains("оплат")
            || text.contains("оформ")
            || text.contains("получ")
            || text.contains("подтверд")
            || text.contains("скачать сейчас")
            || text.contains("взять займ");

        if !is_payment_cta {
            continue;
        }

        if locked {
            if el.get_attribute("data-shield-orig-text").is_none() {
                let _ = el.set_attribute("data-shield-orig-text", &el.text_content().unwrap_or_default());
            }
            let _ = el.set_attribute("data-shield-locked", "true");
            let _ = el.set_attribute("disabled", "true");
            let _ = el.style().set_property("opacity", "0.55");
            let _ = el.style().set_property("cursor", "not-allowed");
            let _ = el.style().set_property("pointer-events", "none");
            let _ = el.style().set_property("outline", "3px solid #dc2626");
            if let Some(orig) = el.get_attribute("data-shield-orig-text") {
                if el.tag_name().eq_ignore_ascii_case("BUTTON") {
                    el.set_text_content(Some(&format!(
                        "⏳ Пауза безопасности ({remaining_secs} сек.) — {}",
                        orig.trim()
                    )));
                }
            }
        } else if el.get_attribute("data-shield-locked").is_some() {
            let _ = el.remove_attribute("data-shield-locked");
            let _ = el.remove_attribute("disabled");
            let _ = el.style().remove_property("opacity");
            let _ = el.style().remove_property("cursor");
            let _ = el.style().remove_property("pointer-events");
            let _ = el.style().remove_property("outline");
            if let Some(orig) = el.get_attribute("data-shield-orig-text") {
                if el.tag_name().eq_ignore_ascii_case("BUTTON") {
                    el.set_text_content(Some(&orig));
                }
            }
        }
    }
}

fn extract_checkbox_label(document: &Document, input: &HtmlInputElement) -> String {
    let id = input.id();
    if !id.is_empty() {
        let selector = format!("label[for='{id}']");
        if let Ok(Some(lbl)) = document.query_selector(&selector) {
            if let Some(txt) = lbl.text_content() {
                let trimmed = txt.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }
    if let Some(parent) = input.parent_element() {
        if let Some(txt) = parent.text_content() {
            return txt.trim().to_string();
        }
    }
    String::new()
}

fn mark_element_highlighted(el: &Element, marker_attr: &str, title_ru: &str, border_color: &str) {
    let _ = el.set_attribute(marker_attr, "true");
    let _ = el.set_attribute("title", title_ru);
    if let Ok(html_el) = el.clone().dyn_into::<HtmlElement>() {
        let _ = html_el
            .style()
            .set_property("outline", &format!("3px solid {border_color}"));
        let _ = html_el.style().set_property("outline-offset", "3px");
        let _ = html_el.style().set_property("border-radius", "6px");
    }
}

fn strip_query_secrets(raw_url: &str) -> String {
    raw_url.split('?').next().unwrap_or(raw_url).to_string()
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}
