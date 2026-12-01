#![cfg(target_arch = "wasm32")]

use std::cell::RefCell;

use shared_types::{AnalyzeResponse, ExtensionSettings, PiiRedactionStats};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{
    CustomEvent, CustomEventInit, Document, Element, HtmlElement, ShadowRootInit, ShadowRootMode,
    SpeechSynthesisUtterance, Window,
};

use crate::dom::set_payment_buttons_locked;

thread_local! {
    static ACTIVE_TIMER_ID: RefCell<Option<i32>> = const { RefCell::new(None) };
    static REMAINING_SECONDS: RefCell<u32> = const { RefCell::new(0) };
    static ACTIVE_CLOSURE: RefCell<Option<Closure<dyn FnMut()>>> = const { RefCell::new(None) };
}

/// Renders (or updates) an isolated Shadow DOM accessibility warning banner
/// and starts the cooling-off countdown locking payment buttons.
pub fn render_protection_overlay(
    window: &Window,
    document: &Document,
    verdict: &AnalyzeResponse,
    pii_stats: &PiiRedactionStats,
    settings: &ExtensionSettings,
) {
    if !verdict.cooling_off.enabled {
        clear_active_timer(window);
        set_payment_buttons_locked(document, false, 0);
        if let Some(existing) = document.get_element_by_id("shield-antidark-root") {
            existing.remove();
        }
        return;
    }

    let duration = verdict.cooling_off.duration_seconds;
    REMAINING_SECONDS.with(|r| *r.borrow_mut() = duration);

    if verdict.cooling_off.lock_payment_buttons {
        set_payment_buttons_locked(document, true, duration);
    }

    let host = ensure_shadow_host(document);
    let Some(host_el) = host else {
        return;
    };
    let shadow = host_el.shadow_root().or_else(|| {
        let init = ShadowRootInit::new(ShadowRootMode::Open);
        host_el.attach_shadow(&init).ok()
    });
    let Some(shadow) = shadow else {
        return;
    };

    let threats_html = verdict
        .threats
        .iter()
        .map(|t| {
            format!(
                "<li><strong>{}</strong>: {}</li>",
                escape_html(t.category.display_name_ru()),
                escape_html(&t.summary_ru)
            )
        })
        .collect::<Vec<_>>()
        .join("");

    let pii_badge = if pii_stats.total_redacted() > 0 {
        format!(
            "<span class='pill safe'>🔒 Скрыто ПДн до проверки: {}</span>",
            pii_stats.total_redacted()
        )
    } else {
        "<span class='pill safe'>🔒 Приватность: ПДн не передаются</span>".to_string()
    };

    let risk_badge = format!(
        "<span class='pill danger'>{} ({}%)</span>",
        escape_html(verdict.overall_risk.label_ru()),
        (verdict.risk_score * 100.0).round() as u32
    );

    let bg_color = if settings.high_contrast_banner {
        "#fffbeb"
    } else {
        "#ffffff"
    };

    let html = format!(
        r#"
        <style>
          :host {{
            all: initial;
            position: fixed;
            top: 16px;
            right: 16px;
            left: 16px;
            z-index: 2147483647;
            font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
            pointer-events: none;
          }}
          .banner {{
            pointer-events: auto;
            max-width: 860px;
            margin: 0 auto;
            background: {bg_color};
            color: #111827;
            border: 4px solid #b91c1c;
            border-radius: 18px;
            box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
            padding: 22px 26px;
            line-height: 1.5;
          }}
          .header {{
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            margin-bottom: 12px;
          }}
          .brand {{
            font-size: 20px;
            font-weight: 900;
            color: #991b1b;
            display: flex;
            align-items: center;
            gap: 8px;
          }}
          .badges {{
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
          }}
          .pill {{
            font-size: 13px;
            font-weight: 700;
            padding: 4px 10px;
            border-radius: 999px;
          }}
          .pill.danger {{
            background: #fee2e2;
            color: #991b1b;
            border: 1px solid #f87171;
          }}
          .pill.safe {{
            background: #dcfce7;
            color: #166534;
            border: 1px solid #4ade80;
          }}
          .main-msg {{
            font-size: 20px;
            font-weight: 700;
            color: #111827;
            margin: 10px 0 14px;
            background: #fef2f2;
            border-left: 6px solid #dc2626;
            padding: 12px 16px;
            border-radius: 8px;
          }}
          ul.threats {{
            margin: 0 0 16px;
            padding-left: 22px;
            font-size: 16px;
            color: #1f2937;
          }}
          ul.threats li {{ margin-bottom: 6px; }}
          .timer-row {{
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            padding-top: 12px;
            border-top: 2px solid #fde68a;
          }}
          .timer-box {{
            font-size: 17px;
            font-weight: 800;
            color: #92400e;
          }}
          .actions {{
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
          }}
          button {{
            font-family: inherit;
            font-size: 15px;
            font-weight: 700;
            padding: 10px 16px;
            border-radius: 10px;
            border: 2px solid transparent;
            cursor: pointer;
          }}
          .btn-voice {{
            background: #1d4ed8;
            color: #ffffff;
          }}
          .btn-family {{
            background: #047857;
            color: #ffffff;
          }}
          .btn-report {{
            background: #ffffff;
            color: #991b1b;
            border-color: #dc2626;
          }}
          .btn-collapse {{
            background: #e5e7eb;
            color: #111827;
          }}
          .status-note {{
            font-size: 14px;
            color: #065f46;
            font-weight: 700;
            margin-top: 8px;
            min-height: 20px;
          }}
          .collapsed-pill {{
            display: none;
            pointer-events: auto;
            float: right;
            background: #991b1b;
            color: #ffffff;
            padding: 12px 18px;
            border-radius: 999px;
            font-size: 16px;
            font-weight: 800;
            box-shadow: 0 10px 25px rgba(0,0,0,0.3);
            cursor: pointer;
            border: 3px solid #fef3c7;
          }}
        </style>

        <div class="banner" id="shield-banner" role="alert" aria-live="assertive">
          <div class="header">
            <div class="brand">🛡️ Щит-Антиловушка — {title}</div>
            <div class="badges">{risk_badge}{pii_badge}</div>
          </div>
          <div class="main-msg">{message}</div>
          <ul class="threats">{threats_html}</ul>
          <div class="timer-row">
            <div class="timer-box" id="shield-countdown">
              ⏳ Период охлаждения: кнопки оплаты разблокируются через <span id="shield-secs">{duration}</span> сек.
            </div>
            <div class="actions">
              <button type="button" class="btn-voice" id="shield-btn-voice">🔊 Озвучить</button>
              <button type="button" class="btn-family" id="shield-btn-family">👨‍👩‍👧 Посоветоваться с близкими</button>
              <button type="button" class="btn-report" id="shield-btn-report">🚩 Пожаловаться</button>
              <button type="button" class="btn-collapse" id="shield-btn-collapse">Свернуть</button>
            </div>
          </div>
          <div class="status-note" id="shield-status"></div>
        </div>
        <button type="button" class="collapsed-pill" id="shield-expand-pill">
          🛡️ Щит-Антиловушка: активна защита (<span id="shield-pill-secs">{duration}</span> сек.)
        </button>
        "#,
        bg_color = bg_color,
        title = escape_html(&verdict.cooling_off.banner_title_ru),
        risk_badge = risk_badge,
        pii_badge = pii_badge,
        message = escape_html(&verdict.cooling_off.banner_message_ru),
        threats_html = threats_html,
        duration = duration,
    );

    shadow.set_inner_html(&html);
    wire_banner_buttons(window, document, &shadow, verdict);
    start_cooling_off_timer(window, document, verdict.cooling_off.lock_payment_buttons);

    if settings.voice_alerts_enabled {
        speak_russian(window, &verdict.cooling_off.voice_script_ru);
    }
}

fn ensure_shadow_host(document: &Document) -> Option<Element> {
    if let Some(existing) = document.get_element_by_id("shield-antidark-root") {
        return Some(existing);
    }
    let host = document.create_element("div").ok()?;
    host.set_id("shield-antidark-root");
    if let Some(body) = document.body() {
        let _ = body.append_child(&host);
    } else if let Some(root) = document.document_element() {
        let _ = root.append_child(&host);
    }
    Some(host)
}

fn wire_banner_buttons(
    window: &Window,
    document: &Document,
    shadow: &web_sys::ShadowRoot,
    verdict: &AnalyzeResponse,
) {
    // 1. Voice button (Web Speech API Accessibility)
    if let Some(btn) = shadow.get_element_by_id("shield-btn-voice") {
        let win_clone = window.clone();
        let script = verdict.cooling_off.voice_script_ru.clone();
        let status_el = shadow.get_element_by_id("shield-status");
        let cb = Closure::<dyn FnMut()>::new(move || {
            speak_russian(&win_clone, &script);
            if let Some(st) = &status_el {
                st.set_text_content(Some("🔊 Озвучивание предупреждения запущено..."));
            }
        });
        let _ = btn.add_event_listener_with_callback("click", cb.as_ref().unchecked_ref());
        cb.forget();
    }

    // 2. Ask relatives button (copies PII-free safe summary to clipboard)
    if let Some(btn) = shadow.get_element_by_id("shield-btn-family") {
        let win_clone = window.clone();
        let msg = format!(
            "Помоги пожалуйста проверить сайт! «Щит-Антиловушка» предупредил: {}",
            verdict.cooling_off.banner_message_ru
        );
        let status_el = shadow.get_element_by_id("shield-status");
        let cb = Closure::<dyn FnMut()>::new(move || {
            let clipboard = win_clone.navigator().clipboard();
            let _ = clipboard.write_text(&msg);
            if let Some(st) = &status_el {
                st.set_text_content(Some(
                    "✅ Безопасный текст скопирован! Отправьте его близким в мессенджере.",
                ));
            }
        });
        let _ = btn.add_event_listener_with_callback("click", cb.as_ref().unchecked_ref());
        cb.forget();
    }

    // 3. Report trap button (dispatches CustomEvent to content_loader.js)
    if let Some(btn) = shadow.get_element_by_id("shield-btn-report") {
        let doc_clone = document.clone();
        let primary_cat = verdict
            .threats
            .first()
            .map(|t| t.category)
            .unwrap_or(shared_types::ThreatCategory::HiddenSubscription);
        let status_el = shadow.get_element_by_id("shield-status");
        let cb = Closure::<dyn FnMut()>::new(move || {
            let detail = serde_json::json!({
                "category": primary_cat,
                "comment": "Пользователь сообщил о ловушке через баннер Щит-Антиловушка"
            })
            .to_string();
            let init = CustomEventInit::new();
            init.set_detail(&JsValue::from_str(&detail));
            if let Ok(ev) = CustomEvent::new_with_event_init_dict("shield-report-trap", &init) {
                let _ = doc_clone.dispatch_event(&ev);
            }
            if let Some(st) = &status_el {
                st.set_text_content(Some("🚩 Жалоба отправлена в базу угроз. Спасибо!"));
            }
        });
        let _ = btn.add_event_listener_with_callback("click", cb.as_ref().unchecked_ref());
        cb.forget();
    }

    // 4. Collapse / Expand banner
    if let (Some(btn_collapse), Some(pill), Some(banner)) = (
        shadow.get_element_by_id("shield-btn-collapse"),
        shadow.get_element_by_id("shield-expand-pill"),
        shadow.get_element_by_id("shield-banner"),
    ) {
        if let (Ok(banner_html), Ok(pill_html)) = (
            banner.dyn_into::<HtmlElement>(),
            pill.clone().dyn_into::<HtmlElement>(),
        ) {
            let b1 = banner_html.clone();
            let p1 = pill_html.clone();
            let collapse_cb = Closure::<dyn FnMut()>::new(move || {
                let _ = b1.style().set_property("display", "none");
                let _ = p1.style().set_property("display", "inline-block");
            });
            let _ = btn_collapse
                .add_event_listener_with_callback("click", collapse_cb.as_ref().unchecked_ref());
            collapse_cb.forget();

            let b2 = banner_html;
            let p2 = pill_html;
            let expand_cb = Closure::<dyn FnMut()>::new(move || {
                let _ = b2.style().set_property("display", "block");
                let _ = p2.style().set_property("display", "none");
            });
            let _ = pill.add_event_listener_with_callback("click", expand_cb.as_ref().unchecked_ref());
            expand_cb.forget();
        }
    }
}

fn start_cooling_off_timer(window: &Window, document: &Document, lock_buttons: bool) {
    clear_active_timer(window);

    let win_clone = window.clone();
    let doc_clone = document.clone();

    let cb = Closure::<dyn FnMut()>::new(move || {
        let next = REMAINING_SECONDS.with(|r| {
            let mut v = r.borrow_mut();
            if *v > 0 {
                *v -= 1;
            }
            *v
        });

        if let Some(host) = doc_clone.get_element_by_id("shield-antidark-root") {
            if let Some(shadow) = host.shadow_root() {
                if let Some(el) = shadow.get_element_by_id("shield-secs") {
                    el.set_text_content(Some(&next.to_string()));
                }
                if let Some(el) = shadow.get_element_by_id("shield-pill-secs") {
                    el.set_text_content(Some(&next.to_string()));
                }
                if next == 0 {
                    if let Some(box_el) = shadow.get_element_by_id("shield-countdown") {
                        box_el.set_text_content(Some(
                            "✅ Период охлаждения завершён. Будьте предельно внимательны при оплате.",
                        ));
                    }
                }
            }
        }

        if lock_buttons {
            set_payment_buttons_locked(&doc_clone, next > 0, next);
        }

        if next == 0 {
            clear_active_timer(&win_clone);
        }
    });

    if let Ok(id) = window
        .set_interval_with_callback_and_timeout_and_arguments_0(cb.as_ref().unchecked_ref(), 1000)
    {
        ACTIVE_TIMER_ID.with(|t| *t.borrow_mut() = Some(id));
        ACTIVE_CLOSURE.with(|c| *c.borrow_mut() = Some(cb));
    }
}

fn clear_active_timer(window: &Window) {
    ACTIVE_TIMER_ID.with(|t| {
        if let Some(id) = t.borrow_mut().take() {
            window.clear_interval_with_handle(id);
        }
    });
    ACTIVE_CLOSURE.with(|c| {
        let _ = c.borrow_mut().take();
    });
}

fn speak_russian(window: &Window, text: &str) {
    let Ok(synth) = window.speech_synthesis() else {
        return;
    };
    synth.cancel();
    if let Ok(utterance) = SpeechSynthesisUtterance::new_with_text(text) {
        utterance.set_lang("ru-RU");
        utterance.set_rate(0.95);
        synth.speak(&utterance);
    }
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
