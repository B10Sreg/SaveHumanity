pub mod html_inspector;
pub mod pdf;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use shared_types::{
    build_cooling_off_policy, AnalyzeResponse, DetectedThreat, DomainSecurityChecker,
    HeadlessSiteAuditor, OfferClassifier, RiskLevel, ShieldError, ShieldResult, SiteAuditReport,
    ThreatCategory,
};
use tracing::info;

use crate::html_inspector::{inspect_html, ExtractedPage};

/// B2B Dark-Pattern Site Auditor supporting both headless Chromium CDP (when compiled with
/// `--features headless-cdp` and Chromium is installed) and fast Pure-Rust HTTP + HTML/CSS analysis.
pub struct ShieldSiteAuditor {
    http: reqwest::Client,
    security_checker: Arc<dyn DomainSecurityChecker>,
    offer_classifier: Arc<dyn OfferClassifier>,
}

impl ShieldSiteAuditor {
    pub fn new(
        security_checker: Arc<dyn DomainSecurityChecker>,
        offer_classifier: Arc<dyn OfferClassifier>,
    ) -> ShieldResult<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(12))
            .user_agent("ShieldAntiDarkPatterns-Auditor/0.2 (+https://github.com/B10Sreg/SaveHumanity)")
            .build()
            .map_err(|e| ShieldError::Audit(format!("HTTP client init error: {e}")))?;

        Ok(Self {
            http,
            security_checker,
            offer_classifier,
        })
    }

    /// Fetches the target page (via headless Chromium if available, otherwise Pure-Rust HTTP)
    /// and extracts dark-pattern signals.
    async fn fetch_and_extract(&self, target_url: &str) -> ShieldResult<ExtractedPage> {
        #[cfg(feature = "headless-cdp")]
        {
            if let Ok(html) = try_fetch_with_chromium(target_url).await {
                return inspect_html(target_url, &html, "chromiumoxide-cdp");
            }
        }

        let resp = self
            .http
            .get(target_url)
            .send()
            .await
            .map_err(|e| ShieldError::Audit(format!("Failed to fetch {target_url}: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(ShieldError::Audit(format!(
                "Target URL {target_url} returned HTTP {status}"
            )));
        }

        let html = resp
            .text()
            .await
            .map_err(|e| ShieldError::Audit(format!("Failed reading body: {e}")))?;

        inspect_html(target_url, &html, "pure-rust-http-scraper")
    }

    /// Renders a `SiteAuditReport` as a downloadable PDF 1.4 byte buffer.
    pub fn render_pdf(report: &SiteAuditReport) -> Vec<u8> {
        pdf::render_audit_report_pdf(report)
    }
}

#[async_trait]
impl HeadlessSiteAuditor for ShieldSiteAuditor {
    async fn audit_url(&self, target_url: &str) -> ShieldResult<SiteAuditReport> {
        let normalized_url = if target_url.starts_with("http://") || target_url.starts_with("https://") {
            target_url.trim().to_string()
        } else {
            format!("https://{}", target_url.trim())
        };

        let extracted = self.fetch_and_extract(&normalized_url).await?;
        info!(
            url = %normalized_url,
            engine = extracted.engine_used,
            fragments = extracted.text_fragments.len(),
            "B2B site audit extracted DOM"
        );

        let domain_report = self
            .security_checker
            .check_url(&extracted.effective_url, &extracted.page_title)
            .ok();

        let ml_result = self
            .offer_classifier
            .classify_fragments(&extracted.text_fragments)
            .ok();

        let mut threats: Vec<DetectedThreat> = Vec::new();
        let mut recommendations_ru: Vec<String> = Vec::new();

        // 1. Domain & phishing evaluation
        if let Some(ref dom) = domain_report {
            if dom.phishing_score >= 0.45 {
                let summary = dom
                    .notes_ru
                    .first()
                    .cloned()
                    .unwrap_or_else(|| format!("Подозрительный домен «{}».", dom.domain));
                threats.push(DetectedThreat {
                    category: ThreatCategory::PhishingTyposquatting,
                    risk_level: RiskLevel::from_score(dom.phishing_score),
                    confidence: dom.phishing_score,
                    summary_ru: summary,
                    evidence: dom.notes_ru.join(" | "),
                    element_hint: Some("form".to_string()),
                    financial_terms: None,
                });
                recommendations_ru.push(
                    "Заблокировать домен на уровне DNS/антифишинга и направить уведомление регистратору."
                        .to_string(),
                );
            }
        }

        // 2. ML offer classification
        if let Some(ref ml) = ml_result {
            if let Some(cat) = ml.category {
                if ml.risk_score >= 0.40 {
                    let summary_ru = match (&ml.financial_terms, cat) {
                        (Some(ft), ThreatCategory::HiddenSubscription)
                            if ft.recurring_amount_rub.is_some() =>
                        {
                            let amt =
                                shared_types::format_rub(ft.recurring_amount_rub.unwrap_or(0.0));
                            match ft.period_days {
                                Some(d) => format!(
                                    "Обнаружена скрытая подписка: регулярное списание {amt} ₽ каждые {d} дн."
                                ),
                                None => format!(
                                    "Обнаружено скрытое регулярное автосписание на {amt} ₽."
                                ),
                            }
                        }
                        (_, ThreatCategory::MicroloanTrap) => {
                            "Выявлены признаки платного агрегатора займов или навязанных страховок."
                                .to_string()
                        }
                        _ => format!("ИИ-модель выявила угрозу: {}.", cat.display_name_ru()),
                    };

                    threats.push(DetectedThreat {
                        category: cat,
                        risk_level: RiskLevel::from_score(ml.risk_score),
                        confidence: ml.risk_score,
                        summary_ru,
                        evidence: format!(
                            "Модель: {}, триггеры: {}",
                            ml.model_name,
                            ml.matched_triggers.join(", ")
                        ),
                        element_hint: None,
                        financial_terms: ml.financial_terms.clone(),
                    });
                }
            }
        }

        // 3. DOM/CSS dark-pattern compliance findings
        let dom = &extracted.dom_signals;
        if dom.prechecked_addons_count > 0 {
            let conf = (0.70 + 0.08 * (dom.prechecked_addons_count as f32)).min(0.95);
            threats.push(DetectedThreat {
                category: ThreatCategory::MicroloanTrap,
                risk_level: RiskLevel::from_score(conf),
                confidence: conf,
                summary_ru: format!(
                    "Найдено {} предвыбранных (checked) чекбоксов дополнительных платных услуг.",
                    dom.prechecked_addons_count
                ),
                evidence: dom.prechecked_addon_labels.join("; "),
                element_hint: Some("input[type='checkbox'][checked]".to_string()),
                financial_terms: None,
            });
            recommendations_ru.push(
                "Убрать атрибут checked по умолчанию со всех чекбоксов страховок, СМС и подписок (требование прозрачного согласия)."
                    .to_string(),
            );
        }

        if dom.fine_print_blocks_count > 0 {
            recommendations_ru.push(
                "Увеличить кегль условий автосписания минимум до 14px и обеспечить контрастность WCAG AA (>= 4.5:1)."
                    .to_string(),
            );
        }

        if dom.fake_ui_elements_count > 0 || dom.urgency_timer_detected {
            let conf: f32 = if dom.fake_ui_elements_count > 0 { 0.84 } else { 0.65 };
            threats.push(DetectedThreat {
                category: ThreatCategory::ManipulativeUi,
                risk_level: RiskLevel::from_score(conf),
                confidence: conf,
                summary_ru: format!(
                    "Обнаружен манипулятивный UI: фейковых кнопок {}, таймер срочности: {}.",
                    dom.fake_ui_elements_count,
                    if dom.urgency_timer_detected { "да" } else { "нет" }
                ),
                evidence: format!("engine={}", extracted.engine_used),
                element_hint: Some("[data-fake-close]".to_string()),
                financial_terms: None,
            });
            recommendations_ru.push(
                "Устранить поддельные кнопки «Закрыть» и ложные таймеры обратного отсчёта, вводящие потребителей в заблуждение."
                    .to_string(),
            );
        }

        threats.sort_by(|a, b| {
            b.confidence
                .partial_cmp(&a.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let max_score = threats
            .iter()
            .map(|t| t.confidence)
            .fold(0.0_f32, f32::max);
        let overall_risk = RiskLevel::from_score(max_score);
        let cooling_off = build_cooling_off_policy(&threats, overall_risk, 60);

        if recommendations_ru.is_empty() {
            recommendations_ru.push(
                "Нарушений и тёмных паттернов на момент автоматического аудита не выявлено."
                    .to_string(),
            );
        }

        let mut hasher = Sha256::new();
        hasher.update(normalized_url.as_bytes());
        let request_hash = hex::encode(hasher.finalize());
        let now = chrono::Utc::now().timestamp();

        let verdict = AnalyzeResponse {
            request_hash,
            overall_risk,
            risk_score: max_score,
            cached: false,
            domain_report,
            ml_result,
            threats,
            cooling_off,
            analyzed_at_unix: now,
        };

        Ok(SiteAuditReport {
            target_url: normalized_url,
            verdict,
            audited_at_unix: now,
            recommendations_ru,
        })
    }
}

#[cfg(feature = "headless-cdp")]
async fn try_fetch_with_chromium(target_url: &str) -> Result<String, String> {
    use chromiumoxide::browser::{Browser, BrowserConfig};
    use futures::StreamExt;

    let mut builder = BrowserConfig::builder();
    if let Ok(path) = std::env::var("HEADLESS_BROWSER_PATH") {
        if !path.trim().is_empty() {
            builder = builder.chrome_executable(path);
        }
    }
    let config = builder.build().map_err(|e| e.to_string())?;
    let (mut browser, mut handler) = Browser::launch(config)
        .await
        .map_err(|e| e.to_string())?;

    let handle = tokio::spawn(async move {
        while let Some(ev) = handler.next().await {
            if ev.is_err() {
                break;
            }
        }
    });

    let page = browser
        .new_page(target_url)
        .await
        .map_err(|e| e.to_string())?;
    let html = page.content().await.map_err(|e| e.to_string())?;
    let _ = browser.close().await;
    handle.abort();
    Ok(html)
}

#[cfg(test)]
mod tests {
    use axum::response::Html as AxumHtml;
    use axum::routing::get;
    use axum::Router;
    use ml_engine::CandleOfferEngine;
    use security_checker::RegistrySecurityChecker;

    use super::*;

    #[tokio::test]
    async fn audits_live_trap_page_and_generates_valid_pdf() {
        let trap_html = r#"<!DOCTYPE html>
<html lang="ru"><head><title>КиноКлуб за 1 ₽</title>
<style>.fine-print { font-size: 9px; color: #cbd5e1; }</style>
</head><body>
<label><input type="checkbox" checked> Согласие на автопродление и рекуррентные списания</label>
<p class="fine-print">Пробный период 1 день за 1 ₽, далее автоматическое рекуррентное списание 1990 ₽ каждые 7 дней без дополнительного уведомления.</p>
</body></html>"#;

        let app = Router::new().route("/trap", get(move || async move { AxumHtml(trap_html) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let auditor = ShieldSiteAuditor::new(
            Arc::new(RegistrySecurityChecker::new()),
            Arc::new(CandleOfferEngine::new(None).expect("ml engine")),
        )
        .expect("init auditor");

        let report = auditor
            .audit_url(&format!("http://{addr}/trap"))
            .await
            .expect("audit succeeds");

        assert!(report.verdict.overall_risk >= RiskLevel::High);
        assert!(!report.verdict.threats.is_empty());
        assert!(!report.recommendations_ru.is_empty());

        let pdf_bytes = ShieldSiteAuditor::render_pdf(&report);
        assert!(pdf_bytes.starts_with(b"%PDF-"), "expected PDF header");
        assert!(
            pdf_bytes.windows(5).any(|w| w == b"%%EOF"),
            "expected PDF %%EOF trailer"
        );
        assert!(pdf_bytes.len() > 800, "PDF too small: {}", pdf_bytes.len());
    }
}
