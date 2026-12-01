use gloo_net::http::Request;
use leptos::prelude::*;
use shared_types::{
    format_rub, AuditRequest, CrowdsourcedReportRecord, DashboardStats, DomainSecurityReport,
    GuardianTestRequest, GuardianTestResponse, ModerationStatus, RiskLevel, SiteAuditReport,
};
use wasm_bindgen_futures::spawn_local;

fn risk_badge_class(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Critical => "badge critical",
        RiskLevel::High => "badge high",
        RiskLevel::Medium => "badge medium",
        RiskLevel::Low | RiskLevel::Safe => "badge safe",
    }
}

fn mod_badge_class(status: ModerationStatus) -> &'static str {
    match status {
        ModerationStatus::AutoApproved => "badge critical",
        ModerationStatus::QueuedForMlReview => "badge medium",
        ModerationStatus::RejectedWhitelisted => "badge safe",
    }
}

#[component]
fn App() -> impl IntoView {
    let (api_base, set_api_base) = signal("http://127.0.0.1:8080".to_string());
    let (stats, set_stats) = signal(Option::<DashboardStats>::None);
    let (reports, set_reports) = signal(Vec::<CrowdsourcedReportRecord>::new());
    let (error_msg, set_error_msg) = signal(Option::<String>::None);
    let (loading, set_loading) = signal(false);

    // Express domain check
    let (domain_query, set_domain_query) = signal("gosuslugi-vyplaty-2026.xyz".to_string());
    let (domain_report, set_domain_report) = signal(Option::<DomainSecurityReport>::None);
    let (domain_err, set_domain_err) = signal(Option::<String>::None);

    // B2B Headless Site Auditor
    let (audit_url, set_audit_url) = signal("http://127.0.0.1:8090/trap-subscription.html".to_string());
    let (audit_report, set_audit_report) = signal(Option::<SiteAuditReport>::None);
    let (audit_err, set_audit_err) = signal(Option::<String>::None);
    let (auditing, set_auditing) = signal(false);

    // Telegram Guardian test
    let (guardian_id, set_guardian_id) = signal("123456789".to_string());
    let (guardian_note, set_guardian_note) = signal(Option::<String>::None);

    let fetch_all = move || {
        let base = api_base.get_untracked().trim_end_matches('/').to_string();
        set_loading.set(true);
        set_error_msg.set(None);
        spawn_local(async move {
            let stats_url = format!("{base}/api/v1/stats");
            match Request::get(&stats_url).send().await {
                Ok(resp) if resp.ok() => match resp.json::<DashboardStats>().await {
                    Ok(data) => set_stats.set(Some(data)),
                    Err(e) => set_error_msg.set(Some(format!("Ошибка разбора ответа: {e}"))),
                },
                Ok(resp) => {
                    set_error_msg.set(Some(format!("Сервер вернул статус {}", resp.status())))
                }
                Err(e) => set_error_msg.set(Some(format!(
                    "Нет связи с backend-api ({stats_url}): {e}. Запустите backend-api или проверьте адрес."
                ))),
            }

            let reports_url = format!("{base}/api/v1/reports");
            if let Ok(resp) = Request::get(&reports_url).send().await {
                if resp.ok() {
                    if let Ok(list) = resp.json::<Vec<CrowdsourcedReportRecord>>().await {
                        set_reports.set(list);
                    }
                }
            }

            set_loading.set(false);
        });
    };

    Effect::new(move |_| {
        fetch_all();
        spawn_local(async move {
            loop {
                gloo_timers::future::TimeoutFuture::new(5000).await;
                fetch_all();
            }
        });
    });

    let check_domain = move |_| {
        let base = api_base.get_untracked().trim_end_matches('/').to_string();
        let target = domain_query.get_untracked().trim().to_string();
        if target.is_empty() {
            return;
        }
        set_domain_err.set(None);
        spawn_local(async move {
            let url = format!("{base}/api/v1/domains/{target}");
            match Request::get(&url).send().await {
                Ok(resp) if resp.ok() => match resp.json::<DomainSecurityReport>().await {
                    Ok(rep) => set_domain_report.set(Some(rep)),
                    Err(e) => set_domain_err.set(Some(format!("Ошибка парсинга: {e}"))),
                },
                Ok(resp) => set_domain_err.set(Some(format!("Ошибка проверки: {}", resp.status()))),
                Err(e) => set_domain_err.set(Some(format!("Ошибка сети: {e}"))),
            }
        });
    };

    let run_audit = move |_| {
        let base = api_base.get_untracked().trim_end_matches('/').to_string();
        let target = audit_url.get_untracked().trim().to_string();
        if target.is_empty() {
            return;
        }
        set_auditing.set(true);
        set_audit_err.set(None);
        spawn_local(async move {
            let url = format!("{base}/api/v1/audit");
            let req = AuditRequest {
                url: target,
                use_headless_browser: false,
            };
            match Request::post(&url).json(&req) {
                Ok(builder) => match builder.send().await {
                    Ok(resp) if resp.ok() => match resp.json::<SiteAuditReport>().await {
                        Ok(rep) => set_audit_report.set(Some(rep)),
                        Err(e) => set_audit_err.set(Some(format!("Ошибка разбора отчёта: {e}"))),
                    },
                    Ok(resp) => {
                        set_audit_err.set(Some(format!("Ошибка аудита: HTTP {}", resp.status())))
                    }
                    Err(e) => set_audit_err.set(Some(format!("Ошибка сети: {e}"))),
                },
                Err(e) => set_audit_err.set(Some(format!("Ошибка формирования запроса: {e}"))),
            }
            set_auditing.set(false);
        });
    };

    let test_guardian = move |_| {
        let base = api_base.get_untracked().trim_end_matches('/').to_string();
        let cid = guardian_id.get_untracked().trim().to_string();
        if cid.is_empty() {
            return;
        }
        set_guardian_note.set(Some("Отправка тестового алерта...".to_string()));
        spawn_local(async move {
            let url = format!("{base}/api/v1/guardian/test");
            let body = GuardianTestRequest {
                guardian_channel_id: cid,
            };
            match Request::post(&url).json(&body) {
                Ok(builder) => match builder.send().await {
                    Ok(resp) if resp.ok() => match resp.json::<GuardianTestResponse>().await {
                        Ok(r) => set_guardian_note.set(Some(r.message_ru)),
                        Err(e) => set_guardian_note.set(Some(format!("Ошибка ответа: {e}"))),
                    },
                    Ok(resp) => {
                        set_guardian_note.set(Some(format!("Ошибка: HTTP {}", resp.status())))
                    }
                    Err(e) => set_guardian_note.set(Some(format!("Нет связи: {e}"))),
                },
                Err(e) => set_guardian_note.set(Some(format!("Ошибка запроса: {e}"))),
            }
        });
    };

    view! {
        <div class="layout">
            <header class="topbar">
                <div class="brand">
                    <h1>"🛡️ Щит-Антиловушка v0.2 — Аналитика и B2B/B2C-платформа"</h1>
                    <p>"100% Pure Rust (Leptos WASM + Axum + Candle ML + B2B PDF Auditor + Telegram «Цифровой внук»)"</p>
                </div>
                <div class="controls">
                    <input
                        type="text"
                        aria-label="Адрес backend API"
                        prop:value=move || api_base.get()
                        on:input=move |ev| set_api_base.set(event_target_value(&ev))
                    />
                    <button class="btn" on:click=move |_| fetch_all()>
                        {move || if loading.get() { "Обновление..." } else { "Обновить" }}
                    </button>
                </div>
            </header>

            {move || error_msg.get().map(|err| view! {
                <div class="error-banner">{err}</div>
            })}

            <section class="kpi-grid">
                <div class="kpi-card">
                    <div class="kpi-label">"Всего проверок страниц"</div>
                    <div class="kpi-value accent">
                        {move || stats.get().map(|s| s.total_scans.to_string()).unwrap_or_else(|| "—".to_string())}
                    </div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">"Нейтрализовано угроз"</div>
                    <div class="kpi-value danger">
                        {move || stats.get().map(|s| s.total_threats_blocked.to_string()).unwrap_or_else(|| "—".to_string())}
                    </div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">"Сэкономлено пользователям"</div>
                    <div class="kpi-value ok">
                        {move || stats.get().map(|s| format!("≈ {} ₽", format_rub(s.estimated_saved_rub))).unwrap_or_else(|| "—".to_string())}
                    </div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">"Кэш-попадания (Redis)"</div>
                    <div class="kpi-value">
                        {move || stats.get().map(|s| format!("{:.0}%", s.cache_hit_rate * 100.0)).unwrap_or_else(|| "—".to_string())}
                    </div>
                </div>
            </section>

            <section class="grid-2">
                <div class="panel">
                    <h2>"Распределение тёмных паттернов по типам"</h2>
                    {move || {
                        let Some(s) = stats.get() else {
                            return view! { <p class="muted">"Загрузка статистики..."</p> }.into_any();
                        };
                        let max_cnt = s.by_category.iter().map(|c| c.count).max().unwrap_or(1).max(1);
                        view! {
                            <div>
                                {s.by_category.into_iter().map(|cat| {
                                    let pct = ((cat.count as f32 / max_cnt as f32) * 100.0).round() as u32;
                                    let width_style = format!("width: {}%", pct);
                                    view! {
                                        <div class="bar-row">
                                            <div class="bar-header">
                                                <span>{cat.label_ru}</span>
                                                <strong>{cat.count}</strong>
                                            </div>
                                            <div class="bar-track">
                                                <div class="bar-fill" style=width_style></div>
                                            </div>
                                        </div>
                                    }
                                }).collect_view()}
                            </div>
                        }.into_any()
                    }}
                </div>

                <div class="panel">
                    <h2>"Экспресс-проверка домена (PSL + Левенштейн)"</h2>
                    <div class="domain-form">
                        <input
                            type="text"
                            placeholder="например: g0suslugi.ru"
                            prop:value=move || domain_query.get()
                            on:input=move |ev| set_domain_query.set(event_target_value(&ev))
                        />
                        <button class="btn" on:click=check_domain>"Проверить"</button>
                    </div>
                    {move || domain_err.get().map(|e| view! { <div class="error-banner">{e}</div> })}
                    {move || domain_report.get().map(|rep| {
                        let risk = RiskLevel::from_score(rep.phishing_score);
                        let score_pct = (rep.phishing_score * 100.0).round() as u32;
                        view! {
                            <div class="verdict-box">
                                <p>
                                    <strong>"Домен: "</strong> {rep.domain.clone()} " (" {rep.registrable_domain.clone()} ") "
                                    <span class=risk_badge_class(risk)>{risk.label_ru()} " • " {score_pct} "%"</span>
                                </p>
                                <p>
                                    <strong>"Тайпсквоттинг: "</strong>
                                    {if rep.is_typosquatting { "ДА" } else { "Нет" }}
                                    " | "
                                    <strong>"Белый список: "</strong>
                                    {if rep.is_whitelisted { "ДА" } else { "Нет" }}
                                </p>
                                <ul>
                                    {rep.notes_ru.into_iter().map(|n| view! { <li>{n}</li> }).collect_view()}
                                </ul>
                            </div>
                        }
                    })}
                </div>
            </section>

            // v2 B2B Headless Auditor + Telegram Guardian & Mobile Systemic Filters
            <section class="grid-2">
                <div class="panel">
                    <h2>"🏢 B2B Scanner API / Аудитор сайтов (JSON + PDF)"</h2>
                    <div class="domain-form">
                        <input
                            type="text"
                            placeholder="https://example.ru/checkout"
                            prop:value=move || audit_url.get()
                            on:input=move |ev| set_audit_url.set(event_target_value(&ev))
                        />
                        <button class="btn" on:click=run_audit>
                            {move || if auditing.get() { "Аудит..." } else { "Запустить аудит" }}
                        </button>
                    </div>
                    {move || audit_err.get().map(|e| view! { <div class="error-banner">{e}</div> })}
                    {move || audit_report.get().map(|rep| {
                        let risk = rep.verdict.overall_risk;
                        let score = (rep.verdict.risk_score * 100.0).round() as u32;
                        view! {
                            <div class="verdict-box">
                                <p>
                                    <strong>"Вердикт аудита: "</strong>
                                    <span class=risk_badge_class(risk)>{risk.label_ru()} " (" {score} "%)"</span>
                                    " • Угроз: " {rep.verdict.threats.len()}
                                </p>
                                <p><strong>"Рекомендации регулятору / владельцу сайта:"</strong></p>
                                <ul>
                                    {rep.recommendations_ru.into_iter().map(|rec| view! { <li>{rec}</li> }).collect_view()}
                                </ul>
                            </div>
                        }
                    })}
                    <p style="margin-top: 10px; font-size: 0.85rem; color: #94a3b8;">
                        "PDF-отчёт доступен по API: POST /api/v1/audit/pdf (Pure-Rust PDF 1.4)."
                    </p>
                </div>

                <div class="panel">
                    <h2>"🤖 B2C «Цифровой внук» и мобильные системные фильтры"</h2>
                    <div class="domain-form">
                        <input
                            type="text"
                            placeholder="Telegram Chat ID (из /start)"
                            prop:value=move || guardian_id.get()
                            on:input=move |ev| set_guardian_id.set(event_target_value(&ev))
                        />
                        <button class="btn" on:click=test_guardian>"Тест алерта"</button>
                    </div>
                    {move || guardian_note.get().map(|n| view! {
                        <div class="verdict-box" style="margin-bottom: 12px;">{n}</div>
                    })}
                    <div class="verdict-box">
                        <p style="margin-top: 0;"><strong>"Системные блок-листы для мобильных (AdGuard / DNS / Pi-hole):"</strong></p>
                        <p style="margin: 6px 0;">
                            <a style="color: #38bdf8;" target="_blank" href=move || format!("{}/api/v1/blocklist.txt", api_base.get().trim_end_matches('/'))>
                                "📥 AdGuard / Mobile Filter List (/api/v1/blocklist.txt)"
                            </a>
                        </p>
                        <p style="margin: 6px 0 0;">
                            <a style="color: #38bdf8;" target="_blank" href=move || format!("{}/api/v1/blocklist/hosts", api_base.get().trim_end_matches('/'))>
                                "📥 Hosts / Pi-hole DNSBL (/api/v1/blocklist/hosts)"
                            </a>
                        </p>
                    </div>
                </div>
            </section>

            <section class="grid-2">
                <div class="panel">
                    <h2>"🚩 Краудсорсинг: жалобы и автоматическая ML-модерация"</h2>
                    <table>
                        <thead>
                            <tr>
                                <th>"Домен"</th>
                                <th>"Категория"</th>
                                <th>"Вердикт ИИ"</th>
                                <th>"Балл"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {move || {
                                reports.get().into_iter().take(10).map(|rep| {
                                    view! {
                                        <tr>
                                            <td>{rep.domain}</td>
                                            <td>{rep.category.display_name_ru()}</td>
                                            <td><span class=mod_badge_class(rep.status)>{rep.status.label_ru()}</span></td>
                                            <td>{format!("{:.0}%", rep.moderation_score * 100.0)}</td>
                                        </tr>
                                    }
                                }).collect_view()
                            }}
                        </tbody>
                    </table>
                </div>

                <div class="panel">
                    <h2>"Последние обезличенные инциденты (без ПДн)"</h2>
                    <table>
                        <thead>
                            <tr>
                                <th>"Домен"</th>
                                <th>"Категория"</th>
                                <th>"Риск"</th>
                                <th>"Пояснение"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {move || {
                                stats.get().map(|s| {
                                    s.recent_incidents.into_iter().take(10).map(|inc| {
                                        view! {
                                            <tr>
                                                <td>{inc.domain}</td>
                                                <td>{inc.primary_category.display_name_ru()}</td>
                                                <td><span class=risk_badge_class(inc.risk_level)>{inc.risk_level.label_ru()}</span></td>
                                                <td>{inc.summary_ru}</td>
                                            </tr>
                                        }
                                    }).collect_view()
                                })
                            }}
                        </tbody>
                    </table>
                </div>
            </section>
        </div>
    }
}

fn main() {
    leptos::mount::mount_to_body(App);
}
