use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str};
use shared_types::{RiskLevel, SiteAuditReport};

/// Generates a clean, spec-compliant PDF 1.4 compliance audit report in 100% Pure Rust
/// (zero C/C++ libraries, zero external tools) for B2B clients, banks, and regulators.
pub fn render_audit_report_pdf(report: &SiteAuditReport) -> Vec<u8> {
    let mut pdf = Pdf::new();

    let catalog_id = Ref::new(1);
    let page_tree_id = Ref::new(2);
    let page_id = Ref::new(3);
    let font_regular_id = Ref::new(4);
    let font_bold_id = Ref::new(5);
    let content_id = Ref::new(6);

    pdf.catalog(catalog_id).pages(page_tree_id);
    pdf.pages(page_tree_id).kids([page_id]).count(1);

    let mut page = pdf.page(page_id);
    // A4 portrait: 595 x 842 pt
    page.media_box(Rect::new(0.0, 0.0, 595.0, 842.0));
    page.parent(page_tree_id);
    page.contents(content_id);
    let mut resources = page.resources();
    let mut fonts = resources.fonts();
    fonts.pair(Name(b"F1"), font_regular_id);
    fonts.pair(Name(b"F2"), font_bold_id);
    fonts.finish();
    resources.finish();
    page.finish();

    pdf.type1_font(font_regular_id)
        .base_font(Name(b"Helvetica"));
    pdf.type1_font(font_bold_id)
        .base_font(Name(b"Helvetica-Bold"));

    let mut content = Content::new();

    // Header bar
    let (hr, hg, hb) = match report.verdict.overall_risk {
        RiskLevel::Critical => (0.72, 0.11, 0.11),
        RiskLevel::High => (0.85, 0.25, 0.12),
        RiskLevel::Medium => (0.85, 0.47, 0.02),
        RiskLevel::Low | RiskLevel::Safe => (0.08, 0.50, 0.24),
    };
    content.save_state();
    content.set_fill_rgb(hr, hg, hb);
    content.rect(0.0, 765.0, 595.0, 77.0);
    content.fill_nonzero();
    content.restore_state();

    // Header title
    draw_text(
        &mut content,
        b"F2",
        18.0,
        40.0,
        808.0,
        (1.0, 1.0, 1.0),
        "SHIELD ANTI-DARK-PATTERNS (SaveHumanity)",
    );
    draw_text(
        &mut content,
        b"F1",
        11.0,
        40.0,
        786.0,
        (0.95, 0.95, 0.95),
        "B2B Dark-Pattern & Consumer Protection Compliance Audit Report",
    );

    let mut y = 735.0_f32;
    let risk_label = match report.verdict.overall_risk {
        RiskLevel::Critical => "CRITICAL",
        RiskLevel::High => "HIGH",
        RiskLevel::Medium => "MEDIUM",
        RiskLevel::Low => "LOW",
        RiskLevel::Safe => "SAFE",
    };
    let score_pct = (report.verdict.risk_score * 100.0).round() as u32;

    draw_section_heading(&mut content, &mut y, "1. Executive Summary");
    draw_kv(
        &mut content,
        &mut y,
        "Target URL:",
        &translit_ascii(&report.target_url),
    );
    draw_kv(
        &mut content,
        &mut y,
        "Audited At (Unix UTC):",
        &report.audited_at_unix.to_string(),
    );
    draw_kv(
        &mut content,
        &mut y,
        "Overall Risk Verdict:",
        &format!("{risk_label} (score: {score_pct}%)"),
    );
    let cooling_str = if report.verdict.cooling_off.enabled {
        format!(
            "ACTIVE ({} sec lock)",
            report.verdict.cooling_off.duration_seconds
        )
    } else {
        "Not required (Safe)".to_string()
    };
    draw_kv(&mut content, &mut y, "Cooling-Off Policy:", &cooling_str);

    if let Some(ref dom) = report.verdict.domain_report {
        y -= 8.0;
        draw_section_heading(&mut content, &mut y, "2. Domain & Phishing Security Check");
        draw_kv(&mut content, &mut y, "Domain:", &translit_ascii(&dom.domain));
        draw_kv(
            &mut content,
            &mut y,
            "Registrable (PSL):",
            &translit_ascii(&dom.registrable_domain),
        );
        draw_kv(
            &mut content,
            &mut y,
            "Typosquatting / Blacklist:",
            &format!(
                "typosquatting={} | blacklisted={} | whitelisted={}",
                dom.is_typosquatting, dom.is_blacklisted, dom.is_whitelisted
            ),
        );
        if let Some(ref brand) = dom.imitated_brand {
            draw_kv(
                &mut content,
                &mut y,
                "Imitated Brand:",
                &translit_ascii(brand),
            );
        }
    }

    if let Some(ref ml) = report.verdict.ml_result {
        y -= 8.0;
        draw_section_heading(&mut content, &mut y, "3. Pure-Rust Candle ML & Financial Terms");
        draw_kv(
            &mut content,
            &mut y,
            "ML Model:",
            &format!(
                "{} (neural={})",
                translit_ascii(&ml.model_name),
                ml.used_neural_layer
            ),
        );
        if let Some(ref ft) = ml.financial_terms {
            let trial = ft
                .trial_amount_rub
                .map(|v| format!("{v:.0} RUB"))
                .unwrap_or_else(|| "n/a".to_string());
            let rec = ft
                .recurring_amount_rub
                .map(|v| format!("{v:.0} RUB"))
                .unwrap_or_else(|| "n/a".to_string());
            let period = ft
                .period_days
                .map(|d| format!("every {d} days"))
                .unwrap_or_else(|| "unspecified".to_string());
            draw_kv(
                &mut content,
                &mut y,
                "Extracted Pricing:",
                &format!("trial={trial} -> recurring={rec} ({period})"),
            );
        }
    }

    y -= 8.0;
    draw_section_heading(
        &mut content,
        &mut y,
        &format!("4. Detected Threats ({})", report.verdict.threats.len()),
    );

    if report.verdict.threats.is_empty() {
        draw_wrapped_line(
            &mut content,
            &mut y,
            "No dark patterns, hidden subscriptions, or phishing indicators were found.",
        );
    } else {
        for (idx, threat) in report.verdict.threats.iter().take(6).enumerate() {
            let line = format!(
                "{}. [{} | {:.0}%] {}",
                idx + 1,
                translit_ascii(threat.category.display_name_ru()),
                threat.confidence * 100.0,
                translit_ascii(&threat.summary_ru)
            );
            draw_wrapped_line(&mut content, &mut y, &line);
        }
    }

    y -= 8.0;
    draw_section_heading(&mut content, &mut y, "5. Compliance Recommendations");
    for (idx, rec) in report.recommendations_ru.iter().take(6).enumerate() {
        let line = format!("{}. {}", idx + 1, translit_ascii(rec));
        draw_wrapped_line(&mut content, &mut y, &line);
    }

    // Footer
    draw_text(
        &mut content,
        b"F1",
        8.5,
        40.0,
        32.0,
        (0.42, 0.46, 0.52),
        "Generated by Shield Anti-Dark-Patterns B2B Scanner API (100% Pure Rust, Privacy-by-Design: Zero PII).",
    );

    pdf.stream(content_id, &content.finish());
    pdf.finish()
}

fn draw_section_heading(content: &mut Content, y: &mut f32, title: &str) {
    if *y < 90.0 {
        return;
    }
    draw_text(content, b"F2", 12.5, 40.0, *y, (0.09, 0.14, 0.24), title);
    *y -= 5.0;
    content.save_state();
    content.set_stroke_rgb(0.82, 0.85, 0.90);
    content.set_line_width(0.8);
    content.move_to(40.0, *y);
    content.line_to(555.0, *y);
    content.stroke();
    content.restore_state();
    *y -= 16.0;
}

fn draw_kv(content: &mut Content, y: &mut f32, key: &str, val: &str) {
    if *y < 70.0 {
        return;
    }
    draw_text(content, b"F2", 9.8, 44.0, *y, (0.20, 0.25, 0.33), key);
    let truncated = if val.len() > 74 {
        format!("{}...", &val[..71])
    } else {
        val.to_string()
    };
    draw_text(
        content,
        b"F1",
        9.8,
        180.0,
        *y,
        (0.08, 0.09, 0.11),
        &truncated,
    );
    *y -= 14.5;
}

fn draw_wrapped_line(content: &mut Content, y: &mut f32, text: &str) {
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.len() + word.len() + 1 > 92 {
            if *y < 65.0 {
                return;
            }
            draw_text(content, b"F1", 9.5, 44.0, *y, (0.12, 0.16, 0.22), &current);
            *y -= 13.0;
            current.clear();
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() && *y >= 65.0 {
        draw_text(content, b"F1", 9.5, 44.0, *y, (0.12, 0.16, 0.22), &current);
        *y -= 14.0;
    }
}

fn draw_text(
    content: &mut Content,
    font: &[u8],
    size: f32,
    x: f32,
    y: f32,
    rgb: (f32, f32, f32),
    text: &str,
) {
    content.save_state();
    content.set_fill_rgb(rgb.0, rgb.1, rgb.2);
    content.begin_text();
    content.set_font(Name(font), size);
    content.next_line(x, y);
    content.show(Str(text.as_bytes()));
    content.end_text();
    content.restore_state();
}

/// Transliterates Russian Cyrillic into clean readable ASCII so standard PDF Type-1 fonts
/// render cleanly on every OS/viewer without broken glyph boxes.
pub fn translit_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            'А' => out.push('A'),
            'Б' => out.push('B'),
            'В' => out.push('V'),
            'Г' => out.push('G'),
            'Д' => out.push('D'),
            'Е' | 'Ё' => out.push('E'),
            'Ж' => out.push_str("Zh"),
            'З' => out.push('Z'),
            'И' | 'Й' => out.push('I'),
            'К' => out.push('K'),
            'Л' => out.push('L'),
            'М' => out.push('M'),
            'Н' => out.push('N'),
            'О' => out.push('O'),
            'П' => out.push('P'),
            'Р' => out.push('R'),
            'С' => out.push('S'),
            'Т' => out.push('T'),
            'У' => out.push('U'),
            'Ф' => out.push('F'),
            'Х' => out.push_str("Kh"),
            'Ц' => out.push_str("Ts"),
            'Ч' => out.push_str("Ch"),
            'Ш' => out.push_str("Sh"),
            'Щ' => out.push_str("Shch"),
            'Ъ' | 'Ь' => {}
            'Ы' => out.push('Y'),
            'Э' => out.push('E'),
            'Ю' => out.push_str("Yu"),
            'Я' => out.push_str("Ya"),
            'а' => out.push('a'),
            'б' => out.push('b'),
            'в' => out.push('v'),
            'г' => out.push('g'),
            'д' => out.push('d'),
            'е' | 'ё' => out.push('e'),
            'ж' => out.push_str("zh"),
            'з' => out.push('z'),
            'и' | 'й' => out.push('i'),
            'к' => out.push('k'),
            'л' => out.push('l'),
            'м' => out.push('m'),
            'н' => out.push('n'),
            'о' => out.push('o'),
            'п' => out.push('p'),
            'р' => out.push('r'),
            'с' => out.push('s'),
            'т' => out.push('t'),
            'у' => out.push('u'),
            'ф' => out.push('f'),
            'х' => out.push_str("kh"),
            'ц' => out.push_str("ts"),
            'ч' => out.push_str("ch"),
            'ш' => out.push_str("sh"),
            'щ' => out.push_str("shch"),
            'ъ' | 'ь' => {}
            'ы' => out.push('y'),
            'э' => out.push('e'),
            'ю' => out.push_str("yu"),
            'я' => out.push_str("ya"),
            '₽' => out.push_str("RUB"),
            '«' | '»' => out.push('"'),
            '—' | '–' => out.push('-'),
            '…' => out.push_str("..."),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            _ => out.push(' '),
        }
    }
    out
}
