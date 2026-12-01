pub mod heuristics;
pub mod pii;

#[cfg(target_arch = "wasm32")]
mod dom;
#[cfg(target_arch = "wasm32")]
mod overlay;

use serde::{Deserialize, Serialize};
use shared_types::{AnalyzeRequest, AnalyzeResponse, PiiRedactionStats};
use wasm_bindgen::prelude::*;

/// Result returned to `content_loader.js` after running the local WASM scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalScanPayload {
    pub request: AnalyzeRequest,
    pub local_verdict: AnalyzeResponse,
}

/// Redacts PII from any string (usable directly from extension JS for user reports).
#[wasm_bindgen]
pub fn redact_pii_js(input: &str) -> Result<JsValue, JsValue> {
    #[derive(Serialize)]
    struct RedactOut {
        redacted: String,
        stats: PiiRedactionStats,
    }
    let (redacted, stats) = pii::redact_pii(input);
    serde_wasm_bindgen::to_value(&RedactOut { redacted, stats })
        .map_err(|e| JsValue::from_str(&format!("Serialization error: {e}")))
}

/// Scans the current browser page in WASM:
/// 1. Redacts all PII before constructing the network request.
/// 2. Automatically unchecks pre-checked add-ons and highlights dark patterns.
/// 3. Runs offline local heuristics and activates the cooling-off banner immediately if threats are found.
/// 4. Returns both the redacted `AnalyzeRequest` (for optional backend enrichment) and `local_verdict`.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn scan_and_protect(settings_json: &str) -> Result<JsValue, JsValue> {
    let settings: shared_types::ExtensionSettings =
        serde_json::from_str(settings_json).unwrap_or_default();

    if !settings.enabled {
        let empty = LocalScanPayload {
            request: AnalyzeRequest {
                url: String::new(),
                page_title: String::new(),
                redacted_text_fragments: Vec::new(),
                dom_signals: Default::default(),
                pii_stats: Default::default(),
                local_threats: Vec::new(),
                guardian_channel_id: None,
            },
            local_verdict: heuristics::analyze_locally(
                "",
                "",
                &[],
                &Default::default(),
                settings.cooling_off_seconds,
            ),
        };
        return serde_wasm_bindgen::to_value(&empty)
            .map_err(|e| JsValue::from_str(&format!("Serialization error: {e}")));
    }

    let window = web_sys::window().ok_or_else(|| JsValue::from_str("No browser window"))?;
    let document = window
        .document()
        .ok_or_else(|| JsValue::from_str("No browser document"))?;

    let mut scan = dom::scan_document(&window, &document, &settings);
    let local_verdict = heuristics::analyze_locally(
        &scan.effective_host,
        &scan.request.page_title,
        &scan.request.redacted_text_fragments,
        &scan.request.dom_signals,
        settings.cooling_off_seconds,
    );

    scan.request.local_threats = local_verdict.threats.clone();

    if local_verdict.cooling_off.enabled {
        overlay::render_protection_overlay(
            &window,
            &document,
            &local_verdict,
            &scan.request.pii_stats,
            &settings,
        );
    }

    let payload = LocalScanPayload {
        request: scan.request,
        local_verdict,
    };

    serde_wasm_bindgen::to_value(&payload)
        .map_err(|e| JsValue::from_str(&format!("Serialization error: {e}")))
}

/// Applies an authoritative verdict returned by `backend-api` (upgrading the banner if risk increased).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn apply_backend_verdict(
    verdict_json: &str,
    pii_stats_json: &str,
    settings_json: &str,
) -> Result<(), JsValue> {
    let verdict: AnalyzeResponse = serde_json::from_str(verdict_json)
        .map_err(|e| JsValue::from_str(&format!("Invalid verdict JSON: {e}")))?;
    let pii_stats: PiiRedactionStats = serde_json::from_str(pii_stats_json).unwrap_or_default();
    let settings: shared_types::ExtensionSettings =
        serde_json::from_str(settings_json).unwrap_or_default();

    if !settings.enabled {
        return Ok(());
    }

    let window = web_sys::window().ok_or_else(|| JsValue::from_str("No browser window"))?;
    let document = window
        .document()
        .ok_or_else(|| JsValue::from_str("No browser document"))?;

    if verdict.cooling_off.enabled {
        overlay::render_protection_overlay(&window, &document, &verdict, &pii_stats, &settings);
    }
    Ok(())
}
