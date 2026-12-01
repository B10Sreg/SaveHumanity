// Minimal JS bootstrap for Rust/WASM Shield Anti-Dark-Patterns core
// Compatible with Chrome/Chromium, Firefox/Gecko, and Safari/WebKit MV3 content scripts.

(function bootstrapShieldContentScript() {
  if (globalThis.__SHIELD_ANTIDARK_LOADED__) return;
  globalThis.__SHIELD_ANTIDARK_LOADED__ = true;

  const api = globalThis.browser ?? globalThis.chrome;
  const DEFAULT_SETTINGS = {
    enabled: true,
    backend_url: "http://127.0.0.1:8080",
    use_backend_api: true,
    cooling_off_seconds: 60,
    auto_uncheck_addons: true,
    voice_alerts_enabled: false,
    high_contrast_banner: true,
  };

  let wasmModule = null;
  let lastScanPayload = null;
  let scanDebounceTimer = null;

  async function loadSettings() {
    try {
      const res = await api.storage.local.get("shield_settings");
      return { ...DEFAULT_SETTINGS, ...(res?.shield_settings ?? {}) };
    } catch {
      return { ...DEFAULT_SETTINGS };
    }
  }

  function base64ToUint8Array(b64) {
    const raw = atob(b64);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) {
      out[i] = raw.charCodeAt(i);
    }
    return out;
  }

  async function ensureWasmInitialized() {
    if (wasmModule) return wasmModule;

    const jsUrl = api.runtime.getURL("pkg/extension_wasm.js");
    const wasmUrl = api.runtime.getURL("pkg/extension_wasm_bg.wasm");
    const mod = await import(jsUrl);

    try {
      const resp = await fetch(wasmUrl);
      const buf = await resp.arrayBuffer();
      await mod.default({ module_or_path: buf });
    } catch {
      // Fallback for strict page CSP / Safari sandbox: fetch WASM bytes via background script
      const bg = await api.runtime.sendMessage({ type: "GET_WASM_BYTES" });
      if (!bg?.ok || !bg.base64) {
        throw new Error("Unable to load Shield WASM binary");
      }
      await mod.default({ module_or_path: base64ToUint8Array(bg.base64) });
    }

    wasmModule = mod;
    return mod;
  }

  async function runScan() {
    try {
      const settings = await loadSettings();
      if (!settings.enabled) return;

      const mod = await ensureWasmInitialized();
      const settingsJson = JSON.stringify(settings);
      const payload = mod.scan_and_protect(settingsJson);
      lastScanPayload = payload;

      // Update popup/badge immediately with fast offline WASM verdict
      await api.runtime.sendMessage({
        type: "UPDATE_TAB_STATE",
        verdict: payload.local_verdict,
        piiStats: payload.request?.pii_stats,
        domSignals: payload.request?.dom_signals,
        url: payload.request?.url || location.href,
      });

      // Optionally enrich with backend-api (strictly sending ONLY PII-redacted payload)
      if (settings.use_backend_api && payload.request) {
        const bgResp = await api.runtime.sendMessage({
          type: "ANALYZE_PAGE",
          request: payload.request,
        });

        if (bgResp?.ok && bgResp.verdict) {
          const backendRisk = bgResp.verdict.risk_score ?? 0;
          const localRisk = payload.local_verdict?.risk_score ?? 0;
          if (bgResp.verdict.cooling_off?.enabled && backendRisk >= localRisk) {
            mod.apply_backend_verdict(
              JSON.stringify(bgResp.verdict),
              JSON.stringify(payload.request.pii_stats ?? {}),
              settingsJson
            );
          }
        }
      }
    } catch (err) {
      console.warn("[Shield Anti-Dark-Patterns] Scan skipped:", err);
    }
  }

  // Listen for user trap report events dispatched by the Rust Shadow DOM banner
  document.addEventListener("shield-report-trap", async (ev) => {
    try {
      const detail = typeof ev.detail === "string" ? JSON.parse(ev.detail) : ev.detail || {};
      const mod = await ensureWasmInitialized();
      const commentRaw = detail.comment || "Жалоба на тёмный паттерн";
      const redactedObj = mod.redact_pii_js(commentRaw);

      await api.runtime.sendMessage({
        type: "REPORT_TRAP",
        report: {
          url: lastScanPayload?.request?.url || location.href.split("?")[0],
          category: detail.category || "hidden_subscription",
          redacted_comment: redactedObj?.redacted || commentRaw,
          dom_signals: lastScanPayload?.request?.dom_signals || {
            prechecked_addons_count: 0,
            prechecked_addon_labels: [],
            fine_print_blocks_count: 0,
            min_offer_font_size_px: null,
            min_offer_contrast_ratio: null,
            fake_ui_elements_count: 0,
            urgency_timer_detected: false,
            sensitive_form_detected: false,
          },
        },
      });
    } catch (err) {
      console.warn("[Shield Anti-Dark-Patterns] Report failed:", err);
    }
  });

  // Listen for popup commands (rescan / report)
  api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === "RESCAN_PAGE") {
      runScan()
        .then(() => sendResponse({ ok: true }))
        .catch((err) => sendResponse({ ok: false, error: String(err) }));
      return true;
    }
    if (msg?.type === "TRIGGER_REPORT") {
      document.dispatchEvent(
        new CustomEvent("shield-report-trap", {
          detail: JSON.stringify({
            category: msg.category || "hidden_subscription",
            comment: msg.comment || "Жалоба пользователя из меню расширения",
          }),
        })
      );
      sendResponse({ ok: true });
      return false;
    }
    return false;
  });

  // Run initial scan + watch for dynamically injected modals/checkouts (SPA support)
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      runScan();
    });
  } else {
    runScan();
  }

  const observer = new MutationObserver((mutations) => {
    // Ignore mutations inside our own Shadow DOM root
    const hasExternalChange = mutations.some(
      (m) => m.target?.id !== "shield-antidark-root" && m.addedNodes.length > 0
    );
    if (!hasExternalChange) return;
    if (scanDebounceTimer) clearTimeout(scanDebounceTimer);
    scanDebounceTimer = setTimeout(() => {
      runScan();
    }, 1200);
  });

  if (document.documentElement) {
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }
})();
