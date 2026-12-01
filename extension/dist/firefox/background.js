import { extApi, getSettings } from "./browser-api.js";

const tabVerdicts = new Map();
let cachedWasmBase64 = null;

function arrayBufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

async function getWasmBase64() {
  if (cachedWasmBase64) return cachedWasmBase64;
  const url = extApi.runtime.getURL("pkg/extension_wasm_bg.wasm");
  const resp = await fetch(url);
  cachedWasmBase64 = arrayBufferToBase64(await resp.arrayBuffer());
  return cachedWasmBase64;
}

function updateBadge(tabId, verdict) {
  const actionApi = extApi.action ?? extApi.browserAction;
  if (!actionApi || typeof tabId !== "number") return;

  const threatCount = verdict?.threats?.length ?? 0;
  const risk = verdict?.overall_risk ?? "safe";

  if (threatCount > 0 && risk !== "safe" && risk !== "low") {
    const color = risk === "critical" || risk === "high" ? "#dc2626" : "#d97706";
    Promise.resolve(actionApi.setBadgeText({ tabId, text: String(threatCount) })).catch(() => {});
    Promise.resolve(actionApi.setBadgeBackgroundColor({ tabId, color })).catch(() => {});
  } else {
    Promise.resolve(actionApi.setBadgeText({ tabId, text: "OK" })).catch(() => {});
    Promise.resolve(actionApi.setBadgeBackgroundColor({ tabId, color: "#15803d" })).catch(() => {});
  }
}

async function fetchJsonWithTimeout(url, options, timeoutMs = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { ...options, signal: controller.signal });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    return await resp.json();
  } finally {
    clearTimeout(timer);
  }
}

extApi.tabs?.onRemoved?.addListener((tabId) => {
  tabVerdicts.delete(tabId);
});

extApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = message?.tabId ?? sender?.tab?.id;

  const handle = async () => {
    switch (message?.type) {
      case "GET_WASM_BYTES": {
        const b64 = await getWasmBase64();
        return { ok: true, base64: b64 };
      }

      case "UPDATE_TAB_STATE": {
        if (typeof tabId === "number") {
          tabVerdicts.set(tabId, {
            verdict: message.verdict,
            piiStats: message.piiStats,
            domSignals: message.domSignals,
            url: message.url,
            updatedAt: Date.now(),
          });
          updateBadge(tabId, message.verdict);
        }
        return { ok: true };
      }

      case "GET_TAB_STATE": {
        if (typeof tabId === "number") {
          return { ok: true, state: tabVerdicts.get(tabId) ?? null };
        }
        return { ok: true, state: null };
      }

      case "ANALYZE_PAGE": {
        const settings = await getSettings();
        if (!settings.enabled || !settings.use_backend_api) {
          return { ok: false, offline: true };
        }
        const baseUrl = (settings.backend_url || "http://127.0.0.1:8080").replace(/\/+$/, "");
        try {
          const verdict = await fetchJsonWithTimeout(`${baseUrl}/api/v1/analyze`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(message.request),
          });
          if (typeof tabId === "number") {
            const prev = tabVerdicts.get(tabId) ?? {};
            tabVerdicts.set(tabId, {
              ...prev,
              verdict,
              updatedAt: Date.now(),
            });
            updateBadge(tabId, verdict);
          }
          return { ok: true, verdict };
        } catch (err) {
          return { ok: false, offline: true, error: String(err) };
        }
      }

      case "REPORT_TRAP": {
        const settings = await getSettings();
        const baseUrl = (settings.backend_url || "http://127.0.0.1:8080").replace(/\/+$/, "");
        try {
          const ack = await fetchJsonWithTimeout(`${baseUrl}/api/v1/report`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(message.report),
          });
          return { ok: true, ack };
        } catch (err) {
          return { ok: false, error: String(err) };
        }
      }

      case "TEST_GUARDIAN": {
        const settings = await getSettings();
        const baseUrl = (settings.backend_url || "http://127.0.0.1:8080").replace(/\/+$/, "");
        try {
          const res = await fetchJsonWithTimeout(`${baseUrl}/api/v1/guardian/test`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              guardian_channel_id: message.guardian_channel_id || settings.guardian_channel_id,
            }),
          });
          return { ok: true, result: res };
        } catch (err) {
          return { ok: false, error: String(err) };
        }
      }

      case "FETCH_TTS_AUDIO": {
        const settings = await getSettings();
        if (!settings.use_backend_api) return { ok: false };
        const baseUrl = (settings.backend_url || "http://127.0.0.1:8080").replace(/\/+$/, "");
        try {
          const resp = await fetch(`${baseUrl}/api/v1/tts`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              text: message.text || "",
              rate: message.rate || settings.voice_rate || 0.9,
            }),
          });
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const b64 = arrayBufferToBase64(await resp.arrayBuffer());
          return { ok: true, base64Wav: b64 };
        } catch (err) {
          return { ok: false, error: String(err) };
        }
      }

      default:
        return { ok: false, error: "Unknown message type" };
    }
  };

  handle()
    .then((res) => sendResponse(res))
    .catch((err) => sendResponse({ ok: false, error: String(err) }));

  return true;
});
