import { extApi, getSettings, saveSettings } from "./browser-api.js";

async function getActiveTab() {
  const tabs = await extApi.tabs.query({ active: true, currentWindow: true });
  return tabs?.[0] ?? null;
}

function renderState(state) {
  const card = document.getElementById("status-card");
  const title = document.getElementById("status-title");
  const desc = document.getElementById("status-desc");
  const mAddons = document.getElementById("m-addons");
  const mPii = document.getElementById("m-pii");
  const mThreats = document.getElementById("m-threats");
  const list = document.getElementById("threat-list");

  list.innerHTML = "";

  if (!state || !state.verdict) {
    card.className = "status-card safe";
    title.textContent = "Страница под защитой";
    desc.textContent = "Откройте веб-страницу или нажмите «Проверить снова».";
    return;
  }

  const { verdict, piiStats, domSignals } = state;
  const threats = verdict.threats ?? [];
  const piiTotal =
    (piiStats?.cards_redacted ?? 0) +
    (piiStats?.phones_redacted ?? 0) +
    (piiStats?.passports_redacted ?? 0) +
    (piiStats?.emails_redacted ?? 0) +
    (piiStats?.names_redacted ?? 0) +
    (piiStats?.inn_snils_redacted ?? 0);

  mAddons.textContent = String(domSignals?.prechecked_addons_count ?? 0);
  mPii.textContent = String(piiTotal);
  mThreats.textContent = String(threats.length);

  if (verdict.overall_risk === "critical" || verdict.overall_risk === "high") {
    card.className = "status-card danger";
    title.textContent = "🚨 Обнаружена опасная ловушка!";
    desc.textContent = verdict.cooling_off?.banner_message_ru ?? "Обнаружены признаки обмана.";
  } else if (verdict.overall_risk === "medium") {
    card.className = "status-card warn";
    title.textContent = "⚠️ Требуется внимание";
    desc.textContent = verdict.cooling_off?.banner_message_ru ?? "Проверьте условия оферты.";
  } else {
    card.className = "status-card safe";
    title.textContent = "✅ Страница безопасна";
    desc.textContent = "Скрытых подписок, фишинга и тёмных паттернов не найдено.";
  }

  for (const t of threats) {
    const li = document.createElement("li");
    li.textContent = t.summary_ru;
    list.appendChild(li);
  }
}

async function init() {
  const settings = await getSettings();
  document.getElementById("opt-enabled").checked = settings.enabled;
  document.getElementById("opt-uncheck").checked = settings.auto_uncheck_addons;
  document.getElementById("opt-voice").checked = settings.voice_alerts_enabled;
  document.getElementById("opt-backend").checked = settings.use_backend_api;
  document.getElementById("opt-cooling").value = String(settings.cooling_off_seconds);
  document.getElementById("opt-api-url").value = settings.backend_url;

  const tab = await getActiveTab();
  if (tab?.id != null) {
    const res = await extApi.runtime.sendMessage({
      type: "GET_TAB_STATE",
      tabId: tab.id,
    });
    renderState(res?.state ?? null);
  }

  document.getElementById("btn-rescan").addEventListener("click", async () => {
    const active = await getActiveTab();
    if (active?.id == null) return;
    try {
      await extApi.tabs.sendMessage(active.id, { type: "RESCAN_PAGE" });
      setTimeout(async () => {
        const res = await extApi.runtime.sendMessage({
          type: "GET_TAB_STATE",
          tabId: active.id,
        });
        renderState(res?.state ?? null);
      }, 400);
    } catch {
      document.getElementById("status-desc").textContent =
        "Нельзя сканировать системные страницы браузера.";
    }
  });

  document.getElementById("btn-report").addEventListener("click", async () => {
    const active = await getActiveTab();
    if (active?.id == null) return;
    try {
      await extApi.tabs.sendMessage(active.id, {
        type: "TRIGGER_REPORT",
        category: "hidden_subscription",
        comment: "Жалоба на тёмный паттерн из меню расширения",
      });
      document.getElementById("save-note").textContent = "🚩 Жалоба отправлена!";
    } catch {
      document.getElementById("save-note").textContent = "Откройте веб-сайт для отправки жалобы.";
    }
  });

  document.getElementById("btn-save").addEventListener("click", async () => {
    const cooling = Math.min(
      120,
      Math.max(60, Number(document.getElementById("opt-cooling").value) || 60)
    );
    await saveSettings({
      enabled: document.getElementById("opt-enabled").checked,
      auto_uncheck_addons: document.getElementById("opt-uncheck").checked,
      voice_alerts_enabled: document.getElementById("opt-voice").checked,
      use_backend_api: document.getElementById("opt-backend").checked,
      cooling_off_seconds: cooling,
      backend_url: document.getElementById("opt-api-url").value.trim() || "http://127.0.0.1:8080",
    });
    document.getElementById("save-note").textContent = "✅ Настройки сохранены";
  });
}

init();
