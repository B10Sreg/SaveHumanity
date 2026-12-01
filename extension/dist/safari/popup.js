import { extApi, getSettings, saveSettings } from "./browser-api.js";

async function getActiveTab() {
  const tabs = await Promise.resolve(extApi.tabs.query({ active: true, currentWindow: true }));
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
    desc.textContent = "Откройте веб-страницу или нажмите «Проверить».";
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
  document.getElementById("opt-large").checked = Boolean(settings.large_text_mode);
  document.getElementById("opt-backend").checked = settings.use_backend_api;
  document.getElementById("opt-voice-rate").value = String(settings.voice_rate ?? 0.9);
  document.getElementById("opt-cooling").value = String(settings.cooling_off_seconds);
  document.getElementById("opt-guardian").value = settings.guardian_channel_id ?? "";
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
      }, 450);
    } catch {
      document.getElementById("action-note").textContent =
        "Нельзя сканировать системные страницы браузера.";
    }
  });

  document.getElementById("btn-report").addEventListener("click", async () => {
    const active = await getActiveTab();
    if (active?.id == null) return;
    const category = document.getElementById("report-category").value;
    const note = document.getElementById("action-note");
    try {
      const res = await extApi.tabs.sendMessage(active.id, {
        type: "TRIGGER_REPORT",
        category,
        comment: "Жалоба пользователя из расширения Щит-Антиловушка",
      });
      if (res?.ok && res.ack?.message_ru) {
        note.textContent = `🚩 ${res.ack.message_ru}`;
      } else {
        note.textContent = "🚩 Жалоба отправлена (если backend-api доступен).";
      }
    } catch {
      note.textContent = "Откройте веб-сайт для отправки жалобы.";
    }
  });

  document.getElementById("btn-test-guardian").addEventListener("click", async () => {
    const note = document.getElementById("save-note");
    const channelId = document.getElementById("opt-guardian").value.trim();
    if (!channelId) {
      note.textContent = "Введите Telegram Chat ID (получите его командой /start у бота).";
      return;
    }
    const res = await extApi.runtime.sendMessage({
      type: "TEST_GUARDIAN",
      guardian_channel_id: channelId,
    });
    if (res?.ok && res.result?.message_ru) {
      note.textContent = `🤖 ${res.result.message_ru}`;
    } else {
      note.textContent = "⚠️ Нет связи с backend-api для теста Telegram.";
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
      large_text_mode: document.getElementById("opt-large").checked,
      use_backend_api: document.getElementById("opt-backend").checked,
      voice_rate: Number(document.getElementById("opt-voice-rate").value) || 0.9,
      cooling_off_seconds: cooling,
      guardian_channel_id: document.getElementById("opt-guardian").value.trim(),
      backend_url: document.getElementById("opt-api-url").value.trim() || "http://127.0.0.1:8080",
    });
    document.getElementById("save-note").textContent = "✅ Настройки v0.2 сохранены";
  });
}

init();
