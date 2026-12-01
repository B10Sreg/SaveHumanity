// Cross-browser WebExtension API bridge (Chrome/Edge/Brave/Opera/Yandex/Kiwi, Firefox/LibreWolf/Zen/Android, Safari/Orion/iOS)

export const extApi = globalThis.browser ?? globalThis.chrome;

export const DEFAULT_SETTINGS = {
  enabled: true,
  backend_url: "http://127.0.0.1:8080",
  use_backend_api: true,
  cooling_off_seconds: 60,
  auto_uncheck_addons: true,
  voice_alerts_enabled: false,
  high_contrast_banner: true,
  voice_rate: 0.9,
  large_text_mode: false,
  guardian_channel_id: "",
};

export async function getSettings() {
  try {
    const res = await Promise.resolve(extApi.storage.local.get("shield_settings"));
    return { ...DEFAULT_SETTINGS, ...(res?.shield_settings ?? {}) };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export async function saveSettings(partial) {
  const current = await getSettings();
  const next = { ...current, ...partial };
  await Promise.resolve(extApi.storage.local.set({ shield_settings: next }));
  return next;
}
