// Cross-browser WebExtension API bridge (Chrome/Edge/Brave/Opera/Yandex, Firefox/LibreWolf/Zen, Safari/Orion)

export const extApi = globalThis.browser ?? globalThis.chrome;

export const DEFAULT_SETTINGS = {
  enabled: true,
  backend_url: "http://127.0.0.1:8080",
  use_backend_api: true,
  cooling_off_seconds: 60,
  auto_uncheck_addons: true,
  voice_alerts_enabled: false,
  high_contrast_banner: true,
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
