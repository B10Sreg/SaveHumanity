#!/usr/bin/env bash
set -euo pipefail

PORT=18080
BASE_URL="http://127.0.0.1:${PORT}"

echo "🚀 Building and starting backend-api on ${BASE_URL}..."
cargo build -p backend-api --quiet

BIND_ADDR="127.0.0.1:${PORT}" ./target/debug/backend-api >/tmp/shield-e2e.log 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT

for _ in $(seq 1 30); do
  if curl -sf "${BASE_URL}/health" >/dev/null; then
    break
  fi
  sleep 0.2
done

echo "✅ /health:"
curl -sf "${BASE_URL}/health" | python3 -m json.tool

python3 - <<PY
import json, urllib.request

base = "${BASE_URL}"

def post_json(path, payload):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))

def get_json(path):
    with urllib.request.urlopen(base + path) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))

# 1. Hidden subscription trap
st, r1 = post_json("/api/v1/analyze", {
    "url": "https://kino-club-1rub.xyz/pay",
    "page_title": "Доступ за 1 ₽!",
    "redacted_text_fragments": [
        "Пробный период 1 день за 1 ₽, далее автоматическое рекуррентное списание 1990 ₽ каждые 7 дней без дополнительного уведомления."
    ],
    "dom_signals": {
        "prechecked_addons_count": 1,
        "prechecked_addon_labels": ["Автопродление подписки"],
        "fine_print_blocks_count": 1,
        "min_offer_font_size_px": 9.0,
        "min_offer_contrast_ratio": 1.47,
        "fake_ui_elements_count": 0,
        "urgency_timer_detected": False,
        "sensitive_form_detected": True
    },
    "pii_stats": {"cards_redacted": 1, "phones_redacted": 1, "passports_redacted": 0, "emails_redacted": 0, "names_redacted": 0, "inn_snils_redacted": 0},
    "local_threats": []
})
assert st == 200 and r1["overall_risk"] in ("high", "critical"), r1
assert "1990 ₽" in r1["cooling_off"]["banner_message_ru"], r1
assert r1["ml_result"]["used_neural_layer"] is True
print("✓ Trap 1 (Hidden Subscription) blocked:", r1["cooling_off"]["banner_message_ru"])

# 2. Microloan aggregator trap
st, r2 = post_json("/api/v1/analyze", {
    "url": "https://zaym-podbor-24.xyz/apply",
    "page_title": "Займ под 0% за 3 минуты",
    "redacted_text_fragments": [
        "Сервис не является МФО, оказывает платные услуги подбора займа. Комиссия 499 ₽ каждые 5 дней. Страхование жизни."
    ],
    "dom_signals": {
        "prechecked_addons_count": 3,
        "prechecked_addon_labels": ["Страхование жизни", "Платный подбор займа", "Теледоктор"],
        "fine_print_blocks_count": 1,
        "min_offer_font_size_px": 9.5,
        "min_offer_contrast_ratio": 1.5,
        "fake_ui_elements_count": 0,
        "urgency_timer_detected": False,
        "sensitive_form_detected": True
    },
    "pii_stats": {"cards_redacted": 1, "phones_redacted": 1, "passports_redacted": 0, "emails_redacted": 0, "names_redacted": 1, "inn_snils_redacted": 0},
    "local_threats": []
})
assert st == 200 and r2["overall_risk"] in ("high", "critical"), r2
print("✓ Trap 2 (Microloan Aggregator) blocked:", r2["overall_risk"])

# 3. Phishing & typosquatting trap
st, r3 = post_json("/api/v1/analyze", {
    "url": "https://gosuslugi-vyplaty-2026.xyz/",
    "page_title": "Госуслуги — Срочная социальная выплата 15 000 ₽",
    "redacted_text_fragments": ["Единовременная выплата пенсионерам. Подтвердите паспортные данные и CVV."],
    "dom_signals": {
        "prechecked_addons_count": 0,
        "prechecked_addon_labels": [],
        "fine_print_blocks_count": 0,
        "min_offer_font_size_px": None,
        "min_offer_contrast_ratio": None,
        "fake_ui_elements_count": 0,
        "urgency_timer_detected": True,
        "sensitive_form_detected": True
    },
    "pii_stats": {"cards_redacted": 1, "phones_redacted": 0, "passports_redacted": 1, "emails_redacted": 0, "names_redacted": 1, "inn_snils_redacted": 1},
    "local_threats": []
})
assert st == 200 and r3["overall_risk"] == "critical", r3
assert r3["domain_report"]["is_blacklisted"] is True
print("✓ Trap 3 (Phishing/Typosquatting) blocked:", r3["overall_risk"])

# 4. Safe reference page (zero false positives)
st, r4 = post_json("/api/v1/analyze", {
    "url": "https://city-library.ru/schedule",
    "page_title": "Городская библиотека",
    "redacted_text_fragments": ["Добро пожаловать в читальный зал. Вход свободный, оформление билета бесплатное."],
    "dom_signals": {
        "prechecked_addons_count": 0,
        "prechecked_addon_labels": [],
        "fine_print_blocks_count": 0,
        "min_offer_font_size_px": None,
        "min_offer_contrast_ratio": None,
        "fake_ui_elements_count": 0,
        "urgency_timer_detected": False,
        "sensitive_form_detected": False
    },
    "pii_stats": {"cards_redacted": 0, "phones_redacted": 0, "passports_redacted": 0, "emails_redacted": 0, "names_redacted": 0, "inn_snils_redacted": 0},
    "local_threats": []
})
assert st == 200 and r4["overall_risk"] == "safe" and r4["cooling_off"]["enabled"] is False, r4
print("✓ Control (Safe Page) passed with zero false positives")

# 5. Domain lookup & crowdsourced report & dashboard stats
st, dom = get_json("/api/v1/domains/g0suslugi.ru")
assert st == 200 and dom["is_typosquatting"] is True
print("✓ Domain typosquatting check passed:", dom["imitated_brand"])

st, ack = post_json("/api/v1/report", {
    "url": "https://kino-club-1rub.xyz/pay",
    "category": "hidden_subscription",
    "redacted_comment": "Скрытое списание за подписку",
    "dom_signals": {
        "prechecked_addons_count": 1,
        "prechecked_addon_labels": [],
        "fine_print_blocks_count": 1,
        "min_offer_font_size_px": 9.0,
        "min_offer_contrast_ratio": 1.5,
        "fake_ui_elements_count": 0,
        "urgency_timer_detected": False,
        "sensitive_form_detected": True
    }
})
assert st == 201 and ack["status"] == "queued_for_ml_review"
print("✓ Crowdsourced report accepted:", ack["report_id"])

st, stats = get_json("/api/v1/stats")
assert st == 200 and stats["total_scans"] == 4 and stats["total_threats_blocked"] == 3
print(f"✓ Dashboard stats verified: scans={stats['total_scans']}, blocked={stats['total_threats_blocked']}, saved≈{stats['estimated_saved_rub']:.0f} ₽")
PY

echo "🎉 All E2E smoke tests passed!"
