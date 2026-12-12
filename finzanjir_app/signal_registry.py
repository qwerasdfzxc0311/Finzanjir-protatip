"""Source-grounded FINZANJIR signal catalogue.

The 15 base signals come from FINZANJIR_Signal_Reyestri.docx.
The 10 examples come from FINZANJIR_Kichik_Signallar.docx.
The 6 advanced ideas come from FINZANJIR_Ilg'or_Signallar.docx and are future v2.0 items.

None of these catalogue entries is enabled in the current Risk Engine. The source registry
itself says signal weights must be agreed with specialists; scenario scores are examples,
not calibrated weights.
"""
from __future__ import annotations

from typing import Any

BASE_SIGNALS: list[dict[str, Any]] = [
    {"id":"SIG-001","name":"Noodatiy summa","logic":"O‘rtachadan 5–10 baravar katta","required_data":["Summa","Tarix"],"source_tier":"Tier 1","scenario":["ATO"]},
    {"id":"SIG-002","name":"Yuqori tezlik","logic":"1 daqiqada 3+ tranzaksiya","required_data":["Vaqt","Karta ID"],"source_tier":"Tier 1","scenario":["Karta firibgarligi"]},
    {"id":"SIG-003","name":"Pul o‘tishi","logic":"Pul tushib, 1–2 daqiqada chiqishi","required_data":["Vaqt","Qoldiq"],"source_tier":"Tier 1","scenario":["Money Mule"]},
    {"id":"SIG-004","name":"Yangi qabul qiluvchi","logic":"Ilgari ishlatilmagan hisob","required_data":["Qabul qiluvchi ID"],"source_tier":"Tier 1/2","scenario":["ATO","Aldov"]},
    {"id":"SIG-005","name":"Limitdan qochish","logic":"Bo‘lib-bo‘lib o‘tkazish","required_data":["Summa","Limit"],"source_tier":"Tier 1","scenario":["Pul yuvish"]},
    {"id":"SIG-006","name":"Yangi qurilma","logic":"Noodatiy telefon/kompyuter","required_data":["Device ID","Sessiya"],"source_tier":"Tier 2","scenario":["ATO"]},
    {"id":"SIG-007","name":"Geo-anomaliya","logic":"Impossible Travel","required_data":["IP","Geo","Vaqt"],"source_tier":"Tier 2","scenario":["Karta firibgarligi"]},
    {"id":"SIG-008","name":"Bir qurilmada ko‘p kartalar","logic":"1 ta telefondan 3+ karta","required_data":["Device ID","Karta ID"],"source_tier":"Tier 2","scenario":["Pul yuvish"]},
    {"id":"SIG-009","name":"VPN/Proxy/Tor","logic":"Anonim tarmoq","required_data":["IP","Reputatsiya"],"source_tier":"Tier 2/3","scenario":["Karta firibgarligi"]},
    {"id":"SIG-010","name":"Noodatiy vaqt","logic":"Tungi soat 03:00","required_data":["Vaqt","Tarix"],"source_tier":"Tier 1","scenario":["ATO"]},
    {"id":"SIG-011","name":"Shoshilinch sessiya","logic":"10–15 soniyada pul o‘tkazish","required_data":["Sessiya vaqti"],"source_tier":"Tier 2","scenario":["Ijtimoiy injiniring"]},
    {"id":"SIG-012","name":"Parol tiklash + Pul","logic":"Parol tiklab, darhol pul o‘tkazish","required_data":["Auth loglari"],"source_tier":"Tier 2","scenario":["ATO"]},
    {"id":"SIG-013","name":"Shubhali qabul qiluvchi","logic":"Qora ro‘yxatdagi hisob","required_data":["Receiver ID","Baza"],"source_tier":"Tier 3","scenario":["Aldov","Pul yuvish"]},
    {"id":"SIG-014","name":"Umumiy atributlar","logic":"Bir xil telefon/qurilma","required_data":["Tel","Device ID"],"source_tier":"Tier 2/3","scenario":["Firibgarlar tarmog‘i"]},
    {"id":"SIG-015","name":"Halqa (Circular)","logic":"A→B→C→A pul aylanishi","required_data":["Graph zanjiri"],"source_tier":"Tier 3","scenario":["Pul yuvish"]},
]

SMALL_SIGNAL_EXAMPLES: list[dict[str, Any]] = [
    {"example_id":"SMALL-01","name":"Mikro-tranzaksiya (kartani sinash)","description":"Kichik summa orqali kartani sinash; keyinroq yirik tranzaksiya kelishi mumkin.","related_signal_ids":["SIG-001"],"method":"Cross-Match orqali vaqt bo‘yicha naqshni ko‘rish","status":"illustrative_not_activated"},
    {"example_id":"SMALL-02","name":"Sessiya davomiyligi juda qisqa","description":"Kirishdan keyin taxminan 12 soniyada pul o‘tkazish.","related_signal_ids":["SIG-011","SIG-004"],"example_combination_score":80,"status":"illustrative_not_calibrated"},
    {"example_id":"SMALL-03","name":"Parol tiklashdan keyingi birinchi o‘tkazma","description":"Parol tiklangach qisqa vaqt ichida yirik pul o‘tkazish.","related_signal_ids":["SIG-012","SIG-006"],"example_single_score":60,"example_combination_score":95,"status":"illustrative_not_calibrated"},
    {"example_id":"SMALL-04","name":"Hisob raqamining yoshi","description":"Yaqinda ochilgan qabul qiluvchi hisobi; yangi hisobning o‘zi qonuniy bo‘lishi mumkin.","related_signal_ids":["SIG-013"],"status":"illustrative_requires_alternative_explanations"},
    {"example_id":"SMALL-05","name":"Limitdan past takroriy summalar","description":"Bir soat ichida limitdan past bir xil summalarni bir necha marta yuborish.","related_signal_ids":["SIG-005"],"status":"illustrative_not_activated"},
    {"example_id":"SMALL-06","name":"Ilova tili o‘zgarishi","description":"Odatdagi ilova tilidan boshqa tilga o‘tish; o‘zi firibgarlik isboti emas.","related_signal_ids":["SIG-006"],"status":"illustrative_requires_context"},
    {"example_id":"SMALL-07","name":"Bir IP manzildan ko‘p kartalar","description":"Bir tarmoq manzilidan bir nechta mijoz operatsiyasi; oilaviy yoki umumiy Wi-Fi muqobil izoh bo‘lishi mumkin.","related_signal_ids":["SIG-008","SIG-014"],"status":"illustrative_mapping_requires_expert_review"},
    {"example_id":"SMALL-08","name":"Copy-paste orqali karta raqamini kiritish","description":"Karta raqamini nusxalab kiritish; faqat ruxsat etilgan ilova telemetriyasi mavjud bo‘lsa ko‘riladi.","related_signal_ids":["SIG-011"],"status":"illustrative_requires_privacy_review"},
    {"example_id":"SMALL-09","name":"Tranzaksiya vaqtining odatdan farqi","description":"Mijozning tarixiy faolligidan farqli vaqtda operatsiya.","related_signal_ids":["SIG-010"],"status":"illustrative_not_activated"},
    {"example_id":"SMALL-10","name":"Telefon raqami o‘zgarishi (SIM Swap konteksti)","description":"Profil telefon raqami o‘zgarishi va keyingi autentifikatsiya/tranzaksiya hodisalari.","related_signal_ids":["SIG-012","SIG-006"],"example_combination_score":100,"status":"illustrative_not_calibrated"},
]

ADVANCED_SIGNALS: list[dict[str, Any]] = [
    {"id":"ADV-01","name":"Xulq-atvor biometriyasi","description":"Yozish tezligi, ekranga bosish kuchi yoki barmoq harakati odatidan farq qilishi.","detection_method":"Ilova sensorlari; foydalanuvchi ruxsati bilan","status":"future_v2_0_not_in_current_apk","requirements":["explicit_user_permission","privacy_and_legal_review","device_level_testing"]},
    {"id":"ADV-02","name":"Soxta oyna (Overlay Attack)","description":"Bank ilovasi ustida boshqa ilova oynasi ko‘rsatilishi.","detection_method":"App Scanner orqali overlay/draw-over-other-apps ruxsatlarini tekshirish","status":"future_v2_0_not_in_current_apk","requirements":["android_platform_permission_review","device_level_testing"]},
    {"id":"ADV-03","name":"Qabul qiluvchining qizib ketishi (Receiver Velocity)","description":"Oxirgi 5 daqiqada 10 ta turli jo‘natuvchidan tushum.","detection_method":"Banklararo Cross-Match va Fraud Graph","status":"future_v2_0_requires_bank_integration","requirements":["authorised_bank_data","cross_bank_legal_agreement","false_positive_review"]},
    {"id":"ADV-04","name":"Doimiy muvaffaqiyatsiz urinishlar (Brute Force)","description":"5 marta noto‘g‘ri parol, keyin muvaffaqiyatli kirish va darhol pul o‘tkazish.","detection_method":"Autentifikatsiya loglari; SIG-012 bilan kontekst","status":"future_v2_0_not_in_current_apk","requirements":["authorised_authentication_logs","source_provenance","expert_validation"]},
    {"id":"ADV-05","name":"Ekran yozib olish/uzatish","description":"Tranzaksiya vaqtida ekran yozish yoki boshqa qurilmaga uzatish yoqilgan bo‘lishi.","detection_method":"App Scanner va ruxsat etilgan OS API","status":"future_v2_0_not_in_current_apk","requirements":["explicit_user_permission","privacy_and_legal_review","device_level_testing"]},
    {"id":"ADV-06","name":"Root/Jailbreak holati","description":"Tranzaksiya qurilmasining root yoki jailbreak qilinganligi.","detection_method":"App Scanner qurilma xavfsizlik holatini tekshiradi","status":"future_v2_0_not_in_current_apk","requirements":["device_level_testing","false_positive_review","security_review"]},
]

ILLUSTRATIVE_RULES: list[dict[str, Any]] = [
    {"rule_id":"EXAMPLE-01","signal_ids":["SIG-006","SIG-001","SIG-004"],"example_score":85,"source_band_label":"HIGH","project_band_by_81_100_threshold":"VERY_HIGH","band_reconciliation_status":"conflict_with_project_thresholds","status":"source_scenario_not_calibrated"},
    {"rule_id":"EXAMPLE-02","signal_ids":["SIG-002"],"example_score":30,"source_band_label":"LOW","project_band_by_0_30_threshold":"LOW","band_reconciliation_status":"aligned","status":"source_scenario_not_calibrated"},
    {"rule_id":"EXAMPLE-03","signal_ids":["SIG-003","SIG-008"],"example_score":90,"source_band_label":"CRITICAL","project_band_by_81_100_threshold":"VERY_HIGH","band_reconciliation_status":"conflict_with_project_thresholds","status":"source_scenario_not_calibrated"},
]


def get_registry() -> dict[str, Any]:
    return {
        "registry_version": "source-register-v1.0",
        "base_signals": [{**item, "status": "source_registry_not_activated", "weight": None} for item in BASE_SIGNALS],
        "base_signal_count": len(BASE_SIGNALS),
        "small_signal_examples": SMALL_SIGNAL_EXAMPLES,
        "small_signal_example_count": len(SMALL_SIGNAL_EXAMPLES),
        "advanced_signals": ADVANCED_SIGNALS,
        "advanced_signal_count": len(ADVANCED_SIGNALS),
        "illustrative_rules": ILLUSTRATIVE_RULES,
        "risk_engine_activation": {
            "formal_registry_signals_active": False,
            "advanced_signals_active": False,
            "small_signal_examples_active": False,
            "weights_calibrated": False,
            "specialist_approval_required": True,
            "bank_data_availability_and_lawful_basis_required": True,
            "note": "The source register says each signal weight must be agreed with specialists. Example scores are not approved weights or calibrated probabilities.",
        },
        "current_prototype_engine": {
            "feature_ids": ["amount_deviation","new_device","new_recipient","rapid_outflow","location_anomaly","authentication_failures"],
            "aligned_to_formal_registry": False,
            "data_mode": "synthetic",
            "weights_calibrated": False,
        },
        "app_scanner_scope": {
            "items": ["Overlay/draw-over-other-apps permissions", "Screen recording/mirroring state", "Root/Jailbreak state", "Suspicious unrelated app permissions"],
            "status": "future_v2_0_not_in_current_apk",
            "note": "These are scanner responsibilities in the advanced-signals document, not additional activated SIG IDs."
        },
        "sources": [
            "FINZANJIR_Signal_Reyestri.docx (v1.0)",
            "FINZANJIR_Kichik_Signallar.docx",
            "FINZANJIR_Ilg'or_Signallar.docx (future v2.0)",
        ],
    }


def get_signal(signal_id: str) -> dict[str, Any] | None:
    for item in BASE_SIGNALS:
        if item["id"] == signal_id:
            return {**item, "status": "source_registry_not_activated", "weight": None}
    for item in ADVANCED_SIGNALS:
        if item["id"] == signal_id:
            return item
    for item in SMALL_SIGNAL_EXAMPLES:
        if item["example_id"] == signal_id:
            return item
    return None


def match_illustrative_rules(signal_ids: list[str]) -> dict[str, Any]:
    supplied = set(signal_ids)
    known = {item["id"] for item in BASE_SIGNALS}
    unknown = supplied - known
    if unknown:
        raise ValueError("unsupported formal signal ID(s): " + ", ".join(sorted(unknown)))
    if len(supplied) != len(signal_ids):
        raise ValueError("duplicate signal IDs are not allowed")

    matched: list[dict[str, Any]] = []
    for rule in ILLUSTRATIVE_RULES:
        required = set(rule["signal_ids"])
        if rule["rule_id"] == "EXAMPLE-02":
            is_match = supplied == required
        else:
            is_match = required.issubset(supplied)
        if is_match:
            matched.append({
                **rule,
                "match_type": "source_scenario_match",
                "activation": False,
                "risk_score_effect": False,
                "case_creation": False,
                "score_interpretation": "Source example only; not a calibrated or production Risk Score.",
            })
    return {
        "supplied_signal_ids": signal_ids,
        "matched_rules": matched,
        "match_count": len(matched),
        "mode": "shadow_scenario_matching_only",
        "formal_rules_active": False,
        "risk_score_effect": False,
        "case_creation": False,
        "data_mode": "synthetic",
        "limitations": [
            "Only three illustrative source scenarios are represented.",
            "Signal weights and production thresholds are not defined by this matcher.",
            "Source score/band conflicts are returned without silent normalisation.",
            "No bank data, real source verification or automated bank action is involved.",
        ],
    }
