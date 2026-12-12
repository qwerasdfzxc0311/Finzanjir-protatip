"""Research-only hypotheses transcribed from FINZANJIR concept chapter 10.

These entries are deliberately not imported by the Risk Engine.
"""
from __future__ import annotations

from typing import Any


_HYPOTHESES: tuple[dict[str, Any], ...] = (
    {
        "id": "HYP-ATMOS-001",
        "subject_label": "ATMOS kuzatuv mavzusi",
        "source_sections": ["10.2", "10.4", "10.6", "10.7"],
        "observation_summary": (
            "Muallif kuzatuvlarida kredit yoki muddatli to'lov oqimidan keyingi "
            "to'lovda karta egasi, telefon raqami, to'lov kabineti egasi, "
            "kredit oluvchi va qurilma o'rtasidagi bog'lanish tekshiruvi "
            "haqida savollar ko'tarilgan."
        ),
        "testable_question": (
            "Vakolatli va qonuniy loglar mavjud bo'lsa, to'lov tasdiqlash "
            "vaqtida ushbu identifikatorlar o'rtasidagi bog'lanish qay darajada "
            "mustaqil tekshiriladi; OTP tasdig'i nimani tasdiqlaydi va nimani tasdiqlamaydi?"
        ),
        "alternative_explanations": [
            "karta egasi va telefon egasi qonuniy ravishda turli shaxslar bo'lishi mumkin",
            "oilaviy yoki vakolatli to'lov",
            "to'lov kabineti va kredit oluvchi turli shaxslar bo'lishi mumkin",
            "integratsiya yoki identifikatsiya ma'lumotlari to'liq bo'lmasligi mumkin",
        ],
        "required_evidence": [
            "bank yoki xizmat egasi tomonidan qonuniy ruxsat bilan taqdim etilgan audit loglari",
            "tasdiqlash oqimi va ma'lumot shartnomasi",
            "identifikatorlar bog'lanishining manbasi va tekshiruv holati",
        ],
        "limitations": [
            "bu kuzatuv ATMOS faoliyati noqonuniyligini anglatmaydi",
            "OTP borligi yoki yo'qligi shaxslar o'rtasidagi barcha munosabatni isbotlamaydi",
            "haqiqiy ma'lumot va vakolatli tekshiruvsiz indikator yaratib bo'lmaydi",
        ],
        "status": "research_only",
        "risk_engine_enabled": False,
        "integration_claim": False,
        "accusation": False,
    },
    {
        "id": "HYP-SINBAD-001",
        "subject_label": "SINBAD kuzatuv mavzusi",
        "source_sections": ["10.3", "10.4", "10.5", "10.6", "10.7"],
        "observation_summary": (
            "Muallif mustaqil kuzatuvlarida SINBAD nomi ayrim to'lov yo'llari "
            "bilan bog'liq holda uchragani va ayrim yo'nalishlar bukmekerlik "
            "xizmatlariga o'xshashi mumkinligi qayd etilgan."
        ),
        "testable_question": (
            "Qonuniy va tasdiqlangan tranzaksiya kategoriyasi yoki merchant "
            "ma'lumoti mavjud bo'lsa, to'lov yo'nalishi va identifikatorlar "
            "o'rtasidagi moslik qanday tekshiriladi?"
        ),
        "alternative_explanations": [
            "merchant yoki agregator nomi yakuniy xizmat turini to'liq ifodalamasligi mumkin",
            "to'lov tavsifi noto'g'ri, qisqartirilgan yoki eskirgan bo'lishi mumkin",
            "telefon raqami yoki boshqa rekvizit boshqa shaxsga tegishli bo'lishi mumkin",
            "qonuniy to'lov vositachisi yoki umumiy to'lov kanali bo'lishi mumkin",
        ],
        "required_evidence": [
            "vakolatli manbadan olingan va tekshirilgan merchant/category ma'lumoti",
            "to'lov yo'li va identifikatorlar bo'yicha qonuniy audit izi",
            "ma'lumot manbasi, davri, to'liqligi va tekshiruv metodikasi",
        ],
        "limitations": [
            "bu kuzatuv SINBAD yoki boshqa tashkilot noqonuniy ishlashini isbotlamaydi",
            "nomning o'zi risk indikatori yoki ayblov uchun asos emas",
            "tasdiqlanmagan merchant yorlig'i faol scoringga kiritilmaydi",
        ],
        "status": "research_only",
        "risk_engine_enabled": False,
        "integration_claim": False,
        "accusation": False,
    },
)


def list_research_hypotheses() -> list[dict[str, Any]]:
    """Return defensive copies of non-scoring research hypotheses."""
    return [
        {**item,
         "source_sections": list(item["source_sections"]),
         "alternative_explanations": list(item["alternative_explanations"]),
         "required_evidence": list(item["required_evidence"]),
         "limitations": list(item["limitations"])}
        for item in _HYPOTHESES
    ]
