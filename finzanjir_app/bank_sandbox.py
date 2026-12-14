"""Synthetic bank/wallet adapter for the FINZANJIR demonstrator.

This module deliberately contains no live bank credentials, PAN, CVV, OTP,
customer records, or outbound bank network calls. All records are fabricated.
"""
from __future__ import annotations

from typing import Any

DEMO_BANK_ID = "SYN-BANK-001"

_CARDS = [
    {
        "card_ref": "SYN-CARD-001",
        "bank_name": "FINZANJIR Demo Bank",
        "product_name": "Uzcard Demo",
        "network": "UZCARD",
        "masked_pan": "8600 **** **** 1122",
        "last4": "1122",
        "currency": "UZS",
        "status": "ACTIVE_DEMO",
        "available_balance": 1_250_000,
        "is_synthetic": True,
    },
    {
        "card_ref": "SYN-CARD-002",
        "bank_name": "FINZANJIR Demo Bank",
        "product_name": "Humo Demo",
        "network": "HUMO",
        "masked_pan": "9860 **** **** 3344",
        "last4": "3344",
        "currency": "UZS",
        "status": "ACTIVE_DEMO",
        "available_balance": 485_000,
        "is_synthetic": True,
    },
]

_TRANSACTIONS = [
    {
        "transaction_ref": "SYN-TXN-0003",
        "card_ref": "SYN-CARD-001",
        "occurred_at": "2026-12-14T09:15:00+05:00",
        "merchant": "Nukus Market Demo",
        "direction": "debit",
        "amount": 125_000,
        "currency": "UZS",
        "status": "COMPLETED_DEMO",
        "is_synthetic": True,
    },
    {
        "transaction_ref": "SYN-TXN-0002",
        "card_ref": "SYN-CARD-002",
        "occurred_at": "2026-12-13T18:42:00+05:00",
        "merchant": "Taxi Demo",
        "direction": "debit",
        "amount": 32_000,
        "currency": "UZS",
        "status": "COMPLETED_DEMO",
        "is_synthetic": True,
    },
    {
        "transaction_ref": "SYN-TXN-0001",
        "card_ref": "SYN-CARD-001",
        "occurred_at": "2026-12-13T12:05:00+05:00",
        "merchant": "Demo incoming transfer",
        "direction": "credit",
        "amount": 500_000,
        "currency": "UZS",
        "status": "COMPLETED_DEMO",
        "is_synthetic": True,
    },
]


def get_demo_bank_overview() -> dict[str, Any]:
    """Return a fabricated, masked bank overview for UI and contract testing."""
    return {
        "provider": {
            "provider_id": DEMO_BANK_ID,
            "display_name": "FINZANJIR Demo Bank",
            "adapter_type": "synthetic_sandbox",
            "connection_status": "DEMO_CONNECTED",
            "is_live_connection": False,
            "external_bank_authorised": False,
        },
        "customer": {
            "customer_ref": "SYN-CUSTOMER-001",
            "display_name": "Namoyish foydalanuvchisi",
            "identity_verified": False,
            "is_synthetic": True,
        },
        "cards": [dict(card) for card in _CARDS],
        "transactions": [dict(txn) for txn in _TRANSACTIONS],
        "summary": {
            "card_count": len(_CARDS),
            "transaction_count": len(_TRANSACTIONS),
            "currency": "UZS",
            "total_demo_balance": sum(card["available_balance"] for card in _CARDS),
        },
        "data_policy": {
            "data_mode": "synthetic_only",
            "pan_storage": False,
            "cvv_storage": False,
            "otp_storage": False,
            "real_customer_data_accepted": False,
            "outbound_bank_requests": False,
            "bank_actions_enabled": False,
        },
        "authority_boundary": (
            "This is a fabricated sandbox display, not a connection to a real bank. "
            "Only the bank may authenticate cardholders and execute bank-side actions."
        ),
    }


def get_demo_bank_transaction(transaction_ref: str) -> dict[str, Any] | None:
    """Return one known fabricated transaction; unknown references never pass through."""
    return next(
        (dict(item) for item in _TRANSACTIONS if item["transaction_ref"] == transaction_ref),
        None,
    )
