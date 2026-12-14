# FINZANJIR synthetic bank adapter

## Purpose

The prototype needs a coherent card and transaction experience before a bank partner has supplied an approved sandbox. This adapter provides fabricated data for UI, API-contract, and end-to-end testing only.

## Endpoints

- `GET /api/v1/demo-bank/overview`: provider state, synthetic customer label, masked cards, fabricated transactions, aggregate demo balance, and explicit data-policy flags.
- `POST /api/v1/demo-bank/transactions/{transaction_ref}/assess`: accepts only a known `SYN-TXN-*` reference and an explicit `synthetic=true` payload. It invokes the existing synthetic Risk Engine and, when the configured demo threshold recommends it, creates a demo Case.
- Existing Case endpoints provide Case details, evidence, review, appeal, and Timeline. The assessment response returns the Case reference where one was created.
- `GET /api/v1/mobile/bootstrap` declares demo-bank read/assessment capabilities separately from live bank capabilities.

## Flow

1. Android loads the demo overview using HTTPS GET.
2. The user explicitly selects a fabricated transaction and starts a demo assessment.
3. Android sends only the synthetic transaction reference, synthetic flag, and fixed demo feature flags.
4. Backend verifies the reference against the fixed synthetic fixture.
5. Existing risk logic returns an explainable synthetic result; if it recommends a Case, the existing Case store creates it.
6. Android displays the score/band and Case reference. Case review and Timeline remain separate workflows.

## Non-negotiable boundary

- No external bank URL, SDK, credential, API key, token, webhook, or network call exists in this adapter.
- No live card, account, transaction, balance, or customer record is accepted.
- No full PAN, CVV, OTP, or PIN is stored or displayed.
- Demo balances and merchants are fabricated; they must never be used as evidence, training labels, or pilot measurements.
- No transaction block, freeze, reversal, transfer, or recovery is performed.
- Demo assessment uses the existing `write_guard`; production-mode writes remain blocked.
- The phrase “Qut Fuxoro” has not been mapped to a verified provider. Do not add a connector until its exact legal/provider identity, official API/sandbox documentation, authorisation, and field-level data contract are supplied.

## Production integration gate

A future partner adapter requires written agreement, partner sandbox, verified OIDC/mTLS design, signed requests, replay protection, field allowlist, purpose/legal basis, retention schedule, incident process, independent security review, and end-to-end acceptance evidence. The live capability flags must remain false until those gates are independently verified.
