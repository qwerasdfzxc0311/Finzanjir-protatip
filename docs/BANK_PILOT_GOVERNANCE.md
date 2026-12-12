# FINZANJIR Bank Pilot Governance Baseline

**Status:** implementation baseline for a synthetic prototype; not legal advice, regulatory approval or a production security certification.

## Product positioning

FINZANJIR is designed as a supplementary bank-authorised intelligence, evidence-quality and case-workflow layer. It must not assume that it replaces a bank's own anti-fraud controls or the Central Bank's centralised anti-fraud system.

The Central Bank's Regulation No. 3513 (registered 21 May 2024) describes anti-fraud responsibilities and Central Bank system integration for payment-system operators and service providers. Presidential Resolution PQ-153 (30 April 2025) also sets out national anti-cybercrime and anti-fraud measures. The Central Bank's 2025 annual report says its centralised anti-fraud service was operating in pilot mode with 34 banks and 9 payment organisations integrated. These sources make a duplicate, independent national transaction-data pool an unsuitable default architecture.

## Mandatory boundaries

1. **Bank authority:** only the bank or other legally authorised institution controls transaction authorisation, holds, restrictions, reversals and customer account actions. FINZANJIR's current API has no such action.
2. **Synthetic-only runtime:** the current prototype rejects `synthetic=false`. It must not accept live cardholder data or production transaction payloads.
3. **No secrets in records:** never collect CVV, PIN, OTP, full PAN, passwords, authentication secrets or private keys. Future adapters must use approved opaque references/tokenisation and field-level allowlists.
4. **Purpose limitation:** each future field requires documented lawful purpose, bank approval, necessity, retention, access role and deletion process.
5. **Tenant isolation:** every case and audit record is scoped to a tenant. Production isolation requires database-level controls and independent negative tests.
6. **Evidence integrity:** hash-chained audit metadata is tamper-evident, but does not authenticate the source, prove the truth of evidence, or replace signed logs and protected key management.
7. **Human review:** automated output may prioritise or explain; it must not make a final legal finding or execute a customer-impacting action.
8. **Model governance:** version rules/models, preserve reason codes, measure false positives/negatives, run shadow tests, monitor drift and retain an approval trail for changes.
9. **Cross-bank exchange:** disabled until a specific legal basis, approved interface, data-sharing agreement, privacy assessment and Central Bank/bank governance are documented.
10. **Resilience:** production needs managed database, backups, restore drills, monitoring, incident response, capacity tests and an agreed recovery objective.

## Proposed controlled integration path

- Stage 0 — synthetic sandbox: API contracts, scenarios, reason codes, case workflow and tests.
- Stage 1 — bank-side discovery: bank architecture, data dictionary, security classification, lawful purpose, existing Central Bank integration and operational ownership.
- Stage 2 — non-production adapter: signed bank-approved contract, allowlisted fields, mutual TLS or equivalent, replay protection, idempotency, schema versioning and audit.
- Stage 3 — shadow mode: read-only, no customer-facing or transaction action; compare against bank outcomes and label quality.
- Stage 4 — limited pilot: written scope, named owners, incident playbooks, rollback, independent security/model evaluation and acceptance KPIs.
- Stage 5 — production decision: only after formal legal, security, operational and executive approval.

## Pilot acceptance measures

Measure by fraud type, channel and customer segment:
- precision / false-positive rate and recall / false-negative rate;
- alert rate per 1,000 transactions;
- time to detect, review and resolve;
- evidence completeness and provenance coverage;
- reviewer agreement and appeal/correction rate;
- duplicate alert suppression and case correlation quality;
- service availability, p95 latency, recovery time and failed-event rate;
- customer harm indicators and accessibility of explanations.

Do not claim a detection-rate improvement until a controlled, independently evaluated baseline supports it.

## Public reference register

- Central Bank Regulation No. 3513, especially chapters on anti-fraud service and unauthorised payment prevention: https://www.lex.uz/uz/docs/-6933268
- Presidential Resolution PQ-153 (30 April 2025): https://www.lex.uz/uz/acts/-7511145
- Central Bank Annual Report 2025, section on payment systems and cybersecurity: https://cbu.uz/upload/medialibrary/f27/1pe2gj41x2s1qafmi548hnvzg4aoh87x/Annual-Report-2025_.pdf
- EU Delegated Regulation 2018/389, Article 2, transaction-monitoring risk factors (comparative design reference, not Uzbek law): https://eur-lex.europa.eu/eli/reg_del/2018/389/oj
- NIST AI Risk Management Framework FAQs (trustworthiness and lifecycle risk management): https://www.nist.gov/itl/si-risk-management-framework/ai-risk-management-framework-faqs
