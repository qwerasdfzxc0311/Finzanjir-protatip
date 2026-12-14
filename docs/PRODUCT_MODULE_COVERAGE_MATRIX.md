# FINZANJIR — Complete Product Module Coverage Matrix
**Source:** `FINZANJIR_KONSEPSIYA_V14.pdf`, `FINZANJIR_AI_VA_BILIM_TIZIMI_5_HUJJAT_BIRLASHTIRILGAN_2026.pdf`, technical architecture and practical requirements in the supplied ZIP.  
**Checkpoint:** 2026-12-14

This matrix prevents the 16 architecture layers from being mistaken for the complete user-facing product. The layers are governance/control responsibilities; the following are functional product modules that must be delivered across Android, backend, knowledge and partner integrations.

| Product module | Intended function | Current evidence/baseline | Full completion requirement and boundary |
|---|---|---|---|
| Dashboard / Security Overview | Personal or bank-operator overview of alerts, cases, safety status and next steps | Android Compose dashboard is static/demo; backend health/readiness exists | Live role-filtered data, accessible states, freshness, offline/stale indicators and no unsupported claims |
| CARDS / Mening kartalarim | Show only lawfully linked card metadata; citizen labels: O‘zimniki, Tanimayman, Yo‘qotilgan | Existing Android concept/demo card; no verified bank card API | Verified citizen identity + bank authorisation + card ownership proof + bank-side request handoff; display bank and last4 only; never CVV/OTP/PIN/full PAN |
| Alerts / Notifications | Explain candidate signals and route to safe action or official bank channel | Static/demo signal list; no production notification channel | Consent/purpose, notification preference, verified delivery, deduplication, expiry, accessibility, appeal route and audit |
| Risk Engine / Explainability | Deterministic rule/statistical risk prioritisation with reason codes and uncertainty | Six generic synthetic flags and demo score; formal SIG catalogue shadow-only; uncalibrated | Formal signal mapping, data-quality/uncertainty propagation, approved weights, independent FP/FN calibration, rule versions and rollback |
| Cross-Match | Compare evidence references and potential relationships | Tenant-scoped exact-reference match in synthetic backend | Verified reference normalisation, false-match handling, thresholds, evidence lineage and explicit non-proof warnings |
| Fraud Graph | Visualise citizen/channel/card/account/phone/device/IP/recipient/transaction relationships | Synthetic Case graph and exact-reference edges | Verified entity-resolution policy, provenance on every edge, graph access controls, temporal graph, false-link review; graph is never guilt proof |
| Case Management / Timeline | Open, assign, correlate, review, split/merge, track status and evidence | Synthetic Case, timeline, evidence, graph and signal links | Full lifecycle, duplicate Case resolution, merge/split history, SLA/priority, role-based assignment, correction propagation and append-only audit |
| Human Review | Analyst/reviewer verifies source, context, counter-evidence and uncertainty | Synthetic review workflow; production writes disabled | Bank IdP/MFA, reviewer identity, separation of duties, queue prioritisation, reasoned outcomes, dual control and independent quality review |
| FIN-RECOVERY | Coordinate post-incident evidence, bank notifications, recovery status and closure | Manual/synthetic Case and action-intent scaffolding; no bank recovery channel | Incident timeline, evidence preservation, bank/PSP reference, notification/ACK status, authorised status transitions and citizen updates; bank/competent authority performs recovery |
| History | Search past signals, Cases, alerts, appeals and status changes | Backend persistence models and Android static/history concepts | Tenant/subject scoped history, pagination, retention, corrections, export policy and traceable event detail |
| Demo Report / Export | Generate a clear report for a synthetic/demo or authorised case | Static/demo report concept; export execution remains restricted | Purpose-bound export, role/recipient validation, field minimisation, redaction, watermark, version, audit and no sensitive data leakage |
| App Scanner | Inspect app permissions and local risk indicators | Android prototype partial permission/risk-indicator concept | Explicit permissions, local-only analysis by default, clear explanation and user consent; never claim antivirus/malware certainty or 100% protection |
| Android Security | Device/session safety education and risk context | Knowledge content and limited local prototype context | Secure local storage, Keystore-backed session, app integrity signals where lawful, device-risk explanation, privacy controls and no covert surveillance |
| API Security | Protect FINZANJIR APIs and bank integration boundary | Backend security headers, OIDC verification scaffolding and role-gated reads; full RBAC incomplete | Complete endpoint/action authorization, tenant isolation, rate limiting, mTLS/OAuth, replay protection, secret rotation, security testing and incident response |
| Anti-Phishing / Fraud Education | Teach citizens how to recognise scams and respond safely | Candidate knowledge corpus and static guidance | Source-verified educational content, localised Uzbek/Qaraqalpaq language, scenario learning, safe official-channel links and content review |
| Identity Proofing / Verification / Assurance | Distinguish identity evidence, verification and assurance level | Concept/knowledge materials; no production identity provider or KYC | Partner-approved identity provider, proofing policy, assurance levels, privacy/legal basis, appeal and strict separation from fraud guilt |
| AML / Financial Crime Knowledge | Explain AML terms and authorised indicators for specialist workflows | Knowledge topic only; no AML production engine or regulatory data feed | Legal scope, licensed/authorised data, specialist rules, governance, sanctions/source verification, human review and separate acceptance; do not label citizens from unverified data |
| AI Risk Analyst / Knowledge Assistant | Route questions, retrieve source-grounded knowledge, explain system state and abstain when evidence is missing | Android local lexical search; 1,121 candidate records; backend governed knowledge workflow | Full ZIP ingestion with page/section provenance, source authentication, Uzbek Latin/Cyrillic and Qaraqalpaq normalisation, retrieval/reranking evaluation, conflict handling, safe fallback and role-aware answers |
| Antifraud Exchange | Share minimal, authorised signals between partners | Conceptual future architecture; no partner links | Written bilateral agreements, partner identity, purpose-bound field contracts, signed messages, ACK/replay/idempotency, recipient controls, audit and opt-out/termination |
| ATMOS / SINBAD Research | Validate emerging risk hypotheses without premature activation | Research-only hypothesis validation workflow | Independent hypothesis testing, data quality, evidence and review; no scoring activation until separate approval |
| Education / Citizen Protection | Explain prevention, response, appeal and financial safety | Knowledge content and concept | Structured lessons, accessibility, local language, reviewed guidance, outcome measures and safe referral to official channels |

## Product module relationships

- Dashboard aggregates only data the current principal may see.
- CARDS is not a bank-wide card discovery mechanism; it shows only authorised linked metadata.
- Alerts may point to a Signal or Case but do not themselves create guilt or block transactions.
- Risk Engine, Cross-Match and Fraud Graph are separate analytical modules; none replaces Case/Human Review.
- Case Management owns the investigation workflow; FIN-RECOVERY coordinates post-incident tasks but cannot execute recovery.
- App Scanner and Android Security are user-protection/education tools, not a substitute for mobile OS security or a certified antivirus.
- API Security protects the platform boundary; AML and Anti-Phishing knowledge are not operational detection engines until data, legal scope and independent acceptance exist.
- AI answers must identify source status and uncertainty. Candidate documents must never be presented as expert-approved authority.

## Implementation status policy

Use the evidence-aware statuses from `PRODUCT_COMPLETION_MASTER_PLAN.md`. A module is not complete because it has a screen, a class name, a knowledge entry or a synthetic demo. Completion requires working user flow, server-side authorization, persistence, error/empty/offline states, tests, audit, privacy review and independent evidence appropriate to its risk.
