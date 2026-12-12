# FINZANJIR — Architecture and Decision Pipeline

**Document status:** source-aligned architecture specification; implementation and bank acceptance are not implied.  
**Basis:** FINZANJIR_KONSEPSIYA_V14.pdf (chapter 10, sections 10.2–10.7); FINZANJIR Signal Registry v1.0; Small Signals guide; Advanced Signals register v1.0; 16-layer deep explanation and requirements/test register; bank integration/security/automation technical architecture; additional practical requirements; FINZANJIR AI and knowledge-system documents.

## 1. Non-negotiable system boundaries

- Signal is not proof; indicator is not guilt; risk score is not probability or a legal conclusion.
- A Case is a review workflow record, not a final finding.
- Fraud Graph links are investigative context only. A shared device, IP, phone or other attribute does not prove common control or wrongdoing.
- FINZANJIR does not itself block, freeze, reverse or release a transaction. Bank-authorised systems and personnel retain those powers.
- No real bank/customer data or external integration is assumed. Data access requires lawful purpose, bank agreement, approved data contract, minimisation, security and retention controls.
- CVV, CVC, OTP, PIN, passwords, private keys and full card credentials are not to be collected or stored.
- Every displayed capability must be labelled as implemented, prototype, proposed, planned, blocked or not tested. A design document is not evidence of implementation.

## 2. Evidence classes — never collapse them

| Class | Meaning | May directly affect production risk score? |
|---|---|---|
| Source-authenticated event | Event received from an authorised, validated source under an approved data contract | Only after source-specific validation and approved rule release |
| Unverified observation | Observation whose source or authenticity is not yet independently verified | No; research/evidence review only |
| Research hypothesis | A testable explanation derived from one or more observations | No |
| Candidate indicator | A measurable condition with a defined source, method and limitations, awaiting validation or approval | No, unless explicitly approved for shadow evaluation |
| Validated indicator | Reproducibly tested, legally usable, reviewed for FP/FN and privacy/security impact, versioned and approved | Only within its approved scope and monitoring controls |
| Synthetic demo feature | Artificial input used to test application flow | Never represents a real-world finding |

Each record must carry its class and provenance. The UI/API must not relabel an unverified observation or synthetic feature as verified evidence.

## 3. End-to-end transaction decision pipeline

1. **Authorised intake** — accept only fields allowed by the bank-approved data contract. Reject prohibited secrets and unsupported fields. Record source identity, event time, ingestion time, schema version and correlation identifiers.
2. **Provenance and integrity** — retain source reference, collection method, authentication/verification state, transformation history and integrity metadata. A hash chain is tamper-evident bookkeeping, not a digital signature or proof of source authenticity.
3. **Data quality gate** — validate schema, required fields, timestamps/time zones, duplicates, conflicting values, freshness, entity references and completeness. Invalid or stale data is marked, quarantined or excluded; missing data is not silently treated as a negative signal.
4. **Normalisation** — normalise timestamps, currency/amount representation, entity identifiers and event types while preserving original source values and transformation lineage.
5. **Feature extraction** — derive only documented features from authorised data. Each feature records its source fields, time window, method, missingness and version.
6. **Indicator evaluation** — run only enabled, versioned and approved rules. Record indicator ID, rule version, input references, observed values, threshold/window, result, limitations and status. Candidate/research indicators remain outside the active score.
7. **Cross-Match and transaction-chain correlation** — correlate events only where lawful identifiers and time windows support it. Preserve edge type, source record, observed/ingested times, confidence/verification state and alternative explanations.
8. **Fraud Graph context** — show explainable links and their provenance. Shared IP/device/phone or a graph path is a lead for review, never proof or an automatic sanction.
9. **Risk & uncertainty** — combine only approved indicators under a versioned, tested method. Return score, band, contributing indicators, missing inputs, uncertainty, limitations and model/rule version. Do not describe a prioritisation score as fraud probability. Apply the concept bands: 0–30 low, 31–60 medium, 61–80 high, 81–100 very high; production thresholds require validation and bank approval.
10. **Case candidate gate** — create a Case candidate only under an approved workflow rule. Store why it was created, which evidence/indicators contributed, which data was missing and what is not established.
11. **Human review** — reviewer sees evidence and provenance, alternative explanations, uncertainty, relevant history and correction/appeal path. Review outcomes and reasons are recorded with actor, time and version. No automatic guilt finding.
12. **Bank-authorised action** — any hold, step-up verification, decline, release or other transaction action is performed only by the bank through a separately authorised interface and its own controls. FINZANJIR records the bank response; it does not claim to execute it.
13. **Outcome feedback and governance** — record confirmed, not substantiated, unresolved and corrected outcomes distinctly. Feed outcomes into evaluation only after label-quality and lawful-use review. Changes require versioning, approval, regression tests and rollback.
14. **Monitoring and harm review** — monitor data drift, precision/recall where reliable labels exist, false positives/negatives, appeal/correction rates, latency, availability and unintended harm. Disable or roll back a rule if its approved conditions fail.

## 4. Research-observation validation gate (chapter 10)

The concept explicitly treats SINBAD and ATMOS as independently observed external payment/service-channel examples and research prompts, not partners, integrated systems, proven illegal entities or ready-made fraud indicators.

The required progression is:

**Observation/source → provenance check → testable hypothesis → alternative explanations → lawful basis and minimisation → sample and time period → reproducible method → data-quality/repeatability check → FP/FN and impact analysis → privacy/security/legal review → authorised expert decision → versioned status and monitoring.**

A validation record should contain at least:
- observation_id, source_id and source collection method;
- hypothesis_id and a neutral description;
- sample definition, period and test method;
- alternative explanations and known limitations;
- lawful-use assessment and minimised fields;
- repeatability and data-quality results;
- FP/FN analysis and affected groups/impact;
- privacy/security review;
- reviewer role, decision, date and version;
- status: accepted, more evidence required, limited-purpose only, rejected or obsolete.

Until this gate is completed, SINBAD/ATMOS material remains research-only and must not be represented as an active Risk Engine rule, integration, partner relationship or accusation.

### ATMOS observation theme (source-derived, not a finding)

The concept describes questions about relationships among cardholder, phone-number holder, payment cabinet/account holder, credit borrower and device during credit/installment-related payment flows; it raises the possibility that an OTP alone may not independently establish all those relationships. This is a hypothesis to test with authorised logs and lawful data, not a claim about ATMOS conduct.

### SINBAD observation theme (source-derived, not a finding)

The concept records an author's independent observation of some payment routes appearing similar to betting-service directions, and raises the broader question of whether a phone number or other identifier alone is sufficient to establish identity/ownership. This is not proof of illegality by SINBAD or any organisation. Any future technical indicator must be based on verified transaction category/merchant data, lawful access and validation—not on the name SINBAD itself.

## 5. Signal registry governance and known source limits

The supplied Signal Registry v1.0 lists SIG-001 through SIG-015 across transaction/money movement, device/network, session/behaviour and network/graph families. It proposes example weights/rules but also explicitly says bank data availability, weights and test scenarios must be agreed and validated with banks/experts.

The Small Signals document contains additional examples and illustrative combinations. Some examples contain strong wording or sample scores/actions (including blocking); those examples do not override the concept's authority boundary. They must be treated as candidate design examples until their definitions, legal data sources, alternative explanations, FP/FN impact and thresholds are validated. The text refers to “25” existing signals, while the supplied formal registry enumerates 15; this discrepancy must be reconciled before claiming a 25-signal implemented catalogue.

The Advanced Signals register explicitly labels six advanced signals as future FINZANJIR 2.0 / bank-agreement scope and says they are not fully functional in the current prototype. These must remain planned, not active.

## 6. Current repository implementation gap (inspection snapshot)

The inspected code currently implements a synthetic-only vertical slice:
- six generic boolean demo features in the risk module;
- transparent additive demo weights, explicitly not calibrated;
- demo Case creation and human-review workflow;
- SQLite persistence and hash-chained audit events;
- synthetic structural data-quality checks;
- basic tenant pinning in demo mode and an optional API-key tenant map mode.

Important mismatches and limits:
- The six generic demo features are not the formal SIG-001…SIG-015 catalogue and must not be presented as such.
- The current additive score is a prototype parameterisation, not the final concept risk algorithm.
- The repository does not yet implement the research-hypothesis validation gate, production-grade source authentication, full RBAC, bank sandbox integration, complete Cross-Match/Fraud Graph, citizen appeal workflow or production data lifecycle.
- Demo evidence is explicitly marked source_authentication: not_verified.
- SQLite on the current free evaluation deployment is not a durable production multi-bank datastore.
- API-key tenant mapping is not a complete bank identity, role, authorisation, key-rotation or mTLS architecture.

## 7. Required module boundaries

| Module | Responsibility | Must not do |
|---|---|---|
| API Gateway / AuthN | Authenticate approved clients and service identities | Infer authority from caller-supplied tenant headers |
| AuthZ / RBAC | Check tenant, role, scope, purpose and action permission | Treat authentication as authorisation |
| Data Contract / Intake | Validate permitted schema and source contract | Accept arbitrary real card/customer payloads |
| Provenance Registry | Preserve source, method, time, transformations and verification state | Mark an unverified source as authenticated |
| Data Quality | Detect structural, temporal and consistency issues | Treat missing data as a clean result |
| Feature Service | Produce versioned features from approved fields | Invent features without source/method |
| Signal Registry | Manage candidate/approved/retired rules and validation status | Enable research-only hypotheses in production scoring |
| Risk Engine | Explainably combine approved signals and uncertainty | Declare guilt or execute bank actions |
| Cross-Match / Fraud Graph | Correlate authorised entities and show provenance | Treat shared attributes as proof |
| Case Management | Track review, evidence, decisions, correction and appeal | Convert Case status into legal finding |
| Human Review | Record accountable human assessment | Hide uncertainty or alternatives |
| Bank Connector | Operate under explicit bank contract and bank-controlled interface | Assume API access or make unilateral decisions |
| Audit / Monitoring | Record traceable events, versions, metrics and incidents | Claim a hash chain is a digital signature |
| Citizen Transparency | Explain reason, limitations, status and appeal route | Reveal restricted bank/security data |
| Knowledge / AI | Retrieve source-grounded information with provenance and uncertainty | Fabricate unsupported answers or become decision-maker |

## 8. Release gates

A bank pilot must remain blocked until, at minimum:
1. bank-approved purpose, data contract and lawful basis;
2. identity, tenant isolation, RBAC, MFA and service-to-service security review;
3. source authentication and provenance verification;
4. durable database, backup/restore and retention/deletion controls;
5. rule registry, validation datasets, FP/FN evaluation and independent review;
6. complete audit, incident response and operational monitoring;
7. bank sandbox integration and end-to-end acceptance tests;
8. human review, correction/appeal and responsibility model;
9. performance/capacity and failure-mode testing;
10. written bank and legal/security acceptance.

Until then the accurate product status is **synthetic prototype / architecture under development**, not production-ready bank platform.
