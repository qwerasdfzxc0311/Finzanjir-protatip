# FINZANJIR 15-chapter concept alignment

**Source basis:** FINZANJIR Professional Project Dossier V14 (15 chapters) and the supplementary bank-integration/security architecture, practical requirements, false-positive review notes, signal registry, and 16-layer requirements/test register supplied in the project ZIP. The connected FINZANJIR AppDeploy dossier also presents the 15-chapter structure and the 16 layers.

This file maps the concept to the current repository without converting planned concepts into claims of implemented capability.

| Concept chapter | Implementation mapping | Current status |
|---|---|---|
| 1. Project foundations, problem, goals and cooperation | Product positioning, authority boundaries, pilot governance | Partially implemented in docs |
| 2. Platform functions, prototype and MVP | Synthetic risk API, cases, dashboard, health/readiness endpoints | Synthetic vertical slice |
| 3. Enhanced review, gateways and post-incident response | Signal combination, review workflow, future gateway adapter contract | Partial; gateway and recovery integrations disabled |
| 4. Technical architecture, SOC, infrastructure and continuity | FastAPI service, Render blueprint, CI; production SOC/DR design | Prototype only |
| 5. Business model and financial sustainability | Not part of the first engineering vertical slice | Planned |
| 6. Authorship, intellectual property and contracts | Author attribution and project ownership notes | Requires legal/IP documentation |
| 7. Implementation, cooperation and handover | Staged bank discovery, sandbox, shadow mode and pilot gates | Documented plan |
| 8. KPI, acceptance criteria and 12-month roadmap | Evaluation metrics in governance plan | Metrics defined; no bank baseline |
| 9. Citizen safety and cyber-culture | Explicit score/case limitations and no automated account actions | Partial |
| 10. Special investigation indicators: SINBAD and ATMOS | Reserved for separately specified, expert-reviewed signal families | Not activated in runtime |
| 11. Sources, foundations and separation of FINZANJIR proposals | Official Uzbekistan legal sources and comparative references | Research note; legal review still required |
| 12. Appendix: stage boundaries, future directions and final controls | This implementation status, readiness endpoint and production gates | Partial |
| 13. Commercial, IP and further development model | Future licensing/pilot and IP terms | Planned |
| 14. Terminology glossary | API labels and concept terminology | Partial |
| 15. Author's vision and future significance | Preserve long-term purpose while not claiming current prototype is a general AI | Documented |

## Non-negotiable design invariants

- Signal is not proof of fraud; risk score is not guilt; Case is not a final legal decision; graph association is not proof.
- AI may explain and prioritise; it does not make final decisions.
- The bank/legally authorised institution retains all transaction authorisation, restriction, reversal and customer-account powers.
- No CVV, PIN, OTP, full PAN, password or private key is collected or stored.
- No real bank/customer data or cross-bank raw data is enabled in this prototype.
- Source quality, missingness, stale data, duplicate evidence, counter-evidence and uncertainty must remain visible.
- Case merge/split, handoff, reopening, corrections and every human review outcome must be auditable in future implementations.
- A successful CI run proves only that the tested code paths passed in that build; it does not certify all 16 layers or production readiness.

## Evidence status vocabulary

Use explicit labels: `implemented_and_tested`, `implemented_not_independently_verified`, `partial`, `planned`, `disabled_pending_authorisation`, `failed`, or `open_decision`. Do not label a planned layer as implemented or a document as test evidence.
