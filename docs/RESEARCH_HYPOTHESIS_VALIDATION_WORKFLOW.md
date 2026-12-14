# Research hypothesis validation workflow

## Source boundary
Chapter 10 of the 15-chapter FINZANJIR concept describes SINBAD and ATMOS as independently observed external payment/service-channel examples and research hypotheses. It explicitly does not describe them as FINZANJIR partners, integrated systems, proven illegal entities or ready-made active fraud indicators.

The concept-derived validation sequence is: observation/source → provenance check → testable hypothesis → alternative explanations → lawful basis and minimisation → sample and period → reproducible method → data-quality/repeatability check → false-positive/false-negative and impact analysis → privacy/security/legal review → authorised expert decision → versioned status and monitoring.

## Implemented in this branch
- Synthetic-only API to record a validation assessment for HYP-ATMOS-001 or HYP-SINBAD-001.
- Required metadata: synthetic source reference, source description, collection method, sample definition, period, alternative explanations, lawful-use assessment, minimised fields, repeatability, data quality, FP/FN analysis, privacy/security review, reviewer role, decision and version.
- Tenant-scoped storage and an audit-chain event for every record; source reference is persisted separately and included in the audit payload.
- Backward-compatible database migration adds a synthetic placeholder reference to legacy records that predate the field.
- Read endpoint for recorded validation assessments.
- Dashboard form for entering and listing synthetic validation records.
- Free-text metadata rejects email addresses, long numeric identifiers and explicit sensitive identifier field names.
- ISO date validation and rejection of reversed periods.
- API writes are disabled outside demo mode because the current service does not yet provide role-based authorisation or verified source authentication.
- ACCEPTED_PENDING_RULE_RELEASE is deliberately not a rule activation. It means the assessment may be considered by a separate rule-governance process.

## Not implemented by this workflow
This is not external source verification, a bank integration, a statistical model validation, legal approval, independent expert sign-off, or production rule release. It accepts no real customer, bank or card data. It does not make any statement about the conduct of SINBAD, ATMOS or any other organisation.

## Release gate
A future rule may be activated only after a separately versioned rule record defines source fields and collection method, lawful purpose, test population and period, reproducibility, alternative explanations, data quality, FP/FN and impact analysis, privacy/security review, authorised approval, shadow evaluation, monitoring and rollback. The rule must then be covered by regression tests and an auditable release event.