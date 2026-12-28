# Case outcome and feedback boundary

## Implemented
- A Case can receive a synthetic outcome record with outcome type, source type/reference, note and recorded-by role metadata.
- Outcome records are append-only and written to the Case audit chain.
- Outcomes are listed separately from human review decisions and appeal resolutions.
- Synthetic labels are explicitly marked `synthetic_test_label` and `feedback_eligible=false`.

## Why synthetic outcomes are not model feedback
Synthetic test labels are not bank-confirmed ground truth. They must not be used to calibrate production weights, thresholds, precision/recall, or train a model. The current endpoint therefore always sets feedback_eligible=false.

## Production gate
Before any outcome can inform a real model/rule change, the platform needs an authorised outcome source, label-quality grading, independent adjudication where required, sample/time-period definition, false-positive/false-negative review, bias/impact analysis, privacy/legal approval, versioned governance approval, shadow evaluation and rollback. Recording an outcome does not itself change a Case finding, transaction or bank record.