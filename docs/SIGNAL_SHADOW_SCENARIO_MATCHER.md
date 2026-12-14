# Source signal combination matcher — shadow mode only

## Source examples represented
- SIG-006 + SIG-001 + SIG-004 → example score 85, source label HIGH.
- SIG-002 alone → example score 30, source label LOW.
- SIG-003 + SIG-008 → example score 90, source label CRITICAL.

## Implemented behavior
The endpoint accepts only synthetic SIG IDs and checks whether the supplied set matches one of the three source examples. It reports the source example score and the source/project band reconciliation status. It does not calculate a new Risk Score, create a Case, activate a rule or trigger a bank action.

## Conflicts and limits
The source register says signal weights must be agreed with specialists, so these three examples are not treated as approved weights. Source labels HIGH/CRITICAL conflict with the project's 81–100 VERY_HIGH band; the matcher flags that conflict. This endpoint is a scenario catalogue check, not a calibrated detector or an operational rule.