# Exact-reference Cross-Match

## Implemented behavior
- The endpoint searches graph edges within the authenticated/pinned tenant only.
- It performs exact equality on an explicitly supplied entity type and SYN-prefixed entity reference.
- It returns the Case IDs, relationship edge, evidence reference, observation time, caller-declared confidence, limitations and source-authentication state.
- Only graph edges previously attached to a Case and backed by evidence in that same Case can appear.
- The response labels the basis as exact_reference_match, and explicitly sets finding=false, risk_score_effect=false and cross_tenant_search=false.

## Limitations
This is not fuzzy matching, identity resolution, a production Fraud Graph, a global bank network, or a determination that two accounts/devices/people are controlled by the same person. Shared identifiers can have lawful explanations. Source authentication remains not_verified and all records are synthetic. No match automatically opens a Case, raises a score or triggers a bank action.

## Next gate
Before any real Cross-Match, each bank must approve the identifiers, lawful purpose, minimised fields, source authentication, collision/false-match handling, retention, correction/deletion propagation, tenant isolation and independent evaluation. Cross-tenant sharing requires separate agreements and explicit access controls; it is not enabled here.