# FINZANJIR Android ↔ Backend API Integration Contract
**Date:** 2026-12-14  
**Backend repository:** `qwerasdfzxc0311/Finzanjir-protatip`  
**Backend candidate:** `implementation/false-positive-safety-guard-2026-12-14`  
**Android repository:** `qwerasdfzxc0311/finzanjir-app`  
**Android source branch:** `finzanjir-android-v1`

## 1. Integration rule

The Android client remains a native Kotlin/Jetpack Compose application. It must not be replaced with HTML, Streamlit or a WebView. Backend integration uses HTTPS JSON APIs and versioned Kotlin DTOs. The Android app must never embed bank API secrets, private signing keys, privileged service credentials or a production API key.

The first Android increment is deliberately read-only: it calls only `GET /api/health`, sends no user or financial data, and displays the backend's declared synthetic/demo mode and storage durability. This is a connectivity check, not authentication and not a bank integration.

## 2. Existing endpoint map

| Android feature | Backend endpoint | Current access/meaning | Client status |
|---|---|---|---|
| Backend connection card | `GET /api/health` | Public liveness/metadata; synthetic mode, auth mode and storage durability | First read-only probe |
| Platform limits | `GET /api/readiness` | Public readiness snapshot; bank integration disabled and transaction blocking unsupported | Not yet connected |
| 16-layer catalogue | `GET /api/layers` | Read-only layer architecture and status snapshot | Not yet connected |
| Requirement register | `GET /api/requirements` | Read-only source requirement/test catalogue | Not yet connected |
| Signal catalogue | `GET /api/signals/registry` | Read-only source-grounded signal descriptions; not active rules | Not yet connected |
| Signal event list/detail | `GET /api/signal-events`, `GET /api/signal-events/{event_ref}` | Analyst/reviewer role-gated in production | No production identity/role yet |
| Case list | `GET /api/cases` | Analyst/reviewer role-gated in production | No production identity/role yet |
| Case timeline/evidence/graph | `GET /api/cases/{case_id}/timeline`, `/evidence`, `/graph` | Analyst/reviewer role-gated in production | No production identity/role yet |
| Knowledge assistant | `GET /api/knowledge/answer/{topic_key}` | Analyst/reviewer role-gated; source authentication still unverified | Existing Android KB remains candidate/offline |
| Citizen cards and appeal | No production citizen API yet | Requires verified citizen identity, bank-authorised card metadata, purpose and field controls | Blocked |
| FIN-RECOVERY | No end-to-end citizen recovery API yet | Coordination only; bank/competent authority retains recovery decisions | Blocked |
| Human review writes | Existing synthetic write APIs | All production writes are fail-closed pending RBAC and governance | Not enabled |
| Bank actions | No supported endpoint | Blocking/freezing/reversal are prohibited platform actions | Never expose as app action |

## 3. Current backend health response contract

The Android health client parses the following response fields from `GET /api/health`:

- `status`: health result, expected `ok`.
- `service`: service label.
- `data_mode`: expected `synthetic`.
- `auth_mode`: `demo` unless a separately approved production identity mode is configured.
- `storage_backend`: `sqlite` or `postgresql`.
- `storage_durability`: explicit durability caveat; PostgreSQL configuration alone does not prove backup/restore.

Unknown future fields must be ignored by the client. Missing fields must display as unknown, not be guessed. Non-2xx, timeout, TLS or JSON errors must show an offline/unavailable state without crashing the app.

## 4. Mobile network security requirements

- HTTPS only; Android cleartext traffic remains disabled.
- Use bounded connect/read timeouts and close every connection/response body.
- No sensitive data in health checks, analytics, crash logs or URL query strings.
- No tokens or passwords in source code, APK assets, Gradle files or logs.
- Authentication material, once an approved IdP exists, must be stored with Android Keystore-backed facilities and rotated/expired safely.
- The client must distinguish unauthenticated, forbidden, offline, stale-cache and server-error states.
- GET retry may use bounded backoff. POST retry requires server-side idempotency and must not be added to bank actions.
- Offline cache may contain only approved, minimised read data; never queue a block/freeze/reversal or imply a queued bank action.

## 5. Required client architecture

`UI → ViewModel/state holder → Repository → HTTPS API client → DTO mapping`

Keep the local knowledge index separate from backend knowledge APIs until source authenticity, versioning, conflict handling and retrieval evaluation are integrated. Display source provenance and candidate/approved status with every retrieved answer. A local lexical match is not an expert-approved answer.

Recommended packages:
- `data/remote`: HTTP transport, timeout, TLS and JSON decoding.
- `data/dto`: versioned API response models.
- `data/repository`: dashboard, signal, Case, review and citizen repositories.
- `domain`: use cases and state rules.
- `ui`: screens, loading/empty/offline/error states and localisation.

## 6. API versioning and compatibility

Only the mobile bootstrap endpoint is currently versioned under `/api/v1`; the rest of the backend routes retain their existing paths. Before expanding mobile feature coverage:
1. freeze response DTOs for the first mobile contract;
2. introduce `/api/v1` routes or a documented compatibility policy;
3. publish an OpenAPI snapshot as a build artifact;
4. add schema compatibility tests;
5. make Android parse unknown fields safely and reject unsupported major versions;
6. keep server feature flags explicit.

Do not duplicate server-side Risk Engine scoring in Kotlin. The mobile app displays the server's score, reasons, uncertainty and version metadata; it does not independently decide fraud.

## 7. End-to-end acceptance path

1. App launches with backend reachable and displays synthetic/demo health state.
2. App launches offline and remains usable with a clear offline banner.
3. API timeout, 500, malformed JSON and TLS failure do not crash the app.
4. Unknown response fields do not crash the app; missing required fields become unknown.
5. The app never sends card PAN, CVV, OTP, PIN, password or citizen identity to the health endpoint.
6. After approved identity integration, a user can read only their authorised tenant/subject records.
7. Analyst/reviewer APIs remain inaccessible to citizen sessions.
8. Case/appeal writes require authenticated role, CSRF/replay controls where applicable, idempotency, audit and server-side authorization.
9. Android UI never exposes a FINZANJIR card-block/freeze/reversal control.

## 8. Current implementation note

The Android integration branch adds an HTTPS read-only health client and a backend status card to the home screen. It is intentionally a first slice. It does not connect Case, signal, knowledge, citizen-card or FIN-RECOVERY workflows yet. The app continues to use its local candidate knowledge corpus when the backend is unavailable.
