# FINZANJIR database schema migrations

## Implemented foundation

The application now maintains one schema_migrations ledger in both SQLite and PostgreSQL for core and module-owned tables. Migration 1 adopts the core Case/evidence/event schema; migration 2 creates the validation, privacy/security governance, knowledge, verification evidence, bank-readiness, automation and bounded L15 probe tables. Application startup applies this chain before serving requests; module tables are no longer created independently during startup. Each migration row records:
- monotonically increasing version;
- immutable migration name;
- SHA-256 checksum of the exact SQL definition;
- UTC application timestamp.

The current legacy core-store schema is adopted as migration 1 (baseline_schema). Migration 2 (module_store_schema) creates all application-owned module tables and indexes. Existing databases without a ledger are upgraded in order. For a legacy research_validations table created before source_ref existed, migration 2 adds the missing column with a neutral legacy marker without deleting existing records. Repeated startup does not reapply an already-recorded migration. PostgreSQL startup uses a transaction-level advisory lock and SQLite uses an immediate write transaction to serialize schema upgrades; each migration and its ledger row are committed together.

Startup fails closed if:
- the database is newer than the code supports;
- an already-applied migration name or checksum differs from the checked-in definition;
- migration versions are not contiguous or the next expected version is missing.

## Adding a future migration

1. Never edit BASELINE_SCHEMA_SQL or any migration already applied to an environment.
2. Add a new SQL constant and append the next version to SCHEMA_MIGRATIONS.
3. Keep each migration idempotent where feasible; use explicit data backfill rules for non-idempotent changes.
4. Add tests for fresh database, upgrade from the previous version, repeated application, checksum mismatch, version gaps, unsupported future versions and transactional rollback.
5. Run the full SQLite and PostgreSQL CI suites before deployment.
6. Back up the target database and rehearse restore before applying production migrations.
7. Record migration version, commit SHA, operator, time, backup reference and outcome in the deployment evidence.

## Important limits

- The current ledger covers core store tables only; validation, governance, knowledge, verification, bank-readiness and automation stores still need to be consolidated into the migration chain.\n- A migration ledger is not a backup, restore, replication or point-in-time recovery mechanism.
- A successful schema migration does not prove the data is durable or that Render storage is persistent.
- SQLite remains suitable for local/demo use only when the host filesystem is durable; Render Free ephemeral filesystem is not production storage.
- PostgreSQL must be provisioned and configured separately. Creating a paid managed database or changing Render service configuration requires explicit cost/operations approval.
- Destructive data migrations, retention/deletion and backup expiry require approved legal policy and separate review.
