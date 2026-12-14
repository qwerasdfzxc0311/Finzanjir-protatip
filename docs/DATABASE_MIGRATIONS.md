# FINZANJIR database schema migrations

## Implemented foundation

The core store now maintains a schema_migrations ledger in both SQLite and PostgreSQL. Module-specific stores still create their own tables outside this central ledger; the full database schema is therefore not yet covered by one migration chain. Each migration row records:
- monotonically increasing version;
- immutable migration name;
- SHA-256 checksum of the exact SQL definition;
- UTC application timestamp.

The current legacy core-store schema is adopted as migration 1 (baseline_schema). Existing databases without a ledger are upgraded by running the idempotent baseline DDL (CREATE TABLE/INDEX IF NOT EXISTS) and recording its checksum. Repeated startup does not reapply an already-recorded migration. PostgreSQL startup uses a transaction-level advisory lock and SQLite uses an immediate write transaction to serialize schema upgrades; each migration and its ledger row are committed together.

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
