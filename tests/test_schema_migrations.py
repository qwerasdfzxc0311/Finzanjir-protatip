import pytest
import sqlite3

import finzanjir_app.store as store


def _use_isolated_sqlite(monkeypatch, tmp_path):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("FINZANJIR_DATABASE_URL", raising=False)
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "finzanjir-migrations.sqlite3")


def test_schema_migration_ledger_is_checksummed_and_idempotent(monkeypatch, tmp_path):
    _use_isolated_sqlite(monkeypatch, tmp_path)

    store.init_db()
    first = store.schema_status()
    assert first["backend"] == "sqlite"
    assert first["scope"] == "all_application_owned_tables"
    assert first["complete_database_migrations"] is True
    assert first["current_version"] == 2
    assert first["latest_supported_version"] == 2
    assert first["migration_count"] == 2
    assert first["consistent"] is True
    assert all(len(item["checksum"]) == 64 for item in first["migrations"])

    store.init_db()
    second = store.schema_status()
    assert second["migration_count"] == 2
    assert [item["checksum"] for item in second["migrations"]] == [item["checksum"] for item in first["migrations"]]


def test_existing_legacy_schema_is_adopted_by_baseline_migration(monkeypatch, tmp_path):
    _use_isolated_sqlite(monkeypatch, tmp_path)

    with store.connect() as db:
        db.executescript(store.BASELINE_SCHEMA_SQL)

    store.init_db()
    status = store.schema_status()
    assert status["current_version"] == 2
    assert status["consistent"] is True


def test_module_owned_tables_are_created_by_central_migration(monkeypatch, tmp_path):
    _use_isolated_sqlite(monkeypatch, tmp_path)
    store.init_db()
    expected = {
        "research_validations", "privacy_retention_policies",
        "privacy_disposition_requests", "security_incidents",
        "security_incident_events", "knowledge_entries", "verification_runs",
        "verification_finding_events", "bank_readiness", "bank_data_contracts",
        "automation_action_intents", "finzanjir_l15_probe_rows",
    }
    with store.connect() as db:
        tables = {
            row["name"] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    assert expected <= tables
    status = store.schema_status()
    assert status["complete_database_migrations"] is True
    assert status["consistent"] is True


def test_legacy_research_validation_table_gets_source_ref_during_migration(monkeypatch, tmp_path):
    _use_isolated_sqlite(monkeypatch, tmp_path)
    with store.connect() as db:
        db.execute("""CREATE TABLE research_validations (
            validation_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
            hypothesis_id TEXT NOT NULL, source_description TEXT NOT NULL,
            collection_method TEXT NOT NULL, sample_definition TEXT NOT NULL,
            period_start TEXT NOT NULL, period_end TEXT NOT NULL,
            alternative_explanations_json TEXT NOT NULL,
            lawful_basis_assessment TEXT NOT NULL, minimised_fields_json TEXT NOT NULL,
            repeatability_result TEXT NOT NULL, data_quality_result TEXT NOT NULL,
            false_positive_analysis TEXT NOT NULL, false_negative_analysis TEXT NOT NULL,
            privacy_security_review TEXT NOT NULL, reviewer_role TEXT NOT NULL,
            decision TEXT NOT NULL, version TEXT NOT NULL, created_at TEXT NOT NULL
        )""")
    store.init_db()
    with store.connect() as db:
        columns = {row["name"] for row in db.execute(
            "PRAGMA table_info(research_validations)"
        ).fetchall()}
    assert "source_ref" in columns
    assert store.schema_status()["consistent"] is True


def test_applied_migration_definition_cannot_be_silently_changed(monkeypatch, tmp_path):
    _use_isolated_sqlite(monkeypatch, tmp_path)
    store.init_db()

    monkeypatch.setattr(
        store,
        "SCHEMA_MIGRATIONS",
        (
            (1, "baseline_schema", store.BASELINE_SCHEMA_SQL + "\n-- changed after apply"),
            (2, "module_store_schema", store.MODULE_SCHEMA_SQL),
        ),
    )
    with pytest.raises(RuntimeError, match="does not match"):
        store.init_db()


def test_database_newer_than_application_is_rejected(monkeypatch, tmp_path):
    _use_isolated_sqlite(monkeypatch, tmp_path)
    store.init_db()

    with store.connect() as db:
        db.execute(
            "INSERT INTO schema_migrations (version,migration_name,checksum,applied_at) VALUES(?,?,?,?)",
            (99, "future_schema", "0" * 64, "2026-12-14T00:00:00+00:00"),
        )

    with pytest.raises(RuntimeError, match="newer than this application supports"):
        store.init_db()


def test_migration_versions_must_be_contiguous(monkeypatch, tmp_path):
    _use_isolated_sqlite(monkeypatch, tmp_path)
    monkeypatch.setattr(
        store,
        "SCHEMA_MIGRATIONS",
        (
            (1, "baseline_schema", store.BASELINE_SCHEMA_SQL),
            (3, "missing_version_two", "CREATE TABLE IF NOT EXISTS migration_probe (id INTEGER PRIMARY KEY)"),
        ),
    )
    with pytest.raises(RuntimeError, match="contiguous"):
        store.init_db()


def test_failed_migration_rolls_back_schema_and_ledger(monkeypatch, tmp_path):
    _use_isolated_sqlite(monkeypatch, tmp_path)
    monkeypatch.setattr(
        store,
        "SCHEMA_MIGRATIONS",
        ((1, "broken_baseline", "CREATE TABLE migration_probe (id INTEGER PRIMARY KEY); INVALID SQL;"),),
    )

    with pytest.raises(sqlite3.OperationalError):
        store.init_db()

    with store.connect() as db:
        tables = {
            row["name"]
            for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    assert "schema_migrations" not in tables
    assert "migration_probe" not in tables
