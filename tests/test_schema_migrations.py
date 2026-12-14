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
    assert first["scope"] == "core_store_tables_only"
    assert first["complete_database_migrations"] is False
    assert first["current_version"] == 1
    assert first["latest_supported_version"] == 1
    assert first["migration_count"] == 1
    assert first["consistent"] is True
    assert len(first["migrations"][0]["checksum"]) == 64

    store.init_db()
    second = store.schema_status()
    assert second["migration_count"] == 1
    assert second["migrations"][0]["checksum"] == first["migrations"][0]["checksum"]


def test_existing_legacy_schema_is_adopted_by_baseline_migration(monkeypatch, tmp_path):
    _use_isolated_sqlite(monkeypatch, tmp_path)

    with store.connect() as db:
        db.executescript(store.BASELINE_SCHEMA_SQL)

    store.init_db()
    status = store.schema_status()
    assert status["current_version"] == 1
    assert status["consistent"] is True


def test_applied_migration_definition_cannot_be_silently_changed(monkeypatch, tmp_path):
    _use_isolated_sqlite(monkeypatch, tmp_path)
    store.init_db()

    monkeypatch.setattr(
        store,
        "SCHEMA_MIGRATIONS",
        ((1, "baseline_schema", store.BASELINE_SCHEMA_SQL + "\n-- changed after apply"),),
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
