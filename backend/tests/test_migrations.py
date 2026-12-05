import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from alembic import command
from app.models import Base
from tests.conftest import TEST_DB, alembic_config

SPEC_TABLES = {
    "users", "organisations", "devices", "device_platforms", "installed_software", "scan_sessions", "scan_results",
    "detected_threats", "malware_signatures", "yara_rules", "quarantined_files", "cve_records",
    "cve_affected_products", "vulnerability_assessments", "vulnerability_remediations", "security_patches",
    "update_packages", "update_history", "ai_models", "threat_intelligence_sources", "security_events",
    "network_events", "device_policies", "audit_logs", "notifications",
}


def test_all_spec_tables_exist():
    engine = create_engine(TEST_DB)
    tables = set(inspect(engine).get_table_names())
    engine.dispose()
    assert SPEC_TABLES <= tables, SPEC_TABLES - tables


def test_models_match_migrations():
    engine = create_engine(TEST_DB)
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    engine.dispose()
    assert diff == [], diff


def test_reference_data_seeded():
    engine = create_engine(TEST_DB)
    with engine.connect() as conn:
        codes = set(conn.execute(text("SELECT code FROM device_platforms")).scalars())
        kinds = set(conn.execute(text("SELECT kind FROM threat_intelligence_sources")).scalars())
    engine.dispose()
    assert codes == {"windows", "android"}
    assert {"cve", "kev", "epss", "osv", "vendor_advisory"} <= kinds


def test_downgrade_and_upgrade_round_trip():
    cfg = alembic_config()
    command.downgrade(cfg, "base")
    engine = create_engine(TEST_DB)
    assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    command.upgrade(cfg, "head")
    assert SPEC_TABLES <= set(inspect(engine).get_table_names())
    engine.dispose()


def test_check_constraints_reject_bad_values():
    engine = create_engine(TEST_DB)
    with engine.connect() as conn:
        with pytest.raises(IntegrityError, match="cve_id_format"):
            conn.execute(text("INSERT INTO cve_records (cve_id, description, published_at, last_modified_at, "
                              "in_cisa_kev, ingested_at, content_hash) VALUES ('NOT-A-CVE', 'x', now(), now(), "
                              "false, now(), 'h')"))
    engine.dispose()
