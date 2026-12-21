"""Only use the CI administrator URL. Every scenario owns a new database."""

import os
import secrets
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from alembic.util import CommandError

PG = os.getenv("CS_PG_URL")
pytestmark = pytest.mark.skipif(not PG, reason="CS_PG_URL not set")


@pytest.fixture
def isolated(monkeypatch):
    name = "cs_upgrade_" + secrets.token_hex(8)
    admin = sa.create_engine(PG, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        if not c.exec_driver_sql(
            "SELECT 1 FROM pg_roles WHERE rolname='shield'"
        ).scalar():
            c.exec_driver_sql("CREATE ROLE shield NOLOGIN")
        c.exec_driver_sql(f'CREATE DATABASE "{name}"')
    url = sa.make_url(PG).set(database=name)
    engine = sa.create_engine(url)
    monkeypatch.chdir(Path(__file__).resolve().parents[1])
    monkeypatch.setenv("TEST_DB", url.render_as_string(hide_password=False))
    try:
        yield engine, lambda rev="head": command.upgrade(Config("alembic.ini"), rev)
    finally:
        engine.dispose()
        with admin.connect() as c:
            c.exec_driver_sql(f'DROP DATABASE "{name}" WITH (FORCE)')
        admin.dispose()


@pytest.mark.parametrize("rev", ["007", "008", "009", "010", "016"])
def test_upgrade_preserves_history(isolated, rev):
    db, upgrade = isolated
    upgrade(rev)
    with db.begin() as c:
        c.exec_driver_sql("""INSERT INTO users(id,name,password_hash,role,active)
            VALUES ('fixture','fixture','disabled','Viewer',false)""")
        c.exec_driver_sql("""INSERT INTO audit_log(at,actor,action,target,ip,status,request_id)
            VALUES (now(),'fixture','action','before','local',200,'id')""")
        if rev == "016":
            c.exec_driver_sql("CREATE TABLE recovery_codes_legacy(old_id integer)")
            c.exec_driver_sql("UPDATE users SET mfa_enabled=true WHERE id='fixture'")
            c.exec_driver_sql(
                "INSERT INTO recovery_codes(user_id,code_hash) VALUES ('fixture',repeat('a',64))"
            )
    upgrade()
    upgrade()
    with db.begin() as c:
        assert (
            c.exec_driver_sql("SELECT version_num FROM alembic_version").scalar()
            == "016"
        )
        assert (
            c.exec_driver_sql("SELECT count(*) FROM users WHERE id='fixture'").scalar()
            == 1
        )
        if rev == "016":
            assert c.exec_driver_sql(
                "SELECT mfa_enabled FROM users WHERE id='fixture'"
            ).scalar()
            assert (
                c.exec_driver_sql(
                    "SELECT code_hash FROM recovery_codes WHERE used_at IS NULL"
                ).scalar()
                == "a" * 64
            )
        org = c.exec_driver_sql(
            "SELECT coalesce(org_id,0) FROM audit_log WHERE target='before'"
        ).scalar_one()
        assert c.exec_driver_sql(
            "SELECT checked,broken_at FROM cs_audit_verify(%s)", (org,)
        ).one() == (1, None)


def test_wrong_stamp_rolls_back(isolated):
    db, upgrade = isolated
    upgrade("007")
    with db.begin() as c:
        c.exec_driver_sql("UPDATE alembic_version SET version_num='009'")
    with pytest.raises(CommandError, match="audit_log.org_id"):
        upgrade()
    with db.connect() as c:
        assert (
            c.exec_driver_sql("SELECT version_num FROM alembic_version").scalar()
            == "009"
        )
        assert (
            c.exec_driver_sql("SELECT to_regclass('audit_chain_head')").scalar() is None
        )


@pytest.mark.parametrize("populated", [True, False])
def test_unknown_recovery_table_preserved(isolated, populated):
    db, upgrade = isolated
    upgrade("010")
    with db.begin() as c:
        c.exec_driver_sql("CREATE TABLE recovery_codes(legacy integer)")
        if populated:
            c.exec_driver_sql("INSERT INTO recovery_codes VALUES (1)")
    with pytest.raises(CommandError, match="Pre-011"):
        upgrade()
    with db.connect() as c:
        assert c.exec_driver_sql(
            "SELECT count(legacy) FROM recovery_codes"
        ).scalar() == int(populated)
        assert (
            c.exec_driver_sql("SELECT version_num FROM alembic_version").scalar()
            == "010"
        )


def test_head_drift_and_concurrent_migrator(isolated):
    db, upgrade = isolated
    upgrade()
    with db.begin() as c:
        c.exec_driver_sql("SELECT pg_advisory_xact_lock(729138011)")
        with pytest.raises(CommandError, match="Another CyberShield"):
            upgrade()
        c.exec_driver_sql("ALTER TABLE events DISABLE ROW LEVEL SECURITY")
        c.exec_driver_sql("ALTER TABLE audit_log DISABLE TRIGGER audit_chain")
    with pytest.raises(CommandError, match="audit functions/trigger.*events forced"):
        upgrade()


def test_refuse_replaying_organization_backfill(isolated):
    db, upgrade = isolated
    upgrade("009")
    with db.begin() as c:
        c.exec_driver_sql("UPDATE alembic_version SET version_num='008'")
    with pytest.raises(CommandError, match="already present before 009"):
        upgrade()
