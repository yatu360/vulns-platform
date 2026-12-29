"""Runs against a throwaway database created on the TEST_DATABASE_URL server."""

import json
import os
import uuid
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from pydantic import SecretStr
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.db import create_db_engine
from app.models import Cve
from app.normalise import normalise_cve

ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"
NVD_RECORDS = Path(__file__).parent / "fixtures" / "nvd_cves.json"
DATES = {
    "published_at": datetime(2026, 1, 1, tzinfo=UTC),
    "last_modified_at": datetime(2026, 1, 2, tzinfo=UTC),
}


def make_engine(url: str):
    return create_db_engine(Settings(_env_file=None, database_url=SecretStr(url)))


@pytest.fixture
def engine(monkeypatch):
    server_url = os.environ.get("TEST_DATABASE_URL")
    if not server_url:
        pytest.skip("TEST_DATABASE_URL is not set")

    name = f"vulns_test_{uuid.uuid4().hex}"
    admin = make_engine(server_url).execution_options(isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text(f"CREATE DATABASE {name}"))

    url = admin.url.set(database=name).render_as_string(hide_password=False)
    monkeypatch.setenv("DATABASE_URL", url)
    engine = make_engine(url)
    try:
        yield engine
    finally:
        engine.dispose()
        with admin.connect() as connection:
            connection.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
        admin.dispose()


@pytest.fixture
def alembic_config():
    return Config(ALEMBIC_INI)


def test_migrations_upgrade_match_models_and_roll_back(engine, alembic_config):
    command.upgrade(alembic_config, "head")
    assert inspect(engine).has_table("cves")
    command.check(alembic_config)  # fails if the models and migrations differ

    command.downgrade(alembic_config, "base")
    assert not inspect(engine).has_table("cves")

    command.upgrade(alembic_config, "head")
    assert inspect(engine).has_table("cves")


def test_cve_round_trip(engine, alembic_config):
    command.upgrade(alembic_config, "head")
    with Session(engine) as session:
        session.add(
            Cve(
                cve_id="CVE-2021-44228",
                description="Log4Shell",
                cvss_score=Decimal("10.0"),
                cwe_ids=["CWE-20", "CWE-502"],
                **DATES,
            )
        )
        session.commit()

        cve = session.scalars(select(Cve)).one()
        assert cve.cvss_score == Decimal("10.0")
        assert cve.cwe_ids == ["CWE-20", "CWE-502"]
        assert cve.created_at.utcoffset() == timedelta(0)
        assert cve.updated_at.utcoffset() == timedelta(0)


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"cve_id": "CVE-2024-0001"}, "uq_cves_cve_id"),
        ({"cve_id": "not-a-cve"}, "ck_cves_cve_id_format"),
        ({"cve_id": "CVE-2024-0002", "cvss_score": Decimal("10.1")}, "ck_cves_cvss_score_range"),
    ],
)
def test_invalid_cves_are_rejected(engine, alembic_config, values, constraint):
    command.upgrade(alembic_config, "head")
    with Session(engine) as session:
        session.add(Cve(cve_id="CVE-2024-0001", description="Existing", **DATES))
        session.commit()

        session.add(Cve(description="Invalid", **DATES, **values))
        with pytest.raises(IntegrityError, match=constraint):
            session.commit()


def test_normalised_nvd_records_can_be_stored(engine, alembic_config):
    command.upgrade(alembic_config, "head")
    expected = [normalise_cve(record) for record in json.loads(NVD_RECORDS.read_text()).values()]
    with Session(engine) as session:
        session.add_all(Cve(**asdict(cve)) for cve in expected)
        session.commit()
        session.expire_all()

        for cve in expected:
            row = session.scalars(select(Cve).where(Cve.cve_id == cve.cve_id)).one()
            assert {name: getattr(row, name) for name in asdict(cve)} == asdict(cve)


def test_cves_without_a_description_survive_a_rollback(engine, alembic_config):
    command.upgrade(alembic_config, "9762ced42937")
    with Session(engine) as session:
        session.add(Cve(cve_id="CVE-2024-0001", **DATES))
        session.commit()

    command.downgrade(alembic_config, "a76eae4e8ab9")
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT description FROM cves")) == ""
