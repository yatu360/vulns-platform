"""Database tests run against a throwaway database created on the TEST_DATABASE_URL server."""

import os
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from pydantic import SecretStr
from sqlalchemy import text

from app.config import Settings
from app.db import create_db_engine

ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"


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


@pytest.fixture
def migrated_engine(engine, alembic_config):
    command.upgrade(alembic_config, "head")
    return engine
