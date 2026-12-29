"""The scheduled job as a whole: the sources run one after another and fail independently."""

import gzip
import json
from datetime import UTC, datetime

import httpx2
import pytest
from sqlalchemy import select

from app import feeds, ingest, ingest_epss, ingest_kev
from app.epss import fetch_epss
from app.feeds import run_import
from app.kev import fetch_kev
from app.models import Cve, IngestionState
from app.normalise import normalise_cve
from app.store import upsert_cves

CVE_ID = "CVE-2026-0001"
EPSS_FILE = gzip.compress(
    b"#model_version:v1,score_date:2026-01-02T12:00:00Z\n"
    b"cve,epss,percentile\nCVE-2026-0001,0.5,0.9\n"
)
KEV_FILE = json.dumps(
    {
        "catalogVersion": "2026.01.02",
        "dateReleased": "2026-01-02T18:00:00Z",
        "count": 1,
        "vulnerabilities": [{"cveID": CVE_ID, "dateAdded": "2026-01-02", "dueDate": "2026-01-23"}],
    }
).encode()


@pytest.fixture
def refresh(migrated_engine, monkeypatch):
    """Run both imports with the given responses; returns their exit codes."""
    record = {"id": CVE_ID, "published": "2026-01-01", "lastModified": "2026-01-01"}
    with migrated_engine.begin() as connection:
        upsert_cves(connection, [normalise_cve(record)])

    def run(epss, kev):
        def options(response):
            return {
                "transport": httpx2.MockTransport(lambda request: response),
                "sleep": lambda seconds: None,
            }

        monkeypatch.setattr(ingest_epss, "fetch_epss", lambda: fetch_epss(**options(epss)))
        monkeypatch.setattr(ingest_kev, "fetch_kev", lambda: fetch_kev(**options(kev)))
        return run_import(ingest_epss.import_epss), run_import(ingest_kev.import_kev)

    return run


def ok(content):
    return httpx2.Response(200, content=content)


def stored(engine):
    with engine.connect() as connection:
        columns = select(Cve.epss_probability, Cve.known_exploited, Cve.kev_catalog_version)
        return tuple(connection.execute(columns).one())


def freshness(engine):
    with engine.connect() as connection:
        rows = connection.execute(select(IngestionState.__table__))
        return {row.source: (row.watermark, row.updated_at) for row in rows}


def test_freshness_is_recorded_for_each_source(migrated_engine, refresh):
    assert refresh(ok(EPSS_FILE), ok(KEV_FILE)) == (0, 0)
    first = freshness(migrated_engine)
    assert {source: watermark for source, (watermark, _) in first.items()} == {
        "epss": datetime(2026, 1, 2, 12, tzinfo=UTC),
        "kev": datetime(2026, 1, 2, 18, tzinfo=UTC),
    }

    # Nothing new, but the sources were checked again.
    assert refresh(ok(EPSS_FILE), ok(KEV_FILE)) == (0, 0)
    second = freshness(migrated_engine)
    for source in ("epss", "kev"):
        assert second[source][0] == first[source][0]
        assert second[source][1] > first[source][1]


@pytest.mark.parametrize("failing", ["epss", "kev"])
@pytest.mark.parametrize("failure", [httpx2.Response(503), ok(b"not a feed")], ids=["down", "bad"])
def test_one_source_failing_does_not_affect_the_other(
    migrated_engine, refresh, caplog, failing, failure
):
    refresh(ok(EPSS_FILE), ok(KEV_FILE))
    data, before = stored(migrated_engine), freshness(migrated_engine)
    responses = {"epss": ok(EPSS_FILE), "kev": ok(KEV_FILE), failing: failure}

    exit_codes = dict(zip(("epss", "kev"), refresh(**responses), strict=True))

    working = "kev" if failing == "epss" else "epss"
    assert exit_codes == {failing: 1, working: 0}
    assert stored(migrated_engine) == data
    after = freshness(migrated_engine)
    assert after[failing] == before[failing]
    assert after[working][1] > before[working][1]
    assert "the saved data is unchanged" in caplog.text


@pytest.mark.parametrize("command", ["nvd", "feed"])
def test_database_password_is_not_logged(monkeypatch, caplog, command):
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:hunter2@127.0.0.1:1/vulns")
    monkeypatch.setenv("NVD_API_KEY", "nvd-secret")

    if command == "nvd":
        assert ingest.main([]) == 1
    else:
        assert feeds.run_import(lambda engine: engine.connect()) == 1

    assert "connection" in caplog.text.lower()
    assert "hunter2" not in caplog.text
    assert "nvd-secret" not in caplog.text
