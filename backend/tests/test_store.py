from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from sqlalchemy import func, select, text

from app import store
from app.models import Cve
from app.normalise import NormalisedCve
from app.store import UpsertResult, upsert_cves

MODIFIED = datetime(2026, 1, 2, tzinfo=UTC)
CVE = NormalisedCve(
    cve_id="CVE-2026-0001",
    vuln_status="Analyzed",
    description="Original",
    cvss_version="3.1",
    cvss_score=Decimal("7.5"),
    cvss_vector="CVSS:3.1/AV:N",
    cwe_ids=["CWE-79"],
    source_references=[{"url": "https://example.com", "source": "nvd", "tags": ["Patch"]}],
    published_at=datetime(2026, 1, 1, tzinfo=UTC),
    last_modified_at=MODIFIED,
)
NEWER = replace(CVE, description="Changed", last_modified_at=MODIFIED + timedelta(days=1))


def save(engine, *cves):
    with engine.begin() as connection:
        return upsert_cves(connection, cves)


def rows(engine):
    with engine.connect() as connection:
        return connection.execute(select(Cve.__table__).order_by(Cve.cve_id)).mappings().all()


def source_fields(row):
    return {name: row[name] for name in asdict(CVE)}


def test_repeated_import_changes_nothing(migrated_engine):
    assert save(migrated_engine, CVE) == UpsertResult(inserted=1, updated=0, skipped=0)
    before = rows(migrated_engine)
    assert save(migrated_engine, CVE) == UpsertResult(inserted=0, updated=0, skipped=1)
    assert rows(migrated_engine) == before


def test_newer_version_updates_the_existing_row(migrated_engine):
    save(migrated_engine, CVE)
    [before] = rows(migrated_engine)
    newer = replace(
        NEWER,
        vuln_status="Rejected",
        cvss_version=None,
        cvss_score=None,
        cvss_vector=None,
        cwe_ids=[],
        source_references=[],
    )

    assert save(migrated_engine, newer) == UpsertResult(inserted=0, updated=1, skipped=0)

    [after] = rows(migrated_engine)
    assert source_fields(after) == asdict(newer)
    assert (after["id"], after["created_at"]) == (before["id"], before["created_at"])
    assert after["updated_at"] > before["updated_at"]


def test_stale_version_is_ignored(migrated_engine):
    save(migrated_engine, NEWER)
    assert save(migrated_engine, CVE) == UpsertResult(inserted=0, updated=0, skipped=1)
    [row] = rows(migrated_engine)
    assert source_fields(row) == asdict(NEWER)


def test_same_date_with_different_content_is_applied(migrated_engine):
    save(migrated_engine, CVE)
    remapped = replace(CVE, cvss_version="4.0")
    assert save(migrated_engine, remapped).updated == 1
    assert rows(migrated_engine)[0]["cvss_version"] == "4.0"


def test_data_from_other_sources_is_kept(migrated_engine):
    with migrated_engine.begin() as connection:
        connection.execute(text("ALTER TABLE cves ADD COLUMN enrichment text"))
    save(migrated_engine, CVE)
    with migrated_engine.begin() as connection:
        connection.execute(text("UPDATE cves SET enrichment = 'known exploited'"))

    assert save(migrated_engine, NEWER).updated == 1

    with migrated_engine.connect() as connection:
        row = connection.execute(text("SELECT description, enrichment FROM cves")).one()
    assert row == ("Changed", "known exploited")


@pytest.mark.parametrize("cves", [(CVE, NEWER), (NEWER, CVE)])
def test_newest_duplicate_in_one_import_wins(migrated_engine, cves):
    assert save(migrated_engine, *cves) == UpsertResult(inserted=1, updated=0, skipped=1)
    assert rows(migrated_engine)[0]["description"] == "Changed"


def test_several_batches_with_mixed_outcomes(migrated_engine, monkeypatch):
    monkeypatch.setattr(store, "BATCH_SIZE", 2)
    save(migrated_engine, CVE)
    others = [replace(CVE, cve_id=f"CVE-2026-000{n}") for n in range(2, 7)]
    assert save(migrated_engine, *others, NEWER) == UpsertResult(inserted=5, updated=1, skipped=0)
    assert len(rows(migrated_engine)) == 6


def test_nothing_is_saved_if_any_batch_fails(migrated_engine, monkeypatch):
    monkeypatch.setattr(store, "BATCH_SIZE", 1)
    invalid = replace(CVE, cve_id="CVE-2026-0002", cvss_score=Decimal("10.1"))
    with pytest.raises(Exception, match="cvss_score_range"):
        save(migrated_engine, CVE, invalid)
    assert rows(migrated_engine) == []


def test_empty_import(migrated_engine):
    assert save(migrated_engine) == UpsertResult(inserted=0, updated=0, skipped=0)
    with migrated_engine.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(Cve)) == 0
