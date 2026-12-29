import json
from datetime import UTC, date, datetime, timedelta

import httpx2
import pytest
from sqlalchemy import select, update

from app import ingest_kev
from app.feeds import FeedError, run_import
from app.ingest_kev import KevResult, import_kev, save_kev
from app.kev import KevCatalogue, KevEntry, fetch_kev, parse_kev
from app.models import Cve
from app.normalise import normalise_cve
from app.store import upsert_cves

RELEASED_AT = datetime(2026, 12, 28, 18, 50, 3, 386100, tzinfo=UTC)
NOW = RELEASED_AT + timedelta(hours=12)
ADDED = date(2026, 12, 28)
DUE = date(2026, 12, 31)
LISTED = (True, ADDED, DUE, "2026.12.28")
NOT_LISTED = (False, None, None, "2026.12.28")
NOT_CHECKED = (None, None, None, None)


def item(cve_id="CVE-2026-152654", **changes):
    # Shaped like a real entry, with the long text fields shortened.
    return {
        "cveID": cve_id,
        "vendorProject": "SonicWall",
        "product": "SMA1000 Appliances",
        "dateAdded": "2026-12-28",
        "dueDate": "2026-12-31",
        "knownRansomwareCampaignUse": "Unknown",
        "cwes": ["CWE-288"],
        **changes,
    }


def document(*items, **changes):
    data = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.12.28",
        "dateReleased": "2026-12-28T18:50:03.3861Z",
        "count": len(items),
        "vulnerabilities": items,
        **changes,
    }
    return json.dumps(data).encode()


def catalogue(*numbers, days=0, due=DUE):
    released_at = RELEASED_AT + timedelta(days=days)
    entries = {f"CVE-2026-{number}": KevEntry(ADDED, due) for number in numbers}
    return KevCatalogue(f"{released_at:%Y.%m.%d}", released_at, entries)


def add_cves(engine, *numbers, **changes):
    record = {"published": "2026-01-01T00:00:00", "lastModified": "2026-01-02T00:00:00", **changes}
    with engine.begin() as connection:
        upsert_cves(connection, [normalise_cve({"id": f"CVE-2026-{n}", **record}) for n in numbers])


def rows(engine):
    with engine.connect() as connection:
        return connection.execute(select(Cve.__table__).order_by(Cve.cve_id)).mappings().all()


def flags(engine):
    names = ("known_exploited", "kev_date_added", "kev_due_date", "kev_catalog_version")
    return [tuple(row[name] for name in names) for row in rows(engine)]


def test_downloads_and_parses_the_catalogue():
    content = document(item(), item("CVE-2026-0001", dueDate=""))
    transport = httpx2.MockTransport(lambda request: httpx2.Response(200, content=content))

    assert fetch_kev(transport=transport) == KevCatalogue(
        "2026.12.28",
        RELEASED_AT,
        {"CVE-2026-152654": KevEntry(ADDED, DUE), "CVE-2026-0001": KevEntry(ADDED, None)},
    )


@pytest.mark.parametrize(
    "content",
    [
        b"<html>",
        b"[]",
        document(item())[:-20],
        document(),
        document(item(), count=2),
        document(item(), item()),
        document(item(), catalogVersion=None),
        document(item(), dateReleased="yesterday"),
        document(item("2026-0001")),
        document(item(None)),
        document(item(dateAdded="")),
        document(item(dueDate="soon")),
        document("not an object"),
    ],
)
def test_malformed_catalogues_are_rejected(content):
    with pytest.raises(FeedError):
        parse_kev(content)


def test_stored_cves_are_flagged_and_unmatched_entries_ignored(migrated_engine):
    add_cves(migrated_engine, "0001", "0002")
    assert flags(migrated_engine) == [NOT_CHECKED, NOT_CHECKED]

    result = save_kev(migrated_engine, catalogue("0001", "9999"), now=NOW)

    assert result == KevResult(updated=2, known_exploited=1)
    assert flags(migrated_engine) == [LISTED, NOT_LISTED]


def test_missing_due_date_is_stored_as_unknown(migrated_engine):
    add_cves(migrated_engine, "0001")
    save_kev(migrated_engine, catalogue("0001", due=None), now=NOW)
    assert flags(migrated_engine) == [(True, ADDED, None, "2026.12.28")]


def test_repeating_a_catalogue_only_checks_new_cves(migrated_engine):
    add_cves(migrated_engine, "0001")
    save_kev(migrated_engine, catalogue("0001", "0002"), now=NOW)
    before = rows(migrated_engine)
    assert save_kev(migrated_engine, catalogue("0001", "0002"), now=NOW).updated == 0
    assert rows(migrated_engine) == before

    add_cves(migrated_engine, "0002")
    assert flags(migrated_engine) == [LISTED, NOT_CHECKED]
    assert save_kev(migrated_engine, catalogue("0001", "0002"), now=NOW) == KevResult(1, 2)
    assert rows(migrated_engine)[0] == before[0]


def test_newer_catalogue_adds_and_removes_flags_and_older_is_ignored(migrated_engine):
    add_cves(migrated_engine, "0001", "0002")
    save_kev(migrated_engine, catalogue("0001"), now=NOW)

    newer = catalogue("0002", days=1)
    assert save_kev(migrated_engine, newer, now=NOW + timedelta(days=1)) == KevResult(2, 1)
    expected = [(False, None, None, "2026.12.29"), (True, ADDED, DUE, "2026.12.29")]
    assert flags(migrated_engine) == expected

    assert save_kev(migrated_engine, catalogue("0001"), now=NOW) == KevResult(0, 1)
    assert flags(migrated_engine) == expected


@pytest.mark.parametrize(
    "response",
    [httpx2.Response(403), httpx2.Response(200, content=document(item(), count=2))],
    ids=["unavailable", "incomplete"],
)
def test_failed_refresh_keeps_the_flags(migrated_engine, monkeypatch, response):
    add_cves(migrated_engine, "0001")
    save_kev(migrated_engine, catalogue("0001"), now=NOW)
    add_cves(migrated_engine, "0002")
    before = rows(migrated_engine)

    transport = httpx2.MockTransport(lambda request: response)
    monkeypatch.setattr(ingest_kev, "fetch_kev", lambda: fetch_kev(transport=transport))

    assert run_import(import_kev) == 1
    assert rows(migrated_engine) == before
    assert flags(migrated_engine) == [LISTED, NOT_CHECKED]


def test_nvd_updates_keep_the_flag(migrated_engine):
    add_cves(migrated_engine, "0001")
    save_kev(migrated_engine, catalogue("0001"), now=NOW)
    add_cves(migrated_engine, "0001", vulnStatus="Modified", lastModified="2026-02-01T00:00:00")
    assert rows(migrated_engine)[0]["vuln_status"] == "Modified"
    assert flags(migrated_engine) == [LISTED]


@pytest.mark.parametrize(
    "values",
    [
        {"known_exploited": True, "kev_catalog_version": "1"},
        {"known_exploited": False, "kev_catalog_version": "1", "kev_date_added": ADDED},
        {"known_exploited": False, "kev_catalog_version": "1", "kev_due_date": DUE},
        {"known_exploited": False},
    ],
)
def test_database_rejects_contradictory_flags(migrated_engine, values):
    add_cves(migrated_engine, "0001")
    with pytest.raises(Exception, match="ck_cves_kev"), migrated_engine.begin() as connection:
        connection.execute(update(Cve).values(**values))
