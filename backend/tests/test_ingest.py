from datetime import UTC, datetime, timedelta

import httpx2
import pytest
from sqlalchemy import select

from app import ingest as ingest_module
from app.ingest import OVERLAP, AlreadyRunningError, IngestResult, ingest, main
from app.models import Cve, IngestionState
from app.nvd import NvdClient, NvdError

NOW = datetime(2026, 6, 30, tzinfo=UTC)
DAY = timedelta(days=1)


class MockNvd:
    """An NVD API that holds records and filters them by modification date."""

    def __init__(self, *records):
        self.records = list(records)
        self.ranges = []
        self.fail_from_request = None

    def handle(self, request):
        params = request.url.params
        start, end = (
            datetime.fromisoformat(params[name]) for name in ("lastModStartDate", "lastModEndDate")
        )
        index, size = int(params["startIndex"]), int(params["resultsPerPage"])
        self.ranges.append((start, end))
        if self.fail_from_request and len(self.ranges) >= self.fail_from_request:
            return httpx2.Response(503)
        matches = [
            record
            for record in self.records
            if start <= datetime.fromisoformat(record["lastModified"]).replace(tzinfo=UTC) <= end
        ]
        return httpx2.Response(
            200,
            json={
                "totalResults": len(matches),
                "vulnerabilities": [{"cve": cve} for cve in matches[index : index + size]],
            },
        )

    def client(self):
        return NvdClient(
            transport=httpx2.MockTransport(self.handle),
            sleep=lambda _: None,
            max_retries=0,
            page_size=2,
        )


def record(number, modified, **changes):
    date = modified.replace(tzinfo=None).isoformat(timespec="milliseconds")
    return {"id": f"CVE-2026-{number:04}", "published": date, "lastModified": date, **changes}


def stored_ids(engine):
    with engine.connect() as connection:
        return list(connection.scalars(select(Cve.cve_id).order_by(Cve.cve_id)))


def watermark(engine):
    with engine.connect() as connection:
        return connection.scalar(select(IngestionState.watermark))


def test_first_run_imports_30_days_in_bounded_windows(migrated_engine):
    nvd = MockNvd(
        record(1, NOW - 40 * DAY), *(record(n, NOW - n * DAY) for n in (3, 4, 5, 6, 20))
    )

    result = ingest(migrated_engine, nvd.client(), now=NOW)

    assert result == IngestResult(inserted=5)
    assert "CVE-2026-0001" not in stored_ids(migrated_engine)
    assert nvd.ranges[0][0] == NOW - 30 * DAY
    assert max(end - start for start, end in nvd.ranges) == 7 * DAY
    assert watermark(migrated_engine) == NOW


def test_next_run_continues_from_the_watermark_with_an_overlap(migrated_engine):
    nvd = MockNvd(record(1, NOW - DAY), record(2, NOW - DAY))
    ingest(migrated_engine, nvd.client(), now=NOW)
    nvd.ranges.clear()
    nvd.records = [
        record(1, NOW + DAY / 2, vulnStatus="Modified"),
        record(2, NOW - DAY),
        record(3, NOW - OVERLAP / 2),  # appeared in NVD after the first run
    ]

    result = ingest(migrated_engine, nvd.client(), now=NOW + DAY)

    assert result == IngestResult(inserted=1, updated=1)
    assert nvd.ranges[0] == (NOW - OVERLAP, NOW + DAY)
    assert watermark(migrated_engine) == NOW + DAY


def test_rerun_is_idempotent(migrated_engine):
    nvd = MockNvd(record(1, NOW - OVERLAP / 2))
    ingest(migrated_engine, nvd.client(), now=NOW)
    assert ingest(migrated_engine, nvd.client(), now=NOW) == IngestResult(skipped=1)


def test_interrupted_run_keeps_progress_and_resumes(migrated_engine):
    nvd = MockNvd(record(1, NOW - 29 * DAY), record(2, NOW - DAY))
    nvd.fail_from_request = 3
    with pytest.raises(NvdError):
        ingest(migrated_engine, nvd.client(), now=NOW)
    assert stored_ids(migrated_engine) == ["CVE-2026-0001"]
    assert watermark(migrated_engine) == NOW - 16 * DAY  # two complete windows

    nvd.fail_from_request = None
    nvd.ranges.clear()
    assert ingest(migrated_engine, nvd.client(), now=NOW).inserted == 1
    assert nvd.ranges[0][0] == NOW - 16 * DAY - OVERLAP
    assert watermark(migrated_engine) == NOW


def test_failure_while_saving_leaves_the_window_unsaved(migrated_engine, monkeypatch):
    def fail(*args):
        raise RuntimeError("crash")

    monkeypatch.setattr(ingest_module, "_advance_watermark", fail)
    with pytest.raises(RuntimeError):
        ingest(migrated_engine, MockNvd(record(1, NOW - 29 * DAY)).client(), now=NOW)
    assert stored_ids(migrated_engine) == []
    assert watermark(migrated_engine) is None


def test_bad_record_does_not_block_others_but_holds_the_watermark(migrated_engine, caplog):
    nvd = MockNvd(
        record(1, NOW - 20 * DAY, published=None), record(2, NOW - 20 * DAY), record(3, NOW - DAY)
    )

    result = ingest(migrated_engine, nvd.client(), now=NOW)

    assert result == IngestResult(inserted=2, failed=1)
    assert stored_ids(migrated_engine) == ["CVE-2026-0002", "CVE-2026-0003"]
    assert watermark(migrated_engine) == NOW - 23 * DAY
    assert "CVE-2026-0001" in caplog.text


@pytest.mark.parametrize(
    ("since", "expected_start"),
    [(NOW - 60 * DAY, NOW - 60 * DAY), (NOW + DAY / 2, NOW - OVERLAP)],
    ids=["older", "would-leave-a-gap"],
)
def test_since_never_skips_or_moves_the_watermark_back(migrated_engine, since, expected_start):
    ingest(migrated_engine, MockNvd().client(), now=NOW)
    nvd = MockNvd()
    ingest(migrated_engine, nvd.client(), now=NOW + DAY, since=since)
    assert nvd.ranges[0][0] == expected_start
    assert watermark(migrated_engine) == NOW + DAY


def test_interrupted_backfill_keeps_the_watermark(migrated_engine):
    ingest(migrated_engine, MockNvd().client(), now=NOW)
    nvd = MockNvd()
    nvd.fail_from_request = 2
    with pytest.raises(NvdError):
        ingest(migrated_engine, nvd.client(), now=NOW + DAY, since=NOW - 60 * DAY)
    assert watermark(migrated_engine) == NOW


def test_concurrent_runs_are_refused(migrated_engine):
    nvd = MockNvd()
    with migrated_engine.connect() as connection, connection.begin():
        ingest_module._acquire_lock(connection)
        with pytest.raises(AlreadyRunningError):
            ingest(migrated_engine, nvd.client(), now=NOW)
    assert nvd.ranges == []
    ingest(migrated_engine, nvd.client(), now=NOW)  # the lock was released


@pytest.mark.parametrize(
    ("outcome", "exit_code"),
    [
        (IngestResult(inserted=1), 0),
        (IngestResult(failed=1), 1),
        (AlreadyRunningError(), 0),
        (NvdError("down"), 1),
    ],
)
def test_exit_codes(monkeypatch, outcome, exit_code):
    def fake_ingest(*args, **kwargs):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setenv("DATABASE_URL", "postgresql://unused@localhost/unused")
    monkeypatch.setattr(ingest_module, "ingest", fake_ingest)
    assert main([]) == exit_code
