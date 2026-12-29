from datetime import UTC, datetime, timedelta

import httpx2
import pytest

from app.feeds import FeedError, download, lock_and_check_date, run_import
from app.ingest import AlreadyRunningError, acquire_lock, advance_watermark

NOW = datetime(2026, 12, 29, tzinfo=UTC)
DAY = timedelta(days=1)


def fetch(*responses):
    queue, sleeps = list(responses), []

    def handle(request):
        response = queue.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    try:
        result = download(
            "https://example.com/feed", transport=httpx2.MockTransport(handle), sleep=sleeps.append
        )
    except FeedError as error:
        result = str(error)
    assert queue == []
    return result, sleeps


@pytest.mark.parametrize("failure", [httpx2.Response(503), httpx2.ReadTimeout("timed out")])
def test_temporary_failures_are_retried(failure):
    assert fetch(failure, httpx2.Response(200, content=b"data")) == (b"data", [5.0])


def test_retries_stop():
    result, sleeps = fetch(*[httpx2.Response(503) for _ in range(4)])
    assert "HTTP 503" in result
    assert sleeps == [5.0, 15.0, 45.0]


def test_permanent_failures_are_not_retried():
    result, sleeps = fetch(httpx2.Response(404))
    assert "HTTP 404" in result
    assert sleeps == []


def test_only_feeds_at_least_as_recent_as_the_saved_one_are_applied(migrated_engine):
    def check(published_at, source="a"):
        with migrated_engine.begin() as connection:
            return lock_and_check_date(connection, source, published_at, now=NOW)

    assert check(NOW - DAY)
    with migrated_engine.begin() as connection:
        advance_watermark(connection, "a", NOW - DAY)
    assert check(NOW - DAY)
    assert check(NOW)
    assert not check(NOW - 2 * DAY)
    assert check(NOW - 2 * DAY, source="b")
    with pytest.raises(FeedError, match="future"):
        check(NOW + 2 * DAY)


def test_refuses_to_run_during_another_import(migrated_engine):
    with migrated_engine.begin() as other, migrated_engine.begin() as connection:
        acquire_lock(other)
        with pytest.raises(AlreadyRunningError):
            lock_and_check_date(connection, "a", NOW, now=NOW)


@pytest.mark.parametrize(
    ("error", "exit_code"), [(None, 0), (AlreadyRunningError(), 0), (FeedError("bad file"), 1)]
)
def test_exit_codes(monkeypatch, error, exit_code):
    def import_feed(engine):
        if error:
            raise error

    monkeypatch.setenv("DATABASE_URL", "postgresql://unused@localhost/unused")
    assert run_import(import_feed) == exit_code
