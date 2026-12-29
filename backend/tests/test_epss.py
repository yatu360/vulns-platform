import gzip
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal

import httpx2
import pytest
from sqlalchemy import select, update

from app import ingest_epss
from app.epss import FEED_URL, EpssError, EpssFeed, fetch_epss, parse_epss
from app.ingest import AlreadyRunningError, acquire_lock
from app.ingest_epss import EpssResult, main, save_epss
from app.models import Cve, IngestionState
from app.normalise import normalise_cve
from app.store import upsert_cves

# The start of the real file for 2026-12-28.
HEADER = "#model_version:v2026.06.15,score_date:2026-12-28T12:00:19Z\ncve,epss,percentile\n"
FILE = HEADER + "CVE-1999-0001,0.04753,0.92363\nCVE-1999-0002,0.27858,0.98195\n"
SCORED_AT = datetime(2026, 12, 28, 12, 0, 19, tzinfo=UTC)
NOW = SCORED_AT + timedelta(hours=12)


def feed(scored_at=SCORED_AT, **scores):
    return EpssFeed(
        scored_at,
        {
            f"CVE-2026-{name[1:]}": (Decimal(probability), Decimal(percentile))
            for name, (probability, percentile) in scores.items()
        },
    )


def add_cves(engine, *numbers, **changes):
    record = {"published": "2026-01-01T00:00:00", "lastModified": "2026-01-02T00:00:00", **changes}
    with engine.begin() as connection:
        upsert_cves(connection, [normalise_cve({"id": f"CVE-2026-{n}", **record}) for n in numbers])


def rows(engine):
    with engine.connect() as connection:
        return connection.execute(select(Cve.__table__).order_by(Cve.cve_id)).mappings().all()


def scores(engine):
    return [
        (row["epss_probability"], row["epss_percentile"], row["epss_date"]) for row in rows(engine)
    ]


# Download and parsing


def fetch(*responses):
    queue, requests, sleeps = list(responses), [], []

    def handle(request):
        requests.append(str(request.url))
        response = queue.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    try:
        result = fetch_epss(transport=httpx2.MockTransport(handle), sleep=sleeps.append)
    except EpssError as error:
        result = error
    return result, requests, sleeps


def ok():
    return httpx2.Response(200, content=gzip.compress(FILE.encode()))


def test_follows_the_redirect_and_parses_the_daily_file():
    redirect = httpx2.Response(302, headers={"location": "epss_scores-2026-12-28.csv.gz"})
    result, requests, _ = fetch(redirect, ok())

    assert requests == [FEED_URL, FEED_URL.replace("current", "2026-12-28")]
    assert result == EpssFeed(
        SCORED_AT,
        {
            "CVE-1999-0001": (Decimal("0.04753"), Decimal("0.92363")),
            "CVE-1999-0002": (Decimal("0.27858"), Decimal("0.98195")),
        },
    )


@pytest.mark.parametrize("failure", [httpx2.Response(503), httpx2.ReadTimeout("timed out")])
def test_temporary_failures_are_retried(failure):
    result, _, sleeps = fetch(failure, ok())
    assert len(result.scores) == 2
    assert sleeps == [5.0]


def test_retries_stop():
    result, requests, sleeps = fetch(*[httpx2.Response(503) for _ in range(4)])
    assert "HTTP 503" in str(result)
    assert (len(requests), sleeps) == (4, [5.0, 15.0, 45.0])


def test_permanent_failures_are_not_retried():
    result, requests, _ = fetch(httpx2.Response(404))
    assert "HTTP 404" in str(result)
    assert len(requests) == 1


@pytest.mark.parametrize("value", ["0", "1", "0.00000", "1.00000"])
def test_limits_are_valid(value):
    parsed = parse_epss(gzip.compress(f"{HEADER}CVE-2026-0001,{value},{value}".encode()))
    assert parsed.scores["CVE-2026-0001"] == (Decimal(value), Decimal(value))


@pytest.mark.parametrize(
    "text",
    [
        "",
        HEADER,
        FILE.split("\n", 1)[1],
        FILE.replace("2026-12-28T12:00:19Z", "yesterday"),
        FILE.replace("epss,percentile", "percentile,epss"),
        *(
            FILE + row
            for row in (
                "CVE-2026-0001,0.5",
                "CVE-2026-0001,0.5,0.5,0.5",
                "2026-0001,0.5,0.5",
                "CVE-2026-0001,,0.5",
                "CVE-2026-0001,high,0.5",
                "CVE-2026-0001,NaN,0.5",
                "CVE-2026-0001,1.1,0.5",
                "CVE-2026-0001,0.5,-0.1",
                "CVE-1999-0001,0.5,0.5",
            )
        ),
    ],
)
def test_malformed_files_are_rejected(text):
    with pytest.raises(EpssError):
        parse_epss(gzip.compress(text.encode()))


@pytest.mark.parametrize("content", [b"<html>", gzip.compress(FILE.encode())[:-10]])
def test_corrupt_or_truncated_downloads_are_rejected(content):
    with pytest.raises(EpssError, match="corrupt"):
        parse_epss(content)


# Saving


def test_scores_are_matched_by_cve_id_and_missing_ones_are_unknown(migrated_engine):
    add_cves(migrated_engine, "0001", "0002")

    result = save_epss(
        migrated_engine, feed(n0001=("0", "0.1"), n9999=("0.9", "0.99")), now=NOW
    )

    assert result == EpssResult(updated=1, scored=1, unknown=1)
    assert scores(migrated_engine) == [
        (Decimal("0"), Decimal("0.1"), date(2026, 12, 28)),
        (None, None, None),
    ]


def test_repeating_a_feed_only_scores_new_cves(migrated_engine):
    add_cves(migrated_engine, "0001")
    # More decimals than are stored must not look like a change every time.
    latest = feed(n0001=("0.123456789", "0.5"), n0002=("0.2", "0.6"))
    save_epss(migrated_engine, latest, now=NOW)
    before = rows(migrated_engine)

    assert save_epss(migrated_engine, latest, now=NOW).updated == 0
    assert rows(migrated_engine) == before

    add_cves(migrated_engine, "0002")
    assert save_epss(migrated_engine, latest, now=NOW) == EpssResult(1, scored=2, unknown=0)
    assert rows(migrated_engine)[0] == before[0]


def test_newer_feed_replaces_scores_and_clears_dropped_ones(migrated_engine):
    add_cves(migrated_engine, "0001", "0002")
    save_epss(migrated_engine, feed(n0001=("0.1", "0.5"), n0002=("0.2", "0.6")), now=NOW)

    day = timedelta(days=1)
    newer = feed(SCORED_AT + day, n0001=("0.1", "0.5"))
    assert save_epss(migrated_engine, newer, now=NOW + day) == EpssResult(2, scored=1, unknown=1)

    assert scores(migrated_engine) == [
        (Decimal("0.1"), Decimal("0.5"), date(2026, 12, 29)),
        (None, None, None),
    ]


def test_older_feed_is_ignored(migrated_engine):
    add_cves(migrated_engine, "0001")
    save_epss(migrated_engine, feed(n0001=("0.1", "0.5")), now=NOW)
    before = rows(migrated_engine)

    older = feed(SCORED_AT - timedelta(days=1), n0001=("0.9", "0.9"))
    assert save_epss(migrated_engine, older, now=NOW).updated == 0

    assert rows(migrated_engine) == before
    with migrated_engine.connect() as connection:
        assert connection.scalar(select(IngestionState.watermark)) == SCORED_AT


def test_future_score_date_is_rejected(migrated_engine):
    with pytest.raises(EpssError, match="future"):
        save_epss(migrated_engine, feed(SCORED_AT + timedelta(days=9)), now=NOW)


def test_nvd_updates_keep_the_score(migrated_engine):
    add_cves(migrated_engine, "0001")
    save_epss(migrated_engine, feed(n0001=("0.1", "0.5")), now=NOW)
    before = scores(migrated_engine)
    add_cves(migrated_engine, "0001", vulnStatus="Modified", lastModified="2026-02-01T00:00:00")
    assert rows(migrated_engine)[0]["vuln_status"] == "Modified"
    assert scores(migrated_engine) == before


@pytest.mark.parametrize(
    "values",
    [
        {"epss_probability": 2, "epss_percentile": 1, "epss_date": date(2026, 1, 1)},
        {"epss_probability": 1, "epss_percentile": -1, "epss_date": date(2026, 1, 1)},
        {"epss_probability": 1},
    ],
)
def test_database_rejects_invalid_scores(migrated_engine, values):
    add_cves(migrated_engine, "0001")
    with pytest.raises(Exception, match="ck_cves_epss"), migrated_engine.begin() as connection:
        connection.execute(update(Cve).values(**values))


def test_refuses_to_run_during_another_import(migrated_engine):
    with migrated_engine.begin() as connection:
        acquire_lock(connection)
        with pytest.raises(AlreadyRunningError):
            save_epss(migrated_engine, feed(), now=NOW)


@pytest.mark.parametrize(
    ("outcome", "exit_code"),
    [(EpssResult(1, 1, 0), 0), (AlreadyRunningError(), 0), (EpssError("bad file"), 1)],
)
def test_exit_codes(monkeypatch, outcome, exit_code):
    def fake_save(*args, **kwargs):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setenv("DATABASE_URL", "postgresql://unused@localhost/unused")
    monkeypatch.setattr(ingest_epss, "fetch_epss", feed)
    monkeypatch.setattr(ingest_epss, "save_epss", fake_save)
    assert main() == exit_code
