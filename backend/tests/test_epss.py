import gzip
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal

import httpx2
import pytest
from sqlalchemy import select, update

from app.epss import FEED_URL, EpssFeed, fetch_epss, parse_epss
from app.feeds import FeedError
from app.ingest_epss import EpssResult, save_epss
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


def test_follows_the_redirect_and_parses_the_daily_file():
    requests = []

    def handle(request):
        requests.append(str(request.url))
        if len(requests) == 1:
            return httpx2.Response(302, headers={"location": "epss_scores-2026-12-28.csv.gz"})
        return httpx2.Response(200, content=gzip.compress(FILE.encode()))

    result = fetch_epss(transport=httpx2.MockTransport(handle))

    assert requests == [FEED_URL, FEED_URL.replace("current", "2026-12-28")]
    assert result == EpssFeed(
        SCORED_AT,
        {
            "CVE-1999-0001": (Decimal("0.04753"), Decimal("0.92363")),
            "CVE-1999-0002": (Decimal("0.27858"), Decimal("0.98195")),
        },
    )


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
    with pytest.raises(FeedError):
        parse_epss(gzip.compress(text.encode()))


@pytest.mark.parametrize("content", [b"<html>", gzip.compress(FILE.encode())[:-10]])
def test_corrupt_or_truncated_downloads_are_rejected(content):
    with pytest.raises(FeedError, match="corrupt"):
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
