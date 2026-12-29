"""Downloads EPSS scores from FIRST's daily feed (https://www.first.org/epss/data_stats)."""

import csv
import gzip
import re
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from app.feeds import FeedError, download
from app.normalise import CVE_ID

# Redirects to the newest daily file, which holds a score for every published CVE.
FEED_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
COLUMNS = ["cve", "epss", "percentile"]


@dataclass(frozen=True)
class EpssFeed:
    scored_at: datetime
    # Probability and percentile by CVE ID, both from 0 to 1.
    scores: dict[str, tuple[Decimal, Decimal]]


def fetch_epss(**options: Any) -> EpssFeed:
    return parse_epss(download(FEED_URL, **options))


def parse_epss(content: bytes) -> EpssFeed:
    """Parse the gzipped CSV. One invalid row rejects the whole file, as it is a single snapshot."""
    try:
        lines = gzip.decompress(content).decode("utf-8").splitlines()
    except (OSError, EOFError, zlib.error, UnicodeDecodeError) as error:
        raise FeedError("The EPSS file is corrupt or incomplete") from error

    # The first line looks like: #model_version:v2026.06.15,score_date:2026-12-28T12:00:19Z
    scored_at = _score_date(lines[0] if lines else "")
    rows = csv.reader(lines[1:])
    if next(rows, None) != COLUMNS:
        raise FeedError("The EPSS file has unexpected columns")

    scores: dict[str, tuple[Decimal, Decimal]] = {}
    for row in rows:
        if len(row) != len(COLUMNS) or not CVE_ID.fullmatch(row[0]):
            raise FeedError(f"The EPSS file has an invalid row: {row}")
        if row[0] in scores:
            raise FeedError(f"The EPSS file lists {row[0]} twice")
        scores[row[0]] = (_fraction(row, 1), _fraction(row, 2))
    if not scores:
        raise FeedError("The EPSS file has no scores")
    return EpssFeed(scored_at, scores)


def _score_date(line: str) -> datetime:
    match = re.search(r"score_date:([^,]+)", line) if line.startswith("#") else None
    try:
        date = datetime.fromisoformat(match[1].strip()) if match else None
    except ValueError:
        date = None
    if date is None:
        raise FeedError("The EPSS file has no valid score date")
    return date.replace(tzinfo=UTC) if date.tzinfo is None else date.astimezone(UTC)


def _fraction(row: list[str], index: int) -> Decimal:
    try:
        value = Decimal(row[index])
    except InvalidOperation:
        value = None
    if value is None or not value.is_finite() or not 0 <= value <= 1:
        raise FeedError(f"The EPSS file has an invalid {COLUMNS[index]} for {row[0]}")
    return value
