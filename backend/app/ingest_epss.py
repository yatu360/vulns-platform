"""Updates the EPSS scores of the CVEs already stored: python -m app.ingest_epss"""

import logging
import sys
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import Connection, Engine, func, select, text

from app.epss import EpssFeed, fetch_epss
from app.feeds import lock_and_check_date, run_import
from app.ingest import advance_watermark
from app.models import Cve

logger = logging.getLogger(__name__)

SOURCE = "epss"

# Rounded to the columns' precision first, so that unchanged scores compare as equal.
# A CVE that isn't in the feed gets nulls: its score is unknown, not zero.
UPDATE_SCORES = text("""
    UPDATE cves
    SET epss_probability = latest.probability,
        epss_percentile = latest.percentile,
        epss_date = latest.score_date,
        updated_at = now()
    FROM (
        SELECT cves.id,
               feed.probability::numeric(6, 5) AS probability,
               feed.percentile::numeric(6, 5) AS percentile,
               CASE WHEN feed.cve_id IS NOT NULL THEN CAST(:score_date AS date) END AS score_date
        FROM cves
        LEFT JOIN unnest(
            CAST(:cve_ids AS text[]),
            CAST(:probabilities AS numeric[]),
            CAST(:percentiles AS numeric[])
        ) AS feed (cve_id, probability, percentile) ON feed.cve_id = cves.cve_id
    ) AS latest
    WHERE latest.id = cves.id
      AND (cves.epss_probability, cves.epss_percentile, cves.epss_date)
          IS DISTINCT FROM (latest.probability, latest.percentile, latest.score_date)
""")


@dataclass(frozen=True)
class EpssResult:
    updated: int
    scored: int
    unknown: int


def save_epss(engine: Engine, feed: EpssFeed, *, now: datetime) -> EpssResult:
    """Apply a feed to every stored CVE, in one transaction."""
    updated = 0
    with engine.begin() as connection:
        if lock_and_check_date(connection, SOURCE, feed.scored_at, now=now):
            updated = _update_scores(connection, feed)
            advance_watermark(connection, SOURCE, feed.scored_at)
        total, scored = connection.execute(
            select(func.count(), func.count(Cve.epss_probability)).select_from(Cve)
        ).one()
    return EpssResult(updated=updated, scored=scored, unknown=total - scored)


def _update_scores(connection: Connection, feed: EpssFeed) -> int:
    return connection.execute(
        UPDATE_SCORES,
        {
            "score_date": feed.scored_at.date(),
            "cve_ids": list(feed.scores),
            "probabilities": [probability for probability, _ in feed.scores.values()],
            "percentiles": [percentile for _, percentile in feed.scores.values()],
        },
    ).rowcount


def import_epss(engine: Engine) -> EpssResult:
    feed = fetch_epss()
    logger.info("Downloaded %d EPSS scores from %s", len(feed.scores), feed.scored_at)
    return save_epss(engine, feed, now=datetime.now(UTC))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    sys.exit(run_import(import_epss))
