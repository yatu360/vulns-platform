"""Updates the EPSS scores of the CVEs already stored: python -m app.ingest_epss"""

import logging
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import Connection, Engine, func, select, text
from sqlalchemy.exc import SQLAlchemyError

from app.config import Settings
from app.db import create_db_engine
from app.epss import EpssError, EpssFeed, fetch_epss
from app.ingest import AlreadyRunningError, acquire_lock, advance_watermark
from app.models import Cve, IngestionState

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
    """Apply a feed to every stored CVE, in one transaction.

    A feed older than the last one saved is ignored. The same feed can be applied again, which
    scores any CVEs added since.
    """
    if feed.scored_at > now + timedelta(days=1):
        # Saving this date would make every correct feed after it look out of date.
        raise EpssError(f"The EPSS score date is in the future ({feed.scored_at})")

    with engine.begin() as connection:
        acquire_lock(connection)
        saved = connection.scalar(
            select(IngestionState.watermark).where(IngestionState.source == SOURCE)
        )
        updated = 0
        if saved and feed.scored_at < saved:
            logger.warning("Ignoring EPSS scores from %s; %s is saved", feed.scored_at, saved)
        else:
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


def main() -> int:
    engine = create_db_engine(Settings())
    try:
        feed = fetch_epss()
        logger.info("Downloaded %d EPSS scores from %s", len(feed.scores), feed.scored_at)
        result = save_epss(engine, feed, now=datetime.now(UTC))
    except AlreadyRunningError:
        logger.warning("Another import is already running; nothing to do")
        return 0
    except (EpssError, SQLAlchemyError) as error:
        # Database errors would otherwise include every score in the feed.
        reason = getattr(error, "orig", None) or error
        logger.error("EPSS import failed; the saved scores are unchanged: %s", reason)
        return 1
    finally:
        engine.dispose()

    logger.info(
        "Finished: %d CVEs updated; %d have a score, %d unknown",
        result.updated,
        result.scored,
        result.unknown,
    )
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    sys.exit(main())
