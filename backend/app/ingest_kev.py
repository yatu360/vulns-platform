"""Flags the stored CVEs that are in CISA's KEV catalogue: python -m app.ingest_kev"""

import logging
import sys
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import Engine, func, select, text

from app.feeds import lock_and_check_date, run_import
from app.ingest import advance_watermark
from app.kev import KevCatalogue, fetch_kev
from app.models import Cve

logger = logging.getLogger(__name__)

SOURCE = "kev"

# Every stored CVE is compared with the catalogue, so those not in it become false, not null.
UPDATE_FLAGS = text("""
    UPDATE cves
    SET known_exploited = latest.known_exploited,
        kev_date_added = latest.date_added,
        kev_due_date = latest.due_date,
        kev_catalog_version = :version,
        updated_at = now()
    FROM (
        SELECT cves.id,
               kev.cve_id IS NOT NULL AS known_exploited,
               kev.date_added,
               kev.due_date
        FROM cves
        LEFT JOIN unnest(
            CAST(:cve_ids AS text[]), CAST(:dates_added AS date[]), CAST(:due_dates AS date[])
        ) AS kev (cve_id, date_added, due_date) ON kev.cve_id = cves.cve_id
    ) AS latest
    WHERE latest.id = cves.id
      AND (cves.known_exploited, cves.kev_date_added, cves.kev_due_date, cves.kev_catalog_version)
          IS DISTINCT FROM
          (latest.known_exploited, latest.date_added, latest.due_date, CAST(:version AS text))
""")


@dataclass(frozen=True)
class KevResult:
    updated: int
    known_exploited: int


def save_kev(engine: Engine, catalogue: KevCatalogue, *, now: datetime) -> KevResult:
    """Apply a catalogue to every stored CVE, in one transaction."""
    entries = catalogue.entries
    updated = 0
    with engine.begin() as connection:
        if lock_and_check_date(connection, SOURCE, catalogue.released_at, now=now):
            updated = connection.execute(
                UPDATE_FLAGS,
                {
                    "version": catalogue.version,
                    "cve_ids": list(entries),
                    "dates_added": [entry.date_added for entry in entries.values()],
                    "due_dates": [entry.due_date for entry in entries.values()],
                },
            ).rowcount
            advance_watermark(connection, SOURCE, catalogue.released_at)
        flagged = connection.scalar(
            select(func.count()).select_from(Cve).where(Cve.known_exploited)
        )
    return KevResult(updated=updated, known_exploited=flagged)


def import_kev(engine: Engine) -> KevResult:
    catalogue = fetch_kev()
    logger.info(
        "Downloaded KEV catalogue %s with %d CVEs", catalogue.version, len(catalogue.entries)
    )
    return save_kev(engine, catalogue, now=datetime.now(UTC))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    sys.exit(run_import(import_kev))
