"""Imports new and modified CVEs from NVD: python -m app.ingest [--since YYYY-MM-DD]"""

import argparse
import logging
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import Connection, Engine, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from app.config import Settings
from app.db import create_db_engine
from app.models import IngestionState
from app.normalise import NormalisationError, NormalisedCve, normalise_cve
from app.nvd import NvdClient, NvdError
from app.store import upsert_cves

logger = logging.getLogger(__name__)

SOURCE = "nvd"
FIRST_RUN_LOOKBACK = timedelta(days=30)
# Each window is committed separately, so an interrupted run resumes from the last one.
WINDOW = timedelta(days=7)
# Re-read a little before the watermark, in case NVD published a change late.
OVERLAP = timedelta(hours=2)
LOCK_ID = 7_316_001  # arbitrary, but must be unique among this database's advisory locks


class AlreadyRunningError(Exception):
    """Another import holds the lock."""


@dataclass
class IngestResult:
    inserted: int = 0
    updated: int = 0
    skipped: int = 0
    failed: int = 0


def ingest(
    engine: Engine, client: NvdClient, *, now: datetime, since: datetime | None = None
) -> IngestResult:
    """Import CVEs modified since the last successful run, or since `since` if that is earlier.

    The watermark moves only past windows in which every record was processed. After a failed
    record, later windows are still saved but the next run starts again from the failure.
    """
    result = IngestResult()
    with engine.connect() as lock_connection, lock_connection.begin():
        acquire_lock(lock_connection)
        with engine.connect() as connection:
            start = _start_time(connection, now, since)

        logger.info("Importing CVEs modified from %s to %s", start, now)
        for window_start, window_end in _windows(start, now):
            cves, failed = _download(client, window_start, window_end)
            result.failed += failed

            with engine.begin() as connection:
                saved = upsert_cves(connection, cves)
                if result.failed == 0:
                    advance_watermark(connection, SOURCE, window_end)

            result.inserted += saved.inserted
            result.updated += saved.updated
            result.skipped += saved.skipped
            logger.info(
                "Saved up to %s: %d inserted, %d updated, %d skipped, %d failed",
                window_end,
                saved.inserted,
                saved.updated,
                saved.skipped,
                failed,
            )
    return result


def acquire_lock(connection: Connection) -> None:
    # A transaction lock, unlike a session lock, is safe through Neon's connection pooler.
    # The transaction stays idle during downloads, so allow more than the server's default.
    connection.execute(text("SET LOCAL idle_in_transaction_session_timeout = '1h'"))
    if not connection.scalar(select(func.pg_try_advisory_xact_lock(LOCK_ID))):
        raise AlreadyRunningError


def _start_time(connection: Connection, now: datetime, since: datetime | None) -> datetime:
    watermark = connection.scalar(
        select(IngestionState.watermark).where(IngestionState.source == SOURCE)
    )
    if watermark is None:
        return since or now - FIRST_RUN_LOOKBACK
    # Starting after the watermark would leave a gap that no later run would fill.
    return min(watermark - OVERLAP, since or watermark)


def _windows(start: datetime, end: datetime) -> Iterator[tuple[datetime, datetime]]:
    while start < end:
        window_end = min(start + WINDOW, end)
        yield start, window_end
        start = window_end


def _download(
    client: NvdClient, start: datetime, end: datetime
) -> tuple[list[NormalisedCve], int]:
    cves = []
    failed = 0
    for record in client.iter_cves(start, end):
        try:
            cves.append(normalise_cve(record))
        except NormalisationError as error:
            failed += 1
            logger.error("Skipping a record that can't be converted: %s", error)
    return cves, failed


def advance_watermark(connection: Connection, source: str, watermark: datetime) -> None:
    statement = insert(IngestionState).values(source=source, watermark=watermark)
    connection.execute(
        statement.on_conflict_do_update(
            index_elements=[IngestionState.source],
            # An import of older CVEs must not move the watermark back.
            set_={
                "watermark": func.greatest(IngestionState.watermark, statement.excluded.watermark),
                "updated_at": func.now(),
            },
        )
    )


def _utc_date(value: str) -> datetime:
    date = datetime.fromisoformat(value)
    return date.replace(tzinfo=UTC) if date.tzinfo is None else date.astimezone(UTC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Import new and modified CVEs from NVD.")
    parser.add_argument(
        "--since",
        type=_utc_date,
        metavar="YYYY-MM-DD",
        help="also import CVEs modified since this UTC date (default: continue from the last "
        f"run, or {FIRST_RUN_LOOKBACK.days} days back on the first)",
    )
    since = parser.parse_args(argv).since
    now = datetime.now(UTC)
    if since and since >= now:
        parser.error("--since must be in the past")

    settings = Settings()
    engine = create_db_engine(settings)
    try:
        with NvdClient.from_settings(settings) as client:
            result = ingest(engine, client, now=now, since=since)
    except AlreadyRunningError:
        logger.warning("Another import is already running; nothing to do")
        return 0
    except (NvdError, SQLAlchemyError) as error:
        logger.error("Import stopped; the next run will resume from the last saved point: %s", error)
        return 1
    finally:
        engine.dispose()

    logger.info(
        "Finished: %d inserted, %d updated, %d skipped, %d failed",
        result.inserted,
        result.updated,
        result.skipped,
        result.failed,
    )
    return 1 if result.failed else 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    sys.exit(main())
