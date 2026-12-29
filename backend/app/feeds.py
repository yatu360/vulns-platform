"""Shared by sources that publish their whole dataset as one file, such as EPSS and CISA KEV."""

import logging
import time
from collections.abc import Callable
from datetime import datetime, timedelta

import httpx2
from sqlalchemy import Connection, Engine, select
from sqlalchemy.exc import SQLAlchemyError

from app.config import Settings
from app.db import create_db_engine
from app.ingest import AlreadyRunningError, acquire_lock
from app.models import IngestionState

logger = logging.getLogger(__name__)

RETRY_STATUSES = {429, 500, 502, 503, 504}
RETRY_DELAYS = (5.0, 15.0, 45.0)


class FeedError(Exception):
    """The feed couldn't be downloaded, or its contents can't be trusted."""


def download(
    url: str,
    *,
    transport: httpx2.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> bytes:
    with httpx2.Client(timeout=60.0, follow_redirects=True, transport=transport) as http:
        for delay in (*RETRY_DELAYS, None):
            try:
                response = http.get(url)
            except httpx2.TransportError as error:
                failure = type(error).__name__
            else:
                if response.status_code == 200:
                    return response.content
                failure = f"HTTP {response.status_code}"
                if response.status_code not in RETRY_STATUSES:
                    break
            if delay is not None:
                logger.warning("Download failed (%s); retrying in %.0fs", failure, delay)
                sleep(delay)
    raise FeedError(f"Download failed ({failure}): {url}")


def lock_and_check_date(
    connection: Connection, source: str, published_at: datetime, *, now: datetime
) -> bool:
    """Take the import lock and return whether the feed is at least as recent as the saved one.

    The same feed should be applied again, as CVEs may have been added since.
    """
    if published_at > now + timedelta(days=1):
        # Saving this date would make every correct feed after it look out of date.
        raise FeedError(f"The feed's date is in the future ({published_at})")

    acquire_lock(connection)
    saved = connection.scalar(
        select(IngestionState.watermark).where(IngestionState.source == source)
    )
    if saved and published_at < saved:
        logger.warning("Ignoring the feed from %s; %s is already saved", published_at, saved)
        return False
    return True


def run_import(import_feed: Callable[[Engine], object]) -> int:
    """Run an import against DATABASE_URL and return the process exit code."""
    engine = create_db_engine(Settings())
    try:
        result = import_feed(engine)
    except AlreadyRunningError:
        logger.warning("Another import is already running; nothing to do")
        return 0
    except (FeedError, SQLAlchemyError) as error:
        # The full text of a database error would include every value in the feed.
        reason = getattr(error, "orig", None) or error
        logger.error("Import failed; the saved data is unchanged: %s", reason)
        return 1
    finally:
        engine.dispose()

    logger.info("Finished: %s", result)
    return 0
