"""Client for the NVD CVE API 2.0 (https://nvd.nist.gov/developers/vulnerabilities)."""

import logging
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Self

import httpx2

from app.config import Settings

logger = logging.getLogger(__name__)

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_PAGE_SIZE = 2000
MAX_DATE_RANGE = timedelta(days=120)

# NVD allows 5 requests per rolling 30 seconds, or 50 with an API key.
REQUEST_INTERVAL = 30 / 5
REQUEST_INTERVAL_WITH_KEY = 30 / 50

# NVD answers 403 as well as 429 when the rate limit is exceeded.
RETRY_STATUSES = {403, 429, 500, 502, 503, 504}
BACKOFF_BASE = 6.0
MAX_BACKOFF = 60.0

DATE_PARAMS = {
    "modified": ("lastModStartDate", "lastModEndDate"),
    "published": ("pubStartDate", "pubEndDate"),
}


class NvdError(Exception):
    """NVD rejected a request, or kept failing after every retry."""


class NvdClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        timeout: float = 30.0,
        max_retries: int = 4,
        page_size: int = MAX_PAGE_SIZE,
        transport: httpx2.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not 1 <= page_size <= MAX_PAGE_SIZE:
            raise ValueError(f"page_size must be between 1 and {MAX_PAGE_SIZE}")
        self._http = httpx2.Client(
            headers={"apiKey": api_key} if api_key else None,
            timeout=timeout,
            transport=transport,
        )
        self._interval = REQUEST_INTERVAL_WITH_KEY if api_key else REQUEST_INTERVAL
        self._max_retries = max_retries
        self._page_size = page_size
        self._sleep = sleep
        self._clock = clock
        self._next_request_at = 0.0

    @classmethod
    def from_settings(cls, settings: Settings) -> Self:
        key = settings.nvd_api_key
        return cls(key.get_secret_value() if key else None)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def iter_cves(
        self,
        start: datetime,
        end: datetime,
        *,
        date_field: Literal["modified", "published"] = "modified",
    ) -> Iterator[dict[str, Any]]:
        """Yield raw NVD `cve` objects modified (or published) between two aware datetimes.

        The bounds are required so that a caller can't download the whole catalogue by
        accident. Records are fetched lazily, one page at a time. A record can appear twice
        if NVD changes during the download, so consumers must tolerate duplicates.
        """
        if start.tzinfo is None or end.tzinfo is None:
            raise ValueError("start and end must be timezone-aware")
        if start >= end:
            raise ValueError("start must be before end")
        return self._iter_windows(start.astimezone(UTC), end.astimezone(UTC), date_field)

    def _iter_windows(
        self, start: datetime, end: datetime, date_field: str
    ) -> Iterator[dict[str, Any]]:
        start_param, end_param = DATE_PARAMS[date_field]
        while start <= end:
            window_end = min(start + MAX_DATE_RANGE, end)
            yield from self._iter_pages(
                {
                    start_param: start.isoformat(timespec="milliseconds"),
                    end_param: window_end.isoformat(timespec="milliseconds"),
                }
            )
            # Both bounds are inclusive and NVD timestamps have millisecond precision.
            start = window_end + timedelta(milliseconds=1)

    def _iter_pages(self, params: dict[str, str]) -> Iterator[dict[str, Any]]:
        index = 0
        previous_total = None
        while True:
            page = self._get({**params, "startIndex": index, "resultsPerPage": self._page_size})
            try:
                total = int(page["totalResults"])
                records = [item["cve"] for item in page["vulnerabilities"]]
            except (KeyError, TypeError, ValueError) as error:
                raise NvdError("NVD returned a response in an unexpected format") from error

            if previous_total is not None and total != previous_total:
                logger.warning(
                    "NVD results changed during download (%s to %s); records may be missed",
                    previous_total,
                    total,
                )
            previous_total = total

            yield from records
            index += len(records)
            if index >= total:
                return
            if not records:
                raise NvdError(f"NVD returned an empty page at {index} of {total} results")

    def _get(self, params: dict[str, str | int]) -> Any:
        for attempt in range(self._max_retries + 1):
            self._wait_for_turn()
            retry_after = None
            try:
                response = self._http.get(API_URL, params=params)
            except httpx2.TransportError as error:
                failure = type(error).__name__
            else:
                if response.status_code == 200:
                    try:
                        return response.json()
                    except ValueError:
                        failure = "invalid JSON"
                else:
                    # NVD explains errors in a header and leaves the body empty.
                    message = response.headers.get("message", "no details given")
                    failure = f"HTTP {response.status_code}: {message}"
                    if response.status_code not in RETRY_STATUSES:
                        raise NvdError(f"NVD rejected the request ({failure})")
                    retry_after = response.headers.get("retry-after")

            if attempt < self._max_retries:
                delay = _retry_delay(attempt, retry_after)
                logger.warning("NVD request failed (%s); retrying in %.0fs", failure, delay)
                self._sleep(delay)

        raise NvdError(f"NVD request failed after {self._max_retries + 1} attempts ({failure})")

    def _wait_for_turn(self) -> None:
        delay = self._next_request_at - self._clock()
        if delay > 0:
            self._sleep(delay)
        self._next_request_at = self._clock() + self._interval


def _retry_delay(attempt: int, retry_after: str | None) -> float:
    if retry_after and retry_after.isdigit():
        return min(float(retry_after), MAX_BACKOFF)
    return min(BACKOFF_BASE * 2**attempt, MAX_BACKOFF)
