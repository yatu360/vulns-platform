"""Downloads CISA's Known Exploited Vulnerabilities catalogue.

https://www.cisa.gov/known-exploited-vulnerabilities-catalog
"""

import json
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from app.feeds import FeedError, download
from app.normalise import CVE_ID

FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


@dataclass(frozen=True)
class KevEntry:
    date_added: date
    due_date: date | None


@dataclass(frozen=True)
class KevCatalogue:
    version: str
    released_at: datetime
    entries: dict[str, KevEntry]


def fetch_kev(**options: Any) -> KevCatalogue:
    return parse_kev(download(FEED_URL, **options))


def parse_kev(content: bytes) -> KevCatalogue:
    """Parse the JSON catalogue.

    A CVE missing from it is treated as not known to be exploited, so anything that suggests
    entries are missing or unreadable rejects the whole file.
    """
    try:
        data = json.loads(content)
        version = data["catalogVersion"]
        released_at = datetime.fromisoformat(data["dateReleased"])
        count = data["count"]
        items = data["vulnerabilities"]
        entries = {item["cveID"]: _entry(item) for item in items}
    except (ValueError, KeyError, TypeError) as error:
        raise FeedError(
            f"The KEV catalogue has an unexpected format ({type(error).__name__}: {error})"
        ) from error

    if not isinstance(version, str) or not version:
        raise FeedError("The KEV catalogue has no version")
    if not entries or not count == len(items) == len(entries):
        raise FeedError(
            f"The KEV catalogue is incomplete or has duplicates: it declares {count} entries "
            f"and has {len(items)}, for {len(entries)} CVEs"
        )
    if released_at.tzinfo is None:
        released_at = released_at.replace(tzinfo=UTC)
    return KevCatalogue(version, released_at.astimezone(UTC), entries)


def _entry(item: dict[str, Any]) -> KevEntry:
    if not CVE_ID.fullmatch(item["cveID"]):
        raise ValueError(f"invalid CVE ID {item['cveID']!r}")
    due_date = item.get("dueDate")
    return KevEntry(
        date_added=date.fromisoformat(item["dateAdded"]),
        due_date=date.fromisoformat(due_date) if due_date else None,
    )
