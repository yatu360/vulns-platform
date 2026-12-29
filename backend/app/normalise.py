"""Maps raw NVD CVE records to the fields of the `cves` table. Pure: no I/O or database."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
CWE_ID = re.compile(r"CWE-[0-9]+")

# Newest first. Scores from different versions aren't comparable, so the version is kept too.
CVSS_METRICS = (
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
)


class NormalisationError(ValueError):
    """The record lacks a valid value for a field that every CVE must have."""


@dataclass(frozen=True, kw_only=True)
class NormalisedCve:
    """Field names match the columns of `app.models.Cve`."""

    cve_id: str
    vuln_status: str | None
    description: str | None
    cvss_version: str | None
    cvss_score: Decimal | None
    cvss_vector: str | None
    cwe_ids: list[str]
    source_references: list[dict[str, Any]]
    published_at: datetime
    last_modified_at: datetime


def normalise_cve(record: Mapping[str, Any]) -> NormalisedCve:
    """Convert one raw NVD `cve` object.

    Rejected CVEs are converted like any other, with `vuln_status` set to "Rejected", so that
    an import can update a CVE that was stored before it was rejected.
    """
    cve_id = record.get("id")
    if not isinstance(cve_id, str) or not CVE_ID.fullmatch(cve_id):
        raise NormalisationError(f"Invalid CVE ID: {cve_id!r}")

    version, score, vector = _cvss(record)
    return NormalisedCve(
        cve_id=cve_id,
        vuln_status=record.get("vulnStatus"),
        description=_description(record),
        cvss_version=version,
        cvss_score=score,
        cvss_vector=vector,
        cwe_ids=_cwe_ids(record),
        source_references=_references(record),
        published_at=_date(record, "published"),
        last_modified_at=_date(record, "lastModified"),
    )


def _description(record: Mapping[str, Any]) -> str | None:
    """The English description, or None if there isn't one."""
    for description in record.get("descriptions") or []:
        if description.get("lang") == "en":
            return description.get("value", "").strip() or None
    return None


def _cvss(record: Mapping[str, Any]) -> tuple[str | None, Decimal | None, str | None]:
    """The newest CVSS version available, preferring the primary score within that version."""
    metrics = record.get("metrics") or {}
    for key, version in CVSS_METRICS:
        scored = [m for m in metrics.get(key) or [] if _base_score(m) is not None]
        if scored:
            # min() keeps NVD's order between metrics of the same type.
            best = min(scored, key=lambda metric: metric.get("type") != "Primary")
            return version, Decimal(str(_base_score(best))), best["cvssData"].get("vectorString")
    return None, None, None


def _base_score(metric: Mapping[str, Any]) -> float | None:
    return (metric.get("cvssData") or {}).get("baseScore")


def _cwe_ids(record: Mapping[str, Any]) -> list[str]:
    """Every distinct CWE from any source, without placeholders such as NVD-CWE-noinfo."""
    values = (
        description.get("value", "")
        for weakness in record.get("weaknesses") or []
        for description in weakness.get("description") or []
    )
    return list(dict.fromkeys(value for value in values if CWE_ID.fullmatch(value)))


def _references(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every reference in NVD's order. The same URL can be listed by more than one source."""
    return [
        {
            "url": reference["url"],
            "source": reference.get("source"),
            "tags": list(reference.get("tags") or []),
        }
        for reference in record.get("references") or []
        if reference.get("url")
    ]


def _date(record: Mapping[str, Any], field: str) -> datetime:
    """NVD sends UTC times without an offset."""
    try:
        value = datetime.fromisoformat(record[field])
    except (KeyError, TypeError, ValueError) as error:
        raise NormalisationError(f"{record['id']}: missing or invalid {field}") from error
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
