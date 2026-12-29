import json
from dataclasses import fields
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest

from app.models import Cve
from app.normalise import NormalisationError, NormalisedCve, normalise_cve

# Real NVD records, chosen to cover the variations NVD sends.
RECORDS = json.loads((Path(__file__).parent / "fixtures" / "nvd_cves.json").read_text())

MINIMAL = {
    "id": "CVE-2026-0001",
    "published": "2026-01-01T10:00:00.123",
    "lastModified": "2026-01-02T10:00:00.456",
}


def metric(score, type="Secondary", vector="V"):
    return {"type": type, "cvssData": {"baseScore": score, "vectorString": vector}}


def test_fields_match_the_model():
    from_elsewhere = {"id", "created_at", "updated_at"}
    from_elsewhere |= {"epss_probability", "epss_percentile", "epss_date"}
    from_elsewhere |= {"known_exploited", "kev_date_added", "kev_due_date", "kev_catalog_version"}
    assert {field.name for field in fields(NormalisedCve)} == {
        column.name for column in Cve.__table__.columns
    } - from_elsewhere


def test_newest_cvss_version_and_all_cwes_are_used():
    cve = normalise_cve(RECORDS["several_cvss_versions"])

    assert cve.cve_id == "CVE-2026-155295"
    assert cve.vuln_status == "Deferred"
    assert cve.description.startswith("A security vulnerability has been detected in TOTOLINK")
    assert (cve.cvss_version, cve.cvss_score) == ("4.0", Decimal("9.3"))
    assert cve.cvss_vector.startswith("CVSS:4.0/")
    assert cve.cwe_ids == ["CWE-287", "CWE-306"]
    assert cve.published_at == datetime(2026, 12, 18, 11, 17, 57, 683000, tzinfo=UTC)
    assert cve.last_modified_at == datetime(2026, 12, 18, 11, 17, 57, 960000, tzinfo=UTC)
    assert cve.source_references[0] == {
        "url": "https://vuldb.com/cve/CVE-2026-155295",
        "source": "cna@vuldb.com",
        "tags": [],
    }


def test_cvss_v2_is_the_fallback_and_placeholder_cwes_are_dropped():
    record = RECORDS["cvss_v2_only_without_cwe"]
    cve = normalise_cve(record)

    assert (cve.cvss_version, cve.cvss_score) == ("2.0", Decimal("7.8"))
    assert cve.cwe_ids == []
    assert cve.description.startswith("Unspecified vulnerability")  # not the Spanish text
    assert len(cve.source_references) == len(record["references"])
    assert cve.source_references[0]["tags"] == ["Patch", "Vendor Advisory"]


def test_primary_score_is_preferred_within_a_version():
    cve = normalise_cve(RECORDS["primary_after_secondary"])
    assert (cve.cvss_version, cve.cvss_score) == ("3.1", Decimal("7.8"))


def test_rejected_cves_are_kept_with_their_status():
    cve = normalise_cve(RECORDS["rejected"])
    assert cve.vuln_status == "Rejected"
    assert cve.description.startswith("Rejected reason:")
    assert (cve.cvss_version, cve.cvss_score, cve.cvss_vector) == (None, None, None)


def test_missing_optional_fields():
    assert normalise_cve(MINIMAL) == NormalisedCve(
        cve_id="CVE-2026-0001",
        vuln_status=None,
        description=None,
        cvss_version=None,
        cvss_score=None,
        cvss_vector=None,
        cwe_ids=[],
        source_references=[],
        published_at=datetime(2026, 1, 1, 10, 0, 0, 123000, tzinfo=UTC),
        last_modified_at=datetime(2026, 1, 2, 10, 0, 0, 456000, tzinfo=UTC),
    )


@pytest.mark.parametrize(
    "descriptions", [[], [{"lang": "es", "value": "Hola"}], [{"lang": "en", "value": " "}]]
)
def test_no_usable_english_description(descriptions):
    assert normalise_cve({**MINIMAL, "descriptions": descriptions}).description is None


def test_metrics_without_a_score_are_skipped_but_zero_is_a_score():
    metrics = {
        "cvssMetricV40": [{"type": "Primary", "cvssData": {}}],
        "cvssMetricV31": [metric(0.0)],
        "cvssMetricV2": [metric(5.0)],
    }
    cve = normalise_cve({**MINIMAL, "metrics": metrics})
    assert (cve.cvss_version, cve.cvss_score) == ("3.1", Decimal("0.0"))


def test_repeated_cwes_are_listed_once():
    weaknesses = [
        {"description": [{"lang": "en", "value": "CWE-79"}]},
        {"description": [{"lang": "en", "value": "CWE-79"}, {"lang": "en", "value": "CWE-20"}]},
    ]
    assert normalise_cve({**MINIMAL, "weaknesses": weaknesses}).cwe_ids == ["CWE-79", "CWE-20"]


def test_dates_with_an_offset_are_converted_to_utc():
    cve = normalise_cve({**MINIMAL, "published": "2026-01-01T10:00:00+02:00"})
    assert cve.published_at == datetime(2026, 1, 1, 8, tzinfo=UTC)
    assert cve.published_at.tzinfo is UTC


@pytest.mark.parametrize(
    "change",
    [{"id": None}, {"id": "CVE-26-1"}, {"published": None}, {"lastModified": "yesterday"}],
)
def test_records_without_an_id_or_dates_are_errors(change):
    with pytest.raises(NormalisationError):
        normalise_cve({**MINIMAL, **change})
