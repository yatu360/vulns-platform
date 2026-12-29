import re
from decimal import Decimal, localcontext
from pathlib import Path

import pytest

from app.risk import (
    FORMULA_VERSION,
    Priority,
    RiskInputs,
    RiskScore,
    classify_priority,
    score_risk,
)

DOCS = (Path(__file__).resolve().parents[2] / "docs" / "risk-scoring.md").read_text()


def risk(cvss, epss, kev):
    return score_risk(
        RiskInputs(
            cvss_score=None if cvss is None else Decimal(cvss),
            epss_probability=None if epss is None else Decimal(epss),
            known_exploited=kev,
        )
    )


def documented_examples():
    section = DOCS.split("## Examples")[1].split("\n## ")[0]
    rows = [line.strip("|").split("|") for line in section.splitlines() if line.startswith("|")]
    for cvss, epss, kev, score, priority, missing in rows[2:]:
        cvss, epss = (None if v.strip() == "unknown" else v.strip() for v in (cvss, epss))
        kev = {"yes": True, "no": False, "unknown": None}[kev.strip()]
        score = None if score.strip() == "none" else Decimal(score.strip())
        priority = None if priority.strip() == "unknown" else Priority(priority.strip())
        yield cvss, epss, kev, score, priority, tuple(re.findall(r"\w+", missing))


EXAMPLES = list(documented_examples())


def test_documented_examples_were_found():
    assert len(EXAMPLES) == 16


@pytest.mark.parametrize(("cvss", "epss", "kev", "score", "priority", "missing"), EXAMPLES)
def test_documented_examples(cvss, epss, kev, score, priority, missing):
    result = risk(cvss, epss, kev)
    assert result == RiskScore(score=score, missing=missing, version="1.0")
    assert result.priority == priority


def test_documented_version_is_current():
    assert f"Formula version **{FORMULA_VERSION}**" in DOCS


def test_scores_stay_within_bounds():
    for cvss in range(0, 101, 5):
        for epss in range(0, 101, 5):
            for kev in (True, False, None):
                score = risk(Decimal(cvss) / 10, Decimal(epss) / 100, kev).score
                assert (80 if kev else 0) <= score <= 100


def test_zero_is_not_treated_as_missing():
    assert risk("0", "0", False).missing == ()
    assert risk("0", "0", False).score < risk("0", None, False).score
    assert risk("0", "0", False).score < risk(None, "0", False).score


def test_result_does_not_depend_on_the_callers_decimal_settings():
    expected = risk("9.8", "0.12345", True)
    with localcontext() as context:
        context.prec = 2
        assert risk("9.8", "0.12345", True) == expected


@pytest.mark.parametrize(
    ("cvss", "epss"), [("-0.1", "0"), ("10.1", "0"), ("NaN", "0"), ("0", "-0.1"), ("0", "1.1")]
)
def test_out_of_range_inputs_are_rejected(cvss, epss):
    with pytest.raises(ValueError, match="must be between"):
        risk(cvss, epss, False)


@pytest.mark.parametrize(
    ("score", "priority"),
    [
        ("0.0", "low"),
        ("39.9", "low"),
        ("40.0", "medium"),
        ("59.9", "medium"),
        ("60.0", "high"),
        ("79.9", "high"),
        ("80.0", "critical"),
        ("100.0", "critical"),
        (None, None),
    ],
)
def test_priority_boundaries(score, priority):
    assert classify_priority(None if score is None else Decimal(score)) == priority


@pytest.mark.parametrize("score", ["-0.1", "100.1", "NaN"])
def test_impossible_scores_have_no_priority(score):
    with pytest.raises(ValueError, match="must be between"):
        classify_priority(Decimal(score))


def test_priority_agrees_with_the_rounded_score():
    # 50 x 0.7999 + 0 = 39.995, which is shown as 40.0.
    result = risk("7.999", "0", False)
    assert (result.score, result.priority) == (Decimal("40.0"), Priority.MEDIUM)


@pytest.mark.parametrize("cvss", ["0", "10", None])
@pytest.mark.parametrize("epss", ["0", "1", None])
def test_known_exploited_is_always_critical(cvss, epss):
    assert risk(cvss, epss, True).priority == Priority.CRITICAL


def test_priority_is_not_cvss_severity():
    assert risk("9.8", "0.003", False).priority == Priority.MEDIUM
