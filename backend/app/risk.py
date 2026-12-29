"""Unified risk score. Pure: no I/O or database. Specified in docs/risk-scoring.md.

A heuristic for deciding what to fix first, not a probability of being exploited.
"""

from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Context, Decimal, localcontext
from enum import StrEnum
from typing import Literal

# Change this whenever the same inputs could give a different result.
FORMULA_VERSION = "1.0"

CVSS_WEIGHT = Decimal(50)
EPSS_WEIGHT = Decimal(50)
# CVEs in the KEV catalogue are scored from KEV_FLOOR to 100, still ordered by their base score.
KEV_FLOOR = Decimal(80)

# Used when only some inputs are missing. The result lists them, so it can be shown as incomplete.
ASSUMED_CVSS = Decimal("5.0")
ASSUMED_EPSS = Decimal("0.005")

RiskInput = Literal["cvss", "epss", "kev"]


class Priority(StrEnum):
    """How soon to fix a CVE. Not the same as CVSS severity, which uses the same words."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# The lowest score of each priority. KEV_FLOOR makes every CVE in the KEV catalogue critical.
PRIORITY_THRESHOLDS = (
    (KEV_FLOOR, Priority.CRITICAL),
    (Decimal(60), Priority.HIGH),
    (Decimal(40), Priority.MEDIUM),
    (Decimal(0), Priority.LOW),
)


@dataclass(frozen=True, kw_only=True)
class RiskInputs:
    """None always means unknown. It is never the same as zero or false."""

    cvss_score: Decimal | None  # 0 to 10, any CVSS version
    epss_probability: Decimal | None  # 0 to 1
    known_exploited: bool | None

    def __post_init__(self) -> None:
        _check_range("cvss_score", self.cvss_score, 10)
        _check_range("epss_probability", self.epss_probability, 1)


@dataclass(frozen=True, kw_only=True)
class RiskScore:
    # 0.0 to 100.0, or None if too little is known to give one.
    score: Decimal | None
    missing: tuple[RiskInput, ...]
    version: str = FORMULA_VERSION

    @property
    def priority(self) -> Priority | None:
        return classify_priority(self.score)


def score_risk(inputs: RiskInputs) -> RiskScore:
    cvss, epss, kev = inputs.cvss_score, inputs.epss_probability, inputs.known_exploited
    values: dict[RiskInput, object] = {"cvss": cvss, "epss": epss, "kev": kev}
    missing = tuple(name for name, value in values.items() if value is None)

    if cvss is None and epss is None and not kev:
        return RiskScore(score=None, missing=missing)

    # A fixed context, so that a caller's decimal settings can't change the result.
    with localcontext(Context(prec=28)):
        cvss = ASSUMED_CVSS if cvss is None else cvss
        epss = ASSUMED_EPSS if epss is None else epss
        # EPSS values are mostly far below 0.1; the square root spreads them out.
        score = CVSS_WEIGHT * cvss / 10 + EPSS_WEIGHT * epss.sqrt()
        if kev:
            score = KEV_FLOOR + (100 - KEV_FLOOR) * score / 100
        return RiskScore(score=score.quantize(Decimal("0.1"), ROUND_HALF_UP), missing=missing)


def classify_priority(score: Decimal | None) -> Priority | None:
    """Return the priority of a rounded score, or None (unknown, not low) if there is no score."""
    if score is None:
        return None
    _check_range("score", score, 100)
    return next(priority for lowest, priority in PRIORITY_THRESHOLDS if score >= lowest)


def _check_range(name: str, value: Decimal | None, maximum: int) -> None:
    if value is not None and not (value.is_finite() and 0 <= value <= maximum):
        raise ValueError(f"{name} must be between 0 and {maximum}, not {value}")
