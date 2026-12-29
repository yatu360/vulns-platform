from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    ARRAY,
    BigInteger,
    CheckConstraint,
    Date,
    DateTime,
    Identity,
    Numeric,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class Cve(Base):
    __tablename__ = "cves"
    __table_args__ = (
        CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'", name="cve_id_format"),
        CheckConstraint("cvss_score BETWEEN 0 AND 10", name="cvss_score_range"),
        CheckConstraint("epss_probability BETWEEN 0 AND 1", name="epss_probability_range"),
        CheckConstraint("epss_percentile BETWEEN 0 AND 1", name="epss_percentile_range"),
        CheckConstraint(
            "num_nulls(epss_probability, epss_percentile, epss_date) IN (0, 3)",
            name="epss_all_or_none",
        ),
        CheckConstraint(
            "(known_exploited IS TRUE) = (kev_date_added IS NOT NULL) "
            "AND (known_exploited IS TRUE OR kev_due_date IS NULL)",
            name="kev_dates_match_flag",
        ),
        CheckConstraint(
            "(known_exploited IS NULL) = (kev_catalog_version IS NULL)",
            name="kev_version_matches_flag",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    cve_id: Mapped[str] = mapped_column(Text, unique=True)
    # NVD's status, e.g. "Analyzed". "Rejected" CVEs are kept but aren't valid vulnerabilities.
    vuln_status: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text)
    # Null until the CVE has been scored. Scores of different versions aren't comparable.
    cvss_version: Mapped[str | None] = mapped_column(Text)
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cvss_vector: Mapped[str | None] = mapped_column(Text)
    # A CVE can map to several weaknesses, e.g. ["CWE-79", "CWE-80"].
    cwe_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    # NVD's references, as [{"url": ..., "source": ..., "tags": [...]}].
    source_references: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, server_default=text("'[]'")
    )
    # timestamptz: stored in UTC and returned as timezone-aware datetimes.
    # When NVD published and last changed the CVE.
    published_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_modified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # EPSS: the chance of exploitation in the next 30 days, its rank among all CVEs (both 0 to 1)
    # and the day it was calculated. Null means unknown, not zero.
    epss_probability: Mapped[Decimal | None] = mapped_column(Numeric(6, 5))
    epss_percentile: Mapped[Decimal | None] = mapped_column(Numeric(6, 5))
    epss_date: Mapped[date | None] = mapped_column(Date)
    # Whether the CVE is in CISA's Known Exploited Vulnerabilities catalogue. False means it was
    # checked and isn't listed; null means it hasn't been checked yet.
    known_exploited: Mapped[bool | None]
    kev_date_added: Mapped[date | None] = mapped_column(Date)
    # When US federal agencies must have fixed it.
    kev_due_date: Mapped[date | None] = mapped_column(Date)
    # The catalogue release that the values above come from, e.g. "2026.12.28".
    kev_catalog_version: Mapped[str | None] = mapped_column(Text)
    # When our row was created and last changed.
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class IngestionState(Base):
    """How far each source has been imported."""

    __tablename__ = "ingestion_state"

    source: Mapped[str] = mapped_column(Text, primary_key=True)
    # Everything the source changed up to this time has been saved.
    watermark: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # When an import last succeeded, even if the source had nothing new.
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
