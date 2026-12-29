from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    ARRAY,
    BigInteger,
    CheckConstraint,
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
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
