"""Saves normalised CVEs to the database."""

from collections.abc import Iterable
from dataclasses import asdict, dataclass, fields
from itertools import batched

from sqlalchemy import Connection, func, literal_column, tuple_
from sqlalchemy.dialects.postgresql import insert

from app.models import Cve
from app.normalise import NormalisedCve

BATCH_SIZE = 1000
SOURCE_COLUMNS = [field.name for field in fields(NormalisedCve) if field.name != "cve_id"]


@dataclass(frozen=True)
class UpsertResult:
    inserted: int
    updated: int
    # Already up to date, or older than the stored or another supplied version.
    skipped: int


def upsert_cves(connection: Connection, cves: Iterable[NormalisedCve]) -> UpsertResult:
    """Insert new CVEs and update existing ones, matched on CVE ID.

    An existing row changes only if the supplied version is at least as recent and differs from
    it. Only the columns that come from NVD are written, so data added by other sources is kept.

    The caller owns the transaction, so the whole call can be committed or rolled back at once.
    """
    supplied = 0
    latest: dict[str, NormalisedCve] = {}
    for cve in cves:
        supplied += 1
        current = latest.get(cve.cve_id)
        if current is None or cve.last_modified_at >= current.last_modified_at:
            latest[cve.cve_id] = cve

    # A consistent order stops concurrent imports from deadlocking on each other's rows.
    ordered = sorted(latest.values(), key=lambda cve: cve.cve_id)
    inserted = updated = 0
    for batch in batched(ordered, BATCH_SIZE):
        for is_new in connection.scalars(_upsert_statement(batch)):
            if is_new:
                inserted += 1
            else:
                updated += 1
    return UpsertResult(inserted, updated, skipped=supplied - inserted - updated)


def _upsert_statement(cves: Iterable[NormalisedCve]):
    table = Cve.__table__
    statement = insert(table).values([asdict(cve) for cve in cves])
    new = statement.excluded
    stored_values = tuple_(*(table.c[name] for name in SOURCE_COLUMNS))
    new_values = tuple_(*(new[name] for name in SOURCE_COLUMNS))
    return statement.on_conflict_do_update(
        index_elements=[table.c.cve_id],
        set_={**{name: new[name] for name in SOURCE_COLUMNS}, "updated_at": func.now()},
        # Equal dates are allowed so that re-importing applies changes to our own mapping rules.
        where=(new.last_modified_at >= table.c.last_modified_at)
        & stored_values.is_distinct_from(new_values),
        # Skipped rows aren't returned. xmax is 0 only for rows this statement inserted.
    ).returning(literal_column("(cves.xmax = 0)"))
