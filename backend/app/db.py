from sqlalchemy import Engine, MetaData, create_engine, make_url
from sqlalchemy.orm import DeclarativeBase

from app.config import Settings


class Base(DeclarativeBase):
    # Named constraints let migrations drop or alter them reliably.
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )


def create_db_engine(settings: Settings) -> Engine:
    """Create an engine from DATABASE_URL. No connection is opened until it is used."""
    if settings.database_url is None:
        raise RuntimeError("DATABASE_URL is not set")

    url = make_url(settings.database_url.get_secret_value())
    if url.drivername in ("postgres", "postgresql"):
        # Neon supplies a plain postgresql:// URL; select the installed driver.
        url = url.set(drivername="postgresql+psycopg")

    # Neon suspends idle databases, so check pooled connections before reusing them.
    return create_engine(url, pool_pre_ping=True)
