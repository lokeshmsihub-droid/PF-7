from contextvars import ContextVar
from typing import Generator, Optional
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from app.core.config import settings

# Construct the SQLAlchemy engine
# pool_pre_ping=True helps detect disconnected database connections
engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    echo=False
)

# Session factory for generating independent database session instances
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

# Optional session override (used in transactional test fixtures)
_session_override: ContextVar[Optional[Session]] = ContextVar("db_session_override", default=None)


def get_active_session() -> tuple[Session, bool]:
    """Return active overridden session (owned=False) or a new SessionLocal (owned=True)."""
    override = _session_override.get()
    if override is not None:
        return override, False
    return SessionLocal(), True


def get_db() -> Generator[Session, None, None]:
    """Dependency generator to retrieve DB session context."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
