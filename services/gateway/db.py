"""Database session management and metadata-only audit persistence."""

from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from services.gateway.config import GatewaySettings, get_settings
from services.gateway.models import AuditEvent, Base, Tenant


def create_db_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine configured for SQLite or PostgreSQL."""
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    return create_engine(database_url, future=True, connect_args=connect_args)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Return a bound sessionmaker for synchronous SQLAlchemy operations."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


class DatabaseManager:
    """Holds the active engine and session factory for the gateway."""

    def __init__(self, settings: GatewaySettings) -> None:
        self.engine = create_db_engine(settings.database_url)
        self.session_factory = create_session_factory(self.engine)

    def init_schema(self) -> None:
        """Create all tables if they do not yet exist."""
        Base.metadata.create_all(bind=self.engine)

    def get_session(self) -> Generator[Session, None, None]:
        """Yield a database session and close it deterministically."""
        session = self.session_factory()
        try:
            yield session
        finally:
            session.close()


_default_db_manager: DatabaseManager | None = None


def get_db_manager(settings: GatewaySettings | None = None) -> DatabaseManager:
    """Return singleton DatabaseManager initialized from settings."""
    global _default_db_manager
    if _default_db_manager is None:
        _default_db_manager = DatabaseManager(settings or get_settings())
    return _default_db_manager


def reset_db_manager(settings: GatewaySettings | None = None) -> DatabaseManager:
    """Reset the singleton DatabaseManager (used in tests and app lifespan)."""
    global _default_db_manager
    _default_db_manager = DatabaseManager(settings or get_settings())
    return _default_db_manager


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session."""
    yield from get_db_manager().get_session()


def ensure_tenant(session: Session, tenant_id: str) -> Tenant:
    """Fetch an existing Tenant row or create a default AL3 profile."""
    tenant = session.get(Tenant, tenant_id)
    if tenant is None:
        tenant = Tenant(
            tenant_id=tenant_id,
            tisax_assessment_level="AL3",
            data_classification="confidential",
            retention_days=365,
        )
        session.add(tenant)
        session.flush()
    return tenant


def record_audit_event(
    session: Session,
    *,
    tenant_id: str,
    actor_pseudonym: str,
    action: str,
    policy_decision: str,
    control_ids: list[str] | None = None,
    pii_entities_redacted: int = 0,
) -> AuditEvent:
    """Persist a DSGVO-compliant metadata-only audit event without raw PII."""
    ensure_tenant(session, tenant_id)
    event = AuditEvent(
        tenant_id=tenant_id,
        actor_pseudonym=actor_pseudonym,
        action=action,
        policy_decision=policy_decision,
        control_ids=control_ids or [],
        pii_entities_redacted=pii_entities_redacted,
    )
    session.add(event)
    session.commit()
    session.refresh(event)
    return event
