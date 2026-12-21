"""FastAPI entrypoint for the Sovereign AI & Industrial Vision Gateway."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Query
from fastapi.responses import PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest
from pydantic import BaseModel
from sqlalchemy.orm import Session

from services.gateway.auth import AuthenticatedActor, get_current_actor
from services.gateway.config import GatewaySettings, get_settings
from services.gateway.db import get_db, record_audit_event, reset_db_manager
from services.gateway.errors import register_exception_handlers
from services.gateway.opa_client import ComplianceReport, build_compliance_report
from services.gateway.pii_redactor import PIIRedactor, RedactionResult, get_pii_redactor

REQUEST_COUNTER = Counter(
    "sovereign_gateway_requests_total",
    "Total authenticated requests handled by the Sovereign AI Gateway",
    ["endpoint", "decision"],
)


class HealthResponse(BaseModel):
    """Health and readiness probe payload."""

    status: str
    service: str
    version: str


class RedactRequest(BaseModel):
    """Request body for standalone Presidio PII redaction."""

    text: str
    language: str = "auto"


class WhoAmIResponse(BaseModel):
    """Sanitized actor identity & compliance context returned by /api/v1/auth/whoami."""

    actor_pseudonym: str
    tenant_id: str
    groups: list[str]
    clearance_level: str
    roles: list[str]
    audit_event_id: str


def create_app(settings: GatewaySettings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        db_manager = reset_db_manager(resolved_settings)
        db_manager.init_schema()
        yield

    application = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        lifespan=lifespan,
    )
    application.dependency_overrides[get_settings] = lambda: resolved_settings
    register_exception_handlers(application)

    @application.get("/healthz", response_model=HealthResponse, tags=["health"])
    def healthz() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service=resolved_settings.app_name,
            version=resolved_settings.app_version,
        )

    @application.get("/readyz", response_model=HealthResponse, tags=["health"])
    def readyz() -> HealthResponse:
        return HealthResponse(
            status="ready",
            service=resolved_settings.app_name,
            version=resolved_settings.app_version,
        )

    @application.get("/metrics", tags=["observability"])
    def metrics() -> PlainTextResponse:
        return PlainTextResponse(
            generate_latest().decode("utf-8"),
            media_type=CONTENT_TYPE_LATEST,
        )

    @application.get("/api/v1/auth/whoami", response_model=WhoAmIResponse, tags=["auth"])
    def whoami(
        actor: Annotated[AuthenticatedActor, Depends(get_current_actor)],
        db: Annotated[Session, Depends(get_db)],
    ) -> WhoAmIResponse:
        audit_event = record_audit_event(
            db,
            tenant_id=actor.tenant_id,
            actor_pseudonym=actor.actor_pseudonym,
            action="auth.whoami",
            policy_decision="allow",
            control_ids=["ISO27001:A.5.15", "DSGVO:Art.32"],
            pii_entities_redacted=0,
        )
        REQUEST_COUNTER.labels(endpoint="/api/v1/auth/whoami", decision="allow").inc()
        return WhoAmIResponse(
            actor_pseudonym=actor.actor_pseudonym,
            tenant_id=actor.tenant_id,
            groups=actor.groups,
            clearance_level=actor.clearance_level,
            roles=actor.roles,
            audit_event_id=audit_event.event_id,
        )

    @application.post("/api/v1/privacy/redact", response_model=RedactionResult, tags=["privacy"])
    def redact_pii(
        payload: RedactRequest,
        actor: Annotated[AuthenticatedActor, Depends(get_current_actor)],
        db: Annotated[Session, Depends(get_db)],
        redactor: Annotated[PIIRedactor, Depends(get_pii_redactor)],
    ) -> RedactionResult:
        result = redactor.redact(payload.text, language=payload.language)
        record_audit_event(
            db,
            tenant_id=actor.tenant_id,
            actor_pseudonym=actor.actor_pseudonym,
            action="privacy.redact",
            policy_decision="allow",
            control_ids=["DSGVO:Art.5", "DSGVO:Art.32", "ISO27701:B.7.4"],
            pii_entities_redacted=result.entities_redacted,
        )
        REQUEST_COUNTER.labels(endpoint="/api/v1/privacy/redact", decision="allow").inc()
        return result

    @application.get(
        "/api/v1/compliance/report",
        response_model=ComplianceReport,
        tags=["compliance"],
    )
    def compliance_report(
        actor: Annotated[AuthenticatedActor, Depends(get_current_actor)],
        db: Annotated[Session, Depends(get_db)],
        framework: Annotated[str, Query()] = "all",
    ) -> ComplianceReport:
        report = build_compliance_report(framework=framework)
        record_audit_event(
            db,
            tenant_id=actor.tenant_id,
            actor_pseudonym=actor.actor_pseudonym,
            action="compliance.report",
            policy_decision="allow",
            control_ids=[c.control_id for c in report.controls],
            pii_entities_redacted=0,
        )
        REQUEST_COUNTER.labels(endpoint="/api/v1/compliance/report", decision="allow").inc()
        return report

    return application


app = create_app()
