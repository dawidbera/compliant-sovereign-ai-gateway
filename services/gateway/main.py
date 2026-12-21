"""FastAPI entrypoint for the Sovereign AI & Industrial Vision Gateway."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Query
from fastapi.responses import PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest
from pydantic import BaseModel
from sqlalchemy.orm import Session

from benchmarks.run_benchmark import BenchmarkSuiteReport, load_latest_benchmark_report
from services.gateway.auth import AuthenticatedActor, get_current_actor
from services.gateway.config import GatewaySettings, get_settings
from services.gateway.db import get_db, record_audit_event, reset_db_manager
from services.gateway.errors import register_exception_handlers
from services.gateway.gdpr import ErasureResponse, execute_subject_erasure
from services.gateway.inference_router import (
    ChatCompletionRequest,
    ChatCompletionResponse,
    InferenceRouter,
)
from services.gateway.opa_client import ComplianceReport, OPAClient, build_compliance_report
from services.gateway.pii_redactor import PIIRedactor, RedactionResult, get_pii_redactor
from services.gateway.rag_acl import (
    DocumentIngestRequest,
    DocumentIngestResponse,
    QdrantACLStore,
    SearchRequest,
    SearchResponse,
    get_qdrant_acl_store,
    reset_qdrant_acl_store,
)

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
        reset_qdrant_acl_store(resolved_settings)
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

    @application.post(
        "/api/v1/documents",
        response_model=DocumentIngestResponse,
        tags=["rag"],
    )
    def ingest_document(
        payload: DocumentIngestRequest,
        actor: Annotated[AuthenticatedActor, Depends(get_current_actor)],
        db: Annotated[Session, Depends(get_db)],
        qdrant_store: Annotated[QdrantACLStore, Depends(get_qdrant_acl_store)],
        redactor: Annotated[PIIRedactor, Depends(get_pii_redactor)],
    ) -> DocumentIngestResponse:
        redaction = redactor.redact(payload.text)
        sanitized_request = payload.model_copy(update={"text": redaction.redacted_text})
        opa_client = OPAClient(resolved_settings)
        decision = opa_client.authorize_or_raise(
            actor=actor,
            action="documents.ingest",
            backend="none",
            data_residency="DE",
            data_classification=payload.clearance_level,
            pii_redacted=True,
        )
        res = qdrant_store.ingest_document(db, actor=actor, request=sanitized_request)
        record_audit_event(
            db,
            tenant_id=actor.tenant_id,
            actor_pseudonym=actor.actor_pseudonym,
            action="documents.ingest",
            policy_decision="allow",
            control_ids=decision.control_ids,
            pii_entities_redacted=redaction.entities_redacted,
        )
        REQUEST_COUNTER.labels(endpoint="/api/v1/documents", decision="allow").inc()
        return res

    @application.post(
        "/api/v1/search",
        response_model=SearchResponse,
        tags=["rag"],
    )
    def enterprise_search(
        payload: SearchRequest,
        actor: Annotated[AuthenticatedActor, Depends(get_current_actor)],
        db: Annotated[Session, Depends(get_db)],
        qdrant_store: Annotated[QdrantACLStore, Depends(get_qdrant_acl_store)],
        redactor: Annotated[PIIRedactor, Depends(get_pii_redactor)],
    ) -> SearchResponse:
        opa_client = OPAClient(resolved_settings)
        decision = opa_client.authorize_or_raise(
            actor=actor,
            action="rag.search",
            backend="none",
            data_residency="DE",
            data_classification=actor.clearance_level,
            pii_redacted=True,
        )
        redaction = redactor.redact(payload.query)
        res = qdrant_store.search(
            actor=actor,
            query=redaction.redacted_text,
            top_k=payload.top_k,
        )
        record_audit_event(
            db,
            tenant_id=actor.tenant_id,
            actor_pseudonym=actor.actor_pseudonym,
            action="rag.search",
            policy_decision="allow",
            control_ids=decision.control_ids,
            pii_entities_redacted=redaction.entities_redacted,
        )
        REQUEST_COUNTER.labels(endpoint="/api/v1/search", decision="allow").inc()
        return res

    @application.delete(
        "/api/v1/gdpr/subjects/{subject_id}",
        response_model=ErasureResponse,
        tags=["gdpr"],
    )
    def erase_gdpr_subject(
        subject_id: str,
        actor: Annotated[AuthenticatedActor, Depends(get_current_actor)],
        db: Annotated[Session, Depends(get_db)],
        qdrant_store: Annotated[QdrantACLStore, Depends(get_qdrant_acl_store)],
        reason: Annotated[str, Query()] = "art17_request",
    ) -> ErasureResponse:
        opa_client = OPAClient(resolved_settings)
        res = execute_subject_erasure(
            db=db,
            qdrant_store=qdrant_store,
            opa_client=opa_client,
            settings=resolved_settings,
            actor=actor,
            subject_id=subject_id,
            reason=reason,
        )
        REQUEST_COUNTER.labels(
            endpoint="/api/v1/gdpr/subjects/{subject_id}",
            decision="allow",
        ).inc()
        return res

    @application.post(
        "/api/v1/chat/completions",
        response_model=ChatCompletionResponse,
        tags=["inference"],
    )
    def chat_completions(
        payload: ChatCompletionRequest,
        actor: Annotated[AuthenticatedActor, Depends(get_current_actor)],
        db: Annotated[Session, Depends(get_db)],
        qdrant_store: Annotated[QdrantACLStore, Depends(get_qdrant_acl_store)],
        redactor: Annotated[PIIRedactor, Depends(get_pii_redactor)],
    ) -> ChatCompletionResponse:
        opa_client = OPAClient(resolved_settings)
        router = InferenceRouter(resolved_settings)
        res = router.complete(
            db=db,
            actor=actor,
            request=payload,
            redactor=redactor,
            opa_client=opa_client,
            qdrant_store=qdrant_store,
        )
        REQUEST_COUNTER.labels(endpoint="/api/v1/chat/completions", decision="allow").inc()
        return res

    @application.get(
        "/api/v1/benchmarks/inference",
        response_model=BenchmarkSuiteReport,
        tags=["benchmarks"],
    )
    def get_inference_benchmarks(
        actor: Annotated[AuthenticatedActor, Depends(get_current_actor)],
        db: Annotated[Session, Depends(get_db)],
    ) -> BenchmarkSuiteReport:
        report = load_latest_benchmark_report(Path(resolved_settings.benchmark_results_path))
        record_audit_event(
            db,
            tenant_id=actor.tenant_id,
            actor_pseudonym=actor.actor_pseudonym,
            action="benchmarks.read",
            policy_decision="allow",
            control_ids=["ISO27001:A.8.20"],
            pii_entities_redacted=0,
        )
        REQUEST_COUNTER.labels(endpoint="/api/v1/benchmarks/inference", decision="allow").inc()
        return report

    return application


app = create_app()
