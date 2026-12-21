"""Unit tests for Keycloak JWT auth, RFC 7807 errors, and audit persistence."""

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from services.gateway.auth import TestJWKSProvider, get_test_jwks_provider
from services.gateway.config import GatewaySettings
from services.gateway.db import get_db_manager
from services.gateway.main import create_app
from services.gateway.models import (
    AuditEvent,
    DefectDetection,
    DocumentMetadata,
    ErasureReceipt,
    InspectionRecord,
    Tenant,
)


def _build_test_client(tmp_path: Path) -> TestClient:
    db_path = tmp_path / "test_gateway.db"
    settings = GatewaySettings(
        database_url=f"sqlite:///{db_path}",
        allow_test_jwks=True,
    )
    app = create_app(settings=settings)
    return TestClient(app)


def test_health_and_metrics_endpoints(tmp_path: Path) -> None:
    """Health, readiness, and Prometheus metrics endpoints respond successfully."""
    with _build_test_client(tmp_path) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 200
        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "sovereign_gateway_requests_total" in metrics_resp.text


def test_missing_bearer_token_returns_rfc7807_problem_details(tmp_path: Path) -> None:
    """Unauthenticated request returns 401 RFC 7807 application/problem+json."""
    with _build_test_client(tmp_path) as client:
        resp = client.get("/api/v1/auth/whoami")
        assert resp.status_code == 401
        assert resp.headers["content-type"].startswith("application/problem+json")
        body = resp.json()
        assert body["status"] == 401
        assert body["title"] == "Authentication Required"
        assert body["instance"] == "/api/v1/auth/whoami"


def test_expired_or_invalid_jwt_rejected_with_rfc7807(tmp_path: Path) -> None:
    """Expired and untrusted JWTs are rejected with RFC 7807 401 responses."""
    jwks = get_test_jwks_provider()
    expired_token = jwks.issue_token(
        subject="max.mustermann@example.de",
        expires_in_seconds=-60,
    )
    untrusted_provider = TestJWKSProvider.generate(kid="rogue-key")
    untrusted_token = untrusted_provider.issue_token(subject="attacker@example.de")

    with _build_test_client(tmp_path) as client:
        exp_resp = client.get(
            "/api/v1/auth/whoami",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        assert exp_resp.status_code == 401
        assert exp_resp.headers["content-type"].startswith("application/problem+json")
        assert exp_resp.json()["title"] == "Token Expired"

        rogue_resp = client.get(
            "/api/v1/auth/whoami",
            headers={"Authorization": f"Bearer {untrusted_token}"},
        )
        assert rogue_resp.status_code == 401
        assert rogue_resp.json()["title"] == "Unknown Signing Key"


def test_valid_jwt_authenticates_and_persists_pseudonymized_audit(tmp_path: Path) -> None:
    """Valid JWT returns actor context and writes pseudonymized AUDIT_EVENT without raw PII."""
    jwks = get_test_jwks_provider()
    raw_email = "erika.mustermann@automotive-dach.de"
    token = jwks.issue_token(
        subject=raw_email,
        tenant_id="tenant-bmw-qa",
        groups=["qa_engineering", "tisax_al3"],
        clearance_level="secret",
        roles=["qa_lead"],
    )

    with _build_test_client(tmp_path) as client:
        resp = client.get(
            "/api/v1/auth/whoami",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        payload = resp.json()
        assert payload["tenant_id"] == "tenant-bmw-qa"
        assert payload["groups"] == ["qa_engineering", "tisax_al3"]
        assert payload["clearance_level"] == "secret"
        assert payload["actor_pseudonym"].startswith("pseudo-")
        assert raw_email not in payload["actor_pseudonym"]

        session_gen = get_db_manager().get_session()
        session = next(session_gen)
        try:
            events = session.scalars(select(AuditEvent)).all()
            assert len(events) == 1
            event = events[0]
            assert event.event_id == payload["audit_event_id"]
            assert event.actor_pseudonym == payload["actor_pseudonym"]
            assert raw_email not in event.actor_pseudonym
            assert event.control_ids == ["ISO27001:A.5.15", "DSGVO:Art.32"]
        finally:
            session_gen.close()


def test_domain_er_schema_persistence(tmp_path: Path) -> None:
    """All core domain tables (Tenant, DocumentMetadata, ErasureReceipt, Vision) persist cleanly."""
    with _build_test_client(tmp_path):
        session_gen = get_db_manager().get_session()
        session = next(session_gen)
        try:
            tenant = Tenant(
                tenant_id="tenant-tier1",
                tisax_assessment_level="AL3",
                data_classification="strictly_confidential",
                retention_days=180,
            )
            doc = DocumentMetadata(
                subject_id="sub-001",
                tenant_id="tenant-tier1",
                allowed_groups=["engineering"],
                clearance_level="confidential",
            )
            receipt = ErasureReceipt(
                tenant_id="tenant-tier1",
                subject_id_hash="hash-sub-001",
                postgres_rows_affected=1,
                qdrant_points_deleted=3,
                sha256_proof="a" * 64,
            )
            inspection = InspectionRecord(
                part_id="rotor-884",
                line_id="stuttgart-line-2",
                status="failed",
                qa_summary="Surface scratch detected on bearing seat.",
            )
            defect = DefectDetection(
                inspection=inspection,
                defect_class="scratch",
                confidence=0.94,
                bbox={"x": 12, "y": 24, "w": 40, "h": 15},
            )
            session.add_all([tenant, doc, receipt, inspection, defect])
            session.commit()

            loaded_doc = session.scalars(select(DocumentMetadata)).one()
            assert loaded_doc.allowed_groups == ["engineering"]
            loaded_inspection = session.scalars(select(InspectionRecord)).one()
            assert len(loaded_inspection.defects) == 1
            assert loaded_inspection.defects[0].defect_class == "scratch"
        finally:
            session_gen.close()
