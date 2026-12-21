"""Security tests verifying GDPR Art. 17 cascade erasure across Qdrant and PostgreSQL."""

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from services.gateway.auth import get_test_jwks_provider
from services.gateway.config import GatewaySettings
from services.gateway.db import get_db_manager
from services.gateway.main import create_app
from services.gateway.models import DocumentMetadata, ErasureReceipt
from services.gateway.rag_acl import get_qdrant_acl_store


def _build_client(tmp_path: Path) -> TestClient:
    settings = GatewaySettings(
        database_url=f"sqlite:///{tmp_path / 'gdpr_test.db'}",
        qdrant_mode="memory",
        allow_test_jwks=True,
    )
    return TestClient(create_app(settings=settings))


def test_gdpr_art17_cascade_erasure_removes_qdrant_and_postgres_records(tmp_path: Path) -> None:
    """DELETE /api/v1/gdpr/subjects/sub-42 purges Qdrant & DB and issues SHA-256 receipt."""
    jwks = get_test_jwks_provider()
    eng_token = jwks.issue_token(
        subject="engineer@dach.de",
        tenant_id="tenant-dach-auto",
        groups=["engineering"],
        clearance_level="confidential",
        roles=["ai_user"],
    )
    dpo_token = jwks.issue_token(
        subject="dpo@dach.de",
        tenant_id="tenant-dach-auto",
        groups=["engineering", "dpo"],
        clearance_level="secret",
        roles=["dpo"],
    )

    with _build_client(tmp_path) as client:
        # Ingest 2 docs for sub-42 and 1 doc for sub-99
        for idx in (1, 2):
            resp = client.post(
                "/api/v1/documents",
                headers={"Authorization": f"Bearer {eng_token}"},
                json={
                    "doc_id": f"doc-sub42-{idx}",
                    "subject_id": "sub-42",
                    "text": f"Warranty telemetry claim #{idx} for customer chassis batch 42.",
                    "allowed_groups": ["engineering"],
                    "clearance_level": "confidential",
                },
            )
            assert resp.status_code == 200

        other_resp = client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {eng_token}"},
            json={
                "doc_id": "doc-sub99-1",
                "subject_id": "sub-99",
                "text": "Unrelated warranty telemetry record for batch 99.",
                "allowed_groups": ["engineering"],
                "clearance_level": "confidential",
            },
        )
        assert other_resp.status_code == 200

        # Non-DPO user is denied GDPR Art. 17 erasure by OPA
        denied_resp = client.delete(
            "/api/v1/gdpr/subjects/sub-42",
            headers={"Authorization": f"Bearer {eng_token}"},
        )
        assert denied_resp.status_code == 403
        assert denied_resp.headers["content-type"].startswith("application/problem+json")

        # DPO invokes GDPR Art. 17 erasure
        erasure_resp = client.delete(
            "/api/v1/gdpr/subjects/sub-42?reason=art17_request",
            headers={"Authorization": f"Bearer {dpo_token}"},
        )
        assert erasure_resp.status_code == 200
        erasure_data = erasure_resp.json()
        assert erasure_data["postgres_rows_affected"] == 2
        assert erasure_data["qdrant_points_deleted"] == 2
        assert len(erasure_data["sha256_proof"]) == 64

        # Assert 0 remaining hits for sub-42 in Qdrant
        qdrant_store = get_qdrant_acl_store()
        assert (
            qdrant_store.count_subject_points(subject_id="sub-42", tenant_id="tenant-dach-auto")
            == 0
        )
        assert (
            qdrant_store.count_subject_points(subject_id="sub-99", tenant_id="tenant-dach-auto")
            == 1
        )

        search_after = client.post(
            "/api/v1/search",
            headers={"Authorization": f"Bearer {eng_token}"},
            json={"query": "Warranty telemetry claim customer chassis batch 42", "top_k": 5},
        )
        assert search_after.status_code == 200
        returned_subjects = [hit["subject_id"] for hit in search_after.json()["results"]]
        assert "sub-42" not in returned_subjects

        # Assert 0 remaining DocumentMetadata rows for sub-42 & persisted ErasureReceipt
        session_gen = get_db_manager().get_session()
        session = next(session_gen)
        try:
            remaining_docs = session.scalars(
                select(DocumentMetadata).where(DocumentMetadata.subject_id == "sub-42")
            ).all()
            assert remaining_docs == []

            receipt = session.get(ErasureReceipt, erasure_data["receipt_id"])
            assert receipt is not None
            assert receipt.sha256_proof == erasure_data["sha256_proof"]
            assert receipt.qdrant_points_deleted == 2
            assert receipt.postgres_rows_affected == 2
        finally:
            session_gen.close()
