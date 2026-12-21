"""Security tests verifying strict Qdrant group/tenant/clearance ACL isolation."""

from pathlib import Path

from fastapi.testclient import TestClient

from services.gateway.auth import get_test_jwks_provider
from services.gateway.config import GatewaySettings
from services.gateway.main import create_app


def _build_client(tmp_path: Path) -> TestClient:
    settings = GatewaySettings(
        database_url=f"sqlite:///{tmp_path / 'acl_test.db'}",
        qdrant_mode="memory",
        allow_test_jwks=True,
    )
    return TestClient(create_app(settings=settings))


def test_acl_isolation_blocks_unauthorized_group_and_tenant_chunks(tmp_path: Path) -> None:
    """User in group 'engineering' never retrieves 'hr_confidential' or cross-tenant chunks."""
    jwks = get_test_jwks_provider()
    hr_token = jwks.issue_token(
        subject="hr.lead@dach.de",
        tenant_id="tenant-dach-auto",
        groups=["hr_confidential"],
        clearance_level="secret",
    )
    eng_token = jwks.issue_token(
        subject="dev.user@dach.de",
        tenant_id="tenant-dach-auto",
        groups=["engineering"],
        clearance_level="confidential",
    )
    other_tenant_token = jwks.issue_token(
        subject="external@competitor.de",
        tenant_id="tenant-other",
        groups=["engineering"],
        clearance_level="secret",
    )

    with _build_client(tmp_path) as client:
        # Index an HR confidential document
        r1 = client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {hr_token}"},
            json={
                "doc_id": "doc-hr-salary",
                "subject_id": "sub-hr-1",
                "text": "Executive bonus compensation schedule and salary bands for 2026.",
                "allowed_groups": ["hr_confidential"],
                "clearance_level": "secret",
            },
        )
        assert r1.status_code == 200

        # Index an engineering document
        r2 = client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {eng_token}"},
            json={
                "doc_id": "doc-eng-brake",
                "subject_id": "sub-eng-1",
                "text": "Brake caliper tolerance and CNC surface inspection specification.",
                "allowed_groups": ["engineering"],
                "clearance_level": "confidential",
            },
        )
        assert r2.status_code == 200

        # Engineering user searches for HR salary keywords -> must return 0 HR docs
        eng_hr_search = client.post(
            "/api/v1/search",
            headers={"Authorization": f"Bearer {eng_token}"},
            json={"query": "Executive bonus compensation schedule salary", "top_k": 5},
        )
        assert eng_hr_search.status_code == 200
        eng_hr_ids = [hit["doc_id"] for hit in eng_hr_search.json()["results"]]
        assert "doc-hr-salary" not in eng_hr_ids

        # Engineering user searches for engineering spec -> retrieves only engineering doc
        eng_spec_search = client.post(
            "/api/v1/search",
            headers={"Authorization": f"Bearer {eng_token}"},
            json={"query": "Brake caliper CNC surface inspection", "top_k": 5},
        )
        assert eng_spec_search.status_code == 200
        spec_hits = eng_spec_search.json()["results"]
        assert [h["doc_id"] for h in spec_hits] == ["doc-eng-brake"]
        assert eng_spec_search.json()["filtered_by_groups"] == ["engineering"]

        # Same group name in another tenant must receive 0 hits
        cross_tenant_search = client.post(
            "/api/v1/search",
            headers={"Authorization": f"Bearer {other_tenant_token}"},
            json={"query": "Brake caliper CNC surface inspection", "top_k": 5},
        )
        assert cross_tenant_search.status_code == 200
        assert cross_tenant_search.json()["results"] == []
