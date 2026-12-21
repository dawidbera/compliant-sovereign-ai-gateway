"""Unit tests for OPA policy client, Rego parity, and compliance reporting."""

from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from services.gateway.auth import AuthenticatedActor, get_test_jwks_provider
from services.gateway.config import GatewaySettings
from services.gateway.errors import ProblemDetailsError
from services.gateway.main import create_app
from services.gateway.opa_client import OPAClient


def _sample_actor(
    *,
    tenant_id: str = "tenant-dach-auto",
    groups: list[str] | None = None,
    clearance_level: str = "confidential",
    roles: list[str] | None = None,
) -> AuthenticatedActor:
    return AuthenticatedActor(
        subject="engineer@dach-auto.de",
        actor_pseudonym="pseudo-123456",
        tenant_id=tenant_id,
        groups=groups if groups is not None else ["engineering"],
        clearance_level=clearance_level,
        roles=roles if roles is not None else ["ai_user"],
    )


def test_opa_client_allows_sovereign_request_and_denies_violations() -> None:
    """Local parity evaluator enforces residency, backend, clearance, and DPO rules."""
    client = OPAClient(GatewaySettings(opa_url="http://127.0.0.1:59999"))
    actor = _sample_actor()

    allowed = client.evaluate(
        actor=actor,
        action="chat.completions",
        backend="vllm",
        data_residency="DE",
        data_classification="confidential",
        pii_redacted=True,
    )
    assert allowed.allow is True
    assert allowed.evaluated_via == "local_fallback"
    assert "DSGVO:Art.5" in allowed.control_ids

    with pytest.raises(ProblemDetailsError) as exc_info:
        client.authorize_or_raise(
            actor=actor,
            action="chat.completions",
            backend="openai-saas",
            data_residency="US",
            data_classification="strictly_confidential",
            pii_redacted=False,
        )
    assert exc_info.value.status == 403
    assert "ISO27001:A.8.20" in exc_info.value.detail
    assert "TISAX:AL3-1.3" in exc_info.value.detail
    assert "DSGVO:Art.5" in exc_info.value.detail
    assert "ISO27001:A.8.3" in exc_info.value.detail


def test_opa_client_uses_http_response_when_opa_server_is_available() -> None:
    """OPAClient delegates to OPA HTTP /v1/data/ai_gateway/decision when reachable."""
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = {
        "result": {
            "allow": False,
            "policy_id": "ai_gateway.sovereign_guard",
            "deny_reasons": ["DSGVO:Art.17 Erasure requires DPO or admin role"],
            "control_ids": ["DSGVO:Art.17"],
        }
    }

    client = OPAClient(GatewaySettings(opa_url="http://opa.local:8181"))
    with patch.object(httpx, "post", return_value=mock_resp) as post_mock:
        decision = client.evaluate(actor=_sample_actor(), action="gdpr.erase")
        post_mock.assert_called_once()
        assert decision.evaluated_via == "opa_http"
        assert decision.allow is False
        assert "DSGVO:Art.17" in decision.deny_reasons[0]


def test_compliance_report_endpoint_filters_by_framework(tmp_path: Path) -> None:
    """GET /api/v1/compliance/report exports controls filtered by regulatory framework."""
    settings = GatewaySettings(
        database_url=f"sqlite:///{tmp_path / 'opa_report.db'}",
        allow_test_jwks=True,
    )
    token = get_test_jwks_provider().issue_token(subject="auditor@dach.de")

    with TestClient(create_app(settings=settings)) as client:
        all_resp = client.get(
            "/api/v1/compliance/report?framework=all",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert all_resp.status_code == 200
        all_data = all_resp.json()
        assert all_data["opa_policies_loaded"] >= 1
        assert all_data["pass_rate"] == 1.0
        frameworks = {c["framework"] for c in all_data["controls"]}
        assert {"DSGVO", "ISO27001", "ISO27701", "TISAX"}.issubset(frameworks)

        tisax_resp = client.get(
            "/api/v1/compliance/report?framework=tisax",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert tisax_resp.status_code == 200
        tisax_data = tisax_resp.json()
        assert len(tisax_data["controls"]) >= 1
        assert all(c["framework"] == "TISAX" for c in tisax_data["controls"])

        bad_resp = client.get(
            "/api/v1/compliance/report?framework=unknown",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert bad_resp.status_code == 422
        assert bad_resp.headers["content-type"].startswith("application/problem+json")
