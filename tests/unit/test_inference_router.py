"""Unit tests for sovereign inference routing, PII scrubbing, RAG citations, and benchmarks."""

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
from fastapi.testclient import TestClient

from benchmarks.run_benchmark import run_benchmark_suite
from services.gateway.auth import get_test_jwks_provider
from services.gateway.config import GatewaySettings
from services.gateway.main import create_app


def _build_client(tmp_path: Path) -> TestClient:
    settings = GatewaySettings(
        database_url=f"sqlite:///{tmp_path / 'router_test.db'}",
        qdrant_mode="memory",
        allow_test_jwks=True,
        allow_mock_inference=True,
        benchmark_results_path=str(tmp_path / "latest_results.json"),
    )
    return TestClient(create_app(settings=settings))


def test_chat_completions_scrubs_pii_and_forwards_to_vllm(tmp_path: Path) -> None:
    """PII is masked by Presidio before reaching the local vLLM HTTP endpoint."""
    token = get_test_jwks_provider().issue_token(
        subject="eng@dach-auto.de",
        tenant_id="tenant-dach-auto",
        groups=["engineering"],
        clearance_level="confidential",
    )

    captured_payloads: list[dict[str, Any]] = []

    def fake_post(url: str, **kwargs: Any) -> MagicMock:
        if "/v1/chat/completions" in url:
            captured_payloads.append(kwargs["json"])
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = {
                "choices": [
                    {"message": {"role": "assistant", "content": "Sovereign analysis complete."}}
                ]
            }
            return resp
        raise httpx.ConnectError("OPA offline in unit test")

    with _build_client(tmp_path) as client, patch.object(httpx, "post", side_effect=fake_post):
        resp = client.post(
            "/api/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "backend": "vllm",
                "use_rag": False,
                "messages": [
                    {
                        "role": "user",
                        "content": (
                            "Analyze warranty ticket for Frau Erika Mustermann, "
                            "IBAN DE89370400440532013000, email erika@example.de."
                        ),
                    }
                ],
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["backend"] == "vllm"
        assert body["content"] == "Sovereign analysis complete."
        assert body["pii_redacted_count"] >= 3
        assert "DSGVO:Art.5" in body["compliance_controls"]
        assert body["compliance_receipt_id"]

        assert len(captured_payloads) == 1
        forwarded_text = captured_payloads[0]["messages"][0]["content"]
        assert "Erika Mustermann" not in forwarded_text
        assert "DE89370400440532013000" not in forwarded_text
        assert "erika@example.de" not in forwarded_text


def test_chat_completions_rag_and_llamacpp_and_saas_rejection(tmp_path: Path) -> None:
    """Llama.cpp with RAG returns authorized citations; external SaaS backend is denied 403."""
    token = get_test_jwks_provider().issue_token(
        subject="eng@dach-auto.de",
        tenant_id="tenant-dach-auto",
        groups=["engineering"],
        clearance_level="confidential",
    )

    with _build_client(tmp_path) as client:
        ingest = client.post(
            "/api/v1/documents",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "doc_id": "doc-tisax-gate",
                "subject_id": "sub-101",
                "text": "TISAX AL3 requires local inference without outbound internet calls.",
                "allowed_groups": ["engineering"],
                "clearance_level": "confidential",
            },
        )
        assert ingest.status_code == 200

        llama_resp = client.post(
            "/api/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "backend": "llamacpp",
                "use_rag": True,
                "messages": [{"role": "user", "content": "What does TISAX AL3 require?"}],
            },
        )
        assert llama_resp.status_code == 200
        llama_data = llama_resp.json()
        assert llama_data["backend"] == "llamacpp"
        assert [c["doc_id"] for c in llama_data["citations"]] == ["doc-tisax-gate"]

        denied_resp = client.post(
            "/api/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "backend": "openai-saas",
                "messages": [{"role": "user", "content": "Hello"}],
            },
        )
        assert denied_resp.status_code == 403
        assert denied_resp.headers["content-type"].startswith("application/problem+json")


def test_benchmark_cli_and_gateway_endpoint(tmp_path: Path) -> None:
    """Benchmark dry-run writes JSON report and GET /api/v1/benchmarks/inference serves it."""
    output_json = tmp_path / "latest_results.json"
    suite = run_benchmark_suite(
        prompts_path=Path("benchmarks/sample_prompts.jsonl"),
        output_json=output_json,
        dry_run=True,
        concurrency=4,
    )
    assert len(suite.runs) == 2
    assert {r.backend for r in suite.runs} == {"vllm", "llamacpp"}

    token = get_test_jwks_provider().issue_token(subject="perf@dach-auto.de")
    with _build_client(tmp_path) as client:
        resp = client.get(
            "/api/v1/benchmarks/inference",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        runs = resp.json()["runs"]
        assert len(runs) == 2
        for run in runs:
            assert run["ttft_ms"] > 0
            assert run["tokens_per_sec"] > 0
            assert run["p95_latency_ms"] > 0
