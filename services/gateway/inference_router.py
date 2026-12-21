"""Sovereign local inference router across vLLM and Llama.cpp with RAG & PII redaction."""

from typing import Any
from uuid import uuid4

import httpx
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from services.gateway.auth import AuthenticatedActor
from services.gateway.config import GatewaySettings
from services.gateway.db import record_audit_event
from services.gateway.errors import ProblemDetailsError
from services.gateway.opa_client import OPAClient
from services.gateway.pii_redactor import PIIRedactor
from services.gateway.rag_acl import QdrantACLStore


class ChatMessage(BaseModel):
    """OpenAI-compatible chat message."""

    role: str
    content: str


class ChatCompletionRequest(BaseModel):
    """Sovereign LLM completion request with backend selection and optional RAG."""

    messages: list[ChatMessage] = Field(min_length=1)
    backend: str = "vllm"
    use_rag: bool = False
    top_k: int = Field(default=3, ge=1, le=20)
    data_classification: str = "internal"
    data_residency: str = "DE"
    max_tokens: int = Field(default=256, ge=16, le=4096)


class Citation(BaseModel):
    """Authorized document citation grounded via Qdrant ACL search."""

    doc_id: str
    score: float
    allowed_groups: list[str]


class ChatCompletionResponse(BaseModel):
    """Sovereign completion response with redaction metrics and compliance metadata."""

    id: str
    backend: str
    content: str
    citations: list[Citation] = Field(default_factory=list)
    pii_redacted_count: int
    compliance_controls: list[str] = Field(default_factory=list)
    compliance_receipt_id: str


class InferenceRouter:
    """Routes sanitized prompts to local vLLM or Llama.cpp OpenAI-compatible endpoints."""

    def __init__(self, settings: GatewaySettings) -> None:
        self.settings = settings

    def _resolve_backend_endpoint(self, backend: str) -> tuple[str, str]:
        if backend == "vllm":
            return f"{self.settings.vllm_url.rstrip('/')}/v1/chat/completions", (
                self.settings.vllm_model
            )
        if backend == "llamacpp":
            return f"{self.settings.llamacpp_url.rstrip('/')}/v1/chat/completions", (
                self.settings.llamacpp_model
            )
        raise ProblemDetailsError(
            status=400,
            title="Unsupported Inference Backend",
            detail=f"Unknown backend '{backend}'. Expected 'vllm' or 'llamacpp'.",
            type_uri="urn:sovereign:error:unsupported-backend",
        )

    def complete(
        self,
        *,
        db: Session,
        actor: AuthenticatedActor,
        request: ChatCompletionRequest,
        redactor: PIIRedactor,
        opa_client: OPAClient,
        qdrant_store: QdrantACLStore,
    ) -> ChatCompletionResponse:
        """Redact PII, verify OPA compliance policy, run optional ACL RAG, and infer locally."""
        total_redacted = 0
        sanitized_messages: list[dict[str, str]] = []
        for msg in request.messages:
            redaction = redactor.redact(msg.content)
            total_redacted += redaction.entities_redacted
            sanitized_messages.append({"role": msg.role, "content": redaction.redacted_text})

        decision = opa_client.authorize_or_raise(
            actor=actor,
            action="chat.completions",
            backend=request.backend,
            data_residency=request.data_residency,
            data_classification=request.data_classification,
            pii_redacted=True,
        )

        citations: list[Citation] = []
        if request.use_rag:
            last_user = next(
                (m["content"] for m in reversed(sanitized_messages) if m["role"] == "user"),
                sanitized_messages[-1]["content"],
            )
            search_res = qdrant_store.search(actor=actor, query=last_user, top_k=request.top_k)
            if search_res.results:
                context_lines = [f"[{hit.doc_id}] {hit.text}" for hit in search_res.results]
                sanitized_messages.insert(
                    0,
                    {
                        "role": "system",
                        "content": (
                            "Use only the following authorized sovereign context:\n"
                            + "\n".join(context_lines)
                        ),
                    },
                )
                citations = [
                    Citation(
                        doc_id=hit.doc_id,
                        score=hit.score,
                        allowed_groups=hit.allowed_groups,
                    )
                    for hit in search_res.results
                ]

        content = self.generate_raw(
            backend=request.backend,
            messages=sanitized_messages,
            max_tokens=request.max_tokens,
            citation_ids=[c.doc_id for c in citations],
        )

        audit_event = record_audit_event(
            db,
            tenant_id=actor.tenant_id,
            actor_pseudonym=actor.actor_pseudonym,
            action="chat.completions",
            policy_decision="allow",
            control_ids=decision.control_ids,
            pii_entities_redacted=total_redacted,
        )

        return ChatCompletionResponse(
            id=f"cmpl-{uuid4().hex[:12]}",
            backend=request.backend,
            content=content,
            citations=citations,
            pii_redacted_count=total_redacted,
            compliance_controls=decision.control_ids,
            compliance_receipt_id=audit_event.event_id,
        )

    def generate_raw(
        self,
        *,
        backend: str,
        messages: list[dict[str, str]],
        max_tokens: int = 256,
        citation_ids: list[str] | None = None,
    ) -> str:
        """Invoke local vLLM/Llama.cpp OpenAI-compatible API with deterministic offline fallback."""
        endpoint, model_name = self._resolve_backend_endpoint(backend)
        payload: dict[str, Any] = {
            "model": model_name,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": 0.1,
        }
        try:
            response = httpx.post(endpoint, json=payload, timeout=10.0)
            response.raise_for_status()
            data = response.json()
            choices = data.get("choices", [])
            if choices and isinstance(choices[0], dict):
                message = choices[0].get("message", {})
                if isinstance(message, dict) and message.get("content"):
                    return str(message["content"])
        except (httpx.HTTPError, ValueError):
            if not self.settings.allow_mock_inference:
                raise ProblemDetailsError(
                    status=503,
                    title="Local Inference Backend Unavailable",
                    detail=f"Could not reach sovereign backend '{backend}' at {endpoint}.",
                    type_uri="urn:sovereign:error:backend-unavailable",
                ) from None

        user_prompt = next(
            (m["content"] for m in reversed(messages) if m["role"] == "user"),
            messages[-1]["content"],
        )
        cite_note = f" Citations: {', '.join(citation_ids)}." if citation_ids else ""
        return (
            f"[Sovereign {backend}:{model_name}] Processed sanitized prompt locally "
            f"(no external egress).{cite_note} Summary input: {user_prompt[:140]}"
        )
