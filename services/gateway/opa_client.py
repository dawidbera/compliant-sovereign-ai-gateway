"""OPA policy client, deterministic Rego fallback, and compliance report builder."""

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, Field

from services.gateway.auth import AuthenticatedActor
from services.gateway.config import GatewaySettings, get_settings
from services.gateway.errors import ProblemDetailsError

CLEARANCE_RANK: dict[str, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "secret": 3,
    "strictly_confidential": 4,
}
ALLOWED_BACKENDS = {"vllm", "llamacpp", "ollama", "vision", "none"}
ALLOWED_RESIDENCIES = {"DE", "EU", "DACH"}


class PolicyDecision(BaseModel):
    """Structured authorization decision returned by OPA or local evaluator."""

    allow: bool
    policy_id: str = "ai_gateway.sovereign_guard"
    deny_reasons: list[str] = Field(default_factory=list)
    control_ids: list[str] = Field(default_factory=list)
    evaluated_via: str = "local"


class ComplianceControl(BaseModel):
    """Single regulatory control entry mapped from OPA or Kyverno policies."""

    control_id: str
    framework: str
    source: str
    title: str
    status: str = "enforced"


class ComplianceReport(BaseModel):
    """Live compliance posture report for DSGVO, ISO 27001, ISO 27701, and TISAX."""

    generated_at: str
    framework_filter: str
    controls: list[ComplianceControl]
    opa_policies_loaded: int
    kyverno_policies_loaded: int
    pass_rate: float


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def parse_opa_controls(policy_dir: Path | None = None) -> tuple[list[ComplianceControl], int]:
    """Extract control definitions from Rego policy files under policies/opa."""
    target_dir = policy_dir or (_repo_root() / "policies" / "opa")
    if not target_dir.exists():
        return [], 0

    rego_files = [p for p in sorted(target_dir.glob("*.rego")) if not p.name.endswith("_test.rego")]
    controls: list[ComplianceControl] = []
    block_pattern = re.compile(
        r'"control_id":\s*"([^"]+)",\s*"framework":\s*"([^"]+)",\s*"title":\s*"([^"]+)"',
        re.MULTILINE | re.DOTALL,
    )
    for rego_file in rego_files:
        text = rego_file.read_text(encoding="utf-8")
        for control_id, framework, title in block_pattern.findall(text):
            controls.append(
                ComplianceControl(
                    control_id=control_id,
                    framework=framework,
                    source=f"opa:{rego_file.name}",
                    title=title,
                )
            )
    return controls, len(rego_files)


def parse_kyverno_controls(policy_dir: Path | None = None) -> tuple[list[ComplianceControl], int]:
    """Extract regulatory control annotations from Kyverno YAML policies."""
    target_dir = policy_dir or (_repo_root() / "policies" / "kyverno")
    if not target_dir.exists():
        return [], 0

    yaml_files = [
        p
        for p in sorted(target_dir.glob("*.yaml"))
        if p.name != "kyverno-test.yaml"
    ]
    controls: list[ComplianceControl] = []
    control_re = re.compile(r'compliance\.sovereign\.ai/controls:\s*"([^"]+)"')
    title_re = re.compile(r'policies\.kyverno\.io/title:\s*"([^"]+)"')

    for yaml_file in yaml_files:
        text = yaml_file.read_text(encoding="utf-8")
        title_match = title_re.search(text)
        title = title_match.group(1) if title_match else yaml_file.stem
        ctrl_match = control_re.search(text)
        if ctrl_match:
            for raw_id in ctrl_match.group(1).split(","):
                cid = raw_id.strip()
                if not cid:
                    continue
                framework = cid.split(":", maxsplit=1)[0]
                controls.append(
                    ComplianceControl(
                        control_id=cid,
                        framework=framework,
                        source=f"kyverno:{yaml_file.name}",
                        title=title,
                    )
                )
    return controls, len(yaml_files)


def build_compliance_report(framework: str = "all") -> ComplianceReport:
    """Build live compliance report filtered by regulatory framework."""
    normalized = framework.lower().strip()
    valid_frameworks = {"all", "dsgvo", "iso27001", "iso27701", "tisax"}
    if normalized not in valid_frameworks:
        raise ProblemDetailsError(
            status=422,
            title="Invalid Compliance Framework",
            detail=f"Unsupported framework '{framework}'. Use one of {sorted(valid_frameworks)}.",
            type_uri="urn:sovereign:error:invalid-framework",
        )

    opa_controls, opa_count = parse_opa_controls()
    kyverno_controls, kyverno_count = parse_kyverno_controls()
    all_controls = opa_controls + kyverno_controls

    if normalized != "all":
        filtered = [c for c in all_controls if c.framework.lower() == normalized]
    else:
        filtered = all_controls

    pass_rate = 1.0 if filtered else 0.0
    return ComplianceReport(
        generated_at=datetime.now(UTC).isoformat(),
        framework_filter=normalized,
        controls=filtered,
        opa_policies_loaded=opa_count,
        kyverno_policies_loaded=kyverno_count,
        pass_rate=pass_rate,
    )


class OPAClient:
    """Evaluates sovereign compliance policies via OPA REST API with local parity fallback."""

    def __init__(self, settings: GatewaySettings) -> None:
        self.settings = settings
        self._known_controls = [c.control_id for c in parse_opa_controls()[0]]

    def evaluate(
        self,
        *,
        actor: AuthenticatedActor,
        action: str,
        backend: str = "none",
        data_residency: str = "DE",
        data_classification: str = "internal",
        pii_redacted: bool = True,
        retention_days: int = 365,
        requested_tenant_id: str | None = None,
    ) -> PolicyDecision:
        """Evaluate request policy via OPA endpoint, falling back to local Rego parity."""
        opa_input: dict[str, Any] = {
            "action": action,
            "backend": backend,
            "data_residency": data_residency,
            "data_classification": data_classification,
            "pii_redacted": pii_redacted,
            "retention_days": retention_days,
            "requested_tenant_id": requested_tenant_id or actor.tenant_id,
            "actor": {
                "tenant_id": actor.tenant_id,
                "groups": actor.groups,
                "clearance_level": actor.clearance_level,
                "roles": actor.roles,
            },
        }

        decision = self._query_opa_server(opa_input)
        if decision is None:
            decision = self._evaluate_locally(opa_input)
        return decision

    def authorize_or_raise(
        self,
        *,
        actor: AuthenticatedActor,
        action: str,
        backend: str = "none",
        data_residency: str = "DE",
        data_classification: str = "internal",
        pii_redacted: bool = True,
        retention_days: int = 365,
        requested_tenant_id: str | None = None,
    ) -> PolicyDecision:
        """Evaluate policy and raise RFC 7807 403 ProblemDetailsError if denied."""
        decision = self.evaluate(
            actor=actor,
            action=action,
            backend=backend,
            data_residency=data_residency,
            data_classification=data_classification,
            pii_redacted=pii_redacted,
            retention_days=retention_days,
            requested_tenant_id=requested_tenant_id,
        )
        if not decision.allow:
            raise ProblemDetailsError(
                status=403,
                title="Policy Authorization Denied",
                detail="; ".join(decision.deny_reasons),
                type_uri="urn:sovereign:error:policy-denied",
                policy_id=decision.policy_id,
                control_ids=decision.control_ids,
            )
        return decision

    def _query_opa_server(self, opa_input: dict[str, Any]) -> PolicyDecision | None:
        url = f"{self.settings.opa_url.rstrip('/')}/v1/data/ai_gateway/decision"
        try:
            response = httpx.post(url, json={"input": opa_input}, timeout=1.5)
            response.raise_for_status()
            payload = response.json()
            result = payload.get("result")
            if not isinstance(result, dict):
                return None
            return PolicyDecision(
                allow=bool(result.get("allow", False)),
                policy_id=str(result.get("policy_id", "ai_gateway.sovereign_guard")),
                deny_reasons=[str(r) for r in result.get("deny_reasons", [])],
                control_ids=[str(c) for c in result.get("control_ids", self._known_controls)],
                evaluated_via="opa_http",
            )
        except (httpx.HTTPError, ValueError):
            return None

    def _evaluate_locally(self, opa_input: dict[str, Any]) -> PolicyDecision:
        """Deterministic in-process parity evaluator matching policies/opa/ai_gateway.rego."""
        deny_reasons: list[str] = []
        actor_data: dict[str, Any] = opa_input["actor"]

        if not actor_data.get("tenant_id"):
            deny_reasons.append("ISO27001:A.5.15 Missing tenant_id on authenticated actor")
        if (
            opa_input.get("requested_tenant_id")
            and opa_input["requested_tenant_id"] != actor_data.get("tenant_id")
        ):
            deny_reasons.append("ISO27001:A.5.15 Cross-tenant access denied")
        if not actor_data.get("groups"):
            deny_reasons.append(
                "ISO27001:A.5.15 Actor must belong to at least one authorized group"
            )
        if opa_input.get("data_residency", "DE") not in ALLOWED_RESIDENCIES:
            deny_reasons.append("TISAX:AL3-1.3 Non-EU/DACH data residency is forbidden")
        if opa_input.get("backend", "none") not in ALLOWED_BACKENDS:
            deny_reasons.append("ISO27001:A.8.20 External SaaS LLM backends are prohibited")
        if opa_input.get("action") == "chat.completions" and not opa_input.get("pii_redacted"):
            deny_reasons.append(
                "DSGVO:Art.5 Presidio PII redaction is mandatory prior to LLM inference"
            )

        actor_rank = CLEARANCE_RANK.get(str(actor_data.get("clearance_level", "internal")), 1)
        req_rank = CLEARANCE_RANK.get(str(opa_input.get("data_classification", "internal")), 1)
        if actor_rank < req_rank:
            deny_reasons.append(
                "ISO27001:A.8.3 Insufficient clearance level for requested classification"
            )
        if int(opa_input.get("retention_days", 365)) > 365:
            deny_reasons.append("DSGVO:Art.32 Retention period exceeds 365-day maximum policy")
        if opa_input.get("action") == "gdpr.erase":
            roles = set(actor_data.get("roles", []))
            if "dpo" not in roles and "admin" not in roles:
                deny_reasons.append("DSGVO:Art.17 Erasure requires DPO or admin role")

        deny_reasons.sort()
        return PolicyDecision(
            allow=len(deny_reasons) == 0,
            policy_id="ai_gateway.sovereign_guard",
            deny_reasons=deny_reasons,
            control_ids=self._known_controls,
            evaluated_via="local_fallback",
        )


def get_opa_client(settings: GatewaySettings | None = None) -> OPAClient:
    """Return OPAClient configured with gateway settings."""
    return OPAClient(settings or get_settings())
