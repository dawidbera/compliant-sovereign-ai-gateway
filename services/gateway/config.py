"""Gateway configuration backed by environment variables."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class GatewaySettings(BaseSettings):
    """Runtime settings for the Sovereign AI Gateway.

    Defaults are safe for air-gapped local development and deterministic CI tests.
    """

    model_config = SettingsConfigDict(env_prefix="SOVEREIGN_", extra="ignore")

    app_name: str = "DSGVO, ISO 27001 & TISAX Sovereign AI & Vision Gateway"
    app_version: str = "0.1.0"
    database_url: str = "sqlite:///./sovereign_gateway.db"

    # Keycloak OIDC / JWT verification settings
    oidc_issuer: str = "https://keycloak.sovereign.local/realms/enterprise"
    oidc_audience: str = "sovereign-ai-gateway"
    oidc_jwks_url: str | None = None
    allow_test_jwks: bool = True
    pseudonym_salt: str = "sovereign-audit-salt-v1"

    # Downstream sovereign service endpoints
    opa_url: str = "http://localhost:8181"
    qdrant_url: str = "http://localhost:6333"
    qdrant_mode: str = "memory"
    qdrant_collection: str = "sovereign_documents"
    embedding_dim: int = 64
    vllm_url: str = "http://localhost:8001"
    llamacpp_url: str = "http://localhost:8080"
    vllm_model: str = "mistral-7b-instruct-v0.3"
    llamacpp_model: str = "llama-3.1-8b-q4_k_m"
    allow_mock_inference: bool = True
    benchmark_results_path: str = "benchmarks/latest_results.json"
    vision_worker_url: str = "http://localhost:8002"


@lru_cache(maxsize=1)
def get_settings() -> GatewaySettings:
    """Return cached gateway configuration instance."""
    return GatewaySettings()
