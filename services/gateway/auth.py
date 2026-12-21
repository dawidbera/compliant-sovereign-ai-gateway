"""Keycloak OIDC/JWT verification and deterministic test JWKS support."""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWK
from pydantic import BaseModel, Field

from services.gateway.config import GatewaySettings, get_settings
from services.gateway.errors import ProblemDetailsError

bearer_scheme = HTTPBearer(auto_error=False)


class AuthenticatedActor(BaseModel):
    """Verified identity claims extracted from a Keycloak OIDC JWT."""

    subject: str
    actor_pseudonym: str
    tenant_id: str = "default"
    groups: list[str] = Field(default_factory=list)
    clearance_level: str = "internal"
    roles: list[str] = Field(default_factory=list)


def pseudonymize_identifier(identifier: str, salt: str) -> str:
    """Compute a one-way SHA-256 pseudonym so raw PII never reaches audit logs."""
    digest = hashlib.sha256(f"{salt}:{identifier}".encode()).hexdigest()
    return f"pseudo-{digest[:24]}"


@dataclass
class TestJWKSProvider:
    """In-memory RSA keypair + JWKS generator for local dev and CI verification."""

    kid: str
    private_pem: bytes
    public_jwk: dict[str, Any]

    @classmethod
    def generate(cls, kid: str = "sovereign-test-key-1") -> "TestJWKSProvider":
        """Generate a fresh 2048-bit RSA keypair and corresponding public JWK."""
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
        jwk_dict["kid"] = kid
        jwk_dict["use"] = "sig"
        jwk_dict["alg"] = "RS256"
        return cls(kid=kid, private_pem=private_pem, public_jwk=jwk_dict)

    def jwks_payload(self) -> dict[str, list[dict[str, Any]]]:
        """Return an OIDC-compliant JWKS document."""
        return {"keys": [self.public_jwk]}

    def issue_token(
        self,
        *,
        subject: str,
        tenant_id: str = "tenant-dach-auto",
        groups: list[str] | None = None,
        clearance_level: str = "confidential",
        roles: list[str] | None = None,
        issuer: str = "https://keycloak.sovereign.local/realms/enterprise",
        audience: str = "sovereign-ai-gateway",
        expires_in_seconds: int = 3600,
    ) -> str:
        """Sign an RS256 JWT with enterprise Keycloak claims."""
        now = datetime.now(UTC)
        payload: dict[str, Any] = {
            "sub": subject,
            "tenant_id": tenant_id,
            "groups": groups if groups is not None else ["engineering"],
            "clearance_level": clearance_level,
            "realm_access": {"roles": roles if roles is not None else ["ai_user"]},
            "iss": issuer,
            "aud": audience,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=expires_in_seconds)).timestamp()),
        }
        return jwt.encode(payload, self.private_pem, algorithm="RS256", headers={"kid": self.kid})


_default_test_jwks: TestJWKSProvider | None = None


def get_test_jwks_provider() -> TestJWKSProvider:
    """Return process-wide TestJWKSProvider used when allow_test_jwks is enabled."""
    global _default_test_jwks
    if _default_test_jwks is None:
        _default_test_jwks = TestJWKSProvider.generate()
    return _default_test_jwks


class JWTVerifier:
    """Verifies RS256 JWTs against Keycloak JWKS or local TestJWKSProvider."""

    def __init__(
        self,
        settings: GatewaySettings,
        test_jwks: TestJWKSProvider | None = None,
    ) -> None:
        self.settings = settings
        self.test_jwks = test_jwks or (
            get_test_jwks_provider() if settings.allow_test_jwks else None
        )
        self._cached_jwks: dict[str, Any] | None = None

    def _fetch_jwks(self) -> dict[str, Any]:
        if self.settings.oidc_jwks_url:
            try:
                response = httpx.get(self.settings.oidc_jwks_url, timeout=3.0)
                response.raise_for_status()
                data: dict[str, Any] = response.json()
                self._cached_jwks = data
                return data
            except httpx.HTTPError as exc:
                if self._cached_jwks is not None:
                    return self._cached_jwks
                raise ProblemDetailsError(
                    status=503,
                    title="OIDC JWKS Unavailable",
                    detail=f"Failed to retrieve Keycloak JWKS: {exc}",
                    type_uri="urn:sovereign:error:jwks-unavailable",
                ) from exc

        if self.test_jwks is not None:
            return self.test_jwks.jwks_payload()

        raise ProblemDetailsError(
            status=500,
            title="Auth Misconfiguration",
            detail="No OIDC JWKS URL or local test JWKS provider is configured.",
            type_uri="urn:sovereign:error:auth-misconfigured",
        )

    def _select_signing_key(self, token: str) -> Any:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise ProblemDetailsError(
                status=401,
                title="Invalid Token Header",
                detail=f"Malformed JWT header: {exc}",
                type_uri="urn:sovereign:error:invalid-token",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        kid = header.get("kid")
        jwks = self._fetch_jwks()
        keys = jwks.get("keys", [])
        for jwk_data in keys:
            if kid is None or jwk_data.get("kid") == kid:
                return PyJWK.from_dict(jwk_data).key

        raise ProblemDetailsError(
            status=401,
            title="Unknown Signing Key",
            detail="JWT key ID was not found in the active JWKS.",
            type_uri="urn:sovereign:error:unknown-kid",
            headers={"WWW-Authenticate": "Bearer"},
        )

    def verify(self, token: str) -> AuthenticatedActor:
        """Validate JWT signature, issuer, audience, and expiration."""
        signing_key = self._select_signing_key(token)
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                signing_key,
                algorithms=["RS256"],
                audience=self.settings.oidc_audience,
                issuer=self.settings.oidc_issuer,
            )
        except jwt.ExpiredSignatureError as exc:
            raise ProblemDetailsError(
                status=401,
                title="Token Expired",
                detail="The supplied Bearer JWT has expired.",
                type_uri="urn:sovereign:error:token-expired",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc
        except jwt.PyJWTError as exc:
            raise ProblemDetailsError(
                status=401,
                title="Invalid Bearer Token",
                detail=f"JWT validation failed: {exc}",
                type_uri="urn:sovereign:error:invalid-token",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        subject = str(claims.get("sub", "")).strip()
        if not subject:
            raise ProblemDetailsError(
                status=401,
                title="Missing Subject Claim",
                detail="JWT must include a non-empty 'sub' claim.",
                type_uri="urn:sovereign:error:missing-sub",
                headers={"WWW-Authenticate": "Bearer"},
            )

        raw_groups = claims.get("groups", [])
        groups = [str(g) for g in raw_groups] if isinstance(raw_groups, list) else []

        realm_access = claims.get("realm_access", {})
        raw_roles = realm_access.get("roles", []) if isinstance(realm_access, dict) else []
        roles = [str(r) for r in raw_roles] if isinstance(raw_roles, list) else []

        return AuthenticatedActor(
            subject=subject,
            actor_pseudonym=pseudonymize_identifier(subject, self.settings.pseudonym_salt),
            tenant_id=str(claims.get("tenant_id", "default")),
            groups=groups,
            clearance_level=str(claims.get("clearance_level", "internal")),
            roles=roles,
        )


def get_current_actor(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    settings: Annotated[GatewaySettings, Depends(get_settings)],
) -> AuthenticatedActor:
    """FastAPI dependency requiring a valid Bearer JWT."""
    if credentials is None or not credentials.credentials:
        raise ProblemDetailsError(
            status=401,
            title="Authentication Required",
            detail="Missing Bearer authorization token.",
            type_uri="urn:sovereign:error:missing-token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    verifier = JWTVerifier(settings=settings)
    return verifier.verify(credentials.credentials)
