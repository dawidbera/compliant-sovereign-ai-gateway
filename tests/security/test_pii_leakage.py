"""Security tests verifying zero unmasked PII leakage in prompts and audit logs."""

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from services.gateway.auth import get_test_jwks_provider
from services.gateway.config import GatewaySettings
from services.gateway.db import get_db_manager
from services.gateway.main import create_app
from services.gateway.models import AuditEvent
from services.gateway.pii_redactor import PIIRedactor


def _build_client(tmp_path: Path) -> TestClient:
    db_path = tmp_path / "pii_test.db"
    settings = GatewaySettings(database_url=f"sqlite:///{db_path}", allow_test_jwks=True)
    return TestClient(create_app(settings=settings))


def test_presidio_masks_german_and_english_pii() -> None:
    """German and English names, emails, IBANs, and phone numbers are 100% masked."""
    redactor = PIIRedactor()

    german_prompt = (
        "Bitte pruefen Sie die Rechnung fuer Frau Erika Mustermann, "
        "E-Mail: erika.mustermann@automotive-dach.de, "
        "IBAN: DE89370400440532013000, Telefon: +49 89 12345678."
    )
    de_res = redactor.redact(german_prompt, language="auto")
    for sensitive in (
        "Erika Mustermann",
        "erika.mustermann@automotive-dach.de",
        "DE89370400440532013000",
        "+49 89 12345678",
    ):
        assert sensitive not in de_res.redacted_text
    assert de_res.entities_redacted >= 4
    assert "<EMAIL_ADDRESS>" in de_res.redacted_text
    assert "<IBAN_CODE>" in de_res.redacted_text
    assert "<PHONE_NUMBER>" in de_res.redacted_text
    assert "<PERSON>" in de_res.redacted_text

    english_prompt = (
        "Contact John Smith at john.smith@example.com or +49 170 9876543 "
        "regarding IBAN DE44500105175407324931."
    )
    en_res = redactor.redact(english_prompt, language="auto")
    for sensitive in (
        "John Smith",
        "john.smith@example.com",
        "+49 170 9876543",
        "DE44500105175407324931",
    ):
        assert sensitive not in en_res.redacted_text
    assert en_res.entities_redacted >= 4


def test_privacy_redact_endpoint_logs_zero_raw_pii_in_audit_db(tmp_path: Path) -> None:
    """Gateway /api/v1/privacy/redact masks PII and writes metadata-only AUDIT_EVENT."""
    jwks = get_test_jwks_provider()
    raw_actor_email = "dpo.auditor@tier1-supplier.de"
    token = jwks.issue_token(subject=raw_actor_email, tenant_id="tenant-stuttgart")

    raw_prompt = (
        "Kunde Herr Lukas Weber (lukas.weber@example.de, "
        "IBAN DE89370400440532013000, Tel +49 171 5550199) bittet um Loeschung."
    )

    with _build_client(tmp_path) as client:
        resp = client.post(
            "/api/v1/privacy/redact",
            headers={"Authorization": f"Bearer {token}"},
            json={"text": raw_prompt, "language": "auto"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["entities_redacted"] >= 4
        for sensitive in (
            "Lukas Weber",
            "lukas.weber@example.de",
            "DE89370400440532013000",
            "+49 171 5550199",
        ):
            assert sensitive not in body["redacted_text"]

        session_gen = get_db_manager().get_session()
        session = next(session_gen)
        try:
            events = session.scalars(select(AuditEvent)).all()
            assert len(events) == 1
            event = events[0]
            assert event.pii_entities_redacted == body["entities_redacted"]
            assert "DSGVO:Art.5" in event.control_ids
            serialized_audit = (
                f"{event.actor_pseudonym}|{event.action}|{event.policy_decision}"
            )
            for sensitive in (
                raw_actor_email,
                "Lukas Weber",
                "lukas.weber@example.de",
                "DE89370400440532013000",
                "+49 171 5550199",
            ):
                assert sensitive not in serialized_audit
        finally:
            session_gen.close()
