"""GDPR Art. 17 Right-to-be-Forgotten cascade erasure engine."""

import hashlib
from datetime import UTC, datetime

from pydantic import BaseModel
from sqlalchemy import delete
from sqlalchemy.orm import Session

from services.gateway.auth import AuthenticatedActor, pseudonymize_identifier
from services.gateway.config import GatewaySettings
from services.gateway.db import ensure_tenant, record_audit_event
from services.gateway.models import DocumentMetadata, ErasureReceipt
from services.gateway.opa_client import OPAClient
from services.gateway.rag_acl import QdrantACLStore


class ErasureResponse(BaseModel):
    """API response returned upon completed GDPR Art. 17 cascade erasure."""

    receipt_id: str
    postgres_rows_affected: int
    qdrant_points_deleted: int
    sha256_proof: str


def execute_subject_erasure(
    *,
    db: Session,
    qdrant_store: QdrantACLStore,
    opa_client: OPAClient,
    settings: GatewaySettings,
    actor: AuthenticatedActor,
    subject_id: str,
    reason: str = "art17_request",
) -> ErasureResponse:
    """Purge a data subject across Qdrant and PostgreSQL and persist a SHA-256 receipt."""
    decision = opa_client.authorize_or_raise(
        actor=actor,
        action="gdpr.erase",
        backend="none",
        data_residency="DE",
        data_classification="confidential",
        pii_redacted=True,
    )

    ensure_tenant(db, actor.tenant_id)
    qdrant_deleted = qdrant_store.delete_by_subject(
        subject_id=subject_id,
        tenant_id=actor.tenant_id,
    )

    stmt = delete(DocumentMetadata).where(
        DocumentMetadata.subject_id == subject_id,
        DocumentMetadata.tenant_id == actor.tenant_id,
    )
    result = db.execute(stmt)
    pg_rows_affected = int(getattr(result, "rowcount", 0) or 0)

    subject_id_hash = pseudonymize_identifier(subject_id, settings.pseudonym_salt)
    executed_at = datetime.now(UTC)
    proof_material = (
        f"{actor.tenant_id}|{subject_id_hash}|{pg_rows_affected}|"
        f"{qdrant_deleted}|{reason}|{executed_at.isoformat()}"
    )
    sha256_proof = hashlib.sha256(proof_material.encode()).hexdigest()

    receipt = ErasureReceipt(
        tenant_id=actor.tenant_id,
        subject_id_hash=subject_id_hash,
        postgres_rows_affected=pg_rows_affected,
        qdrant_points_deleted=qdrant_deleted,
        sha256_proof=sha256_proof,
        executed_at=executed_at,
    )
    db.add(receipt)
    db.commit()
    db.refresh(receipt)

    record_audit_event(
        db,
        tenant_id=actor.tenant_id,
        actor_pseudonym=actor.actor_pseudonym,
        action="gdpr.erase",
        policy_decision="allow",
        control_ids=decision.control_ids or ["DSGVO:Art.17", "ISO27701:B.7.4"],
        pii_entities_redacted=0,
    )

    return ErasureResponse(
        receipt_id=receipt.receipt_id,
        postgres_rows_affected=pg_rows_affected,
        qdrant_points_deleted=qdrant_deleted,
        sha256_proof=sha256_proof,
    )
