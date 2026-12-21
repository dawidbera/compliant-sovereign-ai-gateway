"""SQLAlchemy ORM models aligned with the Sovereign AI & Vision ER schema."""

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def new_uuid() -> str:
    """Generate a string UUID identifier."""
    return str(uuid4())


class Base(DeclarativeBase):
    """Base declarative class for gateway ORM entities."""


class Tenant(Base):
    """Enterprise tenant compliance profile and retention policy."""

    __tablename__ = "tenant"

    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    tisax_assessment_level: Mapped[str] = mapped_column(String(32), default="AL3")
    data_classification: Mapped[str] = mapped_column(String(64), default="confidential")
    retention_days: Mapped[int] = mapped_column(Integer, default=365)

    documents: Mapped[list["DocumentMetadata"]] = relationship(back_populates="tenant")
    audit_events: Mapped[list["AuditEvent"]] = relationship(back_populates="tenant")
    erasure_receipts: Mapped[list["ErasureReceipt"]] = relationship(back_populates="tenant")


class DocumentMetadata(Base):
    """Indexed document metadata carrying group ACLs and subject linkage."""

    __tablename__ = "document_metadata"

    doc_id: Mapped[str] = mapped_column(String(128), primary_key=True, default=new_uuid)
    subject_id: Mapped[str] = mapped_column(String(128), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenant.tenant_id"), index=True)
    allowed_groups: Mapped[list[str]] = mapped_column(JSON, default=list)
    clearance_level: Mapped[str] = mapped_column(String(64), default="internal")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    tenant: Mapped[Tenant] = relationship(back_populates="documents")


class AuditEvent(Base):
    """Metadata-only compliance audit event (never stores raw PII)."""

    __tablename__ = "audit_event"

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenant.tenant_id"), index=True)
    actor_pseudonym: Mapped[str] = mapped_column(String(128), index=True)
    action: Mapped[str] = mapped_column(String(128))
    policy_decision: Mapped[str] = mapped_column(String(64))
    control_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    pii_entities_redacted: Mapped[int] = mapped_column(Integer, default=0)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    tenant: Mapped[Tenant] = relationship(back_populates="audit_events")


class ErasureReceipt(Base):
    """Tamper-evident GDPR Art. 17 cascade erasure receipt."""

    __tablename__ = "erasure_receipt"

    receipt_id: Mapped[str] = mapped_column(String(128), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenant.tenant_id"), index=True)
    subject_id_hash: Mapped[str] = mapped_column(String(128), index=True)
    postgres_rows_affected: Mapped[int] = mapped_column(Integer, default=0)
    qdrant_points_deleted: Mapped[int] = mapped_column(Integer, default=0)
    sha256_proof: Mapped[str] = mapped_column(String(128))
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    tenant: Mapped[Tenant] = relationship(back_populates="erasure_receipts")


class InspectionRecord(Base):
    """Industrial computer vision inspection header record."""

    __tablename__ = "inspection_record"

    inspection_id: Mapped[str] = mapped_column(String(128), primary_key=True, default=new_uuid)
    part_id: Mapped[str] = mapped_column(String(128), index=True)
    line_id: Mapped[str] = mapped_column(String(128), index=True)
    status: Mapped[str] = mapped_column(String(64))
    qa_summary: Mapped[str] = mapped_column(Text)
    inspected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    defects: Mapped[list["DefectDetection"]] = relationship(
        back_populates="inspection", cascade="all, delete-orphan"
    )


class DefectDetection(Base):
    """Individual bounding-box defect detected during a vision inspection."""

    __tablename__ = "defect_detection"

    detection_id: Mapped[str] = mapped_column(String(128), primary_key=True, default=new_uuid)
    inspection_id: Mapped[str] = mapped_column(
        ForeignKey("inspection_record.inspection_id"), index=True
    )
    defect_class: Mapped[str] = mapped_column(String(64))
    confidence: Mapped[float] = mapped_column(Float)
    bbox: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)

    inspection: Mapped[InspectionRecord] = relationship(back_populates="defects")
