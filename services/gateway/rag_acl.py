"""Qdrant ACL-filtered enterprise vector search and document indexing."""

import hashlib
import math
import re
from uuid import uuid4

from pydantic import BaseModel, Field
from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    FieldCondition,
    Filter,
    FilterSelector,
    MatchAny,
    MatchValue,
    PointStruct,
    VectorParams,
)
from sqlalchemy.orm import Session

from services.gateway.auth import AuthenticatedActor
from services.gateway.config import GatewaySettings, get_settings
from services.gateway.db import ensure_tenant
from services.gateway.models import DocumentMetadata
from services.gateway.opa_client import CLEARANCE_RANK

DEFAULT_COLLECTION = "sovereign_documents"


class DocumentIngestRequest(BaseModel):
    """Payload to index a confidential enterprise document with group ACLs."""

    doc_id: str | None = None
    subject_id: str
    text: str
    allowed_groups: list[str] = Field(min_length=1)
    clearance_level: str = "internal"


class DocumentIngestResponse(BaseModel):
    """Confirmation returned after indexing a document in Qdrant and PostgreSQL."""

    doc_id: str
    subject_id: str
    tenant_id: str
    allowed_groups: list[str]
    clearance_level: str


class SearchRequest(BaseModel):
    """Enterprise semantic search request body."""

    query: str
    top_k: int = Field(default=5, ge=1, le=50)


class SearchHit(BaseModel):
    """Single authorized document chunk returned by Qdrant ACL search."""

    doc_id: str
    subject_id: str
    score: float
    text: str
    allowed_groups: list[str]
    clearance_level: str


class SearchResponse(BaseModel):
    """ACL-filtered semantic search response matching the API contract."""

    results: list[SearchHit]
    filtered_by_groups: list[str]


def compute_local_embedding(text: str, dim: int = 64) -> list[float]:
    """Generate a deterministic air-gapped L2-normalized embedding vector from text."""
    vec = [0.0] * dim
    tokens = re.findall(r"[a-z0-9äöüß]+", text.lower())
    if not tokens:
        vec[0] = 1.0
        return vec

    features: list[str] = list(tokens)
    for token in tokens:
        if len(token) >= 3:
            features.extend(token[i : i + 3] for i in range(len(token) - 2))

    for feat in features:
        digest = hashlib.sha256(feat.encode()).digest()
        idx = int.from_bytes(digest[:4], "big") % dim
        sign = 1.0 if (digest[4] % 2 == 0) else -1.0
        vec[idx] += sign

    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0.0:
        vec[0] = 1.0
        return vec
    return [v / norm for v in vec]


def _allowed_clearances_for(actor_clearance: str) -> list[str]:
    actor_rank = CLEARANCE_RANK.get(actor_clearance, 1)
    return [level for level, rank in CLEARANCE_RANK.items() if rank <= actor_rank]


class QdrantACLStore:
    """Manages Qdrant vector storage with strict JWT group & tenant ACL filters."""

    def __init__(self, settings: GatewaySettings) -> None:
        self.settings = settings
        self.collection_name = settings.qdrant_collection
        self.dim = settings.embedding_dim
        if settings.qdrant_mode == "memory":
            self.client = QdrantClient(location=":memory:")
        else:
            self.client = QdrantClient(url=settings.qdrant_url)
        self._ensure_collection()

    def _ensure_collection(self) -> None:
        collections = {c.name for c in self.client.get_collections().collections}
        if self.collection_name not in collections:
            self.client.create_collection(
                collection_name=self.collection_name,
                vectors_config=VectorParams(size=self.dim, distance=Distance.COSINE),
            )

    def ingest_document(
        self,
        db: Session,
        *,
        actor: AuthenticatedActor,
        request: DocumentIngestRequest,
    ) -> DocumentIngestResponse:
        """Store document metadata in PostgreSQL and vector + ACL payload in Qdrant."""
        doc_id = request.doc_id or str(uuid4())
        ensure_tenant(db, actor.tenant_id)

        existing = db.get(DocumentMetadata, doc_id)
        if existing is None:
            meta = DocumentMetadata(
                doc_id=doc_id,
                subject_id=request.subject_id,
                tenant_id=actor.tenant_id,
                allowed_groups=request.allowed_groups,
                clearance_level=request.clearance_level,
            )
            db.add(meta)
        else:
            existing.subject_id = request.subject_id
            existing.tenant_id = actor.tenant_id
            existing.allowed_groups = request.allowed_groups
            existing.clearance_level = request.clearance_level
        db.commit()

        vector = compute_local_embedding(request.text, dim=self.dim)
        point_uuid = str(uuid4())
        self.client.upsert(
            collection_name=self.collection_name,
            points=[
                PointStruct(
                    id=point_uuid,
                    vector=vector,
                    payload={
                        "doc_id": doc_id,
                        "subject_id": request.subject_id,
                        "tenant_id": actor.tenant_id,
                        "allowed_groups": request.allowed_groups,
                        "clearance_level": request.clearance_level,
                        "text": request.text,
                    },
                )
            ],
        )

        return DocumentIngestResponse(
            doc_id=doc_id,
            subject_id=request.subject_id,
            tenant_id=actor.tenant_id,
            allowed_groups=request.allowed_groups,
            clearance_level=request.clearance_level,
        )

    def search(
        self,
        *,
        actor: AuthenticatedActor,
        query: str,
        top_k: int = 5,
    ) -> SearchResponse:
        """Execute Qdrant vector search filtered by tenant_id, jwt.groups, and clearance."""
        if not actor.groups:
            return SearchResponse(results=[], filtered_by_groups=[])

        query_vec = compute_local_embedding(query, dim=self.dim)
        permitted_clearances = _allowed_clearances_for(actor.clearance_level)

        acl_filter = Filter(
            must=[
                FieldCondition(key="tenant_id", match=MatchValue(value=actor.tenant_id)),
                FieldCondition(key="allowed_groups", match=MatchAny(any=actor.groups)),
                FieldCondition(
                    key="clearance_level",
                    match=MatchAny(any=permitted_clearances),
                ),
            ]
        )

        response = self.client.query_points(
            collection_name=self.collection_name,
            query=query_vec,
            query_filter=acl_filter,
            limit=top_k,
            with_payload=True,
        )

        hits: list[SearchHit] = []
        for point in response.points:
            payload = point.payload or {}
            hits.append(
                SearchHit(
                    doc_id=str(payload.get("doc_id", "")),
                    subject_id=str(payload.get("subject_id", "")),
                    score=round(float(point.score), 4),
                    text=str(payload.get("text", "")),
                    allowed_groups=[str(g) for g in payload.get("allowed_groups", [])],
                    clearance_level=str(payload.get("clearance_level", "internal")),
                )
            )
        return SearchResponse(results=hits, filtered_by_groups=list(actor.groups))

    def count_subject_points(self, *, subject_id: str, tenant_id: str) -> int:
        """Count Qdrant points belonging to a subject within a tenant."""
        subject_filter = Filter(
            must=[
                FieldCondition(key="tenant_id", match=MatchValue(value=tenant_id)),
                FieldCondition(key="subject_id", match=MatchValue(value=subject_id)),
            ]
        )
        result = self.client.count(
            collection_name=self.collection_name,
            count_filter=subject_filter,
            exact=True,
        )
        return int(result.count)

    def delete_by_subject(self, *, subject_id: str, tenant_id: str) -> int:
        """Delete all Qdrant points matching subject_id and tenant_id."""
        before_count = self.count_subject_points(subject_id=subject_id, tenant_id=tenant_id)
        if before_count == 0:
            return 0

        subject_filter = Filter(
            must=[
                FieldCondition(key="tenant_id", match=MatchValue(value=tenant_id)),
                FieldCondition(key="subject_id", match=MatchValue(value=subject_id)),
            ]
        )
        self.client.delete(
            collection_name=self.collection_name,
            points_selector=FilterSelector(filter=subject_filter),
            wait=True,
        )
        return before_count


_default_acl_store: QdrantACLStore | None = None


def get_qdrant_acl_store() -> QdrantACLStore:
    """Return process-wide QdrantACLStore instance."""
    global _default_acl_store
    if _default_acl_store is None:
        _default_acl_store = QdrantACLStore(get_settings())
    return _default_acl_store


def reset_qdrant_acl_store(settings: GatewaySettings | None = None) -> QdrantACLStore:
    """Reset the singleton QdrantACLStore (used on app startup and test isolation)."""
    global _default_acl_store
    _default_acl_store = QdrantACLStore(settings or get_settings())
    return _default_acl_store
