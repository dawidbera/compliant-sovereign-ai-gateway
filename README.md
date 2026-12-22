# DSGVO, ISO 27001 & TISAX Sovereign AI & Vision Gateway

Sovereign, air-gapped Enterprise AI Gateway and Industrial Computer Vision platform engineered for regulated DACH industries (Automotive, Manufacturing, Banking, Insurance).

> [!NOTE]
> Runs 100% locally via Docker Compose, KinD, or Red Hat OpenShift with zero outbound SaaS LLM calls.

![Sovereign AI Gateway Demo](docs/assets/demo.gif)

---

## Key Capabilities

- **Sovereign Local LLM Inference & Benchmarking:** Unified OpenAI-compatible routing across **vLLM** and **Llama.cpp / Ollama** (`POST /api/v1/chat/completions`) with reproducible TTFT, throughput (tokens/s), and p95 latency benchmarks (`benchmarks/run_benchmark.py`).
- **Privacy & PII Redaction (DSGVO / GDPR):** Bilingual German/English PII detection and masking (**Microsoft Presidio** + spaCy + DACH IBAN/phone recognizers) before prompts reach local inference engines or audit logs.
- **Enterprise RAG with Document-Level ACLs:** Keycloak OIDC JWT claims (`tenant_id`, `groups`, `clearance_level`) enforced directly inside **Qdrant** payload filters (`POST /api/v1/search`).
- **GDPR Art. 17 Right-to-be-Forgotten:** Atomic cascade erasure (`DELETE /api/v1/gdpr/subjects/{subject_id}`) purging vectors in Qdrant, removing metadata in PostgreSQL, and issuing a SHA-256 `ERASURE_RECEIPT`.
- **Industrial Computer Vision + QA Summary:** **OpenCV** ROI/edge preprocessing + **PyTorch** CNN defect classifier (`POST /api/v1/vision/inspect`) paired with sovereign LLM root-cause QA summaries.
- **Compliance-as-Code:** **OPA (Rego)** runtime policies and **Kyverno (CEL `ValidatingPolicy`)** cluster admission controls mapped to **DSGVO**, **ISO/IEC 27001**, **ISO/IEC 27701**, and **TISAX AL3**, exported to [docs/compliance-matrix.md](docs/compliance-matrix.md).

---

## Architecture

```mermaid
flowchart TB
    subgraph Clients["Enterprise Clients & OT Edge"]
        EMP["Employee / Enterprise Search"]
        CAM["Factory Camera / QA Station"]
        DPO["DPO / Compliance Auditor"]
    end

    subgraph SecurityPlane["Identity, Privacy & Compliance Plane"]
        KC["Keycloak OIDC (JWT + Groups)"]
        GW["Sovereign AI Gateway (FastAPI)"]
        PII["Microsoft Presidio (PII Redaction)"]
        OPA["OPA Engine (Rego Controls)"]
    end

    subgraph DataAndAI["Sovereign Data, Vision & Inference"]
        QD[("Qdrant Vector DB (ACL Payload Index)")]
        PG[("PostgreSQL (Metadata, Audit, Receipts)")]
        CV["Vision Worker (OpenCV + PyTorch)"]
        VLLM["vLLM Serving"]
        LLAMA["Llama.cpp / Ollama Serving"]
    end

    subgraph Platform["Governance, Platform & Observability"]
        KYR["Kyverno Cluster Policies"]
        OTEL["OpenTelemetry + Prometheus + Grafana"]
        TF["Terraform + Kustomize (K8s / OpenShift)"]
    end

    EMP --> KC --> GW
    CAM --> GW
    DPO --> GW
    GW --> OPA
    GW --> PII
    GW --> QD
    GW --> PG
    GW --> CV
    GW --> VLLM
    GW --> LLAMA
    CV --> VLLM
    GW --> OTEL
    KYR -.-> TF
```

---

## Runtime Flows

### Compliant Enterprise Search & Sovereign Inference

```mermaid
sequenceDiagram
    autonumber
    actor User as Employee (Keycloak JWT)
    participant GW as Sovereign AI Gateway
    participant OPA as OPA Policy Engine
    participant PII as Presidio PII Redactor
    participant QD as Qdrant (ACL-Filtered)
    participant LLM as vLLM / Llama.cpp
    participant Audit as Tamper-Evident Audit DB

    User->>GW: POST /api/v1/chat/completions (Bearer JWT)
    GW->>PII: Scan & mask PII entities (Name, IBAN, Email, Phone)
    PII-->>GW: Sanitized prompt + redaction stats
    GW->>OPA: Evaluate RBAC/ABAC & data classification policy
    alt Policy Denied
        OPA-->>GW: Deny (ISO 27001 / TISAX / DSGVO violation)
        GW-->>User: 403 Forbidden (RFC 7807 ProblemDetails)
    else Policy Allowed
        GW->>QD: Vector search with filter (allowed_groups IN jwt.groups)
        QD-->>GW: Authorized context chunks only
        GW->>LLM: Execute local inference (no external egress)
        LLM-->>GW: Grounded completion
        GW->>Audit: Persist metadata-only audit log (no raw PII)
        GW-->>User: 200 OK + citations + compliance_receipt_id
    end
```

### Industrial Vision Inspection & GDPR Art. 17 Erasure

```mermaid
sequenceDiagram
    autonumber
    actor Operator as Quality Engineer / DPO
    participant GW as Sovereign AI Gateway
    participant CV as OpenCV + PyTorch Worker
    participant LLM as Local LLM (vLLM/Llama.cpp)
    participant DB as PostgreSQL
    participant QD as Qdrant

    rect rgb(235, 245, 255)
        Note over Operator,LLM: Industrial Defect Inspection Flow
        Operator->>GW: POST /api/v1/vision/inspect (image + part_id)
        GW->>CV: Preprocess (OpenCV) & infer defect class (PyTorch)
        CV-->>GW: defect_class, confidence, bbox_list
        GW->>LLM: Generate TISAX-compliant root-cause & QA note
        LLM-->>GW: Structured QA summary
        GW-->>Operator: 200 OK (inspection_id, defects, qa_summary)
    end

    rect rgb(255, 243, 235)
        Note over Operator,QD: GDPR Art. 17 Right-to-be-Forgotten Flow
        Operator->>GW: DELETE /api/v1/gdpr/subjects/{subject_id}
        GW->>QD: Delete points matching subject_id
        GW->>DB: Delete subject metadata & write SHA-256 receipt
        GW-->>Operator: 200 OK (deleted_vectors, deleted_rows, sha256_proof)
    end
```

---

## Domain Data Model

```mermaid
erDiagram
    TENANT ||--o{ DOCUMENT_METADATA : owns
    TENANT ||--o{ AUDIT_EVENT : generates
    TENANT ||--o{ ERASURE_RECEIPT : records
    INSPECTION_RECORD ||--o{ DEFECT_DETECTION : contains

    TENANT {
        string tenant_id
        string tisax_assessment_level
        string data_classification
        int retention_days
    }
    DOCUMENT_METADATA {
        string doc_id
        string subject_id
        string tenant_id
        json allowed_groups
        string clearance_level
        datetime created_at
    }
    AUDIT_EVENT {
        string event_id
        string tenant_id
        string actor_pseudonym
        string action
        string policy_decision
        json control_ids
        int pii_entities_redacted
        datetime timestamp
    }
    ERASURE_RECEIPT {
        string receipt_id
        string tenant_id
        string subject_id_hash
        int postgres_rows_affected
        int qdrant_points_deleted
        string sha256_proof
        datetime executed_at
    }
    INSPECTION_RECORD {
        string inspection_id
        string part_id
        string line_id
        string status
        text qa_summary
        datetime inspected_at
    }
    DEFECT_DETECTION {
        string detection_id
        string inspection_id
        string defect_class
        float confidence
        json bbox
    }
```

---

## API Contracts

All `/api/v1/*` endpoints require a Bearer JWT and return RFC 7807 `application/problem+json` on error.

| Method & Path | Purpose | Request Summary | Response Summary |
| --- | --- | --- | --- |
| `GET /api/v1/auth/whoami` | Inspect verified JWT claims & audit record | Bearer JWT header | `{ "actor_pseudonym": str, "tenant_id": str, "groups": list, "audit_event_id": str }` |
| `POST /api/v1/privacy/redact` | Standalone Presidio PII scan and masking | `{ "text": str, "language": "auto" \| "de" \| "en" }` | `{ "redacted_text": str, "entities_redacted": int, "entity_counts": dict }` |
| `POST /api/v1/documents` | Index confidential document with group ACLs | `{ "subject_id": str, "text": str, "allowed_groups": list, "clearance_level": str }` | `{ "doc_id": str, "subject_id": str, "tenant_id": str, "allowed_groups": list }` |
| `POST /api/v1/search` | Enterprise semantic search with JWT group ACL filter | `{ "query": str, "top_k": int }` | `{ "results": list, "filtered_by_groups": list }` |
| `POST /api/v1/chat/completions` | Sovereign PII-redacted LLM completion with optional RAG | `{ "messages": list, "backend": "vllm" \| "llamacpp", "use_rag": bool }` | `{ "id": str, "content": str, "citations": list, "pii_redacted_count": int, "compliance_controls": list }` |
| `POST /api/v1/vision/inspect` | Industrial component inspection via OpenCV + PyTorch + LLM | `multipart/form-data` (`image`, `part_id`, `line_id`) | `{ "inspection_id": str, "passed": bool, "defects": list, "qa_summary": str }` |
| `DELETE /api/v1/gdpr/subjects/{subject_id}` | GDPR Art. 17 cascade erasure across Postgres & Qdrant | Path `subject_id` + `?reason=art17_request` | `{ "receipt_id": str, "postgres_rows_affected": int, "qdrant_points_deleted": int, "sha256_proof": str }` |
| `GET /api/v1/compliance/report` | Export live compliance posture across frameworks | `?framework=all\|dsgvo\|iso27001\|iso27701\|tisax` | `{ "generated_at": str, "controls": list, "opa_policies_loaded": int, "pass_rate": float }` |
| `GET /api/v1/benchmarks/inference` | Retrieve latest vLLM vs Llama.cpp benchmark metrics | None | `{ "runs": [{ "backend": str, "ttft_ms": float, "tokens_per_sec": float, "p95_latency_ms": float }] }` |

---

## Local Verification & Quickstart

```bash
# Python static analysis, strict typing, and test suite
make verify

# Policy-as-Code verification
opa test policies/opa -v
kyverno test policies/kyverno

# Generate automated compliance control matrix
make compliance-matrix

# Run reproducible vLLM vs Llama.cpp benchmark
make benchmark

# Validate Terraform & Kubernetes/OpenShift Kustomize overlays
terraform -chdir=infra/terraform init -backend=false
terraform -chdir=infra/terraform validate
kubectl kustomize deploy/kustomize/overlays/kind > /dev/null
kubectl kustomize deploy/kustomize/overlays/openshift > /dev/null
```
