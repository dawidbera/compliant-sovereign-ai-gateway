# Compliance Control Matrix

> [!NOTE]
> Auto-generated from `policies/opa/*.rego` and `policies/kyverno/*.yaml`.

- **Generated At (UTC):** `2026-12-20T22:30:11.581595+00:00`
- **OPA Policies Loaded:** `1`
- **Kyverno Policies Loaded:** `3`
- **Control Pass Rate:** `100%`

| Control ID | Framework | Source | Description | Status |
| --- | --- | --- | --- | --- |
| `DSGVO:Art.5` | DSGVO | `opa:ai_gateway.rego` | Data Minimization & PII-Free Processing | ✅ enforced |
| `DSGVO:Art.17` | DSGVO | `opa:ai_gateway.rego` | Right to Erasure Authorization | ✅ enforced |
| `DSGVO:Art.25` | DSGVO | `opa:ai_gateway.rego` | Privacy by Design & Default | ✅ enforced |
| `DSGVO:Art.32` | DSGVO | `opa:ai_gateway.rego` | Security of Processing & Retention Governance | ✅ enforced |
| `ISO27001:A.5.15` | ISO27001 | `opa:ai_gateway.rego` | Access Control & Tenant Isolation | ✅ enforced |
| `ISO27001:A.8.3` | ISO27001 | `opa:ai_gateway.rego` | Information Access Restriction by Clearance | ✅ enforced |
| `ISO27001:A.8.20` | ISO27001 | `opa:ai_gateway.rego` | Network Security & Zero External LLM Egress | ✅ enforced |
| `ISO27701:B.7.4` | ISO27701 | `opa:ai_gateway.rego` | PII De-Identification Prior to Analytics | ✅ enforced |
| `TISAX:AL3-1.3` | TISAX | `opa:ai_gateway.rego` | TISAX AL3 Sovereign Data Residency (DACH/EU) | ✅ enforced |
| `TISAX:AL3-1.3` | TISAX | `kyverno:require-tisax-labels.yaml` | Require TISAX AL3 Labels and Non-Root Execution | ✅ enforced |
| `ISO27001:A.5.15` | ISO27001 | `kyverno:require-tisax-labels.yaml` | Require TISAX AL3 Labels and Non-Root Execution | ✅ enforced |
| `DSGVO:Art.32` | DSGVO | `kyverno:require-tisax-labels.yaml` | Require TISAX AL3 Labels and Non-Root Execution | ✅ enforced |
| `ISO27001:A.8.20` | ISO27001 | `kyverno:restrict-external-egress.yaml` | Restrict External Egress and SaaS LLM Credentials | ✅ enforced |
| `TISAX:AL3-1.3` | TISAX | `kyverno:restrict-external-egress.yaml` | Restrict External Egress and SaaS LLM Credentials | ✅ enforced |
| `DSGVO:Art.44` | DSGVO | `kyverno:restrict-external-egress.yaml` | Restrict External Egress and SaaS LLM Credentials | ✅ enforced |
