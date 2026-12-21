package ai_gateway

import rego.v1

# Control metadata catalog mapped to DSGVO, ISO/IEC 27001, ISO/IEC 27701, and TISAX AL3.
controls := [
	{
		"control_id": "DSGVO:Art.5",
		"framework": "DSGVO",
		"title": "Data Minimization & PII-Free Processing",
		"rule": "pii_redacted_before_inference",
	},
	{
		"control_id": "DSGVO:Art.17",
		"framework": "DSGVO",
		"title": "Right to Erasure Authorization",
		"rule": "gdpr_erasure_dpo_only",
	},
	{
		"control_id": "DSGVO:Art.25",
		"framework": "DSGVO",
		"title": "Privacy by Design & Default",
		"rule": "sovereign_local_backend_only",
	},
	{
		"control_id": "DSGVO:Art.32",
		"framework": "DSGVO",
		"title": "Security of Processing & Retention Governance",
		"rule": "retention_within_policy_limit",
	},
	{
		"control_id": "ISO27001:A.5.15",
		"framework": "ISO27001",
		"title": "Access Control & Tenant Isolation",
		"rule": "tenant_isolation_and_groups",
	},
	{
		"control_id": "ISO27001:A.8.3",
		"framework": "ISO27001",
		"title": "Information Access Restriction by Clearance",
		"rule": "clearance_level_hierarchy",
	},
	{
		"control_id": "ISO27001:A.8.20",
		"framework": "ISO27001",
		"title": "Network Security & Zero External LLM Egress",
		"rule": "sovereign_local_backend_only",
	},
	{
		"control_id": "ISO27701:B.7.4",
		"framework": "ISO27701",
		"title": "PII De-Identification Prior to Analytics",
		"rule": "pii_redacted_before_inference",
	},
	{
		"control_id": "TISAX:AL3-1.3",
		"framework": "TISAX",
		"title": "TISAX AL3 Sovereign Data Residency (DACH/EU)",
		"rule": "eu_dach_residency_required",
	},
]

clearance_rank := {
	"public": 0,
	"internal": 1,
	"confidential": 2,
	"secret": 3,
	"strictly_confidential": 4,
}

allowed_backends := {"vllm", "llamacpp", "ollama", "vision", "none"}

allowed_residencies := {"DE", "EU", "DACH"}

default allow := false

allow if {
	count(deny_reasons) == 0
}

deny_reasons contains msg if {
	not input.actor.tenant_id
	msg := "ISO27001:A.5.15 Missing tenant_id on authenticated actor"
}

deny_reasons contains msg if {
	input.requested_tenant_id
	input.requested_tenant_id != input.actor.tenant_id
	msg := "ISO27001:A.5.15 Cross-tenant access denied"
}

deny_reasons contains msg if {
	count(input.actor.groups) == 0
	msg := "ISO27001:A.5.15 Actor must belong to at least one authorized group"
}

deny_reasons contains msg if {
	residency := object.get(input, "data_residency", "DE")
	not residency in allowed_residencies
	msg := "TISAX:AL3-1.3 Non-EU/DACH data residency is forbidden"
}

deny_reasons contains msg if {
	backend := object.get(input, "backend", "none")
	not backend in allowed_backends
	msg := "ISO27001:A.8.20 External SaaS LLM backends are prohibited"
}

deny_reasons contains msg if {
	input.action == "chat.completions"
	not object.get(input, "pii_redacted", false)
	msg := "DSGVO:Art.5 Presidio PII redaction is mandatory prior to LLM inference"
}

deny_reasons contains msg if {
	actor_level := object.get(clearance_rank, object.get(input.actor, "clearance_level", "internal"), 1)
	required_level := object.get(clearance_rank, object.get(input, "data_classification", "internal"), 1)
	actor_level < required_level
	msg := "ISO27001:A.8.3 Insufficient clearance level for requested classification"
}

deny_reasons contains msg if {
	retention := object.get(input, "retention_days", 365)
	retention > 365
	msg := "DSGVO:Art.32 Retention period exceeds 365-day maximum policy"
}

deny_reasons contains msg if {
	input.action == "gdpr.erase"
	roles := {r | some r in object.get(input.actor, "roles", [])}
	not "dpo" in roles
	not "admin" in roles
	msg := "DSGVO:Art.17 Erasure requires DPO or admin role"
}

control_ids := [c.control_id | some c in controls]

decision := {
	"allow": allow,
	"policy_id": "ai_gateway.sovereign_guard",
	"deny_reasons": sort([r | some r in deny_reasons]),
	"control_ids": control_ids,
}
