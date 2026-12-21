package ai_gateway_test

import data.ai_gateway
import rego.v1

base_input := {
	"action": "chat.completions",
	"backend": "vllm",
	"data_residency": "DE",
	"data_classification": "confidential",
	"pii_redacted": true,
	"retention_days": 180,
	"requested_tenant_id": "tenant-dach-auto",
	"actor": {
		"tenant_id": "tenant-dach-auto",
		"groups": ["engineering", "tisax_al3"],
		"clearance_level": "confidential",
		"roles": ["ai_user"],
	},
}

test_allow_sovereign_inference if {
	res := ai_gateway.decision with input as base_input
	res.allow == true
	count(res.deny_reasons) == 0
}

test_deny_external_saas_backend if {
	bad := object.union(base_input, {"backend": "openai-saas"})
	res := ai_gateway.decision with input as bad
	res.allow == false
	some reason in res.deny_reasons
	contains(reason, "ISO27001:A.8.20")
}

test_deny_non_eu_residency if {
	bad := object.union(base_input, {"data_residency": "US-EAST"})
	res := ai_gateway.decision with input as bad
	res.allow == false
	some reason in res.deny_reasons
	contains(reason, "TISAX:AL3-1.3")
}

test_deny_cross_tenant_access if {
	bad := object.union(base_input, {"requested_tenant_id": "tenant-competitor"})
	res := ai_gateway.decision with input as bad
	res.allow == false
	some reason in res.deny_reasons
	contains(reason, "ISO27001:A.5.15")
}

test_deny_insufficient_clearance if {
	bad := object.union(base_input, {"data_classification": "strictly_confidential"})
	res := ai_gateway.decision with input as bad
	res.allow == false
	some reason in res.deny_reasons
	contains(reason, "ISO27001:A.8.3")
}

test_deny_unredacted_pii_for_inference if {
	bad := object.union(base_input, {"pii_redacted": false})
	res := ai_gateway.decision with input as bad
	res.allow == false
	some reason in res.deny_reasons
	contains(reason, "DSGVO:Art.5")
}

test_gdpr_erasure_requires_dpo_role if {
	denied := object.union(base_input, {"action": "gdpr.erase"})
	res_denied := ai_gateway.decision with input as denied
	res_denied.allow == false

	allowed_actor := object.union(base_input.actor, {"roles": ["dpo"]})
	allowed := object.union(base_input, {"action": "gdpr.erase", "actor": allowed_actor})
	res_allowed := ai_gateway.decision with input as allowed
	res_allowed.allow == true
}

test_control_metadata_covers_all_frameworks if {
	frameworks := {c.framework | some c in ai_gateway.controls}
	"DSGVO" in frameworks
	"ISO27001" in frameworks
	"ISO27701" in frameworks
	"TISAX" in frameworks
}
