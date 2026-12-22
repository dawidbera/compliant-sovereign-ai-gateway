# Software-emulated KMS audit signing keypair and air-gapped network egress specification.
# Keeps sovereign receipt verification self-contained without external cloud HSM calls.

resource "tls_private_key" "audit_receipt_signing_key" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

locals {
  airgapped_network_policy = {
    apiVersion = "networking.k8s.io/v1"
    kind       = "NetworkPolicy"
    metadata = {
      name      = "sovereign-airgap-egress"
      namespace = var.namespace
      labels    = local.sovereign_labels
    }
    spec = {
      podSelector = {}
      policyTypes = ["Ingress", "Egress"]
      egress = [
        {
          to = [
            {
              namespaceSelector = {
                matchLabels = {
                  "kubernetes.io/metadata.name" = var.namespace
                }
              }
            }
          ]
        }
      ]
    }
  }
}

output "kms_audit_public_key_pem" {
  description = "Public RSA key PEM for verifying GDPR Art. 17 erasure receipts"
  value       = tls_private_key.audit_receipt_signing_key.public_key_pem
}

output "airgapped_network_policy_json" {
  description = "Rendered air-gapped NetworkPolicy denying public internet egress"
  value       = jsonencode(local.airgapped_network_policy)
}
