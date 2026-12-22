terraform {
  required_version = ">= 1.6.0"
  required_providers {
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
  }
}

locals {
  sovereign_labels = {
    "app.kubernetes.io/part-of"                   = "compliant-sovereign-ai-gateway"
    "tisax.enx.com/assessment-level"              = var.tisax_assessment_level
    "compliance.sovereign.ai/data-residency"      = var.data_residency
    "compliance.sovereign.ai/data-classification" = var.data_classification
    "sovereign.ai/network-zone"                   = "air-gapped"
  }
}

output "sovereign_namespace" {
  description = "Target Kubernetes/OpenShift namespace for sovereign AI workloads"
  value       = var.namespace
}

output "sovereign_labels" {
  description = "Mandatory TISAX AL3 and ISO 27001 workload labels"
  value       = local.sovereign_labels
}
