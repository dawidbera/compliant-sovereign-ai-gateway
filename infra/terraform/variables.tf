variable "namespace" {
  description = "Kubernetes or OpenShift namespace hosting sovereign AI services"
  type        = string
  default     = "sovereign-ai"
}

variable "tisax_assessment_level" {
  description = "Required ENX TISAX assessment level"
  type        = string
  default     = "AL3"

  validation {
    condition     = contains(["AL2", "AL3"], var.tisax_assessment_level)
    error_message = "TISAX assessment level must be AL2 or AL3."
  }
}

variable "data_residency" {
  description = "Enforced sovereign data residency region"
  type        = string
  default     = "DE"

  validation {
    condition     = contains(["DE", "EU", "DACH"], var.data_residency)
    error_message = "Data residency must remain inside DE, EU, or DACH."
  }
}

variable "data_classification" {
  description = "Default classification label for sovereign AI payloads"
  type        = string
  default     = "confidential"
}

variable "allowed_egress_cidrs" {
  description = "Private RFC 1918 CIDRs permitted for local OT factory cameras and storage"
  type        = list(string)
  default     = ["10.0.0.0/8", "172.16.0.0/12"]
}
