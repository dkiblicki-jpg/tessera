variable "name_prefix" {
  type        = string
  description = "Prefix for relay resources (e.g. tessera-prod)."
}

variable "vpc_id" {
  type = string
}

variable "subnet_ids" {
  type        = list(string)
  description = "Private subnets in at least two AZs."
  validation {
    condition     = length(var.subnet_ids) >= 2
    error_message = "Relay DB must be multi-AZ; provide at least two subnets."
  }
}

variable "relay_service_security_group_id" {
  type        = string
  description = "SG of the relay service; the only allowed PostgreSQL client."
}

variable "kms_key_arn" {
  type        = string
  description = "Customer-managed KMS key ARN for storage encryption."
}

variable "instance_class" {
  type    = string
  default = "db.r7g.large"
}

variable "engine_version" {
  type    = string
  default = "16.6"
}

variable "allocated_storage" {
  type    = number
  default = 200
}

variable "max_allocated_storage" {
  type    = number
  default = 2000
}

variable "master_username" {
  type    = string
  default = "relay_app"
}

variable "tags" {
  type    = map(string)
  default = {}
}

# Deliberately not variable: backup retention must stay 0. There is no
# configuration switch that enables backups, PITR, snapshots or log exports on
# the relay cluster. If a future exception requires preservation, it must be a
# reviewed code change with legal/security approval and a retention deadline.
