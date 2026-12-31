variable "name_prefix" {
  type        = string
  description = "Prefix for account-plane resources (e.g. tessera-prod)."
}

variable "vpc_id" {
  type = string
}

variable "subnet_ids" {
  type        = list(string)
  description = "Private subnets in at least two AZs."
  validation {
    condition     = length(var.subnet_ids) >= 2
    error_message = "Accounts DB must be multi-AZ; provide at least two subnets."
  }
}

variable "client_security_group_ids" {
  type        = list(string)
  description = "Security groups allowed to connect: auth and push services only."
  validation {
    condition     = length(var.client_security_group_ids) >= 1
    error_message = "Provide at least the auth service security group."
  }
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
  default = "accounts_app"
}

variable "backup_retention_period" {
  type        = number
  default     = 35
  description = "Days of automated backups/PITR. Account metadata is recoverable."
  validation {
    condition     = var.backup_retention_period >= 7 && var.backup_retention_period <= 35
    error_message = "Account DB backup retention must be between 7 and 35 days."
  }
}

variable "backup_window" {
  type    = string
  default = "sun:01:00-sun:02:00"
}

variable "maintenance_window" {
  type    = string
  default = "sun:03:00-sun:04:00"
}

variable "tags" {
  type    = map(string)
  default = {}
}
