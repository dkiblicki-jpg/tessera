variable "name" {
  type        = string
  description = "WAF name; the log group becomes aws-waf-logs-<name>."
  default     = "tessera-edge"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,100}$", var.name))
    error_message = "Use 1-100 alphanumeric/underscore/dash characters."
  }
}

variable "alb_arn" {
  type        = string
  description = "ARN of the public application load balancer/API edge in the same region."
  validation {
    condition     = can(regex("^arn:aws:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:loadbalancer/app/", var.alb_arn))
    error_message = "alb_arn must be an application load balancer ARN."
  }
}

variable "rate_limit" {
  type        = number
  description = "Aggregate IP rate limit over a sliding 5-minute window."
  default     = 2000

  validation {
    condition     = var.rate_limit >= 100
    error_message = "rate_limit must be at least 100 requests per 5 minutes."
  }
}

variable "log_retention_days" {
  type        = number
  description = "CloudWatch retention for WAF metadata logs; keep short (edge logs are PII-minimized)."
  default     = 7

  validation {
    condition     = contains(
      [1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365],
      var.log_retention_days,
    )
    error_message = "Use a CloudWatch Logs supported retention value."
  }
}

variable "log_kms_key_arn" {
  type        = string
  description = "Optional KMS CMK ARN for WAF logs; the key policy must allow CloudWatch Logs."
  default     = null
}

variable "tags" {
  type        = map(string)
  description = "Tags applied to WAF and log resources."
  default     = {}
}
