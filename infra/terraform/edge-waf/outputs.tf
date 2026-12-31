output "web_acl_arn" {
  value       = aws_wafv2_web_acl.edge.arn
  description = "WAF web ACL ARN associated with the public ALB."
}

output "web_acl_id" {
  value       = aws_wafv2_web_acl.edge.id
  description = "WAF web ACL id."
}

output "log_group_name" {
  value       = aws_cloudwatch_log_group.waf.name
  description = "CloudWatch log group for WAF metadata logs."
}

output "rate_limit_per_five_minutes" {
  value       = var.rate_limit
  description = "Configured aggregate per-IP rate limit."
}
