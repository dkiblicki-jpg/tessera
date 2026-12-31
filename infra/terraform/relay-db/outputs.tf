output "endpoint" {
  value       = aws_db_instance.relay.address
  description = "Private relay DB endpoint."
  sensitive   = false
}

output "security_group_id" {
  value = aws_security_group.relay.id
}

output "parameter_group_name" {
  value = aws_db_parameter_group.relay.name
}
