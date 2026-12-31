output "db_instance_identifier" {
  value = aws_db_instance.accounts.identifier
}

output "db_endpoint" {
  value     = aws_db_instance.accounts.endpoint
  sensitive = false
}

output "db_arn" {
  value = aws_db_instance.accounts.arn
}

output "backup_retention_period" {
  value = aws_db_instance.accounts.backup_retention_period
  precondition {
    condition     = aws_db_instance.accounts.backup_retention_period >= 7
    error_message = "Accounts DB must keep automated backups/PITR enabled."
  }
}

output "kms_account_encryption_key_arn" {
  value = aws_kms_key.account_field.arn
}

output "kms_account_hmac_key_arn" {
  value = aws_kms_key.account_hmac.arn
}

output "kms_account_signing_key_arn" {
  value = aws_kms_key.account_signing.arn
}

output "kms_db_storage_key_arn" {
  value = aws_kms_key.db_storage.arn
}

output "twilio_secret_arn" {
  value = aws_secretsmanager_secret.twilio.arn
}

output "fcm_secret_arn" {
  value = aws_secretsmanager_secret.fcm.arn
}

output "apns_secret_arn" {
  value = aws_secretsmanager_secret.apns.arn
}
