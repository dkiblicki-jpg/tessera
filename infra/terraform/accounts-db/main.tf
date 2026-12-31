terraform {
  required_version = ">= 1.8.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

locals {
  name = "${var.name_prefix}-accounts"
}

# Account metadata is recoverable. Backups/PITR are mandatory for the account
# plane; unlike the relay DB, this module deliberately enables them.
resource "aws_db_parameter_group" "accounts" {
  name   = "${local.name}-pg16"
  family = "postgres16"

  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot"
  }

  parameter {
    name         = "log_statement"
    value        = "none"
    apply_method = "pending-reboot"
  }

  parameter {
    name         = "log_min_duration_statement"
    value        = "-1"
    apply_method = "pending-reboot"
  }

  tags = var.tags
}

resource "aws_db_subnet_group" "accounts" {
  name       = "${local.name}-db"
  subnet_ids = var.subnet_ids
  tags       = var.tags
}

resource "aws_security_group" "accounts" {
  name        = "${local.name}-db"
  description = "Accounts DB: PostgreSQL from auth/push service security groups only"
  vpc_id      = var.vpc_id

  tags = var.tags
}

resource "aws_security_group_rule" "from_clients" {
  for_each = toset(var.client_security_group_ids)

  type                     = "ingress"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = aws_security_group.accounts.id
  source_security_group_id = each.value
  description              = "account DB client ${each.key}"
}

resource "aws_security_group_rule" "egress" {
  type              = "egress"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.accounts.id
  description       = "AWS service endpoints; restrict further by network policy"
}

resource "aws_db_instance" "accounts" {
  identifier = local.name

  engine         = "postgres"
  engine_version = var.engine_version
  instance_class = var.instance_class

  allocated_storage     = var.allocated_storage
  max_allocated_storage = var.max_allocated_storage
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.db_storage.arn

  db_name                     = "accounts"
  username                    = var.master_username
  manage_master_user_password = true

  db_subnet_group_name   = aws_db_subnet_group.accounts.name
  parameter_group_name   = aws_db_parameter_group.accounts.name
  vpc_security_group_ids = [aws_security_group.accounts.id]
  publicly_accessible    = false
  multi_az               = true
  availability_zone      = null

  # Mandatory: account/device/auth metadata must be recoverable. A plan that
  # lowers retention below the variable validation must be rejected.
  backup_retention_period   = var.backup_retention_period
  backup_window             = var.backup_window
  maintenance_window        = var.maintenance_window
  copy_tags_to_snapshot     = true
  delete_automated_backups  = false
  skip_final_snapshot       = false
  final_snapshot_identifier = "${local.name}-final"
  deletion_protection       = true

  auto_minor_version_upgrade      = true
  apply_immediately               = false
  performance_insights_enabled    = false
  monitoring_interval             = 0
  enabled_cloudwatch_logs_exports = []

  tags = var.tags
}

# KMS keys are split by purpose. The auth service gets only the keys it needs
# (field encryption, HMAC, ES256 JWT signing); the relay/push service must not
# receive signing or HMAC privileges.
resource "aws_kms_key" "account_field" {
  description             = "Tessera account field encryption (KMS GenerateDataKey)"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags                    = var.tags
}

resource "aws_kms_alias" "account_field" {
  name          = "alias/${local.name}-field"
  target_key_id = aws_kms_key.account_field.key_id
}

resource "aws_kms_key" "account_hmac" {
  description              = "Tessera account HMAC (phone lookup, rate-limit keys, OTP codes)"
  deletion_window_in_days  = 30
  key_usage                = "GENERATE_VERIFY_MAC"
  customer_master_key_spec = "HMAC_256"
  enable_key_rotation      = true
  tags                     = var.tags
}

resource "aws_kms_alias" "account_hmac" {
  name          = "alias/${local.name}-hmac"
  target_key_id = aws_kms_key.account_hmac.key_id
}

resource "aws_kms_key" "account_signing" {
  description              = "Tessera auth JWT signing (ES256)"
  deletion_window_in_days  = 30
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
  tags                     = var.tags
}

resource "aws_kms_alias" "account_signing" {
  name          = "alias/${local.name}-signing"
  target_key_id = aws_kms_key.account_signing.key_id
}

resource "aws_kms_key" "db_storage" {
  description             = "Tessera accounts RDS storage encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags                    = var.tags
}

resource "aws_kms_alias" "db_storage" {
  name          = "alias/${local.name}-db"
  target_key_id = aws_kms_key.db_storage.key_id
}

# Secret shells only. Values are injected by operators from a secure channel;
# no credentials are committed or generated in Terraform state.
resource "aws_secretsmanager_secret" "twilio" {
  name                    = "${local.name}/twilio"
  description             = "Twilio auth JSON for SMS; inject out-of-band"
  recovery_window_in_days = 30
  tags                    = var.tags
}

resource "aws_secretsmanager_secret" "fcm" {
  name                    = "${local.name}/fcm"
  description             = "FCM service account JSON; inject out-of-band"
  recovery_window_in_days = 30
  tags                    = var.tags
}

resource "aws_secretsmanager_secret" "apns" {
  name                    = "${local.name}/apns"
  description             = "APNs token auth JSON; inject out-of-band"
  recovery_window_in_days = 30
  tags                    = var.tags
}
