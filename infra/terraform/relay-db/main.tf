terraform {
  required_version = ">= 1.8.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

# Relay is a separate database cluster. Account/auth metadata must live in a
# different cluster with backups enabled. This module intentionally sets every
# durable-backup surface to "off": no automated backups, no PITR, no snapshots,
# no log exports. Do not add aws_db_snapshot / aws_db_cluster_snapshot here.
resource "aws_db_parameter_group" "relay" {
  name   = "${var.name_prefix}-relay-pg16"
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

resource "aws_db_subnet_group" "relay" {
  name       = "${var.name_prefix}-relay"
  subnet_ids = var.subnet_ids
  tags       = var.tags
}

resource "aws_security_group" "relay" {
  name        = "${var.name_prefix}-relay-db"
  description = "Relay DB: PostgreSQL from the relay service security group only"
  vpc_id      = var.vpc_id

  tags = var.tags
}

resource "aws_security_group_rule" "relay_from_service" {
  type                     = "ingress"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = aws_security_group.relay.id
  source_security_group_id = var.relay_service_security_group_id
  description              = "relay service to relay DB"
}

resource "aws_security_group_rule" "relay_egress" {
  type              = "egress"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.relay.id
  description       = "AWS service endpoints; restrict further by network policy"
}

resource "aws_db_instance" "relay" {
  identifier = "${var.name_prefix}-relay"

  engine         = "postgres"
  engine_version = var.engine_version
  instance_class = var.instance_class

  allocated_storage     = var.allocated_storage
  max_allocated_storage = var.max_allocated_storage
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = var.kms_key_arn

  db_name                     = "relay"
  username                    = var.master_username
  manage_master_user_password = true

  db_subnet_group_name   = aws_db_subnet_group.relay.name
  parameter_group_name   = aws_db_parameter_group.relay.name
  vpc_security_group_ids = [aws_security_group.relay.id]
  publicly_accessible    = false
  multi_az               = true
  availability_zone      = null

  # The transport buffer is deliberately not recoverable. Losing it means a
  # sender must resend from its local 7-day record; it never means restoring
  # history. Changing any of these values requires a security/privacy review.
  backup_retention_period         = 0
  copy_tags_to_snapshot           = false
  skip_final_snapshot             = true
  deletion_protection             = true
  enabled_cloudwatch_logs_exports = []

  auto_minor_version_upgrade   = true
  apply_immediately            = false
  performance_insights_enabled = false
  monitoring_interval          = 0
  # No custom option group, no log exports, no snapshot copy.
  # PostgreSQL logs cannot be used to reconstruct envelope content. Even so,
  # statement logging is disabled above and the DB is never backed up.

  tags = var.tags
}

# A CloudWatch alarm style check is intentionally not represented here as a
# substitute for provider/account-level audit. The control must be enforced by
# AWS Config custom rule/SCP and verified by the runbook RB-02. This output makes
# the intended value explicit in plan review.
output "relay_backup_retention_period" {
  value = aws_db_instance.relay.backup_retention_period
  precondition {
    condition     = aws_db_instance.relay.backup_retention_period == 0
    error_message = "Relay DB must have automated backups/PITR disabled."
  }
}
