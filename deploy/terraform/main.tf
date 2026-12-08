# Endpoint Security Platform — Terraform Infrastructure
# Provisions: VPC, PostgreSQL (RDS), KMS, S3 WORM bucket, ECS/EKS cluster.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
  default     = "dev"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "db_instance_class" {
  type    = string
  default = "db.r6g.large"
}

provider "aws" {
  region = var.region
}

# --- KMS: Per-org DEK wrapping key ---
resource "aws_kms_key" "dek_master" {
  description             = "Endpoint Security DEK master key (${var.environment})"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

# --- S3: WORM Audit Anchor Storage ---
resource "aws_s3_bucket" "audit_anchors" {
  bucket = "endpoint-security-audit-anchors-${var.environment}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_object_lock_configuration" "audit_anchors" {
  bucket = aws_s3_bucket.audit_anchors.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 2555  # 7 years
    }
  }
}

# --- RDS: PostgreSQL with RLS ---
resource "aws_db_instance" "postgres" {
  identifier     = "endpoint-security-${var.environment}"
  engine         = "postgres"
  engine_version = "14.12"
  instance_class = var.db_instance_class

  allocated_storage     = 100
  max_allocated_storage = 1000
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.dek_master.arn

  db_name  = "endpoint_security"
  username = "endpoint_admin"
  manage_master_user_password = true

  multi_az            = var.environment == "prod"
  publicly_accessible = false

  backup_retention_period = 35
  deletion_protection     = var.environment == "prod"

  tags = {
    Environment = var.environment
    Project     = "endpoint-security"
  }
}

# --- Outputs ---
output "kms_key_arn" {
  value = aws_kms_key.dek_master.arn
}

output "audit_bucket" {
  value = aws_s3_bucket.audit_anchors.bucket
}

output "db_endpoint" {
  value     = aws_db_instance.postgres.endpoint
  sensitive = true
}
