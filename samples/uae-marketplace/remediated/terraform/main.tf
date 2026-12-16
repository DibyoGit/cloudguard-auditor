# Dunes Properties (fictional) - production platform, AWS UAE region.
# Credentials come from the CI role (OIDC), never from this file.
provider "aws" {
  region = "me-central-1"
}

resource "aws_kms_key" "data" {
  description         = "Dunes customer data"
  enable_key_rotation = true
}

# Tenancy contracts, title deeds and Emirates ID scans: private, encrypted, versioned
resource "aws_s3_bucket" "tenant_documents" {
  bucket = "dunes-tenant-documents-prod"
}

resource "aws_s3_bucket_public_access_block" "tenant_documents" {
  bucket                  = aws_s3_bucket.tenant_documents.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "tenant_documents" {
  bucket = aws_s3_bucket.tenant_documents.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "tenant_documents" {
  bucket = aws_s3_bucket.tenant_documents.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
  }
}

# Listing photos: private bucket served through CloudFront
resource "aws_s3_bucket" "listing_media" {
  bucket = "dunes-listing-media-prod"
}

resource "aws_s3_bucket_public_access_block" "listing_media" {
  bucket                  = aws_s3_bucket.listing_media.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "listing_media" {
  bucket = aws_s3_bucket.listing_media.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Database reachable only from the EKS worker nodes; no bastion (SSM Session Manager instead)
resource "aws_security_group" "database" {
  name   = "dunes-database"
  vpc_id = var.vpc_id

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [var.eks_node_security_group_id]
  }
}

resource "aws_db_instance" "listings" {
  identifier                  = "dunes-listings-prod"
  engine                      = "postgres"
  engine_version              = "15.4"
  instance_class              = "db.r6g.large"
  allocated_storage           = 200
  username                    = "dunes_admin"
  manage_master_user_password = true
  publicly_accessible         = false
  storage_encrypted           = true
  kms_key_id                  = aws_kms_key.data.arn
  deletion_protection         = true
  vpc_security_group_ids      = [aws_security_group.database.id]
}

resource "aws_lb_listener" "web" {
  load_balancer_arn = var.alb_arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = var.web_target_group_arn
  }
}

resource "aws_iam_policy" "ci_deployer" {
  name = "dunes-ci-deployer"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["eks:DescribeCluster", "ecr:GetAuthorizationToken", "ecr:BatchCheckLayerAvailability", "ecr:PutImage", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload"]
      Resource = "*"
    }]
  })
}

resource "aws_cloudtrail" "main" {
  name                       = "dunes-trail"
  s3_bucket_name             = "dunes-cloudtrail-logs"
  is_multi_region_trail      = true
  enable_log_file_validation = true
  kms_key_id                 = aws_kms_key.data.arn
}

variable "vpc_id" {}
variable "alb_arn" {}
variable "certificate_arn" {}
variable "web_target_group_arn" {}
variable "eks_node_security_group_id" {}
