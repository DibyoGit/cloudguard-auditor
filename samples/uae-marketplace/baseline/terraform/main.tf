# Dunes Properties (fictional) - production platform, AWS UAE region
provider "aws" {
  region     = "me-central-1"
  access_key = "AKIAIOSFODNN7EXAMPLE"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

# Tenancy contracts, title deeds and Emirates ID scans uploaded by landlords and tenants
resource "aws_s3_bucket" "tenant_documents" {
  bucket = "dunes-tenant-documents-prod"
}

resource "aws_s3_bucket_acl" "tenant_documents" {
  bucket = aws_s3_bucket.tenant_documents.id
  acl    = "public-read"
}

# Listing photos served to the website
resource "aws_s3_bucket" "listing_media" {
  bucket = "dunes-listing-media-prod"
}

resource "aws_security_group" "bastion" {
  name   = "dunes-bastion"
  vpc_id = var.vpc_id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "listings" {
  identifier          = "dunes-listings-prod"
  engine              = "postgres"
  engine_version      = "15.4"
  instance_class      = "db.r6g.large"
  allocated_storage   = 200
  username            = "dunes_admin"
  password            = "Dunes2024!"
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
}

resource "aws_lb_listener" "web" {
  load_balancer_arn = var.alb_arn
  port              = 80
  protocol          = "HTTP"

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
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_cloudtrail" "main" {
  name                          = "dunes-trail"
  s3_bucket_name                = "dunes-cloudtrail-logs"
  is_multi_region_trail         = false
  enable_log_file_validation    = false
}

variable "vpc_id" {}
variable "alb_arn" {}
variable "web_target_group_arn" {}
