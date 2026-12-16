resource "aws_eks_cluster" "platform" {
  name     = "dunes-platform-prod"
  role_arn = var.eks_role_arn
  version  = "1.29"

  vpc_config {
    subnet_ids              = var.private_subnet_ids
    endpoint_public_access  = true
    endpoint_private_access = false
  }
}

resource "aws_launch_template" "workers" {
  name_prefix   = "dunes-workers-"
  image_id      = var.worker_ami
  instance_type = "m6i.xlarge"

  metadata_options {
    http_tokens = "optional"
  }
}

variable "eks_role_arn" {}
variable "private_subnet_ids" { type = list(string) }
variable "worker_ami" {}
