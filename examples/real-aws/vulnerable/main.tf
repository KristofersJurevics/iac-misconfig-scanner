# AWS half of ../../vulnerable/main.tf, planned for real with the hashicorp/aws provider. See ../README.md.

resource "aws_s3_bucket" "public_assets" {
  bucket = "acme-public-assets"
  acl    = "public-read"                 # IAC-AWS-002 (and no public access block: IAC-AWS-001)
  tags   = { env = "prod" }
}


resource "aws_s3_bucket" "logs" {
  bucket = "acme-app-logs"
  tags   = { env = "prod" }
}


resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = false        # IAC-AWS-001
  ignore_public_acls      = true
  restrict_public_buckets = false        # IAC-AWS-001
}


resource "aws_ebs_volume" "data" {
  availability_zone = "eu-west-1a"
  size              = 100
  type              = "gp3"
  encrypted         = false              # IAC-AWS-003
  tags              = { env = "prod" }
}


resource "aws_db_instance" "orders" {
  identifier          = "orders"
  engine              = "postgres"
  instance_class      = "db.t4g.medium"
  allocated_storage   = 50
  storage_encrypted   = false            # IAC-AWS-004
  publicly_accessible = false
  tags                = { env = "prod" }
}


resource "aws_security_group" "admin" {
  name        = "admin"
  description = "admin access"
  ingress {
    description = "ssh"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]          # IAC-AWS-005
  }
}


resource "aws_vpc_security_group_ingress_rule" "rdp" {
  security_group_id = aws_security_group.admin.id
  description       = "rdp for vendor"
  cidr_ipv4         = "0.0.0.0/0"        # IAC-AWS-005
  from_port         = 3389
  to_port           = 3389
  ip_protocol       = "tcp"
}


resource "aws_iam_policy" "ci_deploy" {
  name = "ci-deploy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]   # IAC-AWS-006
  })
}


resource "aws_cloudtrail" "main" {
  name                          = "main"
  s3_bucket_name                = "acme-app-logs"
  is_multi_region_trail         = false  # IAC-AWS-007
  enable_log_file_validation    = false  # IAC-AWS-007
  include_global_service_events = true
}

