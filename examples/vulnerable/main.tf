# The Terraform that tfplan.json models. Every resource here breaks at least one iacscan rule.
# Not meant to be applied. Provider blocks, variables and the SQL server itself are omitted.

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

resource "azurerm_storage_account" "data" {
  name                            = "acmedataprod"
  resource_group_name             = "rg-app-prod"
  location                        = "westeurope"
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = true    # IAC-AZ-001
  https_traffic_only_enabled      = false   # IAC-AZ-002
  min_tls_version                 = "TLS1_0" # IAC-AZ-002
  tags                            = { env = "prod" }
}

resource "azurerm_storage_container" "reports" {
  name                  = "reports"
  storage_account_id    = azurerm_storage_account.data.id
  container_access_type = "blob"         # IAC-AZ-001
}

resource "azurerm_network_security_group" "web" {
  name                = "nsg-web"
  resource_group_name = "rg-app-prod"
  location            = "westeurope"
  security_rule {
    name                       = "ssh"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"     # IAC-AZ-003
    destination_address_prefix = "*"
  }
}

resource "azurerm_network_security_rule" "rdp" {
  name                        = "rdp"
  resource_group_name         = "rg-app-prod"
  network_security_group_name = "nsg-web"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "3389"
  source_address_prefix       = "Internet" # IAC-AZ-003
  destination_address_prefix  = "*"
}

resource "azurerm_key_vault" "app" {           # no diagnostic setting: IAC-AZ-005
  name                       = "kv-app-prod"
  resource_group_name        = "rg-app-prod"
  location                   = "westeurope"
  sku_name                   = "standard"
  tenant_id                  = "00000000-0000-0000-0000-000000000000"
  purge_protection_enabled   = false     # IAC-AZ-004
  soft_delete_retention_days = 7
  tags                       = { env = "prod" }
}

resource "azurerm_mssql_firewall_rule" "anywhere" {
  name             = "anywhere"
  server_id        = azurerm_mssql_server.main.id
  start_ip_address = "0.0.0.0"           # IAC-AZ-006
  end_ip_address   = "255.255.255.255"
}
