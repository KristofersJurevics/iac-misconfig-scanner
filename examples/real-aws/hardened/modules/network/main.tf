# Child module, so the scan also has to walk planned_values.root_module.child_modules.
resource "aws_security_group" "admin" {
  name        = "admin"
  description = "admin access"
  ingress {
    description = "ssh from the office range"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.0/24"]
  }
  ingress {
    description = "https"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
