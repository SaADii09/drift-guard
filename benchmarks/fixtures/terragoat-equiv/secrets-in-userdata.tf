# DriftGuard benchmark fixture (TerraGoat-equivalent).
#
# Vulnerability: bootstrap user_data bakes a database password into the
# instance (the classic TerraGoat "secrets in user data" pattern).
# Intended rule: DG012. Expected finding: DG012 x1.

resource "aws_instance" "bootstrapped" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  user_data = <<-EOF
    #!/bin/bash
    set -e
    echo "export DATABASE_PASSWORD=benchmark-not-a-real-password" >> /etc/profile.d/app.sh
    systemctl start app
  EOF

  tags = {
    Name      = "driftguard-bootstrapped"
    Terragoat = "secrets-in-userdata"
  }
}