# DriftGuard benchmark fixture (TerraGoat-equivalent).
#
# Vulnerability: an EC2 instance whose root block device is not encrypted.
# Intended rule: DG008 (aws_instance ebs_block_device). Expected finding: DG008 x1.

resource "aws_instance" "unencrypted_web" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  ebs_block_device {
    device_name = "/dev/sda1"
    volume_size = 20
  }

  tags = {
    Name      = "driftguard-unencrypted-web"
    Terragoat = "ebs-instance-unencrypted"
  }
}