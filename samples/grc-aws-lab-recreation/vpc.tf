# Minimal VPC/subnet skeleton so security_group.tf and ec2.tf have a
# vpc_id/subnet_id to reference — not scanned by any rule, included only
# so the recreation is a coherent, plannable configuration.

resource "aws_vpc" "lab" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "public" {
  vpc_id     = aws_vpc.lab.id
  cidr_block = "10.0.1.0/24"
}
