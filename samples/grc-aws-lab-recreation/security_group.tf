# web-sg: SSH restricted to a single admin /32, HTTP/HTTPS open to the
# world for the app. private-sg: default-deny, matching C-04 / C-17.

resource "aws_security_group" "web_sg" {
  name   = "web-sg"
  vpc_id = aws_vpc.lab.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.10/32"]
  }

  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "private_sg" {
  name   = "private-sg"
  vpc_id = aws_vpc.lab.id
  # No ingress blocks at all — genuinely default-deny, matching the real
  # environment's IpPermissions: [] capture.
}
