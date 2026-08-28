# IMDSv2 was enforced in the real environment (C-06, Pass) — this is what
# stopped the app's missing-auth finding (R-09) from also being credential
# theft via SSRF against the metadata service.

resource "aws_instance" "app" {
  ami                    = "ami-0abcdef1234567890" # Amazon Linux 2023, region-specific in the real build
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.web_sg.id]

  metadata_options {
    http_tokens = "required"
  }
}
