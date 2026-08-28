variable "block_public" {
  type    = bool
  default = true
}

resource "aws_s3_bucket" "parameterized" {
  bucket = "vuln-example-parameterized"
}

resource "aws_s3_bucket_public_access_block" "parameterized" {
  bucket                  = aws_s3_bucket.parameterized.id
  block_public_acls       = var.block_public
  block_public_policy     = var.block_public
  ignore_public_acls      = var.block_public
  restrict_public_buckets = var.block_public
}

resource "aws_instance" "parameterized" {
  ami           = "ami-0abcdef1234567890"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = var.imds_mode
  }
}
