resource "aws_s3_bucket" "cleartext" {
  bucket = "vuln-example-cleartext"
}

resource "aws_s3_bucket_public_access_block" "cleartext" {
  bucket                  = aws_s3_bucket.cleartext.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
