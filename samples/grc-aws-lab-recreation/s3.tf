# Recreates the GRC-AWS-Lab bucket as it existed during the assessment,
# including the planted misconfiguration (R-01 / C-03) and the missing
# TLS-enforcing policy (C-01). See README.md in this directory for sourcing.

resource "aws_s3_bucket" "employee_docs" {
  bucket = "grc-lab-employee-docs"
}

# The plant: all four Block Public Access flags disabled.
resource "aws_s3_bucket_public_access_block" "employee_docs" {
  bucket                  = aws_s3_bucket.employee_docs.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# The real environment had no bucket policy at all (NoSuchBucketPolicy on
# capture) — deliberately not recreated here, so IAC-S3-002 fails the same
# way C-01 did.

resource "aws_s3_bucket_versioning" "employee_docs" {
  bucket = aws_s3_bucket.employee_docs.id
  versioning_configuration {
    status = "Enabled"
  }
}

# SSE-S3 (AES256) default encryption was configured — this is why
# IAC-S3-003 passes here, unlike the two S3 findings above.
resource "aws_s3_bucket_server_side_encryption_configuration" "employee_docs" {
  bucket = aws_s3_bucket.employee_docs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
