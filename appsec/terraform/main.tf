# Demo site hosting, modelled in an AWS shape.
#
# The live demo is served by GitHub Pages from the docs/ folder of
# this repository. This module models the same static hosting on
# AWS (an S3 bucket for the demo artefacts) as a reviewable,
# validated artefact. It is never applied: CI runs init with no
# backend, validate, and fmt -check only. See README.md in this
# directory.

provider "aws" {
  region = var.aws_region
}

resource "aws_s3_bucket" "demo_site" {
  bucket = var.bucket_name

  tags = {
    Project     = "reliable-gate"
    Environment = var.environment
    ManagedBy   = "terraform-model-only"
  }
}

# Artefacts are versioned so a bad publish can be rolled back to
# the previous object versions.
resource "aws_s3_bucket_versioning" "demo_site" {
  bucket = aws_s3_bucket.demo_site.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "demo_site" {
  bucket = aws_s3_bucket.demo_site.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# The artefact bucket is private: every public access path is
# blocked, and distribution would front it rather than open it.
resource "aws_s3_bucket_public_access_block" "demo_site" {
  bucket = aws_s3_bucket.demo_site.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# The only bucket policy statement: refuse any request that is not
# over TLS. No principal is granted access by this policy.
resource "aws_s3_bucket_policy" "demo_site" {
  bucket = aws_s3_bucket.demo_site.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.demo_site.arn,
          "${aws_s3_bucket.demo_site.arn}/*",
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
    ]
  })
}
