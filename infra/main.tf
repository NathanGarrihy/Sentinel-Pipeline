# A store for evidence bundles from which nothing disappears: until its time is up, nobody can
# change or delete a bundle, short of closing the whole AWS account. GitHub Actions gets two
# roles. One can only add bundles, the other can only read them.
#
# A bundle is kept as evidence/<its SHA-256>.zip. The signed statement on an image names that
# SHA-256, so a deployer knows which one to fetch.

terraform {
  required_version = "~> 1.17"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }
}

provider "aws" {
  region = var.region
}

# Encrypted with keys that S3 keeps, which is the default. With a key of our own, whoever deletes
# the key would delete all evidence, lock or not.
resource "aws_s3_bucket" "evidence" {
  bucket              = var.bucket
  object_lock_enabled = true
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  versioning_configuration {
    status = "Enabled"
  }
}

# In COMPLIANCE mode, nobody can lift the lock or shorten it. In GOVERNANCE mode, an administrator
# could, and then the store would prove no more than a release on GitHub does.
resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket_versioning.evidence.bucket

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.retention_days
    }
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket_public_access_block.evidence.bucket
  policy = data.aws_iam_policy_document.only_encrypted_connections.json
}

data "aws_iam_policy_document" "only_encrypted_connections" {
  statement {
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}
