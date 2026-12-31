# To be entered on GitHub under Settings → Secrets and variables → Actions → Variables

output "EVIDENCE_REGION" {
  value = var.region
}

output "EVIDENCE_BUCKET" {
  value = aws_s3_bucket_object_lock_configuration.evidence.bucket
}

output "EVIDENCE_WRITER_ROLE" {
  value = aws_iam_role.github["writer"].arn
}

output "EVIDENCE_READER_ROLE" {
  value = aws_iam_role.github["reader"].arn
}
