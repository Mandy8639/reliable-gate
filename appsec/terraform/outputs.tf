output "bucket_name" {
  description = "Name of the modelled demo artefact bucket."
  value       = aws_s3_bucket.demo_site.bucket
}

output "bucket_arn" {
  description = "ARN of the modelled demo artefact bucket."
  value       = aws_s3_bucket.demo_site.arn
}

output "versioning_status" {
  description = "Versioning status configured on the bucket."
  value       = aws_s3_bucket_versioning.demo_site.versioning_configuration[0].status
}
