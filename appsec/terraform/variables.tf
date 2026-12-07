variable "bucket_name" {
  description = "Name of the S3 bucket that would hold the static demo artefacts."
  type        = string
  default     = "reliable-gate-demo-site"
}

variable "environment" {
  description = "Environment tag applied to the bucket."
  type        = string
  default     = "demo"
}

variable "aws_region" {
  description = "Region the provider would configure. Nothing is applied from this module; the value only shapes the plan model."
  type        = string
  default     = "us-east-1"
}
