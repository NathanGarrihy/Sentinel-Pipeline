# Terraform merges this into main.tf. In the imitation, buckets have no host names of their own.

provider "aws" {
  s3_use_path_style = true
}
