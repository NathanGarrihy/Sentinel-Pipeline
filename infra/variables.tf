variable "region" {
  description = "Where the bundles are kept, such as eu-central-2 (Zurich)."
  type        = string
}

variable "bucket" {
  description = "Name of the bucket. No other bucket in all of AWS may have it."
  type        = string
}

variable "retention_days" {
  description = "For so many days nobody can delete a bundle. A later change is only for new ones."
  type        = number

  validation {
    condition     = var.retention_days >= 1 && floor(var.retention_days) == var.retention_days
    error_message = "Must be a whole number of days, at least 1."
  }
}

variable "repository" {
  description = "The repository on GitHub, as OWNER/NAME, in the same upper and lower case."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.repository))
    error_message = "Must be OWNER/NAME."
  }
}

variable "repository_id" {
  description = "Its number: \"id\" in https://api.github.com/repos/OWNER/NAME."
  type        = string

  validation {
    condition     = can(regex("^[0-9]+$", var.repository_id))
    error_message = "Must be a number."
  }
}

variable "repository_owner_id" {
  description = "The number of its owner: \"id\" under \"owner\" at the same address."
  type        = string

  validation {
    condition     = can(regex("^[0-9]+$", var.repository_owner_id))
    error_message = "Must be a number."
  }
}
