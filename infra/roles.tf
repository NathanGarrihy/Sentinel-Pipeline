# Who may do what. There is no password and no key: a job shows the token that GitHub signs for it,
# and AWS lets it take a role if every condition below fits.

locals {
  github = "token.actions.githubusercontent.com"
  owner  = split("/", var.repository)[0]
  name   = split("/", var.repository)[1]

  # What GitHub calls a job that runs on main. The second form is that of newer repositories.
  job_on_main = [
    "repo:${var.repository}:ref:refs/heads/main",
    "repo:${local.owner}@${var.repository_owner_id}/${local.name}@${var.repository_id}:ref:refs/heads/main",
  ]

  # Which workflow can take which role
  workflows = {
    writer = "evidence.yml"
    reader = "deploy.yml"
  }
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://${local.github}"
  client_id_list = ["sts.amazonaws.com"]
}

data "aws_iam_policy_document" "trust" {
  for_each = local.workflows

  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.github}:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.github}:sub"
      values   = local.job_on_main
    }

    # A name can be given up and taken by somebody else, a number can't
    condition {
      test     = "StringEquals"
      variable = "${local.github}:repository_id"
      values   = [var.repository_id]
    }

    # The file that the job is written in, as it is on main. `sentinel verify --identity` asks for
    # the same.
    condition {
      test     = "StringEquals"
      variable = "${local.github}:job_workflow_ref"
      values   = ["${var.repository}/.github/workflows/${each.value}@refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "github" {
  for_each = local.workflows

  name               = "sentinel-evidence-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.trust[each.key].json
}

resource "aws_iam_role_policy" "writer" {
  name   = "add-bundles"
  role   = aws_iam_role.github["writer"].id
  policy = data.aws_iam_policy_document.writer.json
}

# It must say "only if there is none yet", or it could put another bundle in front of one that is
# there. It can't set a shorter lock either: that would take s3:PutObjectRetention.
data "aws_iam_policy_document" "writer" {
  statement {
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/evidence/*"]

    condition {
      test     = "Null"
      variable = "s3:if-none-match"
      values   = ["false"]
    }
  }
}

resource "aws_iam_role_policy" "reader" {
  name   = "read-bundles"
  role   = aws_iam_role.github["reader"].id
  policy = data.aws_iam_policy_document.reader.json
}

data "aws_iam_policy_document" "reader" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/evidence/*"]
  }
}
