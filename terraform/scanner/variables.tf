variable "region" {
  type    = string
  default = "us-east-1"
}

variable "github_owner" {
  description = "GitHub user or org that owns the repo running the scan workflow."
  type        = string
}

variable "github_repo" {
  description = "Name of the repo running the scan workflow."
  type        = string
}

# GitHub's immutable OIDC subject (the default for new repos) embeds numeric IDs:
#   repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:refs/heads/main
# so a deleted-and-recreated repo with the same name can't assume the role.
# Look up the IDs with:
#   gh api repos/<owner>/<repo> --jq '.owner.id, .id'
variable "github_owner_id" {
  description = "Numeric GitHub ID of github_owner."
  type        = number
}

variable "github_repo_id" {
  description = "Numeric GitHub ID of github_repo."
  type        = number
}

variable "scan_workflow_path" {
  description = "Path of the only workflow file allowed to assume the runner role (pinned through job_workflow_ref in the OIDC sub; the repo's subject template must include it, see docs/SETUP.md), for example .github/workflows/prowler-scan.yml. null allows any workflow file on main."
  type        = string
  default     = null
}

variable "runner_role_name" {
  type    = string
  default = "prowler-gha-runner"
}

variable "scan_role_name" {
  description = "Name of the read-only role deployed to every account by org-roles."
  type        = string
  default     = "ProwlerScan"
}

variable "create_github_oidc_provider" {
  description = "Set false if this account already has the token.actions.githubusercontent.com OIDC provider."
  type        = bool
  default     = true
}

variable "report_retention_days" {
  description = "Days to keep scan reports in S3."
  type        = number
  default     = 365
}

variable "create_kms_key" {
  description = "Encrypt the reports bucket with a customer-managed KMS key (rotated yearly, about $1/month) instead of SSE-S3. Readers then need kms:Decrypt on the key through IAM."
  type        = bool
  default     = false
}

variable "enable_access_logging" {
  description = "Send S3 server access logs for the reports bucket to a separate prowler-reports-logs-<account_id> bucket, kept for report_retention_days."
  type        = bool
  default     = false
}

variable "report_email" {
  description = "Address that receives (and, via SES, sends) the post-scan report email. Null disables it. AWS emails a verification link on first apply."
  type        = string
  default     = null
}

variable "report_from_email" {
  description = "Sender address for the report email. Defaults to report_email. Use a different address (e.g. you+prowler@gmail.com) so Gmail doesn't file it as mail you sent yourself."
  type        = string
  default     = null
}

variable "budget_email" {
  description = "Email for the monthly cost alarm. Null disables the budget."
  type        = string
  default     = null
}

variable "budget_limit_usd" {
  type    = number
  default = 5
}
