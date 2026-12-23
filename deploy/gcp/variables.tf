variable "project_id" {
  description = "Project that holds the logs and gets the alert policies."
  type        = string
}

variable "enabled" {
  description = "Whether the alert policies are active. Deploy them switched off first and read them."
  type        = bool
  default     = false
}

variable "sources" {
  description = "Rules to deploy: verdict for the results of the Syscadence sensor, cloud_gcp for audit logs."
  type        = set(string)
  default     = ["verdict", "cloud_gcp"]

  validation {
    condition     = length(setsubtract(var.sources, ["verdict", "cloud_gcp"])) == 0
    error_message = "Only verdict and cloud_gcp are possible here."
  }
}

variable "skip_rules" {
  description = "IDs of rules that you do not want."
  type        = set(string)
  default     = []
}

variable "notification_channels" {
  description = "Names of notification channels, in the form projects/PROJECT/notificationChannels/ID. Without one, incidents appear in the console only."
  type        = list(string)
  default     = []
}

variable "log_view" {
  description = "Log view for the SQL policies, through the linked BigQuery dataset: PROJECT.DATASET._AllLogs. Empty leaves the SQL policies out."
  type        = string
  default     = ""

  # The value becomes part of a query, so only the characters of a name pass.
  validation {
    condition     = var.log_view == "" || can(regex("^[A-Za-z0-9_-]+([.][A-Za-z0-9_-]+){2,3}$", var.log_view))
    error_message = "Write PROJECT.DATASET._AllLogs, without quotes."
  }
}

variable "cadence_alert" {
  description = "Adds the policy that looks for bursts of calls with pauses in between. Its limits are not measured."
  type        = bool
  default     = false
}

variable "audit_logs" {
  description = "Switches Data Access audit logs on for the services that the rules need. This REPLACES the audit settings that these services have now, exemptions included."
  type        = bool
  default     = false
}

variable "audit_exempted_members" {
  description = "Members whose calls are not logged, for example a backup job that reads every secret. An intruder with one of these identities is not logged either."
  type        = list(string)
  default     = []
}

variable "canary_secret_prefix" {
  description = "Beginning of the names of secrets that no workload uses, for example canary-. Any read of one raises an alert. Empty leaves this out."
  type        = string
  default     = ""

  # The value becomes part of a regular expression.
  validation {
    condition     = var.canary_secret_prefix == "" || can(regex("^[A-Za-z0-9_-]{4,}$", var.canary_secret_prefix))
    error_message = "Use at least four letters, digits, dashes or underscores."
  }
}

variable "scc_organization_id" {
  description = "Numeric organization ID. When it is set together with canary_secret_prefix, Security Command Center Premium also watches the canary secrets, in the whole organization."
  type        = string
  default     = ""

  validation {
    condition     = can(regex("^[0-9]*$", var.scc_organization_id))
    error_message = "The organization ID has digits only."
  }
}
