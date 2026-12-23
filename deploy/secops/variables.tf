variable "project_id" {
  description = "Google Cloud project that your SecOps instance is linked to."
  type        = string
}

variable "location" {
  description = "Region of the instance, for example us, eu or europe-west2."
  type        = string
}

variable "instance" {
  description = "ID of the instance, which is the same as the customer ID."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$", var.instance))
    error_message = "The customer ID is a UUID."
  }
}

variable "sources" {
  description = "Rules to deploy, by the logs they read: verdict, process, cloud_aws, cloud_gcp, web, dns. List only what you send to SecOps."
  type        = set(string)
  default     = ["verdict"]

  validation {
    condition     = length(setsubtract(var.sources, ["verdict", "process", "cloud_aws", "cloud_gcp", "web", "dns"])) == 0
    error_message = "Possible values are verdict, process, cloud_aws, cloud_gcp, web and dns."
  }
}

variable "skip_rules" {
  description = "IDs of rules that you do not want."
  type        = set(string)
  default     = []
}

variable "enabled" {
  description = "Whether the rules run on new events."
  type        = bool
  default     = false
}

variable "alerting" {
  description = "Whether a detection is also an alert. Run the rules without alerts first and add exceptions."
  type        = bool
  default     = false
}

variable "force_delete" {
  description = "Lets Terraform delete a rule that has detections or retrohunts. This deletes them too."
  type        = bool
  default     = false
}
