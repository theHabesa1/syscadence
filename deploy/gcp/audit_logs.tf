# Google keeps the logs of read calls switched off, except for BigQuery. Without
# them, the rules about secrets, tokens and mapped access see nothing.
#
# This resource is authoritative: for each service here it replaces the settings
# that exist, and terraform destroy switches the logs off. If you manage audit
# settings elsewhere, leave audit_logs at false and make the change there.
locals {
  audit_services = {
    # Covers the IAM Credentials API too, which has no setting of its own.
    "iam.googleapis.com"                  = ["ADMIN_READ", "DATA_READ"]
    "cloudresourcemanager.googleapis.com" = ["ADMIN_READ"]
    "secretmanager.googleapis.com"        = ["ADMIN_READ", "DATA_READ"]
    "cloudasset.googleapis.com"           = ["ADMIN_READ"]
    # DATA_READ would log every download of an object. No rule needs that.
    "storage.googleapis.com" = ["ADMIN_READ"]
  }
}

resource "google_project_iam_audit_config" "syscadence" {
  for_each = { for service, types in local.audit_services : service => types if var.audit_logs }

  project = var.project_id
  service = each.key

  dynamic "audit_log_config" {
    for_each = toset(each.value)

    content {
      log_type         = audit_log_config.value
      exempted_members = var.audit_exempted_members
    }
  }
}
