# A canary secret has a tempting name and a worthless value, and no workload
# reads it. Whoever does is exploring. Reads appear only when Data Access logs of
# the type DATA_READ are switched on for Secret Manager.
locals {
  canary_method = "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"
  canary_advice = "Treat the calling credential as stolen. Disable it and review its recent calls."
}

resource "google_monitoring_alert_policy" "canary_secret" {
  count = var.canary_secret_prefix != "" ? 1 : 0

  project               = var.project_id
  display_name          = "Syscadence: Canary secret read"
  combiner              = "OR"
  severity              = "CRITICAL"
  enabled               = var.enabled
  user_labels           = { product = "syscadence" }
  notification_channels = var.notification_channels

  documentation {
    content   = "Someone read, or tried to read, a secret that no workload uses. ${local.canary_advice}"
    mime_type = "text/markdown"
  }

  conditions {
    display_name = "Access to a canary secret"

    condition_matched_log {
      filter = join(" AND ", [
        "log_id(\"cloudaudit.googleapis.com/data_access\")",
        "protoPayload.methodName=\"${local.canary_method}\"",
        "protoPayload.resourceName=~\"/secrets/${var.canary_secret_prefix}\"",
      ])
      label_extractors = {
        principal = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        caller_ip = "EXTRACT(protoPayload.requestMetadata.callerIp)"
        secret    = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  alert_strategy {
    auto_close = "604800s"

    notification_rate_limit {
      period = "300s"
    }
  }
}

# The same check in Event Threat Detection. It needs Security Command Center
# Premium and covers every project of the organization. A module looks at one log
# entry at a time, so it cannot do thresholds or cadence.
resource "google_scc_management_organization_event_threat_detection_custom_module" "canary_secret" {
  count = var.canary_secret_prefix != "" && var.scc_organization_id != "" ? 1 : 0

  organization     = var.scc_organization_id
  location         = "global"
  display_name     = "syscadence_canary_secret_read"
  description      = "Any read of a canary secret"
  enablement_state = var.enabled ? "ENABLED" : "DISABLED"
  type             = "CONFIGURABLE_UNEXPECTED_CLOUD_API_CALL"

  # All three patterns have to match the same log entry.
  config = jsonencode({
    metadata = {
      severity       = "HIGH"
      description    = "A canary secret was read. No workload uses it."
      recommendation = local.canary_advice
    }
    caller_pattern   = ".*"
    method_pattern   = replace(local.canary_method, ".", "\\.")
    resource_pattern = ".*/secrets/${var.canary_secret_prefix}.*"
  })
}
