# The policies come from the rule compiler. To change one, change the rule in
# detections/ and run: syscadence compile --target gcp --out compiled
locals {
  compiled = "${path.module}/../../compiled/gcp"
  manifest = jsondecode(file("${local.compiled}/manifest.json")).policies

  wanted = {
    for p in local.manifest : p.name => p
    if contains(var.sources, p.source) && !contains(var.skip_rules, p.id)
  }

  log_policies = {
    for name, p in local.wanted : name => jsondecode(file("${local.compiled}/${p.file}"))
    if p.type == "log"
  }
  sql_policies = {
    for name, p in local.wanted : name => jsondecode(file("${local.compiled}/${p.file}"))
    if p.type == "sql" && var.log_view != ""
  }
}

# One matching log entry raises an incident.
resource "google_monitoring_alert_policy" "log" {
  for_each = local.log_policies

  project               = var.project_id
  display_name          = each.value.displayName
  combiner              = each.value.combiner
  severity              = each.value.severity
  enabled               = var.enabled
  user_labels           = each.value.userLabels
  notification_channels = var.notification_channels

  documentation {
    content   = each.value.documentation.content
    mime_type = each.value.documentation.mimeType
  }

  conditions {
    display_name = each.value.conditions[0].displayName

    condition_matched_log {
      filter           = each.value.conditions[0].conditionMatchedLog.filter
      label_extractors = each.value.conditions[0].conditionMatchedLog.labelExtractors
    }
  }

  alert_strategy {
    auto_close = each.value.alertStrategy.autoClose

    notification_rate_limit {
      period = each.value.alertStrategy.notificationRateLimit.period
    }
  }
}

# A query over the audit logs raises an incident when it returns a row.
resource "google_monitoring_alert_policy" "sql" {
  for_each = local.sql_policies

  project               = var.project_id
  display_name          = each.value.displayName
  combiner              = each.value.combiner
  severity              = each.value.severity
  enabled               = var.enabled
  user_labels           = each.value.userLabels
  notification_channels = var.notification_channels

  documentation {
    content   = each.value.documentation.content
    mime_type = each.value.documentation.mimeType
  }

  conditions {
    display_name = each.value.conditions[0].displayName

    condition_sql {
      query = replace(each.value.conditions[0].conditionSql.query, "LOG_VIEW", "`${var.log_view}`")

      minutes {
        periodicity = each.value.conditions[0].conditionSql.minutes.periodicity
      }

      row_count_test {
        comparison = each.value.conditions[0].conditionSql.rowCountTest.comparison
        threshold  = each.value.conditions[0].conditionSql.rowCountTest.threshold
      }
    }
  }

  alert_strategy {
    auto_close = each.value.alertStrategy.autoClose
  }
}
