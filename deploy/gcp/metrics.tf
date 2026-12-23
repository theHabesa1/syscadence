# Counters for dashboards. No alert depends on them. They count from the moment
# they are created, and each combination of label values is a time series.
locals {
  metrics = {
    verdicts = {
      description = "Verdicts of the Syscadence engine. A session that changes is counted again."
      filter      = "log_id(\"syscadence-verdicts\")"
      labels = {
        class    = "EXTRACT(jsonPayload.class)"
        severity = "EXTRACT(jsonPayload.severity)"
      }
    }
    denied_calls = {
      description = "Google Cloud calls that were refused for lack of permission."
      filter      = "(log_id(\"cloudaudit.googleapis.com/activity\") OR log_id(\"cloudaudit.googleapis.com/data_access\")) AND protoPayload.status.code=7"
      labels = {
        principal = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        service   = "EXTRACT(protoPayload.serviceName)"
      }
    }
    token_minting = {
      description = "Tokens and signatures that one identity requested for another."
      filter      = "log_id(\"cloudaudit.googleapis.com/data_access\") AND protoPayload.serviceName=\"iamcredentials.googleapis.com\""
      labels = {
        principal = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        method    = "EXTRACT(protoPayload.methodName)"
      }
    }
  }
}

resource "google_logging_metric" "syscadence" {
  for_each = local.metrics

  project          = var.project_id
  name             = "syscadence/${each.key}"
  description      = each.value.description
  filter           = each.value.filter
  label_extractors = each.value.labels

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"

    dynamic "labels" {
      for_each = each.value.labels

      content {
        key        = labels.key
        value_type = "STRING"
      }
    }
  }
}
