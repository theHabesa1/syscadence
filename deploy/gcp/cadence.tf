# Burst then think: one identity makes many different calls in quick bursts,
# with pauses as long as a language model needs to answer. This is not a rule in
# detections/, because the rule format has no gaps between events.
#
# The limits in cadence.sql (1.5 seconds, 3 to 90 seconds, 20 calls, 10 methods)
# are starting points and were not measured on real logs. Deployment tools and
# people in the console can look the same. Run the query by hand first.
resource "google_monitoring_alert_policy" "cadence" {
  count = var.cadence_alert && var.log_view != "" ? 1 : 0

  project               = var.project_id
  display_name          = "Syscadence: Google Cloud calls in bursts with thinking pauses"
  combiner              = "OR"
  severity              = "WARNING"
  enabled               = var.enabled
  user_labels           = { product = "syscadence" }
  notification_channels = var.notification_channels

  documentation {
    mime_type = "text/markdown"
    content   = <<-EOT
      One identity called at least ten different methods of three services within an hour. The calls came in quick bursts with pauses of 3 to 90 seconds in between, which is how a program behaves that asks a language model for its next step.

      **This is a hint and not proof.** Deployment tools and people in the console can look the same.

      **Next step:** look at the methods in order. An intruder explores: identity, projects, permissions, secrets. If you do not know the address, disable the credential.
    EOT
  }

  conditions {
    display_name = "Bursts and pauses"

    condition_sql {
      query = replace(trimspace(file("${path.module}/cadence.sql")), "LOG_VIEW", "`${var.log_view}`")

      minutes {
        periodicity = 60
      }

      row_count_test {
        comparison = "COMPARISON_GT"
        threshold  = 0
      }
    }
  }

  alert_strategy {
    auto_close = "604800s"
  }
}
