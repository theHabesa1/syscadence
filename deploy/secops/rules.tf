# The rules come from the rule compiler. To change one, change the rule in
# detections/ and run: syscadence compile --target secops --out compiled
locals {
  compiled = "${path.module}/../../compiled/secops"

  rules = {
    for r in jsondecode(file("${local.compiled}/manifest.json")).rules : r.name => r
    if contains(var.sources, r.source) && !contains(var.skip_rules, r.id)
  }
}

resource "google_chronicle_rule" "syscadence" {
  for_each = local.rules

  project         = var.project_id
  location        = var.location
  instance        = var.instance
  text            = file("${local.compiled}/${each.value.file}")
  deletion_policy = var.force_delete ? "FORCE" : "DEFAULT"
}

resource "google_chronicle_rule_deployment" "syscadence" {
  for_each = local.rules

  project  = var.project_id
  location = var.location
  instance = var.instance
  # The deployment wants the last part of the rule's name.
  rule = element(
    split("/", google_chronicle_rule.syscadence[each.key].name),
    length(split("/", google_chronicle_rule.syscadence[each.key].name)) - 1
  )

  enabled  = var.enabled
  alerting = var.enabled && var.alerting
  # LIVE is for rules about one event. For a rule with a window, the compiler
  # chooses the frequency that Google allows for its length.
  run_frequency = each.value.run_frequency
}
