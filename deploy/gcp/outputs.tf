output "policies" {
  description = "Rules that have an alert policy."
  value       = sort(concat(keys(local.log_policies), keys(local.sql_policies)))
}

output "left_out_without_log_view" {
  description = "Rules that count events. They need log_view."
  value       = sort([for name, p in local.wanted : name if p.type == "sql" && var.log_view == ""])
}
