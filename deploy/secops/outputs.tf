output "rules" {
  description = "Deployed rules and how often each one runs."
  value       = { for name, r in local.rules : name => r.run_frequency }
}
