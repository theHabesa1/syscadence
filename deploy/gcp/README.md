# Google Cloud without SecOps

**Nothing here has been run in a Google Cloud project.** The filters, the SQL and the Terraform follow Google's documentation as of December 2026. Terraform has not planned or applied these files, and no query ran. Do the first test below before you rely on them.

| Path | Purpose |
|---|---|
| `compiled/gcp/policies/*.json` | One alert policy per rule |
| `compiled/gcp/manifest.json` | The list that Terraform reads |
| `alerts.tf` | Creates the compiled policies |
| `audit_logs.tf` | Optional: switches Data Access logs on |
| `metrics.tf` | Three counters for dashboards |
| `cadence.tf`, `cadence.sql` | Optional: finds bursts of calls with thinking pauses |
| `canary.tf` | Optional: alert when someone reads a secret that nobody should read |

To build the policies again, run this from the root of the repository:

```sh
syscadence compile --target gcp --out compiled
```

Only the rules for verdicts and for Google Cloud audit logs are here. Cloud Logging has no common format for processes, web servers and DNS. For those, use the sensor and alert on its verdicts.

## Two kinds of policies

| Kind | Rules | Needs |
|---|---|---|
| Log-based | One event is enough | Nothing else |
| SQL-based | Rules that count events | A log bucket with Observability Analytics and a linked BigQuery dataset |

## Prerequisites

- Terraform 1.5 or later, and `gcloud auth application-default login`.
- To deploy: `roles/monitoring.editor` and `roles/logging.configWriter` on the project.
- For SQL policies also: `roles/logging.sqlAlertWriter`, `roles/logging.viewer`, `roles/logging.viewAccessor`, `roles/bigquery.dataViewer` and `roles/bigquery.jobUser`.
- For `audit_logs = true`: the right to change the IAM policy of the project.
- For the check in Security Command Center: the Premium tier with Event Threat Detection, and `roles/securitycentermanagement.etdCustomModulesEditor` on the organization. The Enterprise tier shuts down on May 21, 2027 and moves to Premium.
- At least one notification channel. Without one, incidents appear in the console only.

## 1. Connect the sensor

The identity of the sensor needs `roles/logging.logWriter` and nothing else.

```yaml
sinks:
  - type: gcplogging
    project: PROJECT_ID
    min_severity: medium
```

Verdicts arrive in the log `syscadence-verdicts`.

## 2. Prepare the SQL policies

Skip this step if you only want alerts on verdicts and single events.

**The upgrade of a bucket cannot be undone.** Only log entries that arrive afterwards can be queried.

```sh
gcloud logging buckets update _Default --location=global --enable-analytics --async --project=PROJECT_ID

gcloud logging links create syscadence_logs --bucket=_Default --location=global --project=PROJECT_ID
```

Data Access logs go to the bucket `_Default`. **Admin Activity logs go to the bucket `_Required`**, which is a different one. The rules about refused calls look at both. To cover both, route the audit logs into one bucket of your own with a log sink, upgrade that bucket and link it.

Then give the Monitoring service account of the project the role `roles/bigquery.dataViewer` on the linked dataset. It also needs `roles/monitoring.notificationServiceAgent` on the project, which it normally has.

## 3. Deploy

```sh
cd deploy/gcp
cat > terraform.tfvars <<'VARS'
project_id            = "PROJECT_ID"
notification_channels = ["projects/PROJECT_ID/notificationChannels/CHANNEL_ID"]
log_view              = "PROJECT_ID.syscadence_logs._AllLogs"
VARS

terraform init
terraform plan
terraform apply
```

The policies arrive switched off. Read them, run the queries by hand, and then set `enabled = true`. Without `log_view`, the SQL policies are left out, and the output `left_out_without_log_view` names them.

| Variable | Default | Effect |
|---|---|---|
| `enabled` | `false` | Switches the policies on |
| `sources` | `verdict`, `cloud_gcp` | Rules to deploy |
| `skip_rules` | none | IDs of rules that you do not want |
| `log_view` | empty | Adds the SQL policies |
| `cadence_alert` | `false` | Adds the cadence policy. Needs `log_view` |
| `audit_logs` | `false` | Switches Data Access logs on. Read the next section first |
| `canary_secret_prefix` | empty | Adds the alert for canary secrets |
| `scc_organization_id` | empty | Adds the same check in Security Command Center |

### One policy without Terraform

A log-based policy can be created as it is:

```sh
gcloud monitoring policies create --project=PROJECT_ID \
  --policy-from-file=compiled/gcp/policies/agentic_attack_verdict_critical.json
```

It arrives switched off and has no notification channel. For a SQL policy, first replace `LOG_VIEW` in the file with the name of your view in back quotes.

## Audit logs

Most of the calls that show enumeration are in Data Access logs. Google keeps them switched off, except for BigQuery. Two of the Google Cloud rules work without them: a service account that creates a key, and changes to log routing. The rule about refused calls then sees refused changes only. The others see nothing.

**`audit_logs = true` replaces what is there.** For each of the five services in `audit_logs.tf`, Terraform overwrites the audit settings of the project, with all exemptions. `terraform destroy` switches the logs off again. Look at the current settings first:

```sh
gcloud projects get-iam-policy PROJECT_ID --format="yaml(auditConfigs)"
```

If you manage these settings in another place, leave the variable at `false` and add the same log types there.

Not every call is logged. Secret Manager does not log `TestIamPermissions`, for example.

## Canary secrets

Create a secret with a tempting name and a worthless value. Do not use it anywhere.

```sh
gcloud secrets create canary-prod-db-admin --replication-policy=automatic --project=PROJECT_ID
head -c 24 /dev/urandom | base64 | gcloud secrets versions add canary-prod-db-admin --data-file=- --project=PROJECT_ID
```

Then set `canary_secret_prefix = "canary-"`. The alert needs `DATA_READ` logs for Secret Manager. An inventory tool that reads all secrets raises it as well. Exclude the canary from such tools.

## First test

1. Cause one verdict, or set `min_severity: informational` for the test. Look for it in Logs Explorer with `log_id("syscadence-verdicts")`.
2. Paste the `filter` of each log-based policy into Logs Explorer. It must run without an error.
3. Paste the SQL of each other policy into the Observability Analytics page. Replace `LOG_VIEW` first. An error about a field name means that the schema differs from what we assume; see the list below.
4. Read the canary secret once with `gcloud secrets versions access latest --secret=canary-prod-db-admin`. An incident must open.

## Limits

- **SQL policies check separate periods.** Google sets the period of the data to the schedule of the query. So two runs never overlap. A burst on the edge between two periods is counted in two parts and can be missed. The compiler uses periods of three windows, and at least 15 minutes, to make this rare.
- SQL policies are late. Google waits five minutes before each query, and an alert can take two more. With a period of 30 minutes, an alert comes up to 37 minutes after the event.
- A query that fails raises no alert. Google writes a log entry about it. Add an alert on that entry if you depend on these policies.
- A log-based policy sends at most one notification in five minutes here, and Google stops at 20 incidents for each policy and day.
- Entries that an exclusion filter drops never raise an alert.
- Google Cloud has three severities. Critical stays critical, high becomes error, medium and low become warning.

## Costs

Prices are from Google's price list in December 2026. Check them for your contract.

- Cloud Logging costs 0.50 USD for each GiB that is stored, after 50 GiB for each project and month. Data Access logs can be large. Switch them on in one project first and watch the volume.
- SQL policies run on BigQuery in your project, at BigQuery prices, once in each period. The upgrade of the bucket is free.
- The counters in `metrics.tf` are custom metrics. Google bills them by volume, after 150 MiB for each billing account.
- Google has announced prices for alert policies on metrics, from September 2027 at the earliest. The price list names none for log-based and SQL-based policies.
- Security Command Center Premium has its own price.

## Not verified

- Nothing was applied, and no filter or query was run.
- The path `PROJECT.DATASET._AllLogs` for the linked dataset. Google documents the name of the view, not this full path.
- The SQL fields `status.code`, `service_account_key_name` and `caller_supplied_user_agent`. They follow the names of the audit log format. The other fields appear in Google's own examples.
- How many backslashes a regular expression needs inside a filter. The compiler avoids them where it can.
- The limits in `cadence.sql` are starting points and were not measured.
