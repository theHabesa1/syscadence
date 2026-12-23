# Google Security Operations (Chronicle)

**Nothing here has been run on a SecOps instance.** The rules follow the YARA-L 2.0 documentation and the Terraform follows the provider documentation, both as of December 2026. No rule went through Google's rule checker, and Terraform has not planned or applied these files. Do the first test below before you rely on them.

| Path | Purpose |
|---|---|
| `compiled/secops/rules/*.yaral` | One YARA-L rule per file |
| `compiled/secops/manifest.json` | The list that Terraform reads, with the run frequency of each rule |
| `*.tf` | Creates the rules and their deployments |

To build the rules again, run this from the root of the repository:

```sh
syscadence compile --target secops --out compiled
```

If you have no SecOps, see [`deploy/gcp`](../gcp/README.md).

## Prerequisites

- A SecOps instance that is linked to a Google Cloud project, and its customer ID, which is a UUID.
- Terraform 1.5 or later, and `gcloud auth application-default login`.
- For Terraform: the role Chronicle API Editor (`roles/chronicle.editor`), or a custom role with the permissions for rules and rule deployments.
- For the sensor: a service account that may only import events.

```sh
gcloud iam roles create syscadenceSender --project=PROJECT_ID \
  --title="Syscadence sender" --permissions=chronicle.events.import

gcloud iam service-accounts create syscadence-sensor --project=PROJECT_ID

gcloud projects add-iam-policy-binding PROJECT_ID \
  --member="serviceAccount:syscadence-sensor@PROJECT_ID.iam.gserviceaccount.com" \
  --role="projects/PROJECT_ID/roles/syscadenceSender" --condition=None
```

## 1. Connect the sensor

```yaml
sinks:
  - type: secops
    project: PROJECT_ID
    location: us            # region of the instance
    instance: CUSTOMER_ID
    min_severity: medium
```

On a Google Cloud machine that runs as the service account, this is all. Elsewhere, add `credentials_file: /path/to/key.json`. A key file is a secret without an end date. Make it readable for the sensor only and replace it regularly.

The sensor sends finished events in Google's own format (UDM) through `events:import`. No parser is needed. The older ingestion API at `malachiteingestion-pa` ends on July 20, 2027, and the sensor does not use it.

## 2. Deploy the rules

```sh
cd deploy/secops
cat > terraform.tfvars <<'VARS'
project_id = "PROJECT_ID"
location   = "us"
instance   = "CUSTOMER_ID"
VARS

terraform init
terraform plan
terraform apply
```

This creates the rules for verdicts, switched off. Continue in this order:

1. Set `enabled = true`. The rules now write detections and raise no alerts.
2. After some days, add the exceptions you need. Then set `alerting = true`.
3. Add the logs that you already send to SecOps:

| Value in `sources` | Rules read | Needs |
|---|---|---|
| `verdict` | `metadata.vendor_name = "Syscadence"` | The sensor |
| `process` | `PROCESS_LAUNCH` events | An endpoint product whose parser fills the full path, the command line and `principal.platform` |
| `cloud_aws` | log type `AWS_CLOUDTRAIL` | A CloudTrail feed |
| `cloud_gcp` | log type `GCP_CLOUDAUDIT` | Audit logs, with Data Access logs switched on |
| `web` | `NETWORK_HTTP` events | Web server logs |
| `dns` | `NETWORK_DNS` events | DNS logs |

`skip_rules` takes the `id` of rules that you do not want.

Terraform keeps its state in a local file by default. Use a shared backend if more than one person deploys.

### Without Terraform

Open **Detection > Rules & Detections**, create a rule and paste a `.yaral` file. Then set the run frequency from `manifest.json`.

## First test

1. Paste one file from `compiled/secops/rules` for each source into the rule editor. It checks the syntax. This is the check that we could not do.
2. Cause one verdict, or set `min_severity: informational` for the test. Search for `metadata.vendor_name = "Syscadence"`.
3. Use **Run Test** in the editor over some days of your own data before you switch a rule on.

## How often the rules run

| Kind of rule | Frequency |
|---|---|
| One event | `LIVE` |
| Window below one hour | `LIVE_CUSTOMIZABLE` |
| Window from one hour to 48 hours | `HOURLY_CUSTOMIZABLE` |

The compiler refuses a window of more than 48 hours. YARA-L cannot look at the time between two events, as far as the function list shows. So there is no rule for cadence here. The sensor measures the cadence and sends the result.

## Costs

Your SecOps contract decides what ingestion costs. The verdicts are few and small. The other rules read logs that you have to send to SecOps anyway. If you switch on Data Access logs in Google Cloud for them, see the costs in [`deploy/gcp`](../gcp/README.md#costs).

## Limits

- SecOps stops at 10,000 detections for each version of a rule and day.
- Google decides where the windows of a rule start. A burst that lasts almost exactly as long as the window can fall between two of them.
- UDM has no field for the name of a program. The rules read it off the full path.
- `cloud.account` has no fixed place in the CloudTrail and Cloud Audit parsers. The compiler refuses a rule that uses it.
- Terraform does not delete a rule that has detections. Set `force_delete = true` to delete them together.

## Not verified

- No rule was compiled by SecOps and nothing was applied.
- Which parsers fill `principal.platform`. The rules for Linux processes need it. If it is empty in your events, they find nothing.
- Calls of one function inside another, such as `re.regex(re.capture(...), ...) nocase`, which one rule for web requests uses.
- The Cloud Audit parser moved the name of the service account key on October 23, 2026. Rules look in both places.
