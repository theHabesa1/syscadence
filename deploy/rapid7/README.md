# Rapid7 InsightIDR (SIEM)

**Nothing here has been run on a Rapid7 tenant.** The rules, queries and requests follow the public documentation, API specification and event schemas as of December 2026. Do the first test below before you rely on them.

| Path | Purpose |
|---|---|
| `compiled/rapid7/import_rules.json` | All rules for the import API |
| `compiled/rapid7/rules.tf` | The same rules for the Terraform provider `rapid7/rapid7` |
| `compiled/rapid7/saved_queries/` | One Log Search query for each rule, and three for the verdict log |
| `compiled/rapid7/queries.md` | All queries to read and copy |
| `scripts/import.sh`, `scripts/import.ps1` | Call the import API |

To build the files again, run this from the root of the repository:

```sh
syscadence compile --target rapid7 --out compiled
```

Use the import script or Terraform, not both. Otherwise you get every rule twice.

## What each group of rules needs

| Rules | Event type | Needs |
|---|---|---|
| `detections/verdict` | `raw` | The Syscadence sensor and the webhook below |
| `detections/process` | `process_start_event` | Insight Agent with process start data, which is part of the Advanced and Ultimate packages |
| `detections/cloud_aws`, `detections/cloud_gcp` | `cloud_service_activity` | CloudTrail or Google Cloud audit logs as an event source |
| `detections/web` | `web_traffic` | Web server access logs. Rapid7 lists direct support for Microsoft IIS only |
| `detections/dns` | `dns` | DNS server logs |

The verdict rules carry the most weight. They see the result of the engine, which looks at whole sessions. The other rules see one event or a simple count, so they are weaker. They help on systems without the sensor.

## Region and API key

The region code is the first part of the address when you are logged in, for example `eu` in `eu.idr.insight.rapid7.com`.

| API | Host |
|---|---|
| Detection rules | `https://REGION.api.insight.rapid7.com` |
| Log Search | `https://REGION.rest.logs.insight.rapid7.com` |

The API specification lists `us`, `us2`, `us3`, `ca`, `eu`, `au` and `ap`. The Terraform provider also lists `aps2` and `me1`. The scripts accept all nine and refuse everything else, so the key can only go to a Rapid7 host.

Create a key in the Rapid7 platform settings. Give the key to the scripts through the environment, never as an argument.

```sh
read -rs RAPID7_API_KEY && export RAPID7_API_KEY
```

```powershell
$env:RAPID7_API_KEY = [Net.NetworkCredential]::new('', (Read-Host 'API key' -AsSecureString)).Password
```

The scripts do not print the key. `import.sh` hands it to curl on standard input, so it is not in the process list. Remove the variable when you are done.

## Webhook for the verdicts

1. In Rapid7, open **Data Connectors**, then **SIEM > Data Collectors**.
2. Choose **Setup Event Source > Add Event Source**, then **Add Raw Data > Custom Logs**.
3. Choose **Webhook** as the collection method and name the source `syscadence`.
4. Leave **JSON Events Key** empty. Copy the URL and save.
5. Put the URL into the environment of the sensor and add the sink to its configuration:

```yaml
sinks:
  - type: rapid7
    url_env: SYSCADENCE_RAPID7_WEBHOOK
```

The URL is the only protection of the webhook. Anyone who has it can write false verdicts into your log. Treat it like a password. To replace it, choose **Generate a new Webhook URL** in the event source.

Rapid7 accepts 10 MB for each request and 100,000 characters for each event.

Do not send the verdicts through `logging.json` of the Insight Agent. That route goes straight to Log Search, and custom detection rules do not see it.

## First test on a tenant

Use a test organisation if you have one. Work in this order. Each step checks something that the documentation leaves open.

1. **Send one synthetic verdict.** The address goes to curl on standard input for the same reason as the key.

   ```sh
   printf 'url = "%s"\n' "$SYSCADENCE_RAPID7_WEBHOOK" | curl --config - \
     --header 'Content-Type: application/json' \
     --data '[{"vendor":"syscadence","event_kind":"verdict","id":"test-1","session_id":"test-1","class":"agentic-attack","severity":"high","score":80,"agent_score":80,"offensive_score":80,"title":"Synthetic test","host":{"name":"test.example.com"}}]'
   ```

2. **Find it in Log Search.** Open the log set **Raw Log**, the log `syscadence`, and run `where(vendor = "syscadence" AND event_kind = "verdict")`. Then run `where(host.name = "test.example.com")`. If the second query finds nothing, nested keys work differently from what we assume.

3. **Check the rules without sending them.**

   ```sh
   deploy/rapid7/scripts/import.sh --region eu --dry-run
   ```

   ```powershell
   ./deploy/rapid7/scripts/import.ps1 -Region eu -WhatIf
   ```

4. **Import one rule first.** Copy `import_rules.json`, keep only the rule `Syscadence: Agentic attack verdict`, and pass the copy with `--file` or `-File`. Open the rule in Rapid7 and compare the query, the priority and the technique. A notice about unrecognised keys is expected, because the raw log has no published schema.

5. **Send the synthetic verdict again** with another `id`. The rule must count one detection. If it does not, custom rules may not read webhook logs. Then use **Custom Logs** with **Listen on Network Port** on a Collector, which is the documented route. The `rapid7` sink posts to a webhook only, so that route needs a forwarder.

6. **Import all rules.** The answer has `SUCCESS` or `DUPLICATE` for each rule. The documentation does not say that an import updates a rule that exists. To change a rule, delete the old one first or use Terraform.

7. **Check the field names against your own data.** Run the hunting queries from `queries.md`. Start with these:

   | Query | Log set | If it finds nothing |
   |---|---|---|
   | `where(os_type IIN ["linux"])` | Endpoint Activity | The value for Linux differs |
   | `where(source_json.eventName IIN ["GetCallerIdentity"])` | Cloud Service Activity | CloudTrail records are stored in another shape |
   | `where(source_json.protoPayload.serviceName IIN ["iam.googleapis.com"])` | Cloud Service Activity | Google Cloud records are stored in another shape |

8. **Check one threshold.** On a Linux test host, run `which` for twenty different program names within two minutes. The rule `Burst of program lookups with which` must count one detection for the burst.

9. **Choose the action.** All rules arrive with the action `ASSESS_ACTIVITY`. It counts detections and raises no alert. **After seven days Rapid7 switches such a rule off** unless you change the action. Read the assessment, add exceptions for the benign causes in the rule text, and then set `CREATES_ALERTS` or `CREATES_INVESTIGATIONS`.

## Terraform

```sh
export TF_RAPID7_API_KEY TF_RAPID7_ORGANIZATION_ID TF_RAPID7_REGION
cd compiled/rapid7
terraform init
terraform plan
terraform apply
```

- The rules hold test cases that come from the tests of the rule. The provider documentation says that a plan evaluates them, so `terraform plan` is a good first check of every query.
- To raise alerts after the assessment, use `terraform apply -var rule_action=CREATES_ALERTS`. This changes all rules at once.
- The Terraform state can hold the API key in plain text. Use a protected backend and do not commit the state.

## Saved queries

There is no import for many queries at once. Copy a query from `queries.md`, or send a file from `saved_queries/` to `POST /query/saved_queries` on the Log Search host. The files name no log, because log IDs differ in each organisation. Choose the log in Log Search when you open the query.

A hunting query counts over the whole search period, not over one window. It finds more than the rule does.

## Not confirmed

| Assumption | Basis | Step |
|---|---|---|
| Custom rules read webhook logs, and their event type is `raw` | Posts in the Rapid7 forum | 5 |
| Nested keys of our JSON are written as `host.name` | Same notation as in the published schemas | 2 |
| CloudTrail and Google Cloud records sit unchanged below `source_json` | The schema calls it the data that was received | 7 |
| A threshold `8..8` fires once, on the eighth match | Terraform documentation for `min` and `max`; the API text shows only `..5` and `2..50` | 8 |
| `process.name` on Linux is the plain program name | Not documented | 7 |
| `os_type` is `LINUX` or `WINDOWS`. The queries ignore case | Examples in the documentation | 7 |
| `url_path` may lack the query string. Then the web rule for callback tokens misses tokens in parameters | Not documented | 7 |
| The context of a Terraform test case is an object with `event_type` | Not documented | `terraform plan` |
| Time spans such as `10m` in Terraform | Examples of the API | `terraform plan` |
| Thresholds may count by the time of ingestion. Replayed logs can then cause false bursts | One post in the forum | Compare a replay |

Two more open points were avoided and need no test:

- The documentation is not clear on whether a regular expression must match the whole value. Our expressions give the same result in both cases.
- It does not say how `NOT` treats a key that is missing. The compiler refuses a rule that depends on it.

Tactics and labels stay empty in the import, because their format is not documented. Techniques are filled. The technique `T1685.002` is new in ATT&CK version 19. If the import refuses it, change it to `T1562.008`.

## Limits

- An organisation can have 200 active custom rules by default. Rules that are switched off do not count.
- A rule reports at most ten detections each minute.
- The API for detection rules is a preview. Rapid7 may change it. The scripts send the header `Accept-version: strong-force-preview`, which confirms that.

## Sources

- https://docs.rapid7.com/insightidr/custom-detection-rules/
- https://docs.rapid7.com/insightidr/custom-detection-rules-faq/
- https://docs.rapid7.com/insightidr/api/detection-rules/
- https://docs.rapid7.com/insightidr/log-search-api/
- https://docs.rapid7.com/insightidr/custom-logs/
- https://docs.rapid7.com/insightidr/keys-to-use-in-your-queries/
- https://docs.rapid7.com/insightidr/leverage-enhanced-endpoint-telemetry-data/
- https://registry.terraform.io/providers/rapid7/rapid7/latest/docs
- Forum: https://discuss.rapid7.com/t/51413, https://discuss.rapid7.com/t/49912, https://discuss.rapid7.com/t/56464, https://discuss.rapid7.com/t/36611, https://discuss.rapid7.com/t/36105
