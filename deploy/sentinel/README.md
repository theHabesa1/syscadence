# Microsoft Sentinel

**Nothing here has been run on an Azure tenant.** The templates and queries follow Microsoft's documentation as of December 2026. They were not checked with a Bicep compiler or a KQL parser. Do the first test below before you rely on them.

**After March 31, 2027, Sentinel is available in the Microsoft Defender portal only.** The rules and the API stay the same. Look for incidents and rules there, not in the Azure portal. The rules here always create incidents, because the Defender portal does not show rules that create alerts only.

| Path | Purpose |
|---|---|
| `receiver.bicep`, `azuredeploy.json` | Table, data collection rule and permission for the verdicts. Both files do the same; use one |
| `compiled/sentinel/analytics-rules.json` | All scheduled rules as one ARM template |
| `compiled/sentinel/analytic-rules/` | The same rules as YAML, one file each, in the format of the Azure-Sentinel repository |
| `hunting/*.kql` | Three queries to run by hand |

To build the files in `compiled/` again, run this from the root of the repository:

```sh
syscadence compile --target sentinel --out compiled
```

## Prerequisites

- A Log Analytics workspace with Microsoft Sentinel switched on.
- The Azure CLI, logged in with `az login`.
- For the receiver: the right to create resources and role assignments in the resource group of the workspace. Owner has both. Contributor cannot assign roles.
- For the rules: Microsoft Sentinel Contributor on the resource group.
- An identity for the sensor. Use a managed identity on Azure machines and a service principal elsewhere.

All commands run from the root of the repository. Replace the names in capitals.

## 1. Deploy the receiver

Find the object ID of the identity. The application ID does not work here.

```sh
# User-assigned managed identity
az identity show --resource-group GROUP --name IDENTITY --query principalId --output tsv

# Service principal
az ad sp show --id APPLICATION_ID --query id --output tsv
```

Look at the changes first, then deploy:

```sh
az deployment group what-if --resource-group GROUP \
  --template-file deploy/sentinel/azuredeploy.json \
  --parameters workspaceName=WORKSPACE senderPrincipalId=OBJECT_ID

az deployment group create --resource-group GROUP --name syscadence-receiver \
  --template-file deploy/sentinel/azuredeploy.json \
  --parameters workspaceName=WORKSPACE senderPrincipalId=OBJECT_ID
```

If the workspace is not in the region of the resource group, add `location=REGION`. The data collection rule must be in the region of the workspace.

The identity gets the role Monitoring Metrics Publisher on this one data collection rule. It can send verdicts and cannot read anything.

## 2. Connect the sensor

```sh
az deployment group show --resource-group GROUP --name syscadence-receiver --query properties.outputs
```

Put the two values into the configuration of the sensor:

```yaml
sinks:
  - type: sentinel
    endpoint: https://...            # logsIngestionEndpoint
    dcr_immutable_id: dcr-...        # dcrImmutableId
    managed_identity: true
    min_severity: medium
```

For a service principal, replace `managed_identity` with these three lines and put the secret into the environment:

```yaml
    tenant_id: TENANT_ID
    client_id: APPLICATION_ID
    client_secret_env: SYSCADENCE_AZURE_SECRET
```

## 3. Deploy the rules

The rules arrive switched off and only for the verdicts:

```sh
az deployment group create --resource-group GROUP --name syscadence-rules \
  --template-file compiled/sentinel/analytics-rules.json \
  --parameters workspaceName=WORKSPACE
```

Sentinel refuses a rule whose table does not exist yet. So list only the logs that already arrive in your workspace:

| Value in `sources` | Table | Needs |
|---|---|---|
| `verdict` | `SyscadenceVerdicts_CL` | The receiver above |
| `process` | `DeviceProcessEvents` | Defender for Endpoint, with this table connected to Sentinel |
| `cloud_aws` | `AWSCloudTrail` | The AWS connector |
| `cloud_gcp` | `GCPAuditLogs` | The Google Cloud audit log connector, and Data Access logs in Google Cloud |
| `web` | `W3CIISLog` | IIS logs. Other web servers need a change to the table and column names |
| `dns` | `ASimDnsActivityLogs` | A connector that fills the normalised DNS table |

To add sources and switch the rules on, write a parameter file and pass it:

```json
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {
    "workspaceName": { "value": "WORKSPACE" },
    "sources": { "value": ["verdict", "process"] },
    "enabled": { "value": true }
  }
}
```

```sh
az deployment group create --resource-group GROUP --name syscadence-rules \
  --template-file compiled/sentinel/analytics-rules.json --parameters @rules.parameters.json
```

In PowerShell, write `"@rules.parameters.json"` with the quotes.

A second deployment updates the same rules. It also resets changes that you made in the portal. A rule that disappears from the template stays in Sentinel until you delete it.

### With Sentinel Repositories

Repositories take ARM and Bicep, not YAML. Connect the repository to the folder `compiled/sentinel`. It needs a parameter file for `workspaceName`. Repositories never delete a rule either.

## First test

1. Start the sensor and cause one verdict, or lower `min_severity` to `informational` for the test.
2. Wait some minutes. A new role assignment and the first records of a new table take a while.
3. Run `SyscadenceVerdicts_CL | take 10`. If it is empty, look at the counters and messages of the sensor. A 403 means that the role is missing or not active yet.
4. Run the query of each rule by hand over some days of your own data before you switch it on. This also shows a syntax problem that we could not see.
5. Run `hunting/ai-agent-inventory.kql` to see which agents your people use already.

## The table

The sensor flattens each verdict. `Raw` holds all of it. A session that changes is sent again with a higher `Revision`, so use `summarize arg_max(Revision, *) by VerdictId` to count sessions.

| Columns | From the verdict |
|---|---|
| `TimeGenerated`, `FirstSeen`, `LastSeen` | `emitted_at`, `first_seen`, `last_seen` |
| `VerdictId`, `Revision`, `SessionId` | `id`, `revision`, `session_id` |
| `Class`, `VerdictSeverity`, `Title`, `Summary` | `class`, `severity`, `title`, `summary` |
| `Score`, `AgentScore`, `OffensiveScore` | `score`, `agent_score`, `offensive_score` |
| `HostName`, `HostId`, `HostIp`, `HostRole` | `host.name`, `host.id`, `host.ip`, `host_role` |
| `RootProcess`, `RootCommandLine`, `RootPid` | `root.exe`, `root.argv` joined with spaces, `root.pid` |
| `ContainerId`, `ContainerImage` | `container.id`, `container.image` |
| `CloudProvider`, `CloudAccount`, `CloudPrincipal`, `CloudCredential`, `CloudSourceIp` | `cloud.*` |
| `Framework`, `FrameworkConfidence` | `framework.name`, `framework.confidence` |
| `Signals`, `Techniques`, `Metrics`, `SensorVersion`, `Raw` | `signals`, `attack`, `metrics`, `sensor_version`, the whole verdict |

## Costs

- Sentinel bills the volume of data that comes in. One verdict is small, because the sensor sends results and not raw events. The billing page names no price for the rules.
- The first 90 days of retention are free with Sentinel. `retentionInDays` is 90 by default. More costs extra.
- `DeviceProcessEvents`, CloudTrail, Google Cloud and IIS logs can be large. Do not connect them only for these rules without looking at the volume.

See [Plan costs for Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/billing).

## Limits

- A workspace has room for 512 enabled scheduled rules.
- Sentinel has no severity above High. A critical verdict becomes High. The rule name says "critical".
- Rules with a threshold look for the best window inside the queried period. An event that arrives more than one hour late can be missed.
- `DeviceProcessEvents` has no column for the operating system. Rules for Linux ask for a path that begins with `/`, so they also see Macs.
- IIS keeps the path and the query apart. Patterns look at the path alone and at both together.

## Not verified

- No template was deployed, and no query was run.
- The names of the keys inside the dynamic columns of `GCPAuditLogs` (`callerIp`, `callerSuppliedUserAgent`, `serviceAccountKeyName`) are assumed to be those of Cloud Audit Logs.
- Whether `FolderPath` holds the full path on Linux. Microsoft's own queries use it that way, and the column description says "folder".
- Whether `InitiatingProcessParentCreationTime` is filled on Linux. The hunt for processes uses it.
- The thresholds of the hunting queries are starting points.
