// Receives Syscadence verdicts in Microsoft Sentinel: a custom table, a data
// collection rule and the sender's permission. azuredeploy.json is the same
// template as ARM JSON for people without a Bicep compiler; a Go test keeps the
// columns of both files in step with internal/rules/sentinel/columns.go.

@description('Log Analytics workspace that Sentinel runs on. It must exist in this resource group.')
param workspaceName string

@description('Region of the workspace. The data collection rule must be in the same region.')
param location string = resourceGroup().location

@description('Object ID (not the application ID) of the managed identity or service principal that sends verdicts.')
param senderPrincipalId string

@description('Name of the data collection rule.')
param dataCollectionRuleName string = 'dcr-syscadence-verdicts'

@description('Interactive retention of the table in days.')
@minValue(4)
@maxValue(730)
param retentionInDays int = 90

var tableName = 'SyscadenceVerdicts_CL'
var inputStream = 'Custom-SyscadenceVerdicts'

// The sender fills these columns from the verdict; Raw holds all of it.
var columns = [
  { name: 'TimeGenerated', type: 'datetime' }
  { name: 'VerdictId', type: 'string' }
  { name: 'Revision', type: 'int' }
  { name: 'SessionId', type: 'string' }
  { name: 'Class', type: 'string' }
  { name: 'VerdictSeverity', type: 'string' }
  { name: 'Score', type: 'int' }
  { name: 'AgentScore', type: 'int' }
  { name: 'OffensiveScore', type: 'int' }
  { name: 'Title', type: 'string' }
  { name: 'Summary', type: 'string' }
  { name: 'FirstSeen', type: 'datetime' }
  { name: 'LastSeen', type: 'datetime' }
  { name: 'HostName', type: 'string' }
  { name: 'HostId', type: 'string' }
  { name: 'HostIp', type: 'string' }
  { name: 'HostRole', type: 'string' }
  { name: 'RootProcess', type: 'string' }
  { name: 'RootCommandLine', type: 'string' }
  { name: 'RootPid', type: 'string' }
  { name: 'ContainerId', type: 'string' }
  { name: 'ContainerImage', type: 'string' }
  { name: 'CloudProvider', type: 'string' }
  { name: 'CloudAccount', type: 'string' }
  { name: 'CloudPrincipal', type: 'string' }
  { name: 'CloudCredential', type: 'string' }
  { name: 'CloudSourceIp', type: 'string' }
  { name: 'Framework', type: 'string' }
  { name: 'FrameworkConfidence', type: 'string' }
  { name: 'Signals', type: 'dynamic' }
  { name: 'Techniques', type: 'dynamic' }
  { name: 'Metrics', type: 'dynamic' }
  { name: 'SensorVersion', type: 'string' }
  { name: 'Raw', type: 'dynamic' }
]

// Tables spell the type dateTime, data collection rules spell it datetime.
var tableColumns = [for c in columns: {
  name: c.name
  type: c.type == 'datetime' ? 'dateTime' : c.type
}]

resource workspace 'Microsoft.OperationalInsights/workspaces@2026-03-01' existing = {
  name: workspaceName
}

resource table 'Microsoft.OperationalInsights/workspaces/tables@2026-03-01' = {
  parent: workspace
  name: tableName
  properties: {
    plan: 'Analytics' // alert rules cannot read the Basic and Auxiliary plans
    retentionInDays: retentionInDays
    schema: {
      name: tableName
      columns: tableColumns
    }
  }
}

resource rule 'Microsoft.Insights/dataCollectionRules@2024-03-11' = {
  name: dataCollectionRuleName
  location: location
  // The type definition knows Linux and Windows only. Direct gives the rule its
  // own ingestion endpoint, so no data collection endpoint is needed.
  #disable-next-line BCP036
  kind: 'Direct'
  properties: {
    description: 'Syscadence verdicts'
    streamDeclarations: {
      '${inputStream}': {
        columns: columns
      }
    }
    destinations: {
      logAnalytics: [
        {
          name: 'sentinel'
          workspaceResourceId: workspace.id
        }
      ]
    }
    dataFlows: [
      {
        streams: [ inputStream ]
        destinations: [ 'sentinel' ]
        transformKql: 'source'
        outputStream: 'Custom-${tableName}'
      }
    ]
  }
  dependsOn: [ table ]
}

// Monitoring Metrics Publisher on this data collection rule and nothing else.
resource sender 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(rule.id, senderPrincipalId, 'metrics-publisher')
  scope: rule
  properties: {
    principalId: senderPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '3913510d-42f4-4e42-8a64-420c390055eb')
  }
}

output dcrImmutableId string = rule.properties.immutableId
output logsIngestionEndpoint string = reference(rule.id, '2024-03-11').endpoints.logsIngestion
output streamName string = inputStream
