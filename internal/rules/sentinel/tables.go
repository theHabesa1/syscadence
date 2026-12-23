package sentinel

import "github.com/theHabesa1/syscadence/internal/rules"

// kind says how a canonical field is stored, and so which comparisons work.
type kind int

const (
	kindText kind = iota
	// kindProgram is a program name. Windows logs carry a ".exe" suffix that
	// canonical names do not have.
	kindProgram
	// kindInt is an integer column.
	kindInt
	// kindIIS is text in which the web server wrote every space as a plus sign.
	kindIIS
	// kindPath is the path of a request, with the query in a column of its own.
	kindPath
	// kindStatus is a google.rpc.Code number that rules compare by name.
	kindStatus
	// kindOS has no column. The operating system is read off the path style.
	kindOS
)

// column maps one canonical field.
type column struct {
	kind kind
	// expr is the KQL expression used in filters.
	expr string
	// name is the column name in the result of a query. When it differs from
	// expr, the query adds it with "extend".
	name string
}

func (c column) computed() bool { return c.name != c.expr }

// table maps one rule source.
type table struct {
	name string
	// filter is always applied, for example to keep process starts only.
	filter string
	// time is the time of the event itself.
	time   string
	fields map[string]column
	// context lists fields that are carried into threshold results because an
	// entity or a first look needs them.
	context  []string
	entities []entity
	// details maps custom detail names to canonical fields for single events.
	details   [][2]string
	connector []connector
}

// entity is a Sentinel entity built from canonical fields.
// https://learn.microsoft.com/en-us/azure/sentinel/entities-reference
type entity struct {
	kind   string
	fields [][2]string // identifier, canonical field or column of the table
}

type connector struct {
	ID    string   `yaml:"connectorId"`
	Types []string `yaml:"dataTypes"`
}

func text(expr string) column       { return column{kind: kindText, expr: expr, name: expr} }
func alias(expr, n string) column   { return column{kind: kindText, expr: expr, name: n} }
func integer(expr string) column    { return column{kind: kindInt, expr: expr, name: expr} }
func program(expr, n string) column { return column{kind: kindProgram, expr: expr, name: n} }

// tables maps every source. Column names were checked against
// https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/<name>.
var tables = map[rules.Source]table{
	rules.SourceVerdict: {
		name: Table,
		time: "TimeGenerated",
		fields: map[string]column{
			"verdict.class":           text("Class"),
			"verdict.severity":        text("VerdictSeverity"),
			"verdict.score":           integer("Score"),
			"verdict.agent_score":     integer("AgentScore"),
			"verdict.offensive_score": integer("OffensiveScore"),
			"verdict.framework":       text("Framework"),
			"verdict.host_role":       text("HostRole"),
			"verdict.session_id":      text("SessionId"),
			"host.name":               text("HostName"),
		},
		context: []string{"host.name", "verdict.session_id"},
		entities: []entity{
			{"Host", [][2]string{{"HostName", "HostName"}}},
			{"IP", [][2]string{{"Address", "HostIp"}}},
			{"IP", [][2]string{{"Address", "CloudSourceIp"}}},
			{"Account", [][2]string{{"FullName", "CloudPrincipal"}}},
			{"Process", [][2]string{{"ProcessId", "RootPid"}, {"CommandLine", "RootCommandLine"}}},
		},
		details: [][2]string{
			{"VerdictId", "VerdictId"}, {"SessionId", "SessionId"}, {"Class", "Class"},
			{"Score", "Score"}, {"AgentScore", "AgentScore"}, {"OffensiveScore", "OffensiveScore"},
			{"Framework", "Framework"}, {"HostRole", "HostRole"},
		},
	},

	// Defender for Endpoint. FileName carries ".exe" on Windows. FolderPath is
	// documented as a folder, but Microsoft's own queries compare it with full
	// paths that end in the file name, and so do these.
	rules.SourceProcess: {
		name:   "DeviceProcessEvents",
		filter: `ActionType == "ProcessCreated"`,
		time:   "TimeGenerated",
		fields: map[string]column{
			"process.name":         program("FileName", "ProcessName"),
			"process.command_line": text("ProcessCommandLine"),
			"process.path":         text("FolderPath"),
			"process.user":         text("AccountName"),
			"parent.name":          program("InitiatingProcessFileName", "ParentName"),
			"parent.command_line":  text("InitiatingProcessCommandLine"),
			"parent.path":          text("InitiatingProcessFolderPath"),
			"host.name":            text("DeviceName"),
			"host.os":              {kind: kindOS},
		},
		context: []string{"host.name", "process.user"},
		entities: []entity{
			{"Host", [][2]string{{"FullName", "DeviceName"}}},
			{"Account", [][2]string{{"Name", "AccountName"}}},
			{"Process", [][2]string{{"ProcessId", "ProcessId"}, {"CommandLine", "ProcessCommandLine"}}},
		},
		details: [][2]string{
			{"Program", "FileName"}, {"Parent", "InitiatingProcessFileName"},
			{"ParentCommandLine", "InitiatingProcessCommandLine"},
		},
		connector: []connector{{"MicrosoftThreatProtection", []string{"DeviceProcessEvents"}}},
	},

	rules.SourceAWS: {
		name: "AWSCloudTrail",
		time: "TimeGenerated",
		fields: map[string]column{
			"cloud.action":     text("EventName"),
			"cloud.service":    text("EventSource"),
			"cloud.error_code": text("ErrorCode"),
			"cloud.user_agent": text("UserAgent"),
			"cloud.source_ip":  text("SourceIpAddress"),
			"cloud.principal":  text("UserIdentityArn"),
			"cloud.credential": text("UserIdentityAccessKeyId"),
			"cloud.account":    text("UserIdentityAccountId"),
			"cloud.region":     text("AWSRegion"),
		},
		context: []string{"cloud.principal", "cloud.credential", "cloud.source_ip", "cloud.account", "cloud.user_agent"},
		entities: []entity{
			{"Account", [][2]string{{"FullName", "UserIdentityArn"}}},
			{"IP", [][2]string{{"Address", "SourceIpAddress"}}},
		},
		details: [][2]string{
			{"Action", "EventName"}, {"Service", "EventSource"}, {"ErrorCode", "ErrorCode"},
			{"AccessKeyId", "UserIdentityAccessKeyId"}, {"UserAgent", "UserAgent"}, {"Account", "UserIdentityAccountId"},
		},
		connector: []connector{{"AWS", []string{"AWSCloudTrail"}}},
	},

	// TimeGenerated is the time at which Google received the entry. Timestamp
	// is the time of the call, and gaps and windows must use that one. The keys
	// inside the dynamic columns are the names Google's audit log uses; the
	// table reference does not list them.
	rules.SourceGCP: {
		name: "GCPAuditLogs",
		time: "Timestamp",
		fields: map[string]column{
			"cloud.action":     text("MethodName"),
			"cloud.service":    text("ServiceName"),
			"cloud.error_code": {kindStatus, "coalesce(toint(Status.code), 0)", "StatusCode"},
			"cloud.user_agent": alias("tostring(RequestMetadata.callerSuppliedUserAgent)", "CallerUserAgent"),
			"cloud.source_ip":  alias("tostring(RequestMetadata.callerIp)", "CallerIp"),
			"cloud.principal":  text("PrincipalEmail"),
			// The engine drops the same prefix, so rules hold the short form.
			"cloud.credential": alias(`replace_string(tostring(AuthenticationInfo.serviceAccountKeyName), "//iam.googleapis.com/", "")`, "ServiceAccountKey"),
			"cloud.account":    text("ProjectId"),
		},
		context: []string{"cloud.principal", "cloud.credential", "cloud.source_ip", "cloud.account", "cloud.user_agent"},
		entities: []entity{
			{"Account", [][2]string{{"FullName", "PrincipalEmail"}}},
			{"IP", [][2]string{{"Address", "CallerIp"}}},
		},
		details: [][2]string{
			{"Action", "MethodName"}, {"Service", "ServiceName"}, {"StatusCode", "StatusCode"},
			{"ServiceAccountKey", "ServiceAccountKey"}, {"UserAgent", "CallerUserAgent"}, {"Project", "ProjectId"},
		},
	},

	// W3CIISLog, not CommonSecurityLog: it is the web server's own log and has a
	// column for every canonical field. CommonSecurityLog holds firewall and
	// proxy records whose use of the columns depends on the vendor.
	rules.SourceWeb: {
		name: "W3CIISLog",
		time: "TimeGenerated",
		fields: map[string]column{
			"http.method":     text("csMethod"),
			"http.path":       {kindPath, "csUriStem", "csUriStem"},
			"http.status":     text("scStatus"),
			"http.user_agent": {kindIIS, "csUserAgent", "csUserAgent"},
			"http.referer":    text("csReferer"),
			"source.ip":       text("cIP"),
			"host.name":       text("Computer"),
		},
		context: []string{"source.ip", "host.name", "http.user_agent"},
		entities: []entity{
			{"IP", [][2]string{{"Address", "cIP"}}},
			{"Host", [][2]string{{"HostName", "Computer"}}},
		},
		details: [][2]string{
			{"Method", "csMethod"}, {"Path", "csUriStem"}, {"Query", "csUriQuery"},
			{"Status", "scStatus"}, {"UserAgent", "csUserAgent"},
		},
		connector: []connector{{"AzureMonitor(IIS)", []string{"W3CIISLog"}}},
	},

	// ASimDnsActivityLogs, not DnsEvents: DnsEvents is filled by the retired
	// Log Analytics agent, and the normalised table takes several DNS servers.
	rules.SourceDNS: {
		name: "ASimDnsActivityLogs",
		time: "TimeGenerated",
		fields: map[string]column{
			"dns.query": text("DnsQuery"),
			"source.ip": text("SrcIpAddr"),
			"host.name": text("SrcHostname"),
		},
		context: []string{"source.ip", "host.name"},
		entities: []entity{
			{"IP", [][2]string{{"Address", "SrcIpAddr"}}},
			{"Host", [][2]string{{"HostName", "SrcHostname"}}},
		},
		details: [][2]string{{"Query", "DnsQuery"}},
	},
}
