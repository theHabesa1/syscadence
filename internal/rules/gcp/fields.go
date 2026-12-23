package gcp

import "github.com/theHabesa1/syscadence/internal/rules"

// VerdictLogID is the log our sink writes verdicts to. The payload is the JSON
// form of verdict.Verdict.
const VerdictLogID = "syscadence-verdicts"

type kind int

const (
	kindText kind = iota
	kindInt
	kindStatus // google.rpc.Code, absent when the call succeeded
)

// field maps one canonical field to both query languages.
type field struct {
	kind   kind
	filter string // path in the Logging query language
	sql    string // SQL expression of type STRING, or INT64 for numbers
	// prefix is text in front of the stored value that rules leave out.
	prefix string
}

type source struct {
	logIDs []string
	fields map[string]field
	// labels are shown in the notification. Google counts each combination of
	// values as an incident of its own.
	labels map[string]string
}

func payloadText(path string) field {
	return field{filter: "jsonPayload." + path, sql: "JSON_VALUE(json_payload." + path + ")"}
}

func payloadInt(path string) field {
	return field{kind: kindInt, filter: "jsonPayload." + path, sql: "SAFE_CAST(JSON_VALUE(json_payload." + path + ") AS INT64)"}
}

// sources holds what Cloud Logging itself knows. The SQL names follow the
// LogEntry schema of Observability Analytics. principal_email, caller_ip,
// method_name and service_name appear in Google's own example queries; the
// status code, the key name and the user agent are the same record's fields
// under the names of the AuditLog message and were not seen in an example.
// https://docs.cloud.google.com/architecture/security-log-analytics
var sources = map[rules.Source]source{
	rules.SourceVerdict: {
		logIDs: []string{VerdictLogID},
		fields: map[string]field{
			"verdict.class":           payloadText("class"),
			"verdict.severity":        payloadText("severity"),
			"verdict.score":           payloadInt("score"),
			"verdict.agent_score":     payloadInt("agent_score"),
			"verdict.offensive_score": payloadInt("offensive_score"),
			"verdict.framework":       payloadText("framework.name"),
			"verdict.host_role":       payloadText("host_role"),
			"verdict.session_id":      payloadText("session_id"),
			"host.name":               payloadText("host.name"),
		},
		labels: map[string]string{
			"session": "EXTRACT(jsonPayload.session_id)",
			"host":    "EXTRACT(jsonPayload.host.name)",
			"class":   "EXTRACT(jsonPayload.class)",
		},
	},
	rules.SourceGCP: {
		logIDs: []string{"cloudaudit.googleapis.com/activity", "cloudaudit.googleapis.com/data_access"},
		fields: map[string]field{
			"cloud.action":     {filter: "protoPayload.methodName", sql: "proto_payload.audit_log.method_name"},
			"cloud.service":    {filter: "protoPayload.serviceName", sql: "proto_payload.audit_log.service_name"},
			"cloud.error_code": {kind: kindStatus, filter: "protoPayload.status.code", sql: "proto_payload.audit_log.status.code"},
			"cloud.user_agent": {filter: "protoPayload.requestMetadata.callerSuppliedUserAgent", sql: "proto_payload.audit_log.request_metadata.caller_supplied_user_agent"},
			"cloud.source_ip":  {filter: "protoPayload.requestMetadata.callerIp", sql: "proto_payload.audit_log.request_metadata.caller_ip"},
			"cloud.principal":  {filter: "protoPayload.authenticationInfo.principalEmail", sql: "proto_payload.audit_log.authentication_info.principal_email"},
			"cloud.credential": {
				filter: "protoPayload.authenticationInfo.serviceAccountKeyName",
				sql:    "REPLACE(proto_payload.audit_log.authentication_info.service_account_key_name, '//iam.googleapis.com/', '')",
				prefix: "//iam.googleapis.com/",
			},
			"cloud.account": {filter: "resource.labels.project_id", sql: "JSON_VALUE(resource.labels.project_id)"},
		},
		labels: map[string]string{
			"principal": "EXTRACT(protoPayload.authenticationInfo.principalEmail)",
			"method":    "EXTRACT(protoPayload.methodName)",
			"caller_ip": "EXTRACT(protoPayload.requestMetadata.callerIp)",
		},
	},
}
