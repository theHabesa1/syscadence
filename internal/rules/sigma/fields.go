package sigma

import "github.com/theHabesa1/syscadence/internal/rules"

type kind int

const (
	text       kind = iota
	image           // a program name, matched at the end of the full path
	number          // compared as a number
	statusCode      // google.rpc.Code, stored as a number
)

type field struct {
	name string
	kind kind
}

type logsource struct {
	Category string `yaml:"category,omitempty"`
	Product  string `yaml:"product,omitempty"`
	Service  string `yaml:"service,omitempty"`
}

type target struct {
	source logsource
	fields map[string]field
}

// targets maps canonical names to the Sigma taxonomy:
// https://sigmahq.io/sigma-specification/specification/sigma-appendix-taxonomy.html
//
// Process and web server fields are the taxonomy's own. For cloud logs Sigma
// uses the field names of the provider's record. The taxonomy names no client
// address for DNS events; src_ip is its name in other network categories. The
// verdict log source is ours, and its fields are those of verdict.Verdict.
var targets = map[rules.Source]target{
	rules.SourceVerdict: {source: logsource{Product: "syscadence", Service: "verdict"}, fields: map[string]field{
		"verdict.class":           {"class", text},
		"verdict.severity":        {"severity", text},
		"verdict.score":           {"score", number},
		"verdict.agent_score":     {"agent_score", number},
		"verdict.offensive_score": {"offensive_score", number},
		"verdict.framework":       {"framework.name", text},
		"verdict.host_role":       {"host_role", text},
		"verdict.session_id":      {"session_id", text},
		"host.name":               {"host.name", text},
	}},
	// host.os is not here: it becomes logsource.product.
	rules.SourceProcess: {source: logsource{Category: "process_creation"}, fields: map[string]field{
		"process.name":         {"Image", image},
		"process.command_line": {"CommandLine", text},
		"process.path":         {"Image", text},
		"process.user":         {"User", text},
		"parent.name":          {"ParentImage", image},
		"parent.command_line":  {"ParentCommandLine", text},
		"parent.path":          {"ParentImage", text},
		"host.name":            {"Computer", text},
	}},
	rules.SourceAWS: {source: logsource{Product: "aws", Service: "cloudtrail"}, fields: map[string]field{
		"cloud.action":     {"eventName", text},
		"cloud.service":    {"eventSource", text},
		"cloud.error_code": {"errorCode", text},
		"cloud.user_agent": {"userAgent", text},
		"cloud.source_ip":  {"sourceIPAddress", text},
		"cloud.principal":  {"userIdentity.arn", text},
		"cloud.credential": {"userIdentity.accessKeyId", text},
		"cloud.account":    {"recipientAccountId", text},
		"cloud.region":     {"awsRegion", text},
	}},
	rules.SourceGCP: {source: logsource{Product: "gcp", Service: "gcp.audit"}, fields: map[string]field{
		"cloud.action":     {"protoPayload.methodName", text},
		"cloud.service":    {"protoPayload.serviceName", text},
		"cloud.error_code": {"protoPayload.status.code", statusCode},
		"cloud.user_agent": {"protoPayload.requestMetadata.callerSuppliedUserAgent", text},
		"cloud.source_ip":  {"protoPayload.requestMetadata.callerIp", text},
		"cloud.principal":  {"protoPayload.authenticationInfo.principalEmail", text},
		"cloud.credential": {"protoPayload.authenticationInfo.serviceAccountKeyName", text},
		"cloud.account":    {"resource.labels.project_id", text},
	}},
	rules.SourceWeb: {source: logsource{Category: "webserver"}, fields: map[string]field{
		"http.method":     {"cs-method", text},
		"http.path":       {"cs-uri-stem", text},
		"http.status":     {"sc-status", number},
		"http.user_agent": {"cs-user-agent", text},
		"http.referer":    {"cs-referer", text},
		"source.ip":       {"c-ip", text},
		"host.name":       {"cs-host", text},
	}},
	rules.SourceDNS: {source: logsource{Category: "dns"}, fields: map[string]field{
		"dns.query": {"query", text},
		"source.ip": {"src_ip", text},
		"host.name": {"Computer", text},
	}},
}
