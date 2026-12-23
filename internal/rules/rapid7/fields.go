package rapid7

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// kind says how a value has to be written for one key.
type kind int

const (
	text       kind = iota // compared as text, ignoring case
	name                   // a program name, which ends in .exe on Windows
	number                 // a JSON number
	digits                 // digits in a JSON string, so there is no numeric order
	statusCode             // google.rpc.Code, stored as a number
)

type field struct {
	key  string
	kind kind
}

// target is the Rapid7 side of one rule source.
type target struct {
	eventType string // value of event_type in the from() clause
	logSet    string // name of the log set in Log Search
	fields    map[string]field
}

// targets maps canonical names to Rapid7 keys. The keys of process, web and DNS
// events and the top level of cloud events are published:
// https://docs.rapid7.com/insightidr/keys-to-use-in-your-queries/
//
// Two parts are not confirmed by documentation. The event type "raw" for custom
// logs is known from user reports only. The keys below source_json are the
// provider's own record, because the schema describes source_json as "the data
// that was received or collected"; that a CloudTrail or audit log record sits
// there unchanged was not checked on a tenant. deploy/rapid7/README.md has the
// steps to check both.
var targets = map[rules.Source]target{
	rules.SourceVerdict: {eventType: "raw", logSet: "Raw Log", fields: map[string]field{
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
	rules.SourceProcess: {eventType: "process_start_event", logSet: "Endpoint Activity", fields: map[string]field{
		"process.name":         {"process.name", name},
		"process.command_line": {"process.cmd_line", text},
		"process.path":         {"process.exe_path", text},
		"process.user":         {"process.username", text},
		"parent.name":          {"parent_process.name", name},
		"parent.command_line":  {"parent_process.cmd_line", text},
		"parent.path":          {"parent_process.exe_path", text},
		"host.name":            {"hostname", text},
		"host.os":              {"os_type", text},
	}},
	rules.SourceAWS: {eventType: "cloud_service_activity", logSet: "Cloud Service Activity", fields: map[string]field{
		"cloud.action":     {"source_json.eventName", text},
		"cloud.service":    {"source_json.eventSource", text},
		"cloud.error_code": {"source_json.errorCode", text},
		"cloud.user_agent": {"user_agent", text},
		"cloud.source_ip":  {"source_json.sourceIPAddress", text},
		"cloud.principal":  {"source_json.userIdentity.arn", text},
		"cloud.credential": {"source_json.userIdentity.accessKeyId", text},
		"cloud.account":    {"source_json.recipientAccountId", text},
		"cloud.region":     {"source_json.awsRegion", text},
	}},
	rules.SourceGCP: {eventType: "cloud_service_activity", logSet: "Cloud Service Activity", fields: map[string]field{
		"cloud.action":     {"source_json.protoPayload.methodName", text},
		"cloud.service":    {"source_json.protoPayload.serviceName", text},
		"cloud.error_code": {"source_json.protoPayload.status.code", statusCode},
		"cloud.user_agent": {"user_agent", text},
		"cloud.source_ip":  {"source_json.protoPayload.requestMetadata.callerIp", text},
		"cloud.principal":  {"source_json.protoPayload.authenticationInfo.principalEmail", text},
		"cloud.credential": {"source_json.protoPayload.authenticationInfo.serviceAccountKeyName", text},
		"cloud.account":    {"source_json.resource.labels.project_id", text},
	}},
	rules.SourceWeb: {eventType: "web_traffic", logSet: "Web Server Access", fields: map[string]field{
		"http.method":     {"http_method", text},
		"http.path":       {"url_path", text},
		"http.status":     {"response_status", digits},
		"http.user_agent": {"user_agent", text},
		"http.referer":    {"referer", text},
		"source.ip":       {"source_address", text},
		"host.name":       {"url_host", text},
	}},
	rules.SourceDNS: {eventType: "dns", logSet: "DNS Query", fields: map[string]field{
		"dns.query": {"query", text},
		"source.ip": {"source_address", text},
		"host.name": {"asset", text},
	}},
}

// payload translates one canonical test event into the shape Rapid7 stores, so
// that the examples of a rule can travel with the Terraform resource.
func payload(s rules.Source, ev map[string]string) map[string]any {
	out := map[string]any{}
	if s == rules.SourceVerdict {
		out["vendor"], out["event_kind"] = verdict.Vendor, verdict.EventKind
	}
	for canonical, v := range ev {
		f, ok := targets[s].fields[canonical]
		if !ok {
			continue // the time of a threshold test
		}
		put(out, strings.Split(f.key, "."), jsonValue(f.kind, canonical, v, ev["host.os"]))
	}
	return out
}

func jsonValue(k kind, canonical, v, os string) any {
	switch {
	case canonical == "host.os":
		return strings.ToUpper(v)
	case k == name && strings.EqualFold(os, "windows"):
		return withExe(v)
	case k == number:
		if _, err := strconv.ParseFloat(v, 64); err == nil {
			return json.Number(v)
		}
	case k == statusCode:
		codes, err := ruleutil.StatusCodes(rules.Expr{Field: canonical, Op: rules.OpEq, Value: v})
		if err == nil {
			return json.Number(strconv.Itoa(codes[0]))
		}
	}
	return v
}

func put(m map[string]any, path []string, v any) {
	for ; len(path) > 1; path = path[1:] {
		next, ok := m[path[0]].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[path[0]] = next
		}
		m = next
	}
	m[path[0]] = v
}
