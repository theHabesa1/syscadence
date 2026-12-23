package secops

import "github.com/theHabesa1/syscadence/internal/rules"

// kind says how a canonical field is stored in UDM.
type kind int

const (
	kindText kind = iota
	kindProgram
	kindInt      // integer field, zero when it is missing
	kindScore    // number that our own events always carry
	kindTextInt  // whole number stored as text in a label
	kindURL      // the whole URL, where a rule means the path
	kindPlatform // enumerated operating system
	kindStatus   // google.rpc.Code number stored as text in a label
	kindMissing  // no documented field
)

// field maps one canonical field to UDM.
type field struct {
	kind kind
	path string // after "$e."
	// repeated fields need the "any" modifier in filters.
	repeated bool
	// older is a second path that parsers used before a change.
	older string
	// prefix is optional text in front of the value that rules leave out.
	prefix string
	// reason explains kindMissing.
	reason string
}

type source struct {
	base   []string // predicates that select the log
	fields map[string]field
	// outcome lists what the detection shows, as name and UDM path.
	outcome [][2]string
}

func text(path string) field  { return field{path: path} }
func any1(path string) field  { return field{path: path, repeated: true} }
func label(key string) string { return `security_result.detection_fields["` + key + `"]` }

const keyName = "service_account_key_name"

// sources maps every rule source. References:
//   - our own events: internal/sink/secops.go
//   - UDM: https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list
//   - CloudTrail: https://docs.cloud.google.com/chronicle/docs/reference/aws-cloudtrail-field-map
//   - Cloud Audit Logs: https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/gcp-cloudaudit
var sources = map[rules.Source]source{
	rules.SourceVerdict: {
		base: []string{
			`$e.metadata.vendor_name = "Syscadence"`,
			`$e.metadata.product_event_type = "agent_verdict"`,
		},
		fields: map[string]field{
			"verdict.class":           text(label("class")),
			"verdict.severity":        text(label("severity")),
			"verdict.score":           {kind: kindScore, path: "security_result.risk_score"},
			"verdict.agent_score":     {kind: kindTextInt, path: label("agent_score")},
			"verdict.offensive_score": {kind: kindTextInt, path: label("offensive_score")},
			"verdict.framework":       text(label("framework")),
			"verdict.host_role":       text(label("host_role")),
			"verdict.session_id":      text(label("session_id")),
			"host.name":               text("principal.hostname"),
		},
		outcome: [][2]string{
			{"host", "principal.hostname"}, {"session_id", label("session_id")}, {"verdict_id", label("verdict_id")},
			{"summary", "security_result.description"}, {"signals", label("signal")}, {"framework", label("framework")},
			{"principal", "principal.user.userid"}, {"command_line", "target.process.command_line"},
		},
	},

	// In a process launch the principal is the parent and the target the new
	// process. UDM has no field for the program name, so it is read off the path.
	rules.SourceProcess: {
		base: []string{`$e.metadata.event_type = "PROCESS_LAUNCH"`},
		fields: map[string]field{
			"process.name":         {kind: kindProgram, path: "target.process.file.full_path"},
			"process.command_line": text("target.process.command_line"),
			"process.path":         text("target.process.file.full_path"),
			"process.user":         text("principal.user.userid"),
			"parent.name":          {kind: kindProgram, path: "principal.process.file.full_path"},
			"parent.command_line":  text("principal.process.command_line"),
			"parent.path":          text("principal.process.file.full_path"),
			"host.name":            text("principal.hostname"),
			"host.os":              {kind: kindPlatform, path: "principal.platform"},
		},
		outcome: [][2]string{
			{"host", "principal.hostname"}, {"user", "principal.user.userid"},
			{"command_line", "target.process.command_line"}, {"program", "target.process.file.full_path"},
			{"parent_command_line", "principal.process.command_line"}, {"parent_program", "principal.process.file.full_path"},
		},
	},

	rules.SourceAWS: {
		base: []string{`$e.metadata.log_type = "AWS_CLOUDTRAIL"`},
		fields: map[string]field{
			"cloud.action":     text("metadata.product_event_type"),
			"cloud.service":    text("target.application"),
			"cloud.error_code": any1("security_result.summary"),
			"cloud.user_agent": text("network.http.user_agent"),
			"cloud.source_ip":  any1("principal.ip"),
			"cloud.principal":  text("principal.user.userid"),
			"cloud.credential": text(`principal.user.attribute.labels["access_key_id"]`),
			"cloud.account":    {kind: kindMissing, reason: "the CloudTrail parser puts the caller's account in a field that depends on the event name"},
			"cloud.region":     text("target.location.name"),
		},
		outcome: [][2]string{
			{"principal", "principal.user.userid"}, {"source_ip", "principal.ip"},
			{"access_key", `principal.user.attribute.labels["access_key_id"]`}, {"actions", "metadata.product_event_type"},
			{"services", "target.application"}, {"errors", "security_result.summary"}, {"user_agents", "network.http.user_agent"},
		},
	},

	// The key name moved to a label of the user on 2026-10-23. Events parsed
	// before that still have it in the old place.
	rules.SourceGCP: {
		base: []string{`$e.metadata.log_type = "GCP_CLOUDAUDIT"`},
		fields: map[string]field{
			"cloud.action":     text("metadata.product_event_type"),
			"cloud.service":    text("target.application"),
			"cloud.error_code": {kind: kindStatus, path: label("status_code")},
			"cloud.user_agent": text("network.http.user_agent"),
			"cloud.source_ip":  any1("principal.ip"),
			"cloud.principal":  text("principal.user.userid"),
			"cloud.credential": {
				path: `principal.user.attribute.labels["` + keyName + `"]`, older: label(keyName),
				prefix: "//iam.googleapis.com/",
			},
			"cloud.account": {kind: kindMissing, reason: "the Cloud Audit parser has no fixed field for the project ID"},
		},
		outcome: [][2]string{
			{"principal", "principal.user.userid"}, {"source_ip", "principal.ip"},
			{"key_name", `principal.user.attribute.labels["` + keyName + `"]`}, {"actions", "metadata.product_event_type"},
			{"services", "target.application"}, {"status_codes", label("status_code")}, {"user_agents", "network.http.user_agent"},
		},
	},

	rules.SourceWeb: {
		base: []string{`$e.metadata.event_type = "NETWORK_HTTP"`},
		fields: map[string]field{
			"http.method":     text("network.http.method"),
			"http.path":       {kind: kindURL, path: "target.url"},
			"http.status":     {kind: kindInt, path: "network.http.response_code"},
			"http.user_agent": text("network.http.user_agent"),
			"http.referer":    text("network.http.referral_url"),
			"source.ip":       any1("principal.ip"),
			"host.name":       text("target.hostname"),
		},
		outcome: [][2]string{
			{"source_ip", "principal.ip"}, {"host", "target.hostname"}, {"urls", "target.url"},
			{"user_agents", "network.http.user_agent"}, {"methods", "network.http.method"},
		},
	},

	rules.SourceDNS: {
		base: []string{`$e.metadata.event_type = "NETWORK_DNS"`},
		fields: map[string]field{
			"dns.query": any1("network.dns.questions.name"),
			"source.ip": any1("principal.ip"),
			"host.name": text("principal.hostname"),
		},
		outcome: [][2]string{
			{"source_ip", "principal.ip"}, {"host", "principal.hostname"}, {"queries", "network.dns.questions.name"},
		},
	},
}
