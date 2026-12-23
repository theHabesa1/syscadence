package rapid7

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// published lists the key names the backend may use, copied from Rapid7's event
// schemas on 2026-12-23:
// https://log-entry-schema.idr.insight.rapid7.com/schemas/<type>/latest/<type>.schema.json
// A typing error in a key gives a rule that never fires and no error message.
var published = map[string][]string{
	"process_start_event": {
		"hostname", "os_type", "process.name", "process.cmd_line", "process.exe_path", "process.username",
		"parent_process.name", "parent_process.cmd_line", "parent_process.exe_path",
	},
	"cloud_service_activity": {"service", "action", "source_user", "source_account", "user_agent", "source_json"},
	"web_traffic": {
		"source_address", "url_host", "http_method", "url_path", "response_status", "user_agent", "referer",
	},
	"dns": {"asset", "user", "source_address", "query"},
}

// providerRecord lists the paths we expect below source_json. The names are
// those of the providers' own records:
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
// https://docs.cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog
var providerRecord = []string{
	"eventName", "eventSource", "errorCode", "sourceIPAddress", "userIdentity.arn", "userIdentity.accessKeyId",
	"recipientAccountId", "awsRegion",
	"protoPayload.methodName", "protoPayload.serviceName", "protoPayload.status.code",
	"protoPayload.requestMetadata.callerIp", "protoPayload.authenticationInfo.principalEmail",
	"protoPayload.authenticationInfo.serviceAccountKeyName", "resource.labels.project_id",
}

func TestKeysArePublished(t *testing.T) {
	for source, tg := range targets {
		if source == rules.SourceVerdict {
			continue
		}
		for canonical, f := range tg.fields {
			if path, below := strings.CutPrefix(f.key, "source_json."); below {
				if !slices.Contains(published[tg.eventType], "source_json") || !slices.Contains(providerRecord, path) {
					t.Errorf("%s %s: %s is not a known provider field", source, canonical, f.key)
				}
				continue
			}
			if !slices.Contains(published[tg.eventType], f.key) {
				t.Errorf("%s %s: %s is not a published key of %s", source, canonical, f.key, tg.eventType)
			}
		}
	}
}

// The verdict keys are our own contract, so they are checked against the type.
func TestVerdictKeysExistInTheRecord(t *testing.T) {
	v := verdict.Verdict{HostRole: "server", Framework: &verdict.Framework{Name: "x"}}
	v.Host.Name = "web-01"
	v.Finish()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for canonical, f := range targets[rules.SourceVerdict].fields {
		if _, ok := lookup(m, f.key); !ok {
			t.Errorf("%s: a verdict has no %s", canonical, f.key)
		}
	}
	if m["vendor"] != "syscadence" || m["event_kind"] != "verdict" {
		t.Errorf("constant fields are %v, %v", m["vendor"], m["event_kind"])
	}
}

func TestEveryCanonicalFieldHasAKey(t *testing.T) {
	for source, names := range rules.Fields {
		for _, n := range names {
			if _, ok := targets[source].fields[n]; !ok {
				t.Errorf("%s: no key for %s", source, n)
			}
		}
	}
}

func rule(s rules.Source, m rules.Expr) *rules.Rule {
	return &rules.Rule{
		ID: "3f0c7a52-6a0e-4c53-9d57-0f7a3b1f2c11", Name: "Example", Status: "experimental", Severity: "medium",
		Description: "An example.", Attack: []string{"T1046"}, Source: s, Match: m,
		FalsePositives: []string{"Authorised scans"}, References: []string{"https://example.com/a"},
	}
}

func leaf(field string, op rules.Op, values ...string) rules.Expr {
	e := rules.Expr{Field: field, Op: op}
	switch op {
	case rules.OpIn, rules.OpContainsAny, rules.OpCIDR:
		e.Values = values
	case rules.OpExists:
	default:
		e.Value = values[0]
	}
	return e
}

func all(es ...rules.Expr) rules.Expr   { return rules.Expr{All: es} }
func anyOf(es ...rules.Expr) rules.Expr { return rules.Expr{Any: es} }
func not(e rules.Expr) rules.Expr       { return rules.Expr{Not: &e} }

func TestQuery(t *testing.T) {
	linux := leaf("host.os", rules.OpEq, "linux")
	const proc = `from(event_type = "process_start_event") where(`
	for _, c := range []struct {
		name   string
		source rules.Source
		match  rules.Expr
		want   string
	}{
		{"names on Linux", rules.SourceProcess, all(linux, leaf("process.name", rules.OpIn, "nmap", "ffuf")),
			proc + `os_type IIN ["linux"] AND process.name IIN ["ffuf", "nmap"])`},
		{"names on Windows", rules.SourceProcess, all(leaf("host.os", rules.OpEq, "windows"), leaf("process.name", rules.OpEq, "cmd")),
			proc + `os_type IIN ["windows"] AND process.name IIN ["cmd.exe"])`},
		{"names anywhere", rules.SourceProcess, leaf("parent.name", rules.OpEq, "java"),
			proc + `parent_process.name IIN ["java", "java.exe"])`},
		{"parentheses around OR", rules.SourceProcess, all(linux, anyOf(leaf("process.command_line", rules.OpContains, "a"), leaf("process.command_line", rules.OpStartsWith, "b"))),
			proc + `os_type IIN ["linux"] AND (process.cmd_line ICONTAINS "a" OR process.cmd_line ISTARTS-WITH "b"))`},
		{"negation moves inward", rules.SourceProcess, all(linux, not(anyOf(leaf("process.user", rules.OpEq, "root"), leaf("process.command_line", rules.OpRegex, "^x$")))),
			proc + `os_type IIN ["linux"] AND (process.username NOT IIN ["root"] AND process.cmd_line NOT IN [/^x$/i]))`},
		{"double negation", rules.SourceProcess, not(not(linux)), proc + `os_type IIN ["linux"])`},
		{"regex slash", rules.SourceProcess, leaf("process.path", rules.OpRegex, `^/tmp/[^/]+\/x`), proc + `process.exe_path = /^\/tmp\/[^\/]+\/x.*/i)`},
		{"ends with", rules.SourceProcess, leaf("process.path", rules.OpEndsWith, `\a.b`), proc + `process.exe_path = /.*\\a\.b$/i)`},
		{"verdict", rules.SourceVerdict, all(leaf("verdict.class", rules.OpEq, "agentic-attack"), leaf("verdict.score", rules.OpGTE, "80")),
			`from(event_type = "raw") where(vendor = "syscadence" AND event_kind = "verdict" AND class IIN ["agentic-attack"] AND score >= 80)`},
		{"negated number", rules.SourceVerdict, not(leaf("verdict.score", rules.OpGTE, "80")),
			`from(event_type = "raw") where(vendor = "syscadence" AND event_kind = "verdict" AND score < 80)`},
		{"status code", rules.SourceGCP, leaf("cloud.error_code", rules.OpEq, "PERMISSION_DENIED"),
			`from(event_type = "cloud_service_activity") where(source_json.protoPayload.status.code IN [7])`},
		{"network", rules.SourceDNS, not(leaf("source.ip", rules.OpCIDR, "192.0.2.5/24")),
			`from(event_type = "dns") where(source_address NOT IN [IP(192.0.2.0/24)])`},
	} {
		got, err := New().Query(rule(c.source, c.match))
		if err != nil || got != c.want {
			t.Errorf("%s:\n got %s (%v)\nwant %s", c.name, got, err, c.want)
		}
	}
}

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		`plain text`:        `"plain text"`,
		`C:\Windows\cmd`:    `"C:\Windows\cmd"`,
		`say "hi" now`:      `'say "hi" now'`,
		`it's`:              `"it's"`,
		`a "b" and 'c' end`: `'''a "b" and 'c' end'''`,
	} {
		if got, ok := quote(in); !ok || got != want {
			t.Errorf("quote(%s) = %s, %v", in, got, ok)
		}
	}
	for _, in := range []string{`ends with \`, `a\"b`, `x ${name}`, `"a" 'b'`, `a'''b"`} {
		if got, ok := quote(in); ok {
			t.Errorf("quote(%s) = %s, but it can be misread", in, got)
		}
	}
}

func TestUnsupported(t *testing.T) {
	x := leaf("source.ip", rules.OpExists)
	window := func(group []string, distinct string, count int, d time.Duration) *rules.Rule {
		r := rule(rules.SourceDNS, x)
		r.Threshold = &rules.Threshold{GroupBy: group, Distinct: distinct, Count: count, Window: d}
		return r
	}
	for name, r := range map[string]*rules.Rule{
		"IPv6 network":     rule(rules.SourceDNS, leaf("source.ip", rules.OpCIDR, "192.0.2.0/24", "2001:db8::/32")),
		"missing key":      rule(rules.SourceDNS, not(x)),
		"missing status":   rule(rules.SourceGCP, not(leaf("cloud.error_code", rules.OpExists))),
		"numeric status":   rule(rules.SourceWeb, leaf("http.status", rules.OpGTE, "400")),
		"four group keys":  window([]string{"a", "b", "c", "d"}, "", 2, time.Minute),
		"longer than 24 h": window([]string{"source.ip"}, "", 2, 25*time.Hour),
		"too many":         window([]string{"source.ip"}, "", 5001, time.Hour),
		"name regex":       rule(rules.SourceProcess, leaf("process.name", rules.OpRegex, "^a$|^b$")),
	} {
		if _, err := New().Query(r); !errors.Is(err, rules.ErrUnsupported) {
			t.Errorf("%s: %v, want ErrUnsupported", name, err)
		}
	}
	bad := rule(rules.SourceDNS, leaf("dns.query", rules.OpEq, "a\nb"))
	if _, err := New().Query(bad); err == nil {
		t.Error("a value with a line break was accepted")
	}
}

// TestSameMeaning runs compiled queries on events and compares them with the
// reference evaluator, with values chosen to break quoting and anchoring.
func TestSameMeaning(t *testing.T) {
	values := []string{
		`nmap`, `NMAP -sV`, `x nmap y`, `C:\tools\`, `say "hi"`, `it's`, `"a" 'b'`, `${HOME}/x`, `a/b`, `a\/b`,
		`2>&1 | head -5`, `$0`, `a.b`, `aXb`, `[x]`, `(y)`, `*`, `\`, `/`, `||`, `{{.}}`, `é`, `%{x}`,
	}
	regexes := []string{
		`nmap`, `^nmap`, `nmap$`, `^nmap$`, `^a|b$`, `(a|b)`, `[|/]`, `[]|]x`, `\$0`, `\\$`, `\$$`, `a/b`, `\/`,
		`\s-sV`, `(?s)x.*y`, `^\S+$`, `head -[0-9]{1,3}`,
	}
	check := func(e rules.Expr) {
		t.Helper()
		r := rule(rules.SourceProcess, all(e, leaf("host.name", rules.OpExists)))
		leql, err := New().Query(r)
		if err != nil {
			t.Fatalf("%+v: %v", e, err)
		}
		m, err := rules.NewMatcher(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range values {
			ev := map[string]string{"process.command_line": v, "host.name": "web-01"}
			got, err := evalLEQL(leql, "process_start_event", payload(rules.SourceProcess, ev))
			if err != nil {
				t.Fatal(err)
			}
			if want := m.Match(ev); got != want {
				t.Errorf("%s on %q: %v, want %v", leql, v, got, want)
			}
		}
	}
	const f = "process.command_line"
	for _, v := range values {
		for _, op := range []rules.Op{rules.OpEq, rules.OpContains, rules.OpStartsWith, rules.OpEndsWith} {
			check(leaf(f, op, v))
			check(not(leaf(f, op, v)))
		}
		check(leaf(f, rules.OpIn, v, "nmap"))
		check(leaf(f, rules.OpContainsAny, "zzz", v))
	}
	for _, p := range regexes {
		check(leaf(f, rules.OpRegex, p))
		check(not(leaf(f, rules.OpRegex, p)))
	}
}

func TestNamesMatchOnWindows(t *testing.T) {
	for _, e := range []rules.Expr{
		leaf("process.name", rules.OpEq, "cmd"), leaf("process.name", rules.OpRegex, "^c.d$"),
		leaf("process.name", rules.OpEndsWith, "md"), leaf("process.name", rules.OpIn, "cmd", "sh"),
	} {
		r := rule(rules.SourceProcess, e)
		leql, err := New().Query(r)
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]bool{"cmd": true, "cmdkey": false} {
			for _, os := range []string{"linux", "windows"} {
				ev := payload(r.Source, map[string]string{"process.name": name, "host.os": os})
				if got, err := evalLEQL(leql, "process_start_event", ev); err != nil || got != want {
					t.Errorf("%s on %v: %v, %v", leql, ev, got, err)
				}
			}
		}
	}
}

func fanout() *rules.Rule {
	r := rule(rules.SourceProcess, all(leaf("host.os", rules.OpEq, "linux"), leaf("process.name", rules.OpIn, "nmap", "ffuf")))
	r.Description = "Uses \"quotes\", a ${variable} and a %{directive}\nover two lines."
	r.Threshold = &rules.Threshold{GroupBy: []string{"host.name"}, Distinct: "process.name", Count: 6, Window: 10 * time.Minute}
	r.Tests = []rules.Test{
		{Name: "one", Match: true, Events: []map[string]string{
			{"host.os": "linux", "host.name": "web-01", "process.name": "nmap", "process.command_line": `nmap "${x}"`, "time": "2026-12-01T10:00:00Z"},
			{"host.os": "linux", "host.name": "web-01", "process.name": "sshd"},
		}},
	}
	return r
}

func artifact(t *testing.T, arts []rules.Artifact, path string) string {
	t.Helper()
	for _, a := range arts {
		if a.Path == path {
			return string(a.Content)
		}
	}
	t.Fatalf("no artifact %s", path)
	return ""
}

func TestBundle(t *testing.T) {
	arts, rep, err := rules.Compile([]*rules.Rule{fanout()}, New())
	if err != nil || len(rep.Compiled) != 1 {
		t.Fatalf("%v, %+v", err, rep)
	}
	var got struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal([]byte(artifact(t, arts, "import_rules.json")), &got); err != nil {
		t.Fatal(err)
	}
	r := got.Rules[0]
	// The keys the API specification requires.
	for _, k := range []string{"condition", "labels", "name", "priority_level", "rule_action", "schema", "tactics", "techniques"} {
		if r[k] == nil {
			t.Errorf("import rule has no %s", k)
		}
	}
	if r["rule_action"] != "ASSESS_ACTIVITY" || r["priority_level"] != "MEDIUM" {
		t.Errorf("action %v, priority %v", r["rule_action"], r["priority_level"])
	}
	th, _ := json.Marshal(r["threshold"])
	if want := `{"condition":"6..6","count_by":["process.name"],"group_by":["hostname"],"timespan":"10m"}`; string(th) != want {
		t.Errorf("threshold %s, want %s", th, want)
	}

	tf := artifact(t, arts, "rules.tf")
	for _, want := range []string{
		`resource "rapid7_siem_detection_rule" "r_example" {`,
		`description    = "Uses \"quotes\", a $${variable} and a %%{directive} over two lines."`,
		`condition = { min = 6, max = 6 }`,
		`from(event_type = "process_start_event")`,
		`"process" = { "cmd_line" = "nmap \"$${x}\"", "name" = "nmap" }`,
		"matches = false",
	} {
		if !strings.Contains(tf, want) {
			t.Errorf("rules.tf has no %s", want)
		}
	}
	if strings.Count(tf, "{") != strings.Count(tf, "}") || strings.Count(tf, "[") != strings.Count(tf, "]") {
		t.Error("rules.tf has unbalanced brackets")
	}

	var q savedQuery
	if err := json.Unmarshal([]byte(artifact(t, arts, "saved_queries/example.json")), &q); err != nil {
		t.Fatal(err)
	}
	want := `where(os_type IIN ["linux"] AND process.name IIN ["ffuf", "nmap"]) groupby(hostname) ` +
		`calculate(unique:process.name) having(unique:process.name >= 6) sort(desc) limit(100)`
	if q.Query.LEQL.Statement != want {
		t.Errorf("got  %s\nwant %s", q.Query.LEQL.Statement, want)
	}
	if md := artifact(t, arts, "queries.md"); !strings.Contains(md, "Threshold: 6 different values of process.name in 10m, grouped by hostname.") {
		t.Error("queries.md does not explain the threshold")
	}
}

func TestThresholdWithoutDistinctCounts(t *testing.T) {
	r := fanout()
	r.Threshold.Distinct, r.Threshold.Window = "", 90*time.Second
	q, err := huntQuery(r)
	if err != nil || !strings.HasSuffix(q, "groupby(hostname) calculate(count) having(count >= 6) sort(desc) limit(100)") {
		t.Errorf("%s, %v", q, err)
	}
	th, err := newThreshold(r)
	if err != nil || th.Timespan != "90s" || th.CountBy == nil {
		t.Errorf("%+v, %v", th, err)
	}
}

func TestEmptyBundleIsValidJSON(t *testing.T) {
	arts, err := New().Bundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := artifact(t, arts, "import_rules.json"); !strings.Contains(got, `"rules": []`) {
		t.Errorf("got %s", got)
	}
}

func FuzzRegexLiteral(f *testing.F) {
	for _, s := range []string{`a|b`, `^a$`, `[/]`, `\/`, `\\`, `(?i)x`, `[]a]|b`, `x\$`} {
		f.Add(s, "a/b")
	}
	f.Fuzz(func(t *testing.T, pattern, value string) {
		lit, err := regexLiteral(pattern)
		if err != nil || strings.ContainsRune(value, '\n') {
			t.Skip() // "." does not match a line break
		}
		p := &leqlParser{in: lit + " "}
		got := p.regex()(value)
		if strings.TrimSpace(p.in[p.pos:]) != "" {
			t.Fatalf("%q ends early as %s", pattern, lit)
		}
		m, err := rules.NewMatcher(rule(rules.SourceDNS, leaf("dns.query", rules.OpRegex, pattern)))
		if err != nil {
			t.Skip()
		}
		if want := m.Match(map[string]string{"dns.query": value}); got != want {
			t.Errorf("%q as %s on %q: %v, want %v", pattern, lit, value, got, want)
		}
	})
}
