package gcp

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/rules"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func leaf(field string, op rules.Op, vals ...string) rules.Expr {
	switch op {
	case rules.OpIn, rules.OpContainsAny, rules.OpCIDR:
		return rules.Expr{Field: field, Op: op, Values: vals}
	case rules.OpExists:
		return rules.Expr{Field: field, Op: op}
	}
	return rules.Expr{Field: field, Op: op, Value: vals[0]}
}

func all(es ...rules.Expr) rules.Expr { return rules.Expr{All: es} }
func not(e rules.Expr) rules.Expr     { return rules.Expr{Not: &e} }

func rule(name string, src rules.Source, match rules.Expr) *rules.Rule {
	return &rules.Rule{
		ID: "5b0d7a52-3c1e-4c0e-9a57-6f0c5f7f2a11", Name: name, Status: "test",
		Description: "A test rule.", Severity: "high", Attack: []string{"T1580"},
		Tactics: []string{"Discovery"}, Source: src, Match: match,
		FalsePositives: []string{"authorised tests"}, References: []string{"https://example.com/ref"},
	}
}

func samples() map[string]*rules.Rule {
	probe := rule("Permission probe", rules.SourceGCP, all(
		leaf("cloud.error_code", rules.OpEq, "PERMISSION_DENIED"),
		not(leaf("cloud.user_agent", rules.OpContains, "it's fine"))))
	probe.Threshold = &rules.Threshold{GroupBy: []string{"cloud.principal", "cloud.source_ip"}, Distinct: "cloud.action", Count: 8, Window: 10 * time.Minute}
	burst := rule("Secret burst", rules.SourceGCP, leaf("cloud.action", rules.OpEndsWith, ".AccessSecretVersion"))
	burst.Threshold = &rules.Threshold{GroupBy: []string{"cloud.principal"}, Count: 15, Window: 5 * time.Minute}
	return map[string]*rules.Rule{
		"verdict_filter": rule("Agentic attack", rules.SourceVerdict, all(
			leaf("verdict.class", rules.OpEq, "agentic-attack"), leaf("verdict.score", rules.OpGTE, "70"),
			not(leaf("verdict.host_role", rules.OpEq, "ci")))),
		"gcp_distinct": probe,
		"gcp_count":    burst,
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Errorf("%s differs. Run the test with -update and review the change. Got:\n%s", name, got)
	}
}

func TestQueryGolden(t *testing.T) {
	for name, r := range samples() {
		q, err := New().Query(r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		ext := ".sql"
		if r.Threshold == nil {
			ext = ".filter"
		}
		golden(t, name+ext, []byte(q+"\n"))
	}
}

func TestLeaves(t *testing.T) {
	const ua = "protoPayload.requestMetadata.callerSuppliedUserAgent"
	const uaSQL = "IFNULL(proto_payload.audit_log.request_metadata.caller_supplied_user_agent, '')"
	const key = "protoPayload.authenticationInfo.serviceAccountKeyName"
	const ip = "NET.SAFE_IP_FROM_STRING(IFNULL(proto_payload.audit_log.request_metadata.caller_ip, ''))"
	cases := []struct {
		name        string
		src         rules.Source
		e           rules.Expr
		filter, sql string
	}{
		{"quotes and backslashes stay inside the literal", rules.SourceGCP, leaf("cloud.user_agent", rules.OpEq, `a" OR 'b\`),
			ua + `="a\" OR 'b\\"`, "LOWER(" + uaSQL + `) IN ('a" or \'b\\')`},
		{"contains", rules.SourceGCP, leaf("cloud.user_agent", rules.OpContainsAny, "Python", "curl"),
			ua + `:("Python" OR "curl")`, "(STRPOS(LOWER(" + uaSQL + "), 'python') > 0 OR STRPOS(LOWER(" + uaSQL + "), 'curl') > 0)"},
		{"ends with", rules.SourceGCP, leaf("cloud.user_agent", rules.OpEndsWith, "a.b(c)"),
			ua + `=~"(?i)a[.]b[(]c[)]$"`, "ENDS_WITH(LOWER(" + uaSQL + "), 'a.b(c)')"},
		{"regex", rules.SourceGCP, leaf("cloud.user_agent", rules.OpRegex, `^x\d+"'`),
			ua + `=~"(?i)^x\\d+\"'"`, "REGEXP_CONTAINS(" + uaSQL + `, '(?i)^x\\d+"\'')`},
		{"exists", rules.SourceGCP, leaf("cloud.user_agent", rules.OpExists), ua + ":*", uaSQL + " != ''"},
		{"short key name", rules.SourceGCP, leaf("cloud.credential", rules.OpEq, "projects/p/k"),
			key + `=("projects/p/k" OR "//iam.googleapis.com/projects/p/k")`,
			"LOWER(IFNULL(REPLACE(proto_payload.audit_log.authentication_info.service_account_key_name, '//iam.googleapis.com/', ''), '')) IN ('projects/p/k')"},
		{"status names", rules.SourceGCP, leaf("cloud.error_code", rules.OpIn, "PERMISSION_DENIED", "UNAUTHENTICATED"),
			"protoPayload.status.code=(7 OR 16)", "IFNULL(proto_payload.audit_log.status.code, 0) IN (7, 16)"},
		{"one status", rules.SourceGCP, leaf("cloud.error_code", rules.OpEq, "NOT_FOUND"),
			"protoPayload.status.code=5", "IFNULL(proto_payload.audit_log.status.code, 0) IN (5)"},
		{"network", rules.SourceGCP, leaf("cloud.source_ip", rules.OpCIDR, "192.0.2.9/24"),
			`ip_in_net(protoPayload.requestMetadata.callerIp, "192.0.2.0/24")`,
			"IFNULL(IF(BYTE_LENGTH(" + ip + ") = 4, NET.IP_TRUNC(" + ip + ", 24) = NET.IP_FROM_STRING('192.0.2.0'), FALSE), FALSE)"},
		{"number", rules.SourceVerdict, leaf("verdict.score", rules.OpGTE, "70"),
			"jsonPayload.score>=70", "IFNULL(SAFE_CAST(JSON_VALUE(json_payload.score) AS INT64) >= 70, FALSE)"},
		{"nested payload", rules.SourceVerdict, leaf("verdict.framework", rules.OpEq, "ARTEX"),
			`jsonPayload.framework.name="ARTEX"`, "LOWER(IFNULL(JSON_VALUE(json_payload.framework.name), '')) IN ('artex')"},
	}
	for _, c := range cases {
		if got, err := sources[c.src].filterLeaf(c.e); err != nil || got != c.filter {
			t.Errorf("%s, filter:\n got %s (%v)\nwant %s", c.name, got, err, c.filter)
		}
		if got, err := sources[c.src].sqlLeaf(c.e); err != nil || got != c.sql {
			t.Errorf("%s, SQL:\n got %s (%v)\nwant %s", c.name, got, err, c.sql)
		}
	}
}

func TestPlainPatternMatchesOnlyTheText(t *testing.T) {
	for _, s := range []string{`a.b*c`, `x^y`, `C:\dir\`, `(a|b)[1]{2}$`, `q?+`} {
		re, err := regexp.Compile("^" + plainPattern([]string{s}) + "$")
		if err != nil {
			t.Errorf("%q: %v", s, err)
			continue
		}
		if !re.MatchString(s) || re.MatchString(s+"x") || re.MatchString("axb*c") {
			t.Errorf("%q became %s", s, re)
		}
	}
}

func TestUnsupported(t *testing.T) {
	long := rule("x", rules.SourceGCP, leaf("cloud.action", rules.OpExists))
	long.Threshold = &rules.Threshold{GroupBy: []string{"cloud.principal"}, Count: 3, Window: 48 * time.Hour}
	many := make([]string, 400)
	for i := range many {
		many[i] = strings.Repeat("a", 60) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	cases := map[string]struct {
		r      *rules.Rule
		reason string
	}{
		"process logs":     {rule("x", rules.SourceProcess, leaf("process.name", rules.OpEq, "nc")), "process logs"},
		"AWS logs":         {rule("x", rules.SourceAWS, leaf("cloud.action", rules.OpEq, "x")), "cloud_aws"},
		"window too long":  {long, "24 hours"},
		"filter too long":  {rule("x", rules.SourceGCP, leaf("cloud.action", rules.OpIn, many...)), "20000"},
		"text on a number": {rule("x", rules.SourceVerdict, leaf("verdict.score", rules.OpRegex, "7.")), "number"},
		"number on text":   {rule("x", rules.SourceGCP, leaf("cloud.action", rules.OpGTE, "7")), "numbers"},
	}
	for name, c := range cases {
		_, err := New().Query(c.r)
		if !errors.Is(err, rules.ErrUnsupported) {
			t.Errorf("%s: got %v, want ErrUnsupported", name, err)
		} else if !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: reason %q does not mention %q", name, err, c.reason)
		}
	}
}

func TestBundlePoliciesAreComplete(t *testing.T) {
	s := samples()
	native := rule("Native", rules.SourceGCP, rules.Expr{})
	native.Native = map[string]string{Name: "SELECT 1 FROM LOG_VIEW"}
	arts, err := New().Bundle([]*rules.Rule{s["verdict_filter"], s["gcp_distinct"], s["gcp_count"], native})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, a := range arts {
		files[a.Path] = a.Content
	}
	golden(t, "policy_log.json", files["policies/agentic_attack.json"])
	golden(t, "policy_sql.json", files["policies/permission_probe.json"])

	var doc struct{ Policies []entry }
	if err := json.Unmarshal(files[ManifestFile], &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Policies) != 4 {
		t.Fatalf("manifest has %d policies, want 4", len(doc.Policies))
	}
	for _, e := range doc.Policies {
		var p policy
		if err := json.Unmarshal(files[e.File], &p); err != nil {
			t.Fatalf("%s: %v", e.File, err)
		}
		if p.DisplayName == "" || p.Combiner != "OR" || p.Severity == "" || p.Documentation.Content == "" || p.Enabled {
			t.Errorf("%s is incomplete or enabled: %+v", e.File, p)
		}
		if len(p.Conditions) != 1 {
			t.Fatalf("%s has %d conditions, want 1", e.File, len(p.Conditions))
		}
		c := p.Conditions[0]
		if (c.MatchedLog != nil) == (c.SQL != nil) {
			t.Errorf("%s needs exactly one kind of condition", e.File)
		}
		switch e.Type {
		case "log":
			if p.AlertStrategy.RateLimit == nil {
				t.Errorf("%s: a log-based policy must have a rate limit", e.File)
			}
		case "sql":
			if p.AlertStrategy.RateLimit != nil {
				t.Errorf("%s: only log-based policies take a rate limit", e.File)
			}
			if m := c.SQL.Minutes.Periodicity; m < 5 || m > 1440 {
				t.Errorf("%s runs every %d minutes, allowed are 5 to 1440", e.File, m)
			}
			if !strings.Contains(c.SQL.Query, ViewPlaceholder) {
				t.Errorf("%s does not read from %s", e.File, ViewPlaceholder)
			}
		default:
			t.Errorf("%s has type %q", e.File, e.Type)
		}
	}
}

func TestNativeSQLWithoutViewIsAnError(t *testing.T) {
	r := rule("Native", rules.SourceGCP, rules.Expr{})
	r.Native = map[string]string{Name: "SELECT 1 FROM other"}
	if _, err := New().Query(r); err == nil || errors.Is(err, rules.ErrUnsupported) {
		t.Errorf("got %v, want an error that stops the build", err)
	}
}

func TestEveryCanonicalFieldIsMapped(t *testing.T) {
	for src, s := range sources {
		for _, f := range rules.Fields[src] {
			if m, ok := s.fields[f]; !ok || m.filter == "" || m.sql == "" {
				t.Errorf("%s: %s has no mapping", src, f)
			}
		}
	}
}

func TestPeriodCoversTheWindow(t *testing.T) {
	for _, w := range []time.Duration{time.Minute, 10 * time.Minute, time.Hour, 12 * time.Hour, 24 * time.Hour} {
		p, err := period(w)
		if err != nil || p < w || p > maxPeriod {
			t.Errorf("window %s gives period %s, %v", w, p, err)
		}
	}
}
