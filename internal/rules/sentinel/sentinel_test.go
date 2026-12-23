package sentinel

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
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

func all(es ...rules.Expr) rules.Expr   { return rules.Expr{All: es} }
func anyOf(es ...rules.Expr) rules.Expr { return rules.Expr{Any: es} }
func not(e rules.Expr) rules.Expr       { return rules.Expr{Not: &e} }

func rule(name string, src rules.Source, match rules.Expr) *rules.Rule {
	return &rules.Rule{
		ID: "5b0d7a52-3c1e-4c0e-9a57-6f0c5f7f2a11", Name: name, Status: "test",
		Description: "A test rule.", Severity: "high", Attack: []string{"T1059.004", "T1046"},
		Tactics: []string{"Execution", "Discovery"}, Source: src, Match: match,
		FalsePositives: []string{"authorised tests"}, References: []string{"https://example.com/ref"},
	}
}

func samples() map[string]*rules.Rule {
	verdict := rule("Agentic attack", rules.SourceVerdict, all(
		leaf("verdict.class", rules.OpEq, "agentic-attack"), leaf("verdict.score", rules.OpGTE, "70")))
	verdict.Severity = "critical"

	shell := rule("Shell from a web server", rules.SourceProcess, all(
		leaf("host.os", rules.OpEq, "linux"),
		leaf("parent.name", rules.OpIn, "nginx", "php-fpm7.4"),
		leaf("process.name", rules.OpIn, "sh", "bash"),
		not(leaf("process.command_line", rules.OpContains, "/opt/health check/"))))

	probe := rule("Permission probing", rules.SourceAWS, leaf("cloud.error_code", rules.OpIn, "AccessDenied", "Client.UnauthorizedOperation"))
	probe.ID = "0f6e8a34-60a7-4b2f-8a2f-0c1f6f1a7e10"
	probe.Threshold = &rules.Threshold{GroupBy: []string{"cloud.credential", "cloud.source_ip"}, Distinct: "cloud.action", Count: 8, Window: 10 * time.Minute}

	tokens := rule("Token minting", rules.SourceGCP, leaf("cloud.action", rules.OpIn, "GenerateAccessToken", "SignJwt"))
	tokens.ID = "9a4b7c1d-2e3f-4a5b-8c6d-7e8f9a0b1c2d"
	tokens.Threshold = &rules.Threshold{GroupBy: []string{"cloud.principal"}, Count: 5, Window: 5 * time.Minute}
	return map[string]*rules.Rule{"verdict": verdict, "process": shell, "aws_distinct": probe, "gcp_count": tokens}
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
	if g := string(got); g != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Errorf("%s differs. Run the test with -update and review the change. Got:\n%s", name, g)
	}
}

func TestQueryGolden(t *testing.T) {
	for name, r := range samples() {
		q, err := New().Query(r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		golden(t, name+".kql", []byte(q+"\n"))
	}
}

func TestLeaves(t *testing.T) {
	cases := []struct {
		name string
		src  rules.Source
		e    rules.Expr
		want string
	}{
		{"quotes", rules.SourceProcess, leaf("process.command_line", rules.OpContains, `say "hi"`), `ProcessCommandLine contains "say \"hi\""`},
		{"backslash and quote", rules.SourceProcess, leaf("process.path", rules.OpStartsWith, `C:\a"b`), `FolderPath startswith @"C:\a""b"`},
		{"injection stays inside the literal", rules.SourceProcess, leaf("process.user", rules.OpEq, `x" or 1 == 1 //`), `AccountName =~ "x\" or 1 == 1 //"`},
		{"a trailing backslash does not end the literal", rules.SourceProcess, leaf("process.path", rules.OpEndsWith, `\`), `FolderPath endswith @"\"`},
		{"program names", rules.SourceProcess, leaf("process.name", rules.OpEq, "NC.exe"), `FileName in~ ("nc", "nc.exe")`},
		{"scripts have no exe form", rules.SourceProcess, leaf("process.name", rules.OpEq, "psexec.py"), `FileName =~ "psexec.py"`},
		{"anchored program pattern", rules.SourceProcess, leaf("process.name", rules.OpRegex, "^(nc|ncat)$"), `replace_regex(FileName, @"(?i)\.exe$", "") matches regex "(?i)^(nc|ncat)$"`},
		{"regex", rules.SourceProcess, leaf("process.command_line", rules.OpRegex, `\bnmap\b.*"x"`), `ProcessCommandLine matches regex @"(?i)\bnmap\b.*""x"""`},
		{"path pattern, with and without the query", rules.SourceWeb, leaf("http.path", rules.OpRegex, "x$"),
			`(csUriStem matches regex "(?i)x$" or ` + requestTarget + ` matches regex "(?i)x$")`},
		{"whole path", rules.SourceWeb, leaf("http.path", rules.OpEq, "/login"), `csUriStem =~ "/login"`},
		{"contains any, few", rules.SourceWeb, leaf("http.path", rules.OpContainsAny, "/.env", "/.git"), "(" + requestTarget + ` contains "/.env" or ` + requestTarget + ` contains "/.git")`},
		{"contains any, many", rules.SourceWeb, leaf("http.path", rules.OpContainsAny, "a.b", "c", "d", "e", "f", "g", "h", "i"), requestTarget + ` matches regex @"(?i)(?:a\.b|c|d|e|f|g|h|i)"`},
		{"status text as number", rules.SourceWeb, leaf("http.status", rules.OpGTE, "500"), `coalesce(todouble(scStatus) >= 500, false)`},
		{"IIS writes spaces as plus", rules.SourceWeb, leaf("http.user_agent", rules.OpContains, "Go http"), `csUserAgent contains "Go+http"`},
		{"networks by family", rules.SourceAWS, leaf("cloud.source_ip", rules.OpCIDR, "192.0.2.7/24", "2001:db8::/32"), `(coalesce(ipv4_is_in_any_range(SourceIpAddress, "192.0.2.0/24"), false) or coalesce(ipv6_is_in_any_range(SourceIpAddress, "2001:db8::/32"), false))`},
		{"Google status names", rules.SourceGCP, leaf("cloud.error_code", rules.OpIn, "PERMISSION_DENIED", "unauthenticated"), `coalesce(toint(Status.code), 0) in (7, 16)`},
		{"any Google error", rules.SourceGCP, leaf("cloud.error_code", rules.OpExists), `coalesce(toint(Status.code), 0) != 0`},
		{"exists", rules.SourceDNS, leaf("dns.query", rules.OpExists), `isnotempty(DnsQuery)`},
		{"numbers", rules.SourceVerdict, leaf("verdict.score", rules.OpIn, "70", "80"), `Score in (70, 80)`},
		{"nesting", rules.SourceVerdict, not(anyOf(leaf("verdict.host_role", rules.OpEq, "ci"), leaf("host.name", rules.OpExists))), `not((HostRole =~ "ci" or isnotempty(HostName)))`},
		{"windows", rules.SourceProcess, leaf("host.os", rules.OpEq, "windows"), `(isnotempty(FolderPath) and FolderPath !startswith "/")`},
	}
	for _, c := range cases {
		got, err := tables[c.src].where(c.e)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		} else if got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

func TestUnsupported(t *testing.T) {
	windowed := func(src rules.Source, group string, window time.Duration) *rules.Rule {
		r := rule("x", src, leaf(group, rules.OpExists))
		r.Threshold = &rules.Threshold{GroupBy: []string{group}, Count: 3, Window: window}
		return r
	}
	long := make([]string, 900)
	for i := range long {
		long[i] = strings.Repeat("a", 8) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))
	}
	nativeOnly := rule("x", rules.SourceAWS, rules.Expr{})
	nativeOnly.Native = map[string]string{"sigma": "x"}
	wild := rule("x", rules.SourceAWS, rules.Expr{})
	wild.Native = map[string]string{Name: "union  *\n| take 1"}
	excluded := rule("x", rules.SourceAWS, leaf("cloud.action", rules.OpExists))
	excluded.Exclude = map[string]string{Name: "too noisy"}

	cases := map[string]struct {
		r      *rules.Rule
		reason string
	}{
		"too long":             {rule("x", rules.SourceAWS, leaf("cloud.action", rules.OpIn, long...)), "10000"},
		"text op on a number":  {rule("x", rules.SourceVerdict, leaf("verdict.score", rules.OpContains, "7")), "number"},
		"macOS":                {rule("x", rules.SourceProcess, leaf("host.os", rules.OpEq, "macos")), "operating system"},
		"negated system":       {rule("x", rules.SourceProcess, not(leaf("host.os", rules.OpEq, "linux"))), "operating system"},
		"window too long":      {windowed(rules.SourceAWS, "cloud.credential", 14*24*time.Hour), "14 days"},
		"grouped by system":    {windowed(rules.SourceProcess, "host.os", time.Hour), "host.os"},
		"set operation":        {rule("x", rules.SourceWeb, leaf("http.path", rules.OpRegex, `[a-z&&b]`)), "set operation"},
		"success as an error":  {rule("x", rules.SourceGCP, leaf("cloud.error_code", rules.OpEq, "OK")), "google.rpc.Code"},
		"no native query here": {nativeOnly, "none for sentinel"},
		"native reads all":     {wild, "union *"},
		"excluded":             {excluded, "too noisy"},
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

func TestKustoRegexAcceptsCommonPatterns(t *testing.T) {
	for _, p := range []string{`[^/]+\.exe`, `[]a]x`, `[^]]+`, `[[:alpha:]_-]+`, `a&&b`, `\[x\]`, `(?:a|b){2,}`} {
		if err := kustoRegex(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{`[a[b]]`, `[a--b]`, `[a~~b]`, `\Qa.b\E`, `\<a`} {
		if err := kustoRegex(p); !errors.Is(err, rules.ErrUnsupported) {
			t.Errorf("%s: got %v, want ErrUnsupported", p, err)
		}
	}
}

func TestNativeQueryIsKept(t *testing.T) {
	r := rule("cadence", rules.SourceProcess, rules.Expr{})
	r.Native = map[string]string{Name: "DeviceProcessEvents\r\n| where TimeGenerated > ago(2h)\r\n| summarize Launches = count() by DeviceName, AccountName\r\n"}
	q, err := New().Query(r)
	if err != nil {
		t.Fatal(err)
	}
	if want := "DeviceProcessEvents\n| where TimeGenerated > ago(2h)\n| summarize Launches = count() by DeviceName, AccountName"; q != want {
		t.Errorf("got %q", q)
	}
	p, err := pack(r)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.query.schedule; got.frequency != time.Hour || got.period != 2*time.Hour {
		t.Errorf("schedule = %+v", got)
	}
	// The process ID is gone after summarize, so no process may be mapped.
	var kinds []string
	for _, e := range p.entities {
		kinds = append(kinds, e.EntityType)
	}
	if got := strings.Join(kinds, " "); got != "Host Account" {
		t.Errorf("entities = %q", got)
	}
	if len(p.details) != 0 {
		t.Errorf("details refer to columns that summarize dropped: %v", p.details)
	}
}
