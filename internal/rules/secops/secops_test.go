package secops

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
		Description: "A test rule with \"quotes\"\nand two lines.", Severity: "high", Attack: []string{"T1059.004"},
		Tactics: []string{"Execution"}, Source: src, Match: match,
		FalsePositives: []string{"authorised tests"}, References: []string{"https://example.com/ref"},
	}
}

func samples() map[string]*rules.Rule {
	fanout := rule("Tool fan-out", rules.SourceProcess, all(
		leaf("host.os", rules.OpEq, "linux"), leaf("process.name", rules.OpIn, "nmap", "ffuf", "testssl.sh")))
	fanout.Threshold = &rules.Threshold{GroupBy: []string{"host.name"}, Distinct: "process.name", Count: 5, Window: 10 * time.Minute}
	keys := rule("Key tests", rules.SourceGCP, all(
		leaf("cloud.error_code", rules.OpEq, "PERMISSION_DENIED"), leaf("cloud.credential", rules.OpExists)))
	keys.Threshold = &rules.Threshold{GroupBy: []string{"cloud.credential", "cloud.source_ip"}, Count: 20, Window: 2 * time.Hour}
	return map[string]*rules.Rule{
		"verdict": rule("Agentic attack", rules.SourceVerdict, all(
			leaf("verdict.class", rules.OpEq, "agentic-attack"), leaf("verdict.score", rules.OpGTE, "70"),
			not(leaf("verdict.host_role", rules.OpEq, "ci")))),
		"process_distinct": fanout,
		"gcp_count":        keys,
	}
}

func TestQueryGolden(t *testing.T) {
	for name, r := range samples() {
		got, err := New().Query(r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		path := filepath.Join("testdata", name+".yaral")
		if *update {
			if err := os.WriteFile(path, []byte(got+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got+"\n" != strings.ReplaceAll(string(want), "\r\n", "\n") {
			t.Errorf("%s differs. Run the test with -update and review the change. Got:\n%s", name, got)
		}
	}
}

func TestLeaves(t *testing.T) {
	cases := []struct {
		name string
		src  rules.Source
		e    rules.Expr
		want string
	}{
		{"injection stays inside the literal", rules.SourceProcess, leaf("process.user", rules.OpEq, `x" or $e.a = "\`), `$e.principal.user.userid = "x\" or $e.a = \"\\" nocase`},
		{"slashes in a regex", rules.SourceProcess, leaf("process.command_line", rules.OpRegex, `/tmp/[^/]+\/x "q"`), `$e.target.process.command_line = /\/tmp\/[^\/]+\/x "q"/ nocase`},
		{"escaped backslash before a slash", rules.SourceProcess, leaf("process.command_line", rules.OpRegex, `a\\/b`), `$e.target.process.command_line = /a\\\/b/ nocase`},
		{"contains is literal", rules.SourceProcess, leaf("process.command_line", rules.OpContains, `a.b*`), `$e.target.process.command_line = /a\.b\*/ nocase`},
		{"repeated field", rules.SourceDNS, leaf("dns.query", rules.OpEndsWith, ".example.com"), `any $e.network.dns.questions.name = /\.example\.com$/ nocase`},
		{"networks", rules.SourceAWS, leaf("cloud.source_ip", rules.OpCIDR, "192.0.2.0/24", "2001:db8::/32"), `(net.ip_in_range_cidr(any $e.principal.ip, "192.0.2.0/24") or net.ip_in_range_cidr(any $e.principal.ip, "2001:db8::/32"))`},
		{"platform takes no nocase", rules.SourceProcess, leaf("host.os", rules.OpEq, "Windows"), `$e.principal.platform = "WINDOWS"`},
		{"status names", rules.SourceGCP, leaf("cloud.error_code", rules.OpIn, "PERMISSION_DENIED", "UNAUTHENTICATED"), `($e.security_result.detection_fields["status_code"] = "7" or $e.security_result.detection_fields["status_code"] = "16")`},
		{"both places of the key name", rules.SourceGCP, leaf("cloud.credential", rules.OpExists), `($e.principal.user.attribute.labels["service_account_key_name"] != "" or $e.security_result.detection_fields["service_account_key_name"] != "")`},
		{"text number", rules.SourceVerdict, leaf("verdict.agent_score", rules.OpGTE, "60"), `cast.as_int($e.security_result.detection_fields["agent_score"]) >= 60`},
		{"missing status is not a low status", rules.SourceWeb, leaf("http.status", rules.OpLTE, "299"), `($e.network.http.response_code > 0 and $e.network.http.response_code <= 299)`},
	}
	for _, c := range cases {
		got, err := sources[c.src].leaf(c.e)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		} else if got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

var capturedRE = regexp.MustCompile("re\\.regex\\(re\\.capture\\([^,]+, `([^`]+)`\\), `([^`]+)`\\) nocase")

// evaluator applies a rendered comparison to a field value the way SecOps does:
// RE2, unanchored, any case.
func evaluator(t *testing.T, s string) func(string) bool {
	t.Helper()
	if calls := capturedRE.FindAllStringSubmatch(s, -1); calls != nil {
		if rest := capturedRE.ReplaceAllString(s, ""); rest != "" && rest != "( or )" {
			t.Fatalf("unknown text %q in %s", rest, s)
		}
		return func(field string) bool {
			return slices.ContainsFunc(calls, func(m []string) bool {
				part := regexp.MustCompile(m[1]).FindStringSubmatch(field)
				if len(part) > 2 {
					t.Fatalf("re.capture takes one group: %s", s)
				}
				return part != nil && regexp.MustCompile("(?i)"+m[2]).MatchString(part[1])
			})
		}
	}
	from, to := strings.Index(s, "= /"), strings.LastIndex(s, "/ nocase")
	if from < 0 || to < from {
		t.Fatalf("no regular expression in %s", s)
	}
	body := s[from+3 : to]
	for i := 0; i < len(body); i++ {
		if body[i] == '\\' {
			i++
		} else if body[i] == '/' {
			t.Fatalf("an unescaped slash ends the literal early: %s", s)
		}
	}
	return regexp.MustCompile("(?i)" + body).MatchString
}

func TestProgramNamesAreReadOffThePath(t *testing.T) {
	cases := []struct {
		op       rules.Op
		vals     []string
		yes, not []string
	}{
		{rules.OpIn, []string{"nc", "sh"}, []string{"/usr/bin/nc", `C:\Tools\NC.exe`, "sh"}, []string{"/usr/bin/ncat", "/nc/bash", "/usr/bin/bash", "/opt/sh/x"}},
		{rules.OpEq, []string{"psexec.py"}, []string{"/opt/psexec.py"}, []string{"/opt/psexecxpy"}},
		{rules.OpStartsWith, []string{"php-fpm"}, []string{"/usr/sbin/php-fpm8.2"}, []string{"/usr/php-fpm/sh", "/usr/bin/xphp-fpm"}},
		{rules.OpEndsWith, []string{"sh"}, []string{"/bin/bash", `C:\x\sh.exe`}, []string{"/sh/cat", "/bin/shx"}},
		{rules.OpContains, []string{"spray"}, []string{"/x/kerbspray64"}, []string{"/spray/cat"}},
		{rules.OpRegex, []string{`^python3?(\.\d+)?$`}, []string{"/usr/bin/python3.11", `C:\Py\python.exe`}, []string{"/usr/bin/python3-config", "/python3/ls"}},
		{rules.OpRegex, []string{`map`}, []string{"/usr/bin/nmap"}, []string{"/map/ls"}},
	}
	for _, c := range cases {
		got, err := sources[rules.SourceProcess].leaf(leaf("process.name", c.op, c.vals...))
		if err != nil {
			t.Errorf("%s %v: %v", c.op, c.vals, err)
			continue
		}
		matches := evaluator(t, got)
		for _, p := range c.yes {
			if !matches(p) {
				t.Errorf("%s %v does not match %s: %s", c.op, c.vals, p, got)
			}
		}
		for _, p := range c.not {
			if matches(p) {
				t.Errorf("%s %v matches %s: %s", c.op, c.vals, p, got)
			}
		}
	}
}

func TestPathsAreReadOffTheURL(t *testing.T) {
	cases := []struct {
		op       rules.Op
		val      string
		yes, not []string
	}{
		{rules.OpEq, "/admin", []string{"/admin", "https://www.example.com/admin?x=1"}, []string{"/admin/x", "https://admin/y"}},
		{rules.OpStartsWith, "/api/", []string{"http://192.0.2.1:8080/api/v1", "/api/"}, []string{"/x/api/", "/x?u=/api/"}},
		{rules.OpEndsWith, ".env", []string{"/.env", "https://example.com/a/.env#x"}, []string{"/.env/x", "/x?f=.env"}},
		{rules.OpContains, "wp-config", []string{"/a/wp-config.php", "https://example.com/wp-config", "/x?wp-config"}, []string{"https://wp-config.example.com/", "/x#wp-config"}},
		{rules.OpContains, "/.git", []string{"/.git/config", "https://example.com/a/.git", "/x?f=/.git"}, []string{"/a.git", "https://example.com/#/.git"}},
		{rules.OpRegex, `^/(cgi-bin|scripts)/`, []string{"/cgi-bin/x", "https://example.com/scripts/a?b"}, []string{"/x/cgi-bin/a"}},
		{rules.OpRegex, `(?:^|[^a-z])oob_[0-9]+(?:$|[^0-9])`, []string{"https://example.com/oob_12?x", "/a/oob_1/b", "/?q=oob_12"}, []string{"https://oob_12.example.com/", "/xoob_12", "/#oob_12"}},
		{rules.OpRegex, `_[0-9a-f]+\.txt$`, []string{"/a_1f.txt", "https://example.com/a_1f.txt?download=1"}, []string{"/a_1f.txt.js"}},
	}
	for _, c := range cases {
		got, err := sources[rules.SourceWeb].leaf(leaf("http.path", c.op, c.val))
		if err != nil {
			t.Errorf("%s %s: %v", c.op, c.val, err)
			continue
		}
		matches := evaluator(t, got)
		for _, u := range c.yes {
			if !matches(u) {
				t.Errorf("%s %s does not match %s", c.op, c.val, u)
			}
		}
		for _, u := range c.not {
			if matches(u) {
				t.Errorf("%s %s matches %s: %s", c.op, c.val, u, got)
			}
		}
	}
}

func TestUnsupported(t *testing.T) {
	windowed := func(group string, w time.Duration) *rules.Rule {
		r := rule("x", rules.SourceProcess, leaf("process.name", rules.OpExists))
		r.Threshold = &rules.Threshold{GroupBy: []string{group}, Count: 3, Window: w}
		return r
	}
	cases := map[string]struct {
		r      *rules.Rule
		reason string
	}{
		"window too short":   {windowed("host.name", 30*time.Second), "1 minute"},
		"window too long":    {windowed("host.name", 72*time.Hour), "48 hours"},
		"group by system":    {windowed("host.os", time.Hour), "host.os"},
		"project ID":         {rule("x", rules.SourceGCP, leaf("cloud.account", rules.OpExists)), "project ID"},
		"account":            {rule("x", rules.SourceAWS, leaf("cloud.account", rules.OpExists)), "account"},
		"back quote":         {rule("x", rules.SourceProcess, leaf("process.name", rules.OpRegex, "a`b")), "back quote"},
		"text on a number":   {rule("x", rules.SourceWeb, leaf("http.status", rules.OpStartsWith, "5")), "number"},
		"path without slash": {rule("x", rules.SourceWeb, leaf("http.path", rules.OpEq, "admin")), "slash"},
		"unknown system":     {rule("x", rules.SourceProcess, leaf("host.os", rules.OpEq, "plan9")), "platform"},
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

func TestBundle(t *testing.T) {
	s := samples()
	native := rule("Native", rules.SourceAWS, rules.Expr{})
	native.Native = map[string]string{Name: "rule my_rule {\n  events:\n    $e.x = \"y\"\n    $u = $e.z\n  match:\n    $u over 1h\n  condition:\n    $e\n}"}
	arts, err := New().Bundle([]*rules.Rule{s["verdict"], s["process_distinct"], s["gcp_count"], native})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Rules []entry }
	if err := json.Unmarshal(arts[0].Content, &doc); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, a := range arts[1:] {
		files[a.Path] = string(a.Content)
	}
	want := map[string]string{
		"syscadence_agentic_attack": "LIVE", "syscadence_tool_fan_out": "LIVE_CUSTOMIZABLE",
		"syscadence_key_tests": "HOURLY_CUSTOMIZABLE", "my_rule": "HOURLY_CUSTOMIZABLE",
	}
	if len(doc.Rules) != len(want) {
		t.Fatalf("manifest has %d rules, want %d", len(doc.Rules), len(want))
	}
	for _, e := range doc.Rules {
		if e.RunFrequency != want[e.Name] {
			t.Errorf("%s runs %s, want %s", e.Name, e.RunFrequency, want[e.Name])
		}
		if !strings.Contains(files[e.File], "rule "+e.Name+" {") {
			t.Errorf("%s does not hold rule %s", e.File, e.Name)
		}
	}
}

func TestBrokenNativeRuleIsAnError(t *testing.T) {
	r := rule("Native", rules.SourceAWS, rules.Expr{})
	r.Native = map[string]string{Name: "events: $e.x = 1"}
	if _, err := New().Query(r); err == nil || errors.Is(err, rules.ErrUnsupported) {
		t.Errorf("got %v, want an error that stops the build", err)
	}
}

func TestEveryCanonicalFieldIsMapped(t *testing.T) {
	for src, fields := range rules.Fields {
		for _, f := range fields {
			if _, ok := sources[src].fields[f]; !ok {
				t.Errorf("%s: %s has no mapping", src, f)
			}
		}
	}
}
