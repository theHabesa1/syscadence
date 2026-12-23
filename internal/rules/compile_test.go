package rules

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeBackend struct {
	arts   []Artifact
	bundle int
}

func (*fakeBackend) Name() string { return "sigma" }

func (*fakeBackend) Query(r *Rule) (string, error) {
	switch r.Name {
	case "unsupported before":
		return "", fmt.Errorf("%w: no such field", ErrUnsupported)
	case "unsupported after":
		return "", fmt.Errorf("no such window: %w", ErrUnsupported)
	case "broken":
		return "", errors.New("bug")
	}
	return "q", nil
}

func (b *fakeBackend) Bundle(rs []*Rule) ([]Artifact, error) {
	b.bundle = len(rs)
	return b.arts, nil
}

func TestCompileReportsSkippedRules(t *testing.T) {
	m := leaf("process.name", OpExists, "")
	rs := []*Rule{
		{Name: "good", Match: m},
		{Name: "unsupported before", Match: m},
		{Name: "unsupported after", Match: m},
		{Name: "excluded", Match: m, Exclude: map[string]string{"sigma": "the log has no such event"}},
		{Name: "excluded elsewhere", Match: m, Exclude: map[string]string{"rapid7": "x"}},
		{Name: "native for another", Native: map[string]string{"sentinel": "x"}},
		{Name: "native", Native: map[string]string{"sigma": "x"}},
	}
	b := &fakeBackend{}
	_, rep, err := Compile(rs, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Compiled) != 3 || b.bundle != 3 {
		t.Errorf("compiled %d rules, bundled %d, want 3", len(rep.Compiled), b.bundle)
	}
	want := map[string]string{
		"unsupported before": "no such field",
		"unsupported after":  "no such window",
		"excluded":           "the log has no such event",
		"native for another": "needs a native query, and none is written for this target",
	}
	for _, s := range rep.Skipped {
		if want[s.Rule.Name] != s.Reason {
			t.Errorf("%s: reason %q, want %q", s.Rule.Name, s.Reason, want[s.Rule.Name])
		}
		delete(want, s.Rule.Name)
	}
	if len(want) > 0 {
		t.Errorf("not reported: %v", want)
	}
	if _, _, err := Compile([]*Rule{{Name: "broken", Match: m}}, b); err == nil {
		t.Error("a backend bug was hidden as a skipped rule")
	}
}

func TestCoverageMatrix(t *testing.T) {
	m := leaf("process.name", OpExists, "")
	out, err := CoverageMatrix([]*Rule{
		{Name: "a|b", Source: SourceWeb, Severity: "low", Match: m},
		{Name: "unsupported after", Source: SourceDNS, Severity: "high", Match: m},
		{Name: "nat", Source: SourceDNS, Severity: "high", Native: map[string]string{"sigma": "x"}},
	}, []Backend{&fakeBackend{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"| Source | Rule | Severity | sigma |",
		`| web | a\|b | low | yes |`,
		"| dns | unsupported after | high | no |",
		"| dns | nat | high | native |",
		"- unsupported after, sigma: no such window",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestWriteBundle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	arts := []Artifact{{Path: "a.json", Content: []byte("1")}, {Path: "sub/dir/b.yml", Content: []byte("2")}}
	for range 2 { // a second run overwrites
		if err := WriteBundle(dir, arts); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(filepath.Join(dir, "sub", "dir", "b.yml"))
	if err != nil || string(got) != "2" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestWriteBundleRefusesBadPaths(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "out")
	for _, p := range []string{
		"", ".", "..", "../x", "a/../../x", "/etc/x", "a//b", "./a", `..\x`, `a\b`, `C:\x`, "C:x", "a:stream", "a\x00b", "a/",
	} {
		err := WriteBundle(dir, []Artifact{{Path: "ok.txt"}, {Path: p, Content: []byte("x")}})
		if err == nil {
			t.Errorf("path %q was accepted", p)
		}
	}
	if err := WriteBundle(dir, []Artifact{{Path: "a.txt"}, {Path: "A.txt"}}); err == nil {
		t.Error("two names that collide on Windows were accepted")
	}
	// Nothing may be written before all paths have been checked.
	if _, err := os.Stat(filepath.Join(dir, "ok.txt")); err == nil {
		t.Error("a file was written although the bundle was refused")
	}
}

func TestWriteBundleDoesNotFollowLinksOutside(t *testing.T) {
	parent := t.TempDir()
	dir, outside := filepath.Join(parent, "out"), filepath.Join(parent, "outside")
	for _, d := range []string{dir, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skipf("no permission to create symbolic links: %v", err)
	}
	if err := WriteBundle(dir, []Artifact{{Path: "link/x.txt", Content: []byte("x")}}); err == nil {
		t.Error("a link redirected the write")
	}
	if _, err := os.Stat(filepath.Join(outside, "x.txt")); err == nil {
		t.Error("a file was written outside the output directory")
	}
}

func TestSplitOS(t *testing.T) {
	os, name := leaf("host.os", OpEq, "Linux"), leaf("process.name", OpEq, "sh")
	got, rest := SplitOS(Expr{All: []Expr{os, name}})
	if got != "linux" || rest.Field != "process.name" {
		t.Errorf("got %q, %+v", got, rest)
	}
	if got, rest := SplitOS(Expr{Any: []Expr{os, name}}); got != "" || len(rest.Any) != 2 {
		t.Errorf("an alternative does not fix the operating system: %q, %+v", got, rest)
	}
	if got, rest := SplitOS(os); got != "linux" || !rest.IsZero() {
		t.Errorf("got %q, %+v", got, rest)
	}
	in := Expr{All: []Expr{name, os, name}}
	if _, rest := SplitOS(in); len(rest.All) != 2 || len(in.All) != 3 || in.All[1].Field != "host.os" {
		t.Error("input was modified or the rest is wrong")
	}
}
