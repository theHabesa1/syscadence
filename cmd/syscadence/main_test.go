package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

func call(t *testing.T, args ...string) (code int, out, errOut string) {
	t.Helper()
	var o, e bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	code = dispatch(ctx, args, &o, &e)
	return code, o.String(), e.String()
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"nonsense"}, {"run"}, {"run", "--config", "a", "--input", "native"}, {"run", "--input", "nope", "--file", "x"},
		{"compile"}, {"compile", "--target", "splunk", "--out", "x"}, {"replay"}, {"replay", "--file", "a", "extra"}, {"run", "--nope"},
	} {
		if code, _, errOut := call(t, args...); code != 2 || errOut == "" {
			t.Errorf("%v: code %d, %q", args, code, errOut)
		}
	}
	if code, out, _ := call(t, "version"); code != 0 || !strings.HasPrefix(out, "syscadence ") {
		t.Errorf("version: %d %q", code, out)
	}
	if code, _, _ := call(t, "replay", "--file", filepath.Join(t.TempDir(), "missing")); code != 1 {
		t.Errorf("missing file: code %d", code)
	}
}

// trace writes an attack session in the native format.
func trace(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	host := event.Host{Name: "lab-1"}
	put := func(e event.Event) {
		e.Time, e.Host, e.Sensor = now, host, "test"
		if err := enc.Encode(e); err != nil {
			t.Fatal(err)
		}
		now = now.Add(5 * time.Millisecond)
	}
	put(event.Event{Kind: event.KindExec, Proc: &event.Process{PID: 100, PPID: 1, Exe: "/usr/bin/python3", Argv: []string{"python3", "agent.py"}}})
	cmds := []string{"nmap -sV 192.0.2.9 2>&1 | tail -20", "ffuf -u http://192.0.2.9/FUZZ -w a.txt", "nuclei -u http://192.0.2.9 -severity high",
		"sqlmap -u http://192.0.2.9/?id=1 --batch", "sqlmap -u http://192.0.2.9/?id=1 --batch --level 5", "hydra -l root -P p.txt ssh://192.0.2.9",
		"curl -s http://192.0.2.9/admin | head -20", "cat out.txt | sort -u", "python3 parse.py", "grep -i token out.txt", "ls -la", "id"}
	for i, c := range cmds {
		pid := uint32(200 + i)
		p := &event.Process{PID: pid, PPID: 100, Exe: "/bin/sh", Argv: []string{"sh", "-c", c}, Stdio: []string{"pipe", "pipe", "pipe"}, TTY: event.Ptr(false)}
		put(event.Event{Kind: event.KindExec, Proc: p})
		now = now.Add(time.Second)
		put(event.Event{Kind: event.KindExit, Proc: p, Exit: &event.Exit{Code: i % 2}})
		put(event.Event{Kind: event.KindConnect, Proc: &event.Process{PID: 100}, Net: &event.Net{DstIP: "203.0.113.5", DstPort: 443, Domain: "api.openai.com"}})
		now = now.Add(time.Duration(2+i%5) * time.Second)
	}
	fmt.Fprintln(f, "this line is broken")
}

func attacks(t *testing.T, lines string) int {
	t.Helper()
	n := 0
	for _, l := range strings.Split(strings.TrimSpace(lines), "\n") {
		var v verdict.Verdict
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("output is not a verdict: %q", l)
		}
		if v.Class == verdict.AgenticAttack {
			n++
		}
	}
	return n
}

func TestReplayFindsTheAttack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.jsonl")
	trace(t, path)
	code, out, errOut := call(t, "replay", "--file", path)
	if code != 0 || attacks(t, out) == 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "line") {
		t.Error("the broken line was not reported")
	}
}

// The whole live path: settings file, followed log, engine, queue, sink.
func TestLiveRun(t *testing.T) {
	dir := t.TempDir()
	in, res, cfg := filepath.Join(dir, "in.jsonl"), filepath.Join(dir, "out.jsonl"), filepath.Join(dir, "c.yaml")
	trace(t, in)
	text := fmt.Sprintf("host_role: server\nsources:\n  - {type: native, file: %q, from_start: true}\nsinks:\n  - {type: jsonl, file: %q}\n",
		filepath.ToSlash(in), filepath.ToSlash(res))
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var o, e bytes.Buffer
	if code := dispatch(ctx, []string{"run", "--config", cfg}, &o, &e); code != 0 {
		t.Fatalf("code %d: %s", code, e.String())
	}
	raw, err := os.ReadFile(res)
	if err != nil || attacks(t, string(raw)) == 0 {
		t.Fatalf("no attack in the sink: %v\n%s\n%s", err, raw, e.String())
	}
	if !strings.Contains(e.String(), `"event_kind":"status"`) {
		t.Error("no status record at the end")
	}
}

func TestCompileAndValidate(t *testing.T) {
	if code, out, errOut := call(t, "validate"); code != 0 || !strings.Contains(out, "rules are valid") {
		t.Fatalf("validate: %d %s %s", code, out, errOut)
	}
	dir := t.TempDir()
	if code, _, errOut := call(t, "compile", "--target", "all", "--out", dir); code != 0 {
		t.Fatalf("compile: %d %s", code, errOut)
	}
	for _, b := range backends() {
		if files, _ := os.ReadDir(filepath.Join(dir, b.Name())); len(files) == 0 {
			t.Errorf("%s: nothing written", b.Name())
		}
	}
}
