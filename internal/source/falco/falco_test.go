package falco

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source"
	"gopkg.in/yaml.v3"
)

func readSample(t *testing.T) []event.Event {
	t.Helper()
	data, err := os.ReadFile("testdata/telemetry.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var out []event.Event
	err = source.Read(context.Background(), bytes.NewReader(data), New(),
		func(e event.Event) { out = append(out, e) },
		func(line int, err error) { t.Errorf("line %d: %v", line, err) })
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSample(t *testing.T) {
	events := readSample(t)
	var kinds []event.Kind
	for i := range events {
		if err := events[i].Validate(); err != nil {
			t.Errorf("event %d: %v", i, err)
		}
		if events[i].Host.Name != "app-02.example.com" || events[i].Sensor != Sensor {
			t.Errorf("event %d: host %+v", i, events[i].Host)
		}
		kinds = append(kinds, events[i].Kind)
	}
	// The last line of the sample is an ordinary Falco alert and is left out.
	want := []event.Kind{
		event.KindExec, event.KindExec, event.KindExec, event.KindConnect, event.KindExit, event.KindExit,
		event.KindOpen, event.KindOpen, event.KindUnlink, event.KindChmod, event.KindSignal, event.KindSandbox,
		event.KindExec,
	}
	if !slices.Equal(kinds, want) {
		t.Fatalf("kinds\n got %v\nwant %v", kinds, want)
	}

	agent := events[0].Proc
	if want := []string{"null", "socket", "socket"}; !slices.Equal(agent.Stdio, want) {
		t.Errorf("agent stdio %v, want %v", agent.Stdio, want)
	}
	sh := events[1].Proc
	if want := []string{"sh", "-c", `curl -s "http://198.51.100.20/a b" | head -n 20`}; !slices.Equal(sh.Argv, want) {
		t.Errorf("argv %q", sh.Argv)
	}
	if want := []string{"null", "pipe", "pipe"}; !slices.Equal(sh.Stdio, want) {
		t.Errorf("stdio %v, want %v", sh.Stdio, want)
	}
	if sh.TTY == nil || *sh.TTY || sh.SID != 2100 || sh.UID == nil || *sh.UID != 1001 || sh.EUID != nil {
		t.Errorf("tty, sid or uid: %+v", sh)
	}
	if sh.PPID != 2100 || sh.Parent == nil || sh.Parent.Name() != "node" || !sh.Parent.Start.Equal(agent.Start) {
		t.Errorf("parent: %+v", sh.Parent)
	}
	if sh.Start.Nanosecond() != 123456 {
		t.Errorf("start lost precision: %v", sh.Start)
	}
	curl := events[2].Proc
	if curl.Argv[2] != "http://198.51.100.20/a b" {
		t.Errorf("an argument with a space was split: %q", curl.Argv)
	}
	if gp := curl.Parent.Parent; gp == nil || gp.PID != 2100 || gp.Comm != "node" || gp.Parent == nil || gp.Parent.PID != 1 {
		t.Errorf("grandparents: %+v", gp)
	}
	if n := events[3].Net; *n != (event.Net{Proto: "tcp", DstIP: "198.51.100.20", DstPort: 80}) {
		t.Errorf("net %+v", n)
	}
	if x := events[4].Exit; *x != (event.Exit{Code: 22}) {
		t.Errorf("exit %+v", x)
	}
	if f := events[6].File; *f != (event.File{Path: "/home/svc/.aws/credentials"}) {
		t.Errorf("read %+v", f)
	}
	if f := events[7].File; !f.Write || !f.Create {
		t.Errorf("create %+v", f)
	}
	if f := events[8].File; f.Path != "/tmp/c_19ab.txt" {
		t.Errorf("unlink %+v", f)
	}
	if f := events[9].File; f.Path != "/var/tmp/x/sh" || f.Mode != 0o4755 {
		t.Errorf("chmod %+v", f)
	}
	if s := events[10].Signal; *s != (event.Signal{Number: 9, TargetPID: 2202}) {
		t.Errorf("signal %+v", s)
	}

	term := events[12].Proc
	if term.TTY == nil || !*term.TTY || !slices.Equal(term.Stdio, []string{"tty", "tty", "tty"}) {
		t.Errorf("terminal: %v %v", term.TTY, term.Stdio)
	}
	wantCtr := &event.Container{ID: "3f2a9c01b7de", Name: "web", Image: "registry.example.com/web:1.4", Pod: "shop/web-0", Injected: event.Ptr(true)}
	if !reflect.DeepEqual(term.Container, wantCtr) {
		t.Errorf("container %+v", term.Container)
	}
	if term.SID != 3300 {
		t.Errorf("a session leader in a container has sid %d, want its own host PID", term.SID)
	}
	if !slices.Equal(term.Argv, []string{"bash"}) {
		t.Errorf("no arguments: %q", term.Argv)
	}
}

// record builds a line from output fields.
func record(t *testing.T, f map[string]any) []byte {
	t.Helper()
	all := map[string]any{"evt.type": "execve", "proc.pid": 10, "proc.ppid": 9}
	for k, v := range f {
		all[k] = v
	}
	b, err := json.Marshal(map[string]any{
		"time": "2026-11-03T09:00:00.5Z", "rule": "r", "hostname": "h", "output_fields": all,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeOne(t *testing.T, f map[string]any) event.Event {
	t.Helper()
	ev, err := New().Decode(record(t, f))
	if err != nil || len(ev) != 1 {
		t.Fatalf("%d events, error %v", len(ev), err)
	}
	return ev[0]
}

func TestUnknownStaysUnknown(t *testing.T) {
	p := decodeOne(t, map[string]any{"proc.tty": nil, "proc.stdout.type": "<NA>", "user.uid": nil, "container.id": "host"}).Proc
	if p.TTY != nil || p.Stdio != nil || p.UID != nil || p.Container != nil || p.SID != 0 || !p.Start.IsZero() {
		t.Errorf("invented values: %+v", p)
	}
}

func TestStreamKind(t *testing.T) {
	tests := []struct{ kind, name, want string }{
		{"pipe", "", "pipe"}, {"ipv4", "a->b", "socket"}, {"ipv6", "", "socket"}, {"unix", "", "socket"},
		{"file", "/dev/null", "null"}, {"file", "/dev/pts/3", "tty"}, {"file", "/dev/tty1", "tty"},
		{"file", "/tmp/out", "file"}, {"file", "", ""}, {"eventfd", "", ""}, {"<NA>", "", ""},
	}
	for _, tt := range tests {
		if got := streamKind(tt.kind, tt.name); got != tt.want {
			t.Errorf("streamKind(%q, %q) = %q, want %q", tt.kind, tt.name, got, tt.want)
		}
	}
}

func TestArguments(t *testing.T) {
	long := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m n", "o"}
	indexed := func(args []string) map[string]any {
		f := map[string]any{"proc.exe": "/bin/x", "proc.name": "x", "proc.args": strings.Join(args, " "), "proc.cmdnargs": len(args)}
		for i := range indexedArgs {
			v := "" // what Falco prints past the end of the list
			if i < len(args) {
				v = args[i]
			}
			f["proc.args["+strconv.Itoa(i)+"]"] = v
		}
		return f
	}
	tests := map[string]struct {
		fields    map[string]any
		want      []string
		truncated bool
	}{
		"empty argument":    {indexed([]string{"-H", "", "z"}), []string{"/bin/x", "-H", "", "z"}, false},
		"more than indexed": {indexed(long), append([]string{"/bin/x"}, append(slices.Clone(long[:12]), "m", "n", "o")...), false},
		"cut by Falco":      {indexed([]string{strings.Repeat("a", 4095)}), []string{"/bin/x", strings.Repeat("a", 4095)}, true},
		"only a command line": {
			map[string]any{"proc.cmdline": "timeout 60 bash -lc id; ls -la /tmp"},
			[]string{"timeout", "60", "bash", "-lc", "id; ls -la /tmp"}, false,
		},
		"-c of another program": {
			map[string]any{"proc.cmdline": "ping -c 3 192.0.2.1"},
			[]string{"ping", "-c", "3", "192.0.2.1"}, false,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			p := decodeOne(t, tt.fields).Proc
			if !slices.Equal(p.Argv, tt.want) || p.ArgvTruncated != tt.truncated {
				t.Errorf("got  %q, truncated %v\nwant %q", p.Argv, p.ArgvTruncated, tt.want)
			}
		})
	}
}

func TestContainerDetails(t *testing.T) {
	tests := map[string]struct {
		fields map[string]any
		want   *bool
	}{
		"first process":    {map[string]any{"proc.vpid": 1, "proc.pname": "containerd-shim"}, event.Ptr(false)},
		"exec from runc":   {map[string]any{"proc.vpid": 9, "proc.pname": "runc:[1:CHILD]"}, event.Ptr(true)},
		"ordinary child":   {map[string]any{"proc.vpid": 9, "proc.pname": "bash"}, nil},
		"namespace hidden": {map[string]any{"proc.pname": "runc"}, nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			tt.fields["container.id"] = "3f2a9c01b7de"
			if got := decodeOne(t, tt.fields).Proc.Container.Injected; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
	// The PID argument of kill belongs to the namespace of the container.
	e := decodeOne(t, map[string]any{"evt.type": "kill", "evt.arg.sig": "SIGTERM", "evt.rawarg.pid": 7, "container.id": "3f2a9c01b7de"})
	if e.Signal.TargetPID != 0 || e.Signal.Number != 15 {
		t.Errorf("signal %+v", e.Signal)
	}
}

func TestIgnored(t *testing.T) {
	tests := map[string]map[string]any{
		"unknown event type":     {"evt.type": "mount"},
		"unix socket":            {"evt.type": "connect", "fd.sip": nil},
		"directory removal":      {"evt.type": "unlinkat", "evt.arg.name": "/tmp/d", "evt.arg.flags": "AT_REMOVEDIR"},
		"relative path":          {"evt.type": "unlink", "evt.arg.path": "a"},
		"mode Falco cannot name": {"evt.type": "chmod", "evt.arg.filename": "/x", "evt.arg.mode": "S_NEW"},
		"exit without a status":  {"evt.type": "procexit"},
		"port out of range":      {"evt.type": "connect", "fd.sip": "192.0.2.1", "fd.sport": 70000},
		"no pid":                 {"proc.pid": nil},
	}
	for name, f := range tests {
		t.Run(name, func(t *testing.T) {
			ev, err := New().Decode(record(t, f))
			if err != nil || len(ev) != 0 {
				t.Errorf("got %+v, error %v", ev, err)
			}
		})
	}
}

func TestMalformed(t *testing.T) {
	for name, text := range map[string]string{
		"text output":   `09:00:00: Notice cmdline=secret-value`,
		"no rule":       `{"output_fields":{}}`,
		"cut line":      `{"rule":"r","output_fields":{"proc.cmdline":"secret-value`,
		"fields a list": `{"rule":"r","output_fields":["secret-value"]}`,
		"no time":       `{"rule":"r","output_fields":{"evt.type":"execve","proc.pid":1,"proc.cmdline":"secret-value"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			ev, err := New().Decode([]byte(text))
			if err == nil {
				t.Fatalf("no error, events %+v", ev)
			}
			if strings.Contains(err.Error(), "secret-value") {
				t.Errorf("the error repeats the input: %v", err)
			}
		})
	}
}

// knownFields were found in the sources of libs 0.26.1 and the container plugin.
var knownFields = regexp.MustCompile(`^(evt\.(type|arg\.(ret|sig|flags|path|name|mode|filename)|rawarg\.pid)` +
	`|fd\.(sip|sport|l4proto|name)|user\.(uid|name)|container\.(id|name|image\.(repository|tag))|k8s\.(ns|pod)\.name` +
	`|proc\.(pid|ppid|vpid|sid|tty|name|exe|exepath|cwd|cmdline|cmdnargs|args|pname|pexepath|pcmdline)|proc\.p?pid\.ts` +
	`|proc\.(stdin|stdout|stderr)\.(type|name)|proc\.(apid|aname|aexepath)\[[2-4]\]|proc\.args\[\d+\])$`)

var reField = regexp.MustCompile(`%([a-z0-9_.]+(?:\[\d+\])?)`)

// TestRulesMatchDecoder checks that the rules print what the decoder reads.
func TestRulesMatchDecoder(t *testing.T) {
	printed := map[string]map[string]bool{}
	for _, file := range []string{"syscadence_rules.yaml", "syscadence_landlock_rules.yaml"} {
		data, err := os.ReadFile("../../../deploy/falco/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var items []struct {
			Rule      string   `yaml:"rule"`
			Desc      string   `yaml:"desc"`
			Condition string   `yaml:"condition"`
			Output    string   `yaml:"output"`
			Priority  string   `yaml:"priority"`
			Tags      []string `yaml:"tags"`
			Macro     string   `yaml:"macro"`
		}
		if err := yaml.Unmarshal(data, &items); err != nil {
			t.Fatal(err)
		}
		for _, r := range items {
			if r.Macro == "syscadence_secret_file" {
				checkSecretMacro(t, r.Condition)
			}
			if r.Rule == "" {
				continue
			}
			if !strings.HasPrefix(r.Rule, "Syscadence Telemetry ") || r.Priority != "INFO" || r.Desc == "" || r.Condition == "" {
				t.Errorf("%s: incomplete or not marked as telemetry", r.Rule)
			}
			f := map[string]bool{}
			for _, m := range reField.FindAllStringSubmatch(r.Output, -1) {
				if !knownFields.MatchString(m[1]) {
					t.Errorf("%s: %s is not a confirmed field", r.Rule, m[1])
				}
				f[m[1]] = true
			}
			for _, need := range []string{"evt.type", "proc.pid", "proc.pid.ts", "proc.ppid", "proc.ppid.ts", "proc.exepath", "container.id"} {
				if !f[need] {
					t.Errorf("%s does not print %s", r.Rule, need)
				}
			}
			printed[r.Rule] = f
		}
	}
	if len(printed) != 9 {
		t.Errorf("%d rules, want 9", len(printed))
	}

	// The sample must look like the output of these rules.
	data, err := os.ReadFile("testdata/telemetry.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for l := range bytes.Lines(data) {
		var r struct {
			Rule   string                     `json:"rule"`
			Fields map[string]json.RawMessage `json:"output_fields"`
		}
		if err := json.Unmarshal(l, &r); err != nil {
			t.Fatal(err)
		}
		want, ours := printed[r.Rule]
		if !ours {
			continue
		}
		delete(r.Fields, "evt.time") // Falco adds it to every record
		if len(r.Fields) != len(want) {
			t.Errorf("%s: the sample has %d fields, the rule prints %d", r.Rule, len(r.Fields), len(want))
		}
		for name := range r.Fields {
			if !want[name] {
				t.Errorf("%s: the rule does not print %s", r.Rule, name)
			}
		}
	}
}

// checkSecretMacro makes sure that every path the rule collects is a secret in
// the catalog. Otherwise it would cost events and never count.
func checkSecretMacro(t *testing.T, condition string) {
	t.Helper()
	paths := regexp.MustCompile(`endswith "([^"]+)"`).FindAllStringSubmatch(condition, -1)
	if len(paths) < 20 {
		t.Errorf("found only %d paths", len(paths))
	}
	for _, m := range paths {
		path := "/home/dev" + m[1]
		if m[1] == "/environ" {
			path = "/proc/12/environ"
		}
		if catalog.Default().SecretKind(path) == "" {
			t.Errorf("%s is not a secret in the catalog", path)
		}
	}
}

func FuzzDecode(f *testing.F) {
	data, err := os.ReadFile("testdata/telemetry.jsonl")
	if err != nil {
		f.Fatal(err)
	}
	for l := range bytes.Lines(data) {
		f.Add(l)
	}
	f.Add([]byte(`{"rule":"r","time":"2026-11-03T09:00:00Z","output_fields":{"evt.type":"execve","proc.pid":1,"proc.args[0]":"","proc.cmdnargs":99999999999}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		events, err := New().Decode(b)
		if err != nil {
			return
		}
		for i := range events {
			if err := events[i].Validate(); err != nil {
				t.Errorf("invalid event: %v", err)
			}
			if n := len(events[i].Proc.Argv); n > maxArgs+1 {
				t.Errorf("%d arguments", n)
			}
		}
	})
}
