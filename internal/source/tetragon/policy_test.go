package tetragon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
	"gopkg.in/yaml.v3"
)

type hookSpec struct {
	Call   string `yaml:"call"`
	Return bool   `yaml:"return"`
	Args   []struct {
		Index   int    `yaml:"index"`
		Type    string `yaml:"type"`
		Label   string `yaml:"label"`
		Resolve string `yaml:"resolve"`
	} `yaml:"args"`
	Selectors []struct {
		MatchArgs []struct {
			Index    *int     `yaml:"index"`
			Args     []int    `yaml:"args"`
			Operator string   `yaml:"operator"`
			Values   []string `yaml:"values"`
		} `yaml:"matchArgs"`
	} `yaml:"selectors"`
	Subsystem string `yaml:"subsystem"`
	Event     string `yaml:"event"`
}

type policy struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		Kprobes     []hookSpec `yaml:"kprobes"`
		Tracepoints []hookSpec `yaml:"tracepoints"`
	} `yaml:"spec"`
}

// TestPoliciesMatchDecoder builds a record for every hook in deploy/tetragon,
// with the argument types and labels of the policy, and expects the decoder to
// understand it.
func TestPoliciesMatchDecoder(t *testing.T) {
	files, _ := filepath.Glob("../../../deploy/tetragon/syscadence-*.yaml")
	if len(files) < 6 {
		t.Fatalf("found %d policies", len(files))
	}
	seen := map[event.Kind]bool{}
	names := map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var p policy
		if err := yaml.Unmarshal(data, &p); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if p.Kind != "TracingPolicy" || names[p.Metadata.Name] || p.Metadata.Name+".yaml" != filepath.Base(file) {
			t.Errorf("%s: kind %q, name %q", file, p.Kind, p.Metadata.Name)
		}
		names[p.Metadata.Name] = true
		for _, h := range p.Spec.Kprobes {
			checkSelectors(t, file, h)
			extra := map[string]any{"function_name": h.Call, "args": sampleArgs(h)}
			if h.Return {
				extra["return"] = map[string]any{"int_arg": 0}
			}
			ev, err := New().Decode(line(t, "process_kprobe", map[string]any{"pid": 5}, nil, extra))
			if err != nil || len(ev) != 1 && h.Call != "sys_setsid" {
				t.Errorf("%s: %s: %d events, error %v", file, h.Call, len(ev), err)
				continue
			}
			for _, e := range ev {
				seen[e.Kind] = true
			}
		}
		for _, h := range p.Spec.Tracepoints {
			ev, err := New().Decode(line(t, "process_tracepoint", map[string]any{"pid": 5}, nil,
				map[string]any{"subsys": h.Subsystem, "event": h.Event, "args": sampleArgs(h)}))
			if err != nil || len(ev) != 1 {
				t.Errorf("%s: %s: %d events, error %v", file, h.Event, len(ev), err)
				continue
			}
			seen[ev[0].Kind] = true
		}
	}
	for _, k := range []event.Kind{event.KindConnect, event.KindOpen, event.KindUnlink, event.KindChmod, event.KindSignal, event.KindOOMAdj, event.KindSandbox} {
		if !seen[k] {
			t.Errorf("no policy produces %s", k)
		}
	}
}

func sampleArgs(h hookSpec) []map[string]any {
	var out []map[string]any
	for _, a := range h.Args {
		arg := map[string]any{}
		switch a.Type {
		case "int", "int32", "int16":
			arg["int_arg"] = 9
		case "uint32":
			arg["uint_arg"] = 9
		case "string":
			arg["string_arg"] = "/tmp/a"
		case "file", "path":
			arg[a.Type+"_arg"] = map[string]any{"path": "/tmp/a"}
		case "socket":
			arg["sock_arg"] = map[string]any{"protocol": "IPPROTO_UDP"}
		case "sockaddr":
			arg["sockaddr_arg"] = map[string]any{"addr": "192.0.2.1", "port": 53}
		}
		if a.Label != "" {
			arg["label"] = a.Label
		}
		out = append(out, arg)
	}
	return out
}

// checkSelectors applies the limits of Tetragon v1.8.0: 5 selectors per hook
// and, on old kernels, 4 values per filter.
func checkSelectors(t *testing.T, file string, h hookSpec) {
	t.Helper()
	if len(h.Selectors) > 5 {
		t.Errorf("%s: %s has %d selectors", file, h.Call, len(h.Selectors))
	}
	for _, s := range h.Selectors {
		for _, m := range s.MatchArgs {
			if len(m.Values) == 0 || len(m.Values) > 4 {
				t.Errorf("%s: %s has %d values in one filter", file, h.Call, len(m.Values))
			}
			for _, a := range m.Args {
				if a >= len(h.Args) {
					t.Errorf("%s: %s filters on argument %d of %d", file, h.Call, a, len(h.Args))
				}
			}
			// A path that the catalog does not call a secret would cost an
			// event and never count.
			if !strings.Contains(file, "secrets") {
				continue
			}
			for _, v := range m.Values {
				path := v
				switch {
				case m.Operator == "Postfix" && v == "/environ":
					path = "/proc/12" + v
				case m.Operator == "Postfix":
					path = "/home/dev" + v
				case m.Operator == "Prefix" && strings.HasSuffix(v, "kubernetes/"):
					path = v + "admin.conf"
				case m.Operator == "Prefix" && strings.HasSuffix(v, "k3s/"):
					path = v + "k3s.yaml"
				}
				if catalog.Default().SecretKind(path) == "" && v != "/run/secrets/kubernetes.io/" {
					t.Errorf("%s: %s is not a secret in the catalog", file, path)
				}
			}
		}
	}
}
