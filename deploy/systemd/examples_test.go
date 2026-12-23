// Package systemd_test checks the example configurations in deploy/ with the
// parser that the program uses, so that they cannot fall behind it.
package systemd_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/config"
	"github.com/theHabesa1/syscadence/internal/sink"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func parse(t *testing.T, text string) config.Config {
	t.Helper()
	c, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if err := sink.CheckConfigs(c.Sinks); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestExample(t *testing.T) {
	c := parse(t, read(t, "config.yaml"))
	if c.HostRole != "server" || len(c.Sources) != 1 || len(c.Sinks) != 1 || !c.Feeds.ThreatDefence {
		t.Errorf("config = %+v", c)
	}
}

// commented matches a line that is an example in a comment, not a sentence: a
// list item, a key, or something indented below one.
var commented = regexp.MustCompile(`^(\s*)# ?(\s*- .*|\s*[a-z_0-9]+:(?: .*)?)$`)

// TestExampleWithEverythingOn parses the settings that are only comments. An
// example that people copy has to work.
func TestExampleWithEverythingOn(t *testing.T) {
	var out []string
	for _, line := range strings.Split(read(t, "config.yaml"), "\n") {
		if m := commented.FindStringSubmatch(line); m != nil {
			line = m[1] + m[2]
		}
		out = append(out, line)
	}
	c := parse(t, strings.Join(out, "\n"))
	if len(c.Sources) != 7 {
		t.Errorf("%d sources, want 7", len(c.Sources))
	}
	types := map[string]bool{}
	for _, s := range c.Sinks {
		types[s.Type] = true
	}
	for _, want := range []string{"jsonl", "rapid7", "sentinel", "secops", "gcplogging", "securityhub", "ocsf", "webhook"} {
		if !types[want] {
			t.Errorf("no example for the sink type %s", want)
		}
	}
	if len(c.Engine.Ignore) != 1 || len(c.Cloud.AllowPrincipals) != 1 {
		t.Errorf("exceptions: %+v, %+v", c.Engine.Ignore, c.Cloud.AllowPrincipals)
	}
}

func TestKubernetesConfigMap(t *testing.T) {
	var cm struct {
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "../kubernetes/configmap.yaml")), &cm); err != nil {
		t.Fatal(err)
	}
	c := parse(t, cm.Data["config.yaml"])
	if len(c.Sources) != 1 || c.Sources[0].Type != "ebpf" {
		t.Errorf("sources = %+v", c.Sources)
	}
}

// TestSensorPrivileges keeps the two ways to run the sensor equal, and keeps
// anybody from solving a problem with "privileged".
func TestSensorPrivileges(t *testing.T) {
	var ds struct {
		Spec struct {
			Template struct {
				Spec struct {
					HostPID                      bool  `yaml:"hostPID"`
					AutomountServiceAccountToken *bool `yaml:"automountServiceAccountToken"`
					Containers                   []struct {
						SecurityContext struct {
							Privileged               bool  `yaml:"privileged"`
							AllowPrivilegeEscalation *bool `yaml:"allowPrivilegeEscalation"`
							ReadOnlyRootFilesystem   bool  `yaml:"readOnlyRootFilesystem"`
							Capabilities             struct{ Add, Drop []string }
						} `yaml:"securityContext"`
						VolumeMounts []struct {
							Name     string `yaml:"name"`
							ReadOnly bool   `yaml:"readOnly"`
						} `yaml:"volumeMounts"`
					} `yaml:"containers"`
					Volumes []struct {
						Name     string         `yaml:"name"`
						HostPath map[string]any `yaml:"hostPath"`
					} `yaml:"volumes"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "../kubernetes/daemonset.yaml")), &ds); err != nil {
		t.Fatal(err)
	}
	pod := ds.Spec.Template.Spec
	c := pod.Containers[0]
	sc := c.SecurityContext
	if sc.Privileged || !sc.ReadOnlyRootFilesystem || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		t.Error("the container is less restricted than documented")
	}
	if !pod.HostPID {
		t.Error("the sensor needs hostPID")
	}
	if pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken {
		t.Error("the pod mounts an API token")
	}
	if len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" {
		t.Errorf("drop = %v", sc.Capabilities.Drop)
	}
	unit := regexp.MustCompile(`(?m)^CapabilityBoundingSet=(.*)$`).FindStringSubmatch(read(t, "syscadence.service"))
	if unit == nil {
		t.Fatal("the unit has no CapabilityBoundingSet")
	}
	if got := "CAP_" + strings.Join(sc.Capabilities.Add, " CAP_"); got != unit[1] {
		t.Errorf("the DaemonSet adds %q, the unit %q", got, unit[1])
	}
	host := map[string]bool{}
	for _, v := range pod.Volumes {
		host[v.Name] = v.HostPath != nil
	}
	for _, m := range c.VolumeMounts {
		if host[m.Name] && !m.ReadOnly {
			t.Errorf("the host path %s is writable", m.Name)
		}
	}
}

// TestTuningGuide parses the settings shown in docs/tuning.md. Most of them are
// fragments, so they get the source and the sink that every file needs.
func TestTuningGuide(t *testing.T) {
	const needed = "sources: [{type: ebpf}]\nsinks: [{type: jsonl}]\n"
	guide := strings.ReplaceAll(read(t, "../../docs/tuning.md"), "\r\n", "\n")
	blocks := regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllStringSubmatch(guide, -1)
	if len(blocks) != 4 {
		t.Fatalf("%d examples, want 4", len(blocks))
	}
	var ignore, allow int
	for _, b := range blocks {
		text := b[1]
		if !strings.Contains(text, "sources:") {
			text = needed + text
		}
		c := parse(t, text)
		ignore += len(c.Engine.Ignore)
		allow += len(c.Cloud.AllowPrincipals)
		// The guide says that it shows the shipped values.
		if want := config.Default(); c.Engine.Window != want.Engine.Window || c.Engine.Policy != want.Engine.Policy ||
			c.Engine.UpdateInterval != want.Engine.UpdateInterval || c.Cloud.Window != want.Cloud.Window || c.Cloud.Policy != want.Cloud.Policy {
			t.Errorf("differs from the defaults:\n%s", b[1])
		}
	}
	if ignore != 2 || allow != 1 {
		t.Errorf("%d host and %d cloud exceptions, want 2 and 1", ignore, allow)
	}
}
