package auditd

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/catalog"
)

// TestRulesMatchDecoder checks that the decoder knows every system call that the
// shipped rules collect, and that the rules avoid known mistakes.
func TestRulesMatchDecoder(t *testing.T) {
	data, err := os.ReadFile("../../../deploy/auditd/60-syscadence.rules")
	if err != nil {
		t.Fatal(err)
	}
	arches := map[string]string{"b64": archAMD64, "b32": archI386}
	collected := map[string]bool{}
	active := 0
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		example := strings.HasPrefix(line, "#-a ")
		if !example && !strings.HasPrefix(line, "-a ") {
			if line != "" && line != "-b 8192" && !strings.HasPrefix(line, "#") {
				t.Errorf("unexpected line: %s", line)
			}
			continue
		}
		if !example {
			active++
		}
		words := strings.Fields(strings.TrimPrefix(line, "#"))
		if !slices.Equal(words[:2], []string{"-a", "always,exit"}) || len(words)%2 != 0 {
			t.Errorf("not an exit rule: %s", line)
			continue
		}
		var arch, key, path string
		var calls []string
		for i := 2; i < len(words); i += 2 {
			switch flag, value := words[i], words[i+1]; {
			case flag == "-S":
				calls = append(calls, strings.Split(value, ",")...)
			case flag != "-F":
				t.Errorf("unexpected %s: %s", flag, line)
			case strings.HasPrefix(value, "arch="):
				arch = arches[value[len("arch="):]]
			case strings.HasPrefix(value, "key="):
				key = value[len("key="):]
			case strings.HasPrefix(value, "path="):
				path = value[len("path="):]
			case strings.HasPrefix(value, "success="):
				t.Errorf("filters on success: %s", line)
			}
		}
		if arch == "" || !strings.HasPrefix(key, "syscadence_") || len(key) > 31 {
			t.Errorf("arch or key: %s", line)
		}
		for _, c := range calls {
			name := syscallName(arch, c, "") // a rule can use the number
			if name == "" {
				for _, n := range syscalls[arch] {
					if n == c {
						name = c
					}
				}
			}
			if name == "" {
				t.Errorf("the decoder does not know %s: %s", c, line)
			}
			collected[name] = true
		}
		if len(calls) == 0 && catalog.Default().SecretKind(path) == "" {
			t.Errorf("%q is not a secret in the catalog", path)
		}
	}
	if active < 20 {
		t.Errorf("only %d active rules", active)
	}
	for _, need := range []string{"execve", "execveat", "exit_group", "connect", "unlinkat", "kill", "landlock_restrict_self", "fchmodat2"} {
		if !collected[need] {
			t.Errorf("no rule collects %s", need)
		}
	}
}
