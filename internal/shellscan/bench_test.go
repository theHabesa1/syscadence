package shellscan

import (
	"strings"
	"testing"
	"time"
)

// An attacker chooses this text. No shape of it may take much longer than its
// length suggests.
func TestWorstCaseTime(t *testing.T) {
	n := 64 << 10
	for name, s := range map[string]string{
		"spaces":     strings.Repeat(" ", n),
		"quotes":     strings.Repeat(`"'`, n/2),
		"heredocs":   strings.Repeat("cat <<A\n", n/8),
		"nested":     strings.Repeat("$(", n/2),
		"digits":     strings.Repeat("1", n),
		"addresses":  strings.Repeat("1.1.1.1 ", n/8),
		"urls":       strings.Repeat("a://b ", n/6),
		"launchers":  strings.Repeat("sudo ", n/5),
		"backslash":  strings.Repeat(`\`, n),
		"sh in sh":   strings.Repeat("sh -c ", n/6),
		"containers": strings.Repeat("docker run ", n/11),
	} {
		start := time.Now()
		Commands(s)
		Normalise(s)
		RemoteTarget(s)
		Similarity(s, s+"x")
		if d := time.Since(start); d > 250*time.Millisecond {
			t.Errorf("%s: %v", name, d)
		}
	}
}
