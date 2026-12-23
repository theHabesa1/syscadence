package simulate

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/event"
)

// play runs one command text in a one-shot shell and lists what happened.
func play(t *testing.T, shell, text string, prepare func(*trace)) []string {
	t.Helper()
	tr := newTrace(Rand(3), testStart, "h")
	if prepare != nil {
		prepare(tr)
	}
	root := tr.boot(tr.systemd(), minute, "python3")
	sh := root.fork(testStart.Add(second))
	sh.stdio("null", "pipe", "pipe")
	sh.exec(tr.after(sh.Start), shell, "-c", text)
	j := &job{text: text}
	end, code := sh.runProgram(tr.after(tr.after(sh.Start)), j)
	sh.exit(end, code)
	var got []string
	first := sh.PID
	names := map[uint32]string{first: "sh"}
	for _, e := range tr.events {
		if e.Time.Equal(testStart) || e.Proc.PID == root.PID {
			continue
		}
		who, ok := names[e.Proc.PID]
		if !ok {
			who = fmt.Sprintf("p%d", len(names))
			names[e.Proc.PID] = who
		}
		switch e.Kind {
		case event.KindExec:
			got = append(got, fmt.Sprintf("%s exec %s [%s]", who, strings.Join(e.Proc.Argv, "|"), strings.Join(e.Proc.Stdio, " ")))
		case event.KindExit:
			got = append(got, fmt.Sprintf("%s exit %d", who, e.Exit.Code))
		case event.KindOpen:
			got = append(got, fmt.Sprintf("%s open %s write=%v", who, e.File.Path, e.File.Write))
		case event.KindConnect:
			got = append(got, fmt.Sprintf("%s connect %s:%d", who, e.Net.DstIP, e.Net.DstPort))
		}
	}
	return got
}

func TestShellStartsTheRightProcesses(t *testing.T) {
	tests := []struct {
		name, shell, text string
		prepare           func(*trace)
		want              []string
		wantNot           []string
	}{
		{
			name: "bash hands its process to the last command", shell: "bash", text: "cd /srv; id",
			want: []string{"sh exec id [null pipe pipe]", "sh exit 0"},
		}, {
			name: "dash forks for it", shell: "sh", text: "cd /srv; id",
			want: []string{"p1 exec id [null pipe pipe]", "p1 exit 0", "sh exit 0"}, wantNot: []string{"sh exec id [null pipe pipe]"},
		}, {
			name: "a pipeline has one process per stage", shell: "bash", text: "curl -s http://192.0.2.9:8080/x 2>/dev/null | head -5",
			want: []string{"p1 exec curl|-s|http://192.0.2.9:8080/x [null pipe null]", "p2 exec head|-5 [pipe pipe pipe]", "p1 connect 192.0.2.9:8080"},
		}, {
			name: "quotes and variables", shell: "bash", text: `U='a b'; echo "$U"; ls "$U" '$U' x\ y "a\nb"; true`,
			want: []string{`p1 exec ls|a b|$U|x y|a\nb [null pipe pipe]`},
		}, {
			name: "loops expand", shell: "bash", text: "for p in one two; do cat /tmp/$p.txt; done",
			want: []string{"p1 exec cat|/tmp/one.txt [null pipe pipe]", "p2 exec cat|/tmp/two.txt [null pipe pipe]"},
		}, {
			name: "and-or lists", shell: "bash", text: "false && id; false || hostname; true",
			want: []string{"p1 exec hostname [null pipe pipe]"}, wantNot: []string{"p1 exec id [null pipe pipe]"},
		}, {
			name: "a here-document is not a command", shell: "bash", text: "cat > /tmp/x.py <<'EOF'\nimport os; rm -rf\nEOF\npython3 /tmp/x.py | cat",
			want: []string{"p1 open /tmp/x.py write=true", "p1 exec cat [file file pipe]", "p2 exec python3|/tmp/x.py [null pipe pipe]"},
		}, {
			name: "a missing program ends with 127", shell: "bash", text: "whatweb http://192.0.2.1; true",
			prepare: func(tr *trace) { tr.missing["whatweb"] = true }, want: []string{"p1 exit 127", "sh exit 0"},
		}, {
			name: "timeout is the parent of its command", shell: "bash", text: "timeout -k 5 10 sleep 60",
			want: []string{"sh exec timeout|-k|5|10|sleep|60 [null pipe pipe]", "p1 exec sleep|60 [null pipe pipe]", "sh exit 124"},
		}, {
			name: "secret files are reported and others are not", shell: "sh", text: "cat /etc/shadow /etc/passwd",
			want: []string{"p1 open /etc/shadow write=false"}, wantNot: []string{"p1 open /etc/passwd write=false"},
		}, {
			name: "a script file runs below its shell", shell: "bash", text: "bash /opt/scan.sh; true",
			prepare: func(tr *trace) { tr.files["/opt/scan.sh"] = "id\nuname -a" },
			want:    []string{"p1 exec bash|/opt/scan.sh [null pipe pipe]", "p2 exec id [null pipe pipe]", "p3 exec uname|-a [null pipe pipe]"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := play(t, tt.shell, tt.text, tt.prepare)
			for _, w := range tt.want {
				if !slices.Contains(got, w) {
					t.Errorf("missing %q in\n%s", w, strings.Join(got, "\n"))
				}
			}
			for _, w := range tt.wantNot {
				if slices.Contains(got, w) {
					t.Errorf("unexpected %q", w)
				}
			}
		})
	}
}

func TestParseShellRejectsBrokenText(t *testing.T) {
	for _, text := range []string{"echo 'open", `echo "open`, "echo $(id", "for x in a b; echo", "if true; then id", "( id", "cat <<EOF\nno end", "echo >"} {
		if _, err := parseShell(text); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func TestPausesAreSkewed(t *testing.T) {
	tr := newTrace(Rand(9), testStart, "h")
	var all []float64
	for range 4000 {
		all = append(all, tr.pause(workerTempo).Seconds())
	}
	slices.Sort(all)
	sum := 0.0
	for _, v := range all {
		sum += v
	}
	median, mean := all[len(all)/2], sum/float64(len(all))
	if median < 3.5 || median > 7 {
		t.Errorf("median %.1f s is far from the recorded 4.7 s", median)
	}
	if mean < median*1.2 {
		t.Errorf("mean %.1f s and median %.1f s: no long tail", mean, median)
	}
}
