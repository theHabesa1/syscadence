//go:build linux && (amd64 || arm64)

package sensor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/theHabesa1/syscadence/internal/event"
)

// recorder collects events from Run.
type recorder struct {
	mu     sync.Mutex
	events []event.Event
	stats  Stats
}

func (r *recorder) add(ev event.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

func (r *recorder) find(match func(event.Event) bool) (event.Event, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ev := range r.events {
		if match(ev) {
			return ev, true
		}
	}
	return event.Event{}, false
}

// wait polls until an event matches. Events arrive some time after the command
// that caused them has ended.
func (r *recorder) wait(t *testing.T, what string, match func(event.Event) bool) event.Event {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ev, ok := r.find(match); ok {
			return ev
		}
	}
	t.Errorf("no event: %s", what)
	r.dump(t)
	return event.Event{Proc: &event.Process{}}
}

// dump lists the last file and sweep events, to show what came instead.
func (r *recorder) dump(t *testing.T) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ev := range r.events[max(0, len(r.events)-60):] {
		switch {
		case ev.File != nil:
			t.Logf("  got %s %+v by %d %q", ev.Kind, *ev.File, ev.Proc.PID, ev.Proc.Name())
		case ev.Sweep != nil:
			t.Logf("  got sweep %+v by %d %q", *ev.Sweep, ev.Proc.PID, ev.Proc.Name())
		case ev.Kind == event.KindExec:
			t.Logf("  got exec %d %.160q", ev.Proc.PID, ev.Proc.Argv)
		}
	}
}

func (r *recorder) missing(what string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.stats.Missing, func(m string) bool { return strings.HasPrefix(m, what) })
}

// startLive runs the sensor for the duration of the test. Without root or
// without the compiled object the test is skipped, unless SYSCADENCE_LIVE is set
// to "required", as it is in CI: there a skipped test would look like a pass.
func startLive(t *testing.T) *recorder {
	t.Helper()
	unavailable := t.Skipf
	if os.Getenv("SYSCADENCE_LIVE") == "required" {
		unavailable = t.Fatalf
	}
	if os.Geteuid() != 0 {
		unavailable("needs root")
	}
	if _, err := loadSpec(); errors.Is(err, ErrNoObject) {
		unavailable("%v", err)
	}

	var u unix.Utsname
	if unix.Uname(&u) == nil {
		t.Logf("kernel %s, %d CPUs", unix.ByteSliceToString(u.Release[:]), runtime.NumCPU())
	}
	r := &recorder{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{
			Logf:          t.Logf,
			StatsInterval: 50 * time.Millisecond,
			NoModelLookup: true,
			OnStats: func(s Stats) {
				r.mu.Lock()
				defer r.mu.Unlock()
				r.stats = s
			},
		}, r.add)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Error("Run did not stop")
		}
		t.Logf("stats: %+v", r.stats)
		if r.stats.Malformed != 0 {
			t.Errorf("%d malformed records", r.stats.Malformed)
		}
		if r.stats.Events == 0 {
			t.Error("the counters stayed at zero")
		}
	})

	// The snapshot is emitted after the hooks are attached, and this process is
	// in it.
	self := uint32(os.Getpid())
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, ok := r.find(func(ev event.Event) bool { return ev.Kind == event.KindExec && ev.Proc.PID == self }); ok {
			break
		}
		select {
		case err := <-done:
			done <- err
			t.Fatalf("Run ended early: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the test process is not in the snapshot")
		}
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		r.mu.Lock()
		ready := r.stats.Events > 0
		r.mu.Unlock()
		if ready {
			break
		}
	}
	return r
}

// runShell starts sh the way an automated tool does: one command, its own
// session, output captured through pipes. It returns the PID and the exit code.
func runShell(t *testing.T, command string) (pid uint32, code int) {
	t.Helper()
	var out bytes.Buffer
	c := exec.Command("sh", "-c", command)
	c.Stdout, c.Stderr = &out, &out
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err := c.Run()
	var failed *exec.ExitError
	if err != nil && !errors.As(err, &failed) {
		t.Fatalf("sh -c %q: %v", command, err)
	}
	t.Logf("sh -c %q: %v %s", command, c.ProcessState, bytes.TrimSpace(out.Bytes()))
	return uint32(c.Process.Pid), c.ProcessState.ExitCode()
}

func by(pid uint32, kind event.Kind) func(event.Event) bool {
	return func(ev event.Event) bool { return ev.Kind == kind && ev.Proc.PID == pid }
}

// TestLive loads the programs into the running kernel and checks the events that
// harmless children cause. It is the only test of the verifier, the relocations
// and the hooks.
func TestLive(t *testing.T) {
	r := startLive(t)
	self := uint32(os.Getpid())
	// The directory has to be one the kernel program watches.
	dir, err := os.MkdirTemp("/tmp", "syscadence-live-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	t.Run("shell", func(t *testing.T) {
		const command = "echo one | cat; exit 3"
		before := time.Now()
		pid, code := runShell(t, command)
		if code != 3 {
			t.Fatalf("exit code %d", code)
		}
		ev := r.wait(t, "exec of the shell", by(pid, event.KindExec))
		p := ev.Proc
		if !slices.Equal(p.Argv, []string{"sh", "-c", command}) || p.ArgvTruncated {
			t.Errorf("argv %q, truncated %v", p.Argv, p.ArgvTruncated)
		}
		if p.PPID != self || p.SID != pid || p.Name() != "sh" {
			t.Errorf("parent %d (want %d), session %d (want %d), exe %q", p.PPID, self, p.SID, pid, p.Exe)
		}
		if !slices.Equal(p.Stdio, []string{"null", "pipe", "pipe"}) || p.TTY == nil || *p.TTY {
			t.Errorf("stdio %q, tty %v", p.Stdio, p.TTY)
		}
		if p.UID == nil || *p.UID != 0 {
			t.Errorf("uid %v", p.UID)
		}
		if d := p.Start.Sub(before); d < -time.Second || d > 5*time.Second {
			t.Errorf("start time is off by %v", d)
		}
		end := r.wait(t, "exit of the shell", by(pid, event.KindExit))
		if end.Exit != nil && (end.Exit.Code != 3 || end.Exit.Signal != 0) {
			t.Errorf("exit %+v", *end.Exit)
		}
		if !end.Proc.Start.Equal(p.Start) {
			t.Errorf("start time changed from %v to %v", p.Start, end.Proc.Start)
		}
		fork := r.wait(t, "fork of the shell", by(pid, event.KindFork))
		if fork.Proc.PPID != self {
			t.Errorf("fork: parent %d, want %d", fork.Proc.PPID, self)
		}
		r.wait(t, "cat as a child of the shell", func(ev event.Event) bool {
			return ev.Kind == event.KindExec && ev.Proc.PPID == pid && ev.Proc.Name() == "cat"
		})
	})

	t.Run("signalled exit", func(t *testing.T) {
		pid, _ := runShell(t, "kill -TERM $$")
		if ev := r.wait(t, "exit by signal", by(pid, event.KindExit)); ev.Exit != nil && ev.Exit.Signal != 15 {
			t.Errorf("exit %+v", *ev.Exit)
		}
		if ev := r.wait(t, "signal", by(pid, event.KindSignal)); ev.Signal != nil && (ev.Signal.Number != 15 || ev.Signal.TargetPID != pid) {
			t.Errorf("signal %+v", *ev.Signal)
		}
	})

	t.Run("long command", func(t *testing.T) {
		text := ": " + strings.Repeat("a", 6000)
		pid, _ := runShell(t, text)
		if p := r.wait(t, "exec", by(pid, event.KindExec)).Proc; len(p.Argv) != 3 || p.Argv[2] != text {
			t.Errorf("%d arguments, truncated %v", len(p.Argv), p.ArgvTruncated)
		}
	})

	t.Run("files", func(t *testing.T) {
		secret := filepath.Join(dir, ".aws", "credentials")
		if err := os.MkdirAll(filepath.Dir(secret), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(secret, []byte("# empty on purpose\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dropped, marked := filepath.Join(dir, "out_0011aabb.txt"), filepath.Join(dir, "marked")
		runShell(t, fmt.Sprintf("cat %s; echo x > %s; rm -f %s; : > %s; chmod 4755 %s", secret, dropped, dropped, marked, marked))

		file := func(kind event.Kind, path string) func(event.Event) bool {
			return func(ev event.Event) bool { return ev.Kind == kind && ev.File.Path == path }
		}
		if ev := r.wait(t, "secret opened", file(event.KindOpen, secret)); ev.File != nil && (ev.File.Write || ev.Proc.Name() != "cat") {
			t.Errorf("open: %+v by %q", *ev.File, ev.Proc.Name())
		}
		if ev := r.wait(t, "file created in /tmp", file(event.KindOpen, dropped)); ev.File != nil && !(ev.File.Create && ev.File.Write) {
			t.Errorf("create: %+v", *ev.File)
		}
		r.wait(t, "file removed", file(event.KindUnlink, dropped))
		if ev := r.wait(t, "setuid bit", file(event.KindChmod, marked)); ev.File != nil && ev.File.Mode != 0o4755 {
			t.Errorf("chmod: %+v", *ev.File)
		}
	})

	// Each CPU has its own scratch buffer and its own hook state. A process that
	// is pinned to one of them shows whether that CPU reports at all.
	t.Run("every cpu", func(t *testing.T) {
		var allowed unix.CPUSet
		if err := unix.SchedGetaffinity(0, &allowed); err != nil {
			t.Fatal(err)
		}
		for cpu := range 64 {
			if !allowed.IsSet(cpu) {
				continue
			}
			for _, how := range []string{"create", "secret"} {
				name := filepath.Join(dir, fmt.Sprintf("cpu%d_%s.txt", cpu, how))
				command := "echo x > " + name
				if how == "secret" {
					name = filepath.Join(dir, fmt.Sprintf("cpu%d", cpu), ".aws", "credentials")
					command = "cat " + name + " 2>/dev/null; true" // a failed open counts too
				}
				if out, err := exec.Command("taskset", "-c", strconv.Itoa(cpu), "sh", "-c", command).CombinedOutput(); err != nil {
					t.Fatalf("taskset: %v %s", err, out)
				}
				deadline := time.Now().Add(3 * time.Second)
				for {
					if _, ok := r.find(func(ev event.Event) bool { return ev.Kind == event.KindOpen && ev.File.Path == name }); ok {
						t.Logf("cpu %d %s: seen", cpu, how)
						break
					}
					if time.Now().After(deadline) {
						t.Errorf("cpu %d %s: no event", cpu, how)
						break
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
		}
	})

	t.Run("connect", func(t *testing.T) {
		for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
			l, err := net.Listen("tcp", address)
			if err != nil {
				t.Logf("%s: %v", address, err) // hosts without IPv6
				continue
			}
			to := l.Addr().(*net.TCPAddr)
			c, err := net.Dial("tcp", to.String())
			if err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
			_ = l.Close()
			r.wait(t, "connect to "+to.String(), func(ev event.Event) bool {
				return ev.Kind == event.KindConnect && ev.Proc.PID == self && ev.Net.Proto == "tcp" &&
					ev.Net.DstPort == uint16(to.Port) && ev.Net.DstIP == to.IP.String()
			})
		}
	})

	t.Run("own oom_score_adj", func(t *testing.T) {
		pid, _ := runShell(t, "read adj </proc/self/oom_score_adj; echo $((adj + 1)) >/proc/self/oom_score_adj; exec true")
		ev := r.wait(t, "oom_adj", by(pid, event.KindOOMAdj))
		if o := ev.OOMAdj; o != nil && (o.TargetPID != pid || o.Previous == nil || o.Value != *o.Previous+1) {
			t.Errorf("target %d (want %d), value %d, previous %v", o.TargetPID, pid, o.Value, o.Previous)
		}
		r.wait(t, "second program in the same PID", func(ev event.Event) bool {
			return ev.Kind == event.KindExec && ev.Proc.PID == pid && ev.Proc.Name() == "true"
		})
	})

	t.Run("sweep", func(t *testing.T) {
		runShell(t, "cat /proc/[0-9]*/cmdline >/dev/null 2>&1; true")
		ev := r.wait(t, "sweep", func(ev event.Event) bool { return ev.Kind == event.KindSweep && ev.Proc.Name() == "cat" })
		if s := ev.Sweep; s != nil && (s.File != "cmdline" || s.Targets < 8) {
			t.Errorf("sweep: %+v", *s)
		}
		if ev, ok := r.find(func(ev event.Event) bool {
			return ev.Kind == event.KindOpen && strings.HasPrefix(ev.File.Path, "/proc/")
		}); ok {
			t.Errorf("an open below /proc was sent on its own: %s", ev.File.Path)
		}
	})

	t.Run("landlock", func(t *testing.T) {
		if r.missing("sandbox") {
			t.Skip("this kernel has no landlock tracepoint")
		}
		// An invalid descriptor: the call fails and restricts nothing.
		const landlockRestrictSelf = 446
		_, _, errno := syscall.Syscall(landlockRestrictSelf, ^uintptr(0), 0, 0)
		t.Logf("landlock_restrict_self(-1): %v", errno)
		r.wait(t, "sandbox", by(self, event.KindSandbox))
	})
}
