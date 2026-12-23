package sensor

import (
	"testing"

	"github.com/theHabesa1/syscadence/internal/engine"
)

// The signals below exist only because of fields that this sensor adds: a shell
// that entered a container from outside, a sandbox set up in the same PID, the
// previous oom_score_adj and the /proc sweep. The test sends raw records through
// the decoder and the engine, as Run does, and checks that nothing is lost in
// between.
func TestRecordsReachTheEngine(t *testing.T) {
	cfg := engine.DefaultConfig()
	cfg.HostRole = "server"
	cfg.ReportAgentActivity = true
	e, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d := testDecoder(nil)
	const second = uint64(1e9)
	now, pid := 1000*second, uint32(5000)
	seen := map[string]bool{}
	sessions := map[string]bool{}
	send := func(b raw) {
		now += second / 100
		ev, ok, err := d.decode(b.u64(offTime, now))
		if err != nil || !ok {
			t.Fatalf("decode: ok=%v err=%v", ok, err)
		}
		for _, v := range append(e.Process(ev), e.Tick(ev.Time)...) {
			sessions[v.SessionID] = true
			for _, id := range v.SignalIDs() {
				seen[id] = true
			}
		}
	}
	// fork returns a new process whose parent is given.
	type proc struct {
		pid   uint32
		start uint64
	}
	fork := func(parent proc) proc {
		pid++
		p := proc{pid, now + second/100}
		send(newRaw(recFork, headerSize).proc(p.pid, parent.pid, p.start, parent.start).str(offComm, "runc:[2:INIT]"))
		return p
	}
	const hostNS, innerNS = 10, 20
	pipes := [3]uint16{modeChar | 0o666, modeFIFO, modeFIFO}
	devices := [3]uint32{1<<20 | 3, 0, 0}

	shim := proc{200, second}
	send(execRaw("/usr/bin/containerd-shim-runc-v2", "containerd-shim-runc-v2").proc(200, 1, second, 1))
	for i, command := range []string{
		"id; uname -a", "ip addr show 2>&1 | head -20", "nmap -sV -p- 192.0.2.10 2>&1 | tail -40", "cat /etc/os-release",
		"ffuf -u http://192.0.2.10/FUZZ -w words.txt 2>&1 | head -50", "curl -s http://192.0.2.10/login | head -30",
		"sqlmap -u 'http://192.0.2.10/item?id=1' --batch 2>&1 | tail -30", "ls -la /opt", "find / -perm -4000 2>/dev/null | head",
		"netstat -tlnp", "hydra -l admin -P words.txt 192.0.2.10 ssh 2>&1 | tail -5", "whoami && hostname",
	} {
		runtime := fork(shim)
		send(execRaw("/usr/bin/runc", "runc", "exec", "web").proc(runtime.pid, 200, runtime.start, second))
		stage := fork(runtime)
		send(execRaw("/proc/self/fd/6", "runc", "init").proc(stage.pid, runtime.pid, stage.start, runtime.start))
		inner := fork(stage)
		id := func(b raw) raw { return b.proc(inner.pid, runtime.pid, inner.start, runtime.start) }
		shell := func(args ...string) raw {
			return id(execRaw("/bin/sh", args...)).stdio(pipes, devices).
				namespaces(innerNS, hostNS, 40+uint32(i)).str(offCgroup, "docker-"+hexA+".scope")
		}
		if i%2 == 0 {
			send(id(pairRaw(recLandlock, 0, 0)))
		} else {
			send(shell("sh", "-c", "raise the value, then exec sh -c \"$0\"", command))
			send(id(pairRaw(recOOMAdj, inner.pid, 1).u16(offOOMAdj, 1)))
		}
		send(shell("sh", "-c", command))
		if i%4 == 3 {
			send(id(pairRaw(recSweep, 1, 64)))
			for target := range uint32(4) {
				send(id(pairRaw(recSignal, 900+target, 9)))
			}
		}
		now += second
		send(id(pairRaw(recExit, 0, 0)))
		now += 9 * second
	}
	for _, want := range []string{
		"agent.injected_exec", "agent.sandbox_exec", "agent.oom_tag", "agent.proc_sweep", "agent.captured_stdio", "offense.tool_fanout",
	} {
		if !seen[want] {
			t.Errorf("no %s; got %v", want, seen)
		}
	}
	if len(sessions) != 1 {
		t.Errorf("the commands of one container ended up in %d sessions", len(sessions))
	}
}
