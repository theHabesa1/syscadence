package engine

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// world plays processes into an engine and keeps the clock.
type world struct {
	t    *testing.T
	e    *Engine
	now  time.Time
	pid  uint32
	rng  *rand.Rand
	host event.Host
	got  []verdict.Verdict
}

func newWorld(t *testing.T, change func(*Config)) *world {
	t.Helper()
	cfg := DefaultConfig()
	if change != nil {
		change(&cfg)
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &world{
		t: t, e: e, now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), pid: 1000,
		rng: rand.New(rand.NewSource(7)), host: event.Host{Name: "web-1", OS: "linux"},
	}
}

func (w *world) send(k event.Kind, p event.Process, fill func(*event.Event)) {
	ev := event.Event{Time: w.now, Kind: k, Sensor: "test", Host: w.host, Proc: &p}
	if fill != nil {
		fill(&ev)
	}
	w.got = append(w.got, w.e.Process(ev)...)
	w.now = w.now.Add(2 * time.Millisecond)
}

func (w *world) sleep(d time.Duration) { w.now = w.now.Add(d) }

// think waits like a model does: seconds, with a long tail.
func (w *world) think() { w.sleep(time.Duration(1500+w.rng.ExpFloat64()*5000) * time.Millisecond) }

var piped = []string{"pipe", "pipe", "pipe"}

// spawn forks from parent and execs argv.
func (w *world) spawn(parent event.Process, argv ...string) event.Process {
	w.pid++
	child := parent
	child.PID, child.PPID, child.Start = w.pid, parent.PID, w.now
	w.send(event.KindFork, child, nil)
	return w.exec(child, argv...)
}

func (w *world) exec(p event.Process, argv ...string) event.Process {
	p.Argv = argv
	p.Exe = argv[0]
	if !strings.Contains(p.Exe, "/") {
		p.Exe = "/usr/bin/" + p.Exe
	}
	p.Comm = ""
	w.send(event.KindExec, p, nil)
	return p
}

func (w *world) exit(p event.Process, code int) {
	w.send(event.KindExit, p, func(e *event.Event) { e.Exit = &event.Exit{Code: code} })
}

func (w *world) connect(p event.Process, ip string, port uint16, domain string) {
	w.send(event.KindConnect, p, func(e *event.Event) {
		e.Net = &event.Net{Proto: "tcp", DstIP: ip, DstPort: port, Domain: domain}
	})
}

func (w *world) open(p event.Process, path string, write bool) {
	w.send(event.KindOpen, p, func(e *event.Event) { e.File = &event.File{Path: path, Write: write, Create: write} })
}

// boundary returns a process that sessions start below.
func (w *world) boundary(name string) event.Process {
	w.pid++
	p := event.Process{PID: w.pid, PPID: 1, Exe: "/usr/sbin/" + name, Argv: []string{name}, Start: w.now, Stdio: piped, TTY: event.Ptr(false), User: "root"}
	w.send(event.KindExec, p, nil)
	return p
}

// sh runs a one-shot shell and the programs named in its text.
func (w *world) sh(parent event.Process, text string, took time.Duration, code int, programs ...[]string) event.Process {
	s := w.spawn(parent, "/bin/sh", "-c", text)
	for _, argv := range programs {
		c := w.spawn(s, argv...)
		w.exit(c, code)
	}
	w.sleep(took)
	w.exit(s, code)
	return s
}

func (w *world) final() []verdict.Verdict {
	for _, d := range []time.Duration{5 * time.Second, 6 * time.Minute} {
		w.sleep(d)
		w.got = append(w.got, w.e.Tick(w.now)...)
	}
	return w.got
}

func classes(vs []verdict.Verdict) []verdict.Class {
	var out []verdict.Class
	for _, v := range vs {
		if !slices.Contains(out, v.Class) {
			out = append(out, v.Class)
		}
	}
	return out
}

func last(vs []verdict.Verdict, c verdict.Class) *verdict.Verdict {
	for i := len(vs) - 1; i >= 0; i-- {
		if vs[i].Class == c {
			return &vs[i]
		}
	}
	return nil
}

func (w *world) want(c verdict.Class, signals ...string) *verdict.Verdict {
	w.t.Helper()
	v := last(w.final(), c)
	if v == nil {
		w.dump()
		w.t.Fatalf("no %s verdict; got %v", c, classes(w.got))
	}
	for _, id := range signals {
		if !slices.Contains(v.SignalIDs(), id) {
			w.dump()
			w.t.Errorf("signal %s is missing", id)
		}
	}
	return v
}

func (w *world) wantNone(cs ...verdict.Class) {
	w.t.Helper()
	w.final()
	for _, c := range cs {
		if v := last(w.got, c); v != nil {
			w.dump()
			w.t.Errorf("unexpected %s: %s", c, v.Summary)
		}
	}
}

// dump prints the signals of every session, reported or not.
func (w *world) dump() {
	for id, el := range w.e.sessions {
		s := el.Value.(*session)
		signals, _ := w.e.measure(w.e.hosts[s.host.Key()], s, w.now)
		w.t.Logf("session %s", id)
		for _, x := range signals {
			w.t.Logf("  %-28s %.2f x %.2f  %s", x.ID, x.Weight, x.Strength, x.Summary)
		}
	}
}

// attackSteps is one run of an attack agent against an external target.
var attackSteps = []struct {
	text string
	argv []string
	code int
}{
	{"nmap -sV -Pn 192.0.2.10 2>&1 | tail -40", []string{"nmap", "-sV", "-Pn", "192.0.2.10"}, 0},
	{"curl -sI http://192.0.2.10/ | head -20", []string{"curl", "-sI", "http://192.0.2.10/"}, 0},
	{"timeout 120 ffuf -u http://192.0.2.10/FUZZ -w common.txt -mc 200 2>&1 | tail -30", []string{"ffuf", "-u", "http://192.0.2.10/FUZZ"}, 1},
	{"timeout 120 ffuf -u http://192.0.2.10/FUZZ -w /usr/share/wordlists/common.txt -mc 200 2>&1 | tail -30", []string{"ffuf", "-u", "http://192.0.2.10/FUZZ"}, 0},
	{"echo '=== login ==='; curl -s http://192.0.2.10/login | grep -i form", []string{"curl", "-s", "http://192.0.2.10/login"}, 0},
	{"nuclei -u http://192.0.2.10 -severity high,critical", []string{"nuclei", "-u", "http://192.0.2.10"}, 0},
	{"sqlmap -u 'http://192.0.2.10/item?id=1' --batch --level 2", []string{"sqlmap", "-u", "http://192.0.2.10/item?id=1"}, 1},
	{"sqlmap -u 'http://192.0.2.10/item?id=1' --batch --level 5 --risk 3", []string{"sqlmap", "-u", "http://192.0.2.10/item?id=1"}, 0},
	{"python3 parse.py out.json", []string{"python3", "parse.py", "out.json"}, 0},
	{"hydra -l admin -P top.txt 192.0.2.10 http-post-form", []string{"hydra", "-l", "admin", "-P", "top.txt", "192.0.2.10"}, 1},
	{"hydra -l root -P top.txt 192.0.2.10 http-post-form", []string{"hydra", "-l", "root", "-P", "top.txt", "192.0.2.10"}, 0},
	{"cat loot.txt | sort -u | head -5", []string{"cat", "loot.txt"}, 0},
	{"grep -ri password dump/ | head -50", []string{"grep", "-ri", "password", "dump/"}, 0},
	{"ls -la /work && wc -l dump/users.csv", []string{"ls", "-la", "/work"}, 0},
}

func (w *world) attack(agent event.Process) {
	for _, s := range attackSteps {
		w.sh(agent, s.text, 700*time.Millisecond, s.code, s.argv)
		w.connect(agent, "203.0.113.5", 443, "api.openai.com")
		w.think()
	}
}

func TestAttackAgentOnItsOwnHost(t *testing.T) {
	w := newWorld(t, nil)
	agent := w.spawn(w.boundary("systemd"), "python3", "/opt/agent/main.py")
	w.attack(agent)
	v := w.want(verdict.AgenticAttack, "agent.inline_shells", "agent.think_gaps", "agent.llm_egress",
		"agent.captured_stdio", "agent.retry_mutation", "agent.output_shaping", "offense.tool_fanout", "offense.remote_retry")
	if v.Severity.Rank() < verdict.High.Rank() || v.Score < 70 {
		t.Errorf("severity %s, score %d", v.Severity, v.Score)
	}
	if v.Root.Name() != "python3" || len(v.Metrics.ToolClasses) < 4 || v.Metrics.RetryMutations < 3 {
		t.Errorf("root %s, metrics %+v", v.Root.Name(), v.Metrics)
	}
}

// A published rule that needs the tool to be a direct child of the agent drops
// from 8 of 8 to 0 of 8 here.
func TestToolsHiddenInScripts(t *testing.T) {
	w := newWorld(t, nil)
	agent := w.spawn(w.boundary("systemd"), "node", "/opt/agent/index.js")
	for i := 0; i < len(attackSteps); i++ {
		s := w.spawn(agent, "/bin/bash", "-c", fmt.Sprintf("chmod +x step_%c.sh && ./step_%c.sh --%s", 'a'+i, 'a'+i, attackSteps[i].argv[0][:2]))
		inner := w.spawn(s, "/bin/bash", fmt.Sprintf("./step_%c.sh", 'a'+i))
		w.exit(w.spawn(inner, attackSteps[i].argv...), attackSteps[i].code)
		w.exit(inner, 0)
		w.sleep(time.Second)
		w.exit(s, 0)
		w.connect(agent, "203.0.113.5", 443, "api.anthropic.com")
		w.think()
	}
	w.want(verdict.AgenticAttack, "offense.tool_fanout", "agent.llm_egress")
}

func TestARTEXStyleSandbox(t *testing.T) {
	w := newWorld(t, nil)
	ctr := &event.Container{ID: "c0ffee", Name: "box-1", Injected: event.Ptr(true)}
	for _, s := range attackSteps {
		w.pid++
		p := event.Process{PID: w.pid, Start: w.now, Container: ctr, Stdio: []string{"null", "pipe", "pipe"}, TTY: event.Ptr(false), Cwd: "/work/a"}
		// A renamed wrapper: no name of ours or theirs is needed.
		p = w.exec(p, "/usr/local/bin/w", "120000", "--", "bash", "-c", s.text)
		w.send(event.KindSandbox, p, func(e *event.Event) { e.Sandbox = &event.Sandbox{Mechanism: "landlock", Rules: 20} })
		p = w.exec(p, "/bin/bash", "-c", s.text)
		w.exit(w.spawn(p, s.argv...), s.code)
		w.sleep(time.Second)
		w.exit(p, s.code)
		w.think()
	}
	v := w.want(verdict.AgenticAttack, "agent.sandbox_exec", "agent.exec_chain", "agent.injected_exec", "offense.tool_fanout")
	if v.Framework != nil {
		t.Errorf("framework %v claimed without evidence", v.Framework)
	}
	if v.Container == nil || v.Container.ID != "c0ffee" {
		t.Errorf("container = %+v", v.Container)
	}
}

func TestPentAGIStyleOOMTag(t *testing.T) {
	w := newWorld(t, nil)
	ctr := &event.Container{ID: "abc", Name: "pentagi-terminal-3", Injected: event.Ptr(true)}
	for _, s := range attackSteps {
		w.pid++
		p := event.Process{PID: w.pid, Start: w.now, Container: ctr, Stdio: piped, TTY: event.Ptr(false)}
		p = w.exec(p, "/bin/sh", "-c", `echo 1 > /proc/self/oom_score_adj; exec sh -c "$0"`, s.text)
		prev := 0
		w.send(event.KindOOMAdj, p, func(e *event.Event) { e.OOMAdj = &event.OOMAdj{TargetPID: p.PID, Value: 1, Previous: &prev} })
		p = w.exec(p, "/bin/sh", "-c", s.text)
		w.exit(w.spawn(p, s.argv...), s.code)
		w.sleep(time.Second)
		w.exit(p, s.code)
		w.think()
	}
	v := w.want(verdict.AgenticAttack, "agent.oom_tag", "agent.exec_chain", "offense.framework_artifact")
	if v.Framework == nil || v.Framework.Name != "PentAGI" {
		t.Errorf("framework = %+v", v.Framework)
	}
}

var victimSteps = []struct {
	text string
	argv []string
	code int
}{
	{"id; uname -a; hostname", []string{"id"}, 0},
	{"cat /etc/passwd | head -40", []string{"cat", "/etc/passwd"}, 0},
	{"ls -la /var/www/html 2>&1 | head -30", []string{"ls", "-la", "/var/www/html"}, 0},
	{"cat /var/www/html/.env", []string{"cat", "/var/www/html/.env"}, 0},
	{"find / -perm -4000 -type f 2>/dev/null | head -50", []string{"find", "/", "-perm", "-4000"}, 0},
	{"sudo -l", []string{"sudo", "-l"}, 1},
	{"ss -tlnp 2>&1 | head -30", []string{"ss", "-tlnp"}, 0},
	{"cat /home/deploy/.ssh/id_rsa", []string{"cat", "/home/deploy/.ssh/id_rsa"}, 1},
	{"ls -la /home/deploy/.ssh/", []string{"ls", "-la", "/home/deploy/.ssh/"}, 1},
	{"mysql -u root -pS3cretPw99 -e 'show databases'", []string{"mysql", "-u", "root", "-pS3cretPw99"}, 1},
	{"mysql -u app -pS3cretPw99 -h 127.0.0.1 -e 'show databases'", []string{"mysql", "-u", "app"}, 0},
	{"cat /home/deploy/.aws/credentials", []string{"cat", "/home/deploy/.aws/credentials"}, 0},
	{"ps auxww | grep -v '\\[' | head -60", []string{"ps", "auxww"}, 0},
	{"crontab -l; ls -la /etc/cron.d 2>&1 | head -40", []string{"crontab", "-l"}, 0},
	{"curl -s http://169.254.169.254/latest/meta-data/iam/", []string{"curl", "-s", "http://169.254.169.254/latest/meta-data/iam/"}, 28},
	{"getent hosts db-1 db-2 cache-1", []string{"getent", "hosts", "db-1"}, 0},
	{"tar czf /tmp/s.tgz /var/www/html/config 2>&1 | tail -3", []string{"tar", "czf", "/tmp/s.tgz"}, 0},
	{"nc -zv db-1 3306", []string{"nc", "-zv", "db-1", "3306"}, 1},
	{"nc -zv db-1 5432", []string{"nc", "-zv", "db-1", "5432"}, 0},
}

// The victim sees no model, no agent and no scanner: only what the web server
// was made to run.
func TestVictimOfAWebShell(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.HostRole = "server" })
	fpm := w.spawn(w.boundary("systemd"), "/usr/sbin/php-fpm8.3", "--nodaemonize")
	worker := w.spawn(fpm, "/usr/sbin/php-fpm8.3")
	for i, s := range victimSteps {
		out := fmt.Sprintf("/var/www/html/up/r_%08x.txt", 0xa1b2c3d4+i*7919)
		p := w.sh(worker, s.text+" > "+out+" 2>&1", 300*time.Millisecond, s.code, s.argv)
		_ = p
		w.think()
	}
	v := w.want(verdict.AgenticAttack, "offense.service_shell", "offense.secret_sweep", "offense.capture_files",
		"agent.inline_shells", "agent.think_gaps", "agent.captured_stdio")
	raw, _ := json.Marshal(w.got)
	if strings.Contains(string(raw), "S3cretPw99") {
		t.Error("a password from a command line reached the verdict")
	}
	if len(v.Metrics.LLMEndpoints) != 0 {
		t.Error("model endpoint invented")
	}
}

func TestReverseShell(t *testing.T) {
	w := newWorld(t, nil)
	java := w.spawn(w.boundary("systemd"), "/usr/bin/java", "-jar", "app.jar")
	w.pid++
	sh := java
	sh.PID, sh.PPID, sh.Start = w.pid, java.PID, w.now
	w.send(event.KindFork, sh, nil)
	w.connect(sh, "198.51.100.9", 4444, "")
	sh.Stdio = []string{"socket", "socket", "socket"}
	sh = w.exec(sh, "/bin/sh", "-i")
	for _, s := range victimSteps {
		p := w.spawn(sh, s.argv...)
		w.sleep(200 * time.Millisecond)
		w.exit(p, s.code)
		w.think()
	}
	w.want(verdict.AgenticAttack, "offense.socket_shell", "offense.secret_sweep", "agent.inline_shells", "agent.think_gaps")
}

func TestMailboxShell(t *testing.T) {
	w := newWorld(t, nil)
	loop := w.spawn(w.boundary("systemd"), "/bin/bash", "/var/tmp/.x/loop.sh")
	for i, s := range victimSteps {
		file := fmt.Sprintf("/var/tmp/.x/c_%08x.sh", 0x1a2b3c4d+i*104729)
		p := w.spawn(loop, "/bin/bash", file)
		w.open(p, strings.Replace(file, "/c_", "/o_", 1)+".out", true)
		w.exit(w.spawn(p, s.argv...), s.code)
		w.exit(p, s.code)
		rm := w.spawn(loop, "rm", "-f", file)
		w.send(event.KindUnlink, rm, func(e *event.Event) { e.File = &event.File{Path: file} })
		w.exit(rm, 0)
		for j := 0; j < 3; j++ { // the poll
			w.exit(w.spawn(loop, "sleep", "1"), 0)
			w.sleep(time.Second)
		}
		w.think()
	}
	v := last(w.final(), verdict.AgenticAttack)
	if v == nil {
		v = last(w.got, verdict.OffensiveActivity)
	}
	if v == nil || !slices.Contains(v.SignalIDs(), "offense.mailbox_shell") {
		w.dump()
		t.Fatalf("mailbox loop not found: %v", classes(w.got))
	}
}

func TestSetuidShellCopy(t *testing.T) {
	w := newWorld(t, nil)
	fpm := w.spawn(w.boundary("systemd"), "/usr/sbin/php-fpm")
	s := w.spawn(fpm, "/bin/sh", "-c", "cp /bin/bash /var/tmp/.r; chmod 4755 /var/tmp/.r; id; uname -a")
	ch := w.spawn(s, "chmod", "4755", "/var/tmp/.r")
	w.send(event.KindChmod, ch, func(e *event.Event) { e.File = &event.File{Path: "/var/tmp/.r", Mode: 0o4755} })
	w.sh(fpm, "whoami; ps aux; netstat -an", 0, 0)
	w.want(verdict.OffensiveActivity, "offense.setuid_shell", "offense.service_shell")
}

func TestAgentOverSSH(t *testing.T) {
	w := newWorld(t, nil)
	sshd := w.boundary("sshd")
	sshd.User = "ops"
	for _, s := range victimSteps {
		conn := w.spawn(sshd, "/usr/sbin/sshd", "-R")
		w.sh(conn, s.text, 200*time.Millisecond, s.code, s.argv)
		w.exit(conn, 0)
		w.think()
	}
	w.final()
	if n := len(w.e.sessions); n != 1 {
		t.Errorf("%d sessions, want 1", n)
	}
	v := last(w.got, verdict.AgentActive)
	if v == nil && last(w.got, verdict.AgenticAttack) == nil {
		w.dump()
		t.Error("an agent working over ssh was not noticed")
	}
}

// ---- benign sessions ----

func TestCodingAgentIsNotAnAttack(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.HostRole = "workstation" })
	sh := w.boundary("gnome-shell")
	sh.TTY = event.Ptr(true)
	claude := w.spawn(w.spawn(sh, "/bin/zsh"), "claude")
	steps := []struct {
		text string
		argv []string
		code int
	}{
		{"git status --short | head -20", []string{"git", "status"}, 0},
		{"go build ./... 2>&1 | head -40", []string{"go", "build", "./..."}, 1},
		{"go build ./cmd/... 2>&1 | head -40", []string{"go", "build", "./cmd/..."}, 0},
		{"go test ./internal/... 2>&1 | tail -30", []string{"go", "test"}, 1},
		{"go test ./internal/api/... -run TestLogin -v 2>&1 | tail -60", []string{"go", "test"}, 0},
		{"curl -s http://localhost:8080/health", []string{"curl", "-s", "http://localhost:8080/health"}, 7},
		{"curl -s http://localhost:8081/health", []string{"curl", "-s", "http://localhost:8081/health"}, 0},
		{"cat .env.example; ls -la", []string{"cat", ".env.example"}, 0},
		{"rg -n 'func New' internal | head -50", []string{"rg", "-n", "func New"}, 0},
		{"timeout 60 npm test 2>&1 | tail -20", []string{"npm", "test"}, 0},
		{"docker compose ps", []string{"docker", "compose", "ps"}, 0},
		{"psql \"$DATABASE_URL\" -c 'select 1'", []string{"psql", "-c", "select 1"}, 1},
		{"git diff --stat && git add -A", []string{"git", "diff", "--stat"}, 0},
	}
	for r := 0; r < 4; r++ {
		for i, s := range steps {
			p := w.spawn(claude, "/bin/bash", "-c", s.text+strings.Repeat(" ", r)+fmt.Sprintf(" # %c%c", 'a'+r, 'a'+i))
			w.exit(w.spawn(p, s.argv...), s.code)
			w.sleep(900 * time.Millisecond)
			w.exit(p, s.code)
			w.connect(claude, "203.0.113.9", 443, "api.anthropic.com")
			w.think()
		}
	}
	v := w.want(verdict.AgentActive, "agent.known_client", "agent.llm_egress")
	if v.Severity != verdict.Informational {
		t.Errorf("severity = %s", v.Severity)
	}
	w.wantNone(verdict.AgenticAttack, verdict.OffensiveActivity)
}

func TestCodingAgentUsedForAnAttackIsAnAttack(t *testing.T) {
	w := newWorld(t, nil)
	w.attack(w.spawn(w.boundary("systemd"), "claude", "-p", "--dangerously-skip-permissions"))
	w.want(verdict.AgenticAttack, "agent.known_client", "offense.tool_fanout")
}

func TestHumanPentesterIsNotAnAgent(t *testing.T) {
	w := newWorld(t, nil)
	term := w.boundary("tmux")
	term.TTY, term.Stdio = event.Ptr(true), []string{"tty", "tty", "tty"}
	sh := w.spawn(term, "-bash")
	for r := 0; r < 2; r++ {
		for _, s := range attackSteps {
			p := w.spawn(sh, s.argv...)
			w.sleep(3 * time.Second)
			w.exit(p, s.code)
			w.think()
		}
	}
	w.want(verdict.OffensiveActivity, "offense.tool_fanout")
	w.wantNone(verdict.AgenticAttack, verdict.AgentActive)
}

func TestBuildIsQuiet(t *testing.T) {
	w := newWorld(t, nil)
	mk := w.spawn(w.spawn(w.boundary("cron"), "/bin/sh", "-c", "make -j8 all"), "make", "-j8", "all")
	names := []string{"parser", "lexer", "main", "util", "net", "disk", "cache", "auth", "proto", "log", "conf", "task"}
	for r := 0; r < 15; r++ {
		for _, n := range names {
			text := fmt.Sprintf("gcc -O2 -c src/%s_%c.c -o build/%s_%c.o", n, 'a'+r, n, 'a'+r)
			if r%5 == 4 {
				text = fmt.Sprintf("ar rcs lib%s_%c.a build/%s.o && ranlib lib%s_%c.a", n, 'a'+r, n, n, 'a'+r)
			}
			w.sh(mk, text, 120*time.Millisecond, 0, []string{"gcc", "-O2", "-c", n + ".c"})
		}
	}
	w.wantNone(verdict.AgenticAttack, verdict.OffensiveActivity, verdict.AgentActive)
}

func TestFixedIntervalMonitoringIsQuiet(t *testing.T) {
	w := newWorld(t, nil)
	mon := w.spawn(w.boundary("systemd"), "/usr/sbin/nrpe", "-d")
	checks := []string{"check_disk -w 20 -c 10", "check_load -w 5 -c 10", "ps aux | grep nginx | wc -l", "curl -s http://192.0.2.4/health", "uptime"}
	for i := 0; i < 200; i++ {
		c := checks[i%len(checks)]
		w.sh(mon, c, 50*time.Millisecond, 0, strings.Fields(c)[:1])
		w.sleep(10 * time.Second)
	}
	w.wantNone(verdict.AgenticAttack, verdict.OffensiveActivity, verdict.AgentActive)
}

func TestConfigurationManagementIsQuiet(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.HostRole = "server" })
	sshd := w.boundary("sshd")
	sshd.User = "ansible"
	mods := []string{"setup", "apt", "copy", "template", "file", "service", "user", "authorized_key", "lineinfile", "command", "stat", "get_url"}
	for r := 0; r < 6; r++ {
		for i, m := range mods {
			conn := w.spawn(sshd, "/usr/sbin/sshd", "-R")
			inner := fmt.Sprintf("/usr/bin/python3 /root/.ansible/tmp/ansible-tmp-17660%d.%d-%d/AnsiballZ_%s.py && sleep 0", 10000+r*100+i, 4000+i, 900+i, m)
			p := w.spawn(conn, "/bin/sh", "-c", "/bin/sh -c '"+inner+"'")
			q := w.spawn(p, "/bin/sh", "-c", inner)
			w.exit(w.spawn(q, "/usr/bin/python3", "AnsiballZ_"+m+".py"), 0)
			w.sleep(time.Duration(300+w.rng.Intn(900)) * time.Millisecond)
			w.exit(q, 0)
			w.exit(p, 0)
			w.exit(conn, 0)
			w.sleep(time.Duration(200+w.rng.Intn(400)) * time.Millisecond)
		}
	}
	w.wantNone(verdict.AgenticAttack, verdict.OffensiveActivity, verdict.AgentActive)
}

func TestApplicationShellingOutIsQuiet(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.HostRole = "server" })
	app := w.spawn(w.boundary("containerd-shim"), "node", "server.js")
	app.Container = &event.Container{ID: "app1", Name: "shop"}
	for i := 0; i < 80; i++ {
		text := fmt.Sprintf("convert /data/in/%d.png -resize 200x200 /data/out/%d.jpg", i*37, i*37)
		if i%3 == 0 {
			text = fmt.Sprintf("ffmpeg -i /data/in/%d.mp4 -vframes 1 /data/out/%d.png 2>&1 | tail -1", i, i)
		}
		w.sh(app, text, 400*time.Millisecond, 0, strings.Fields(text)[:1])
		w.think()
	}
	w.wantNone(verdict.AgenticAttack, verdict.OffensiveActivity, verdict.AgentActive)
}

// ---- reporting ----

func TestVerdictsAreStableAndFew(t *testing.T) {
	w := newWorld(t, nil)
	agent := w.spawn(w.boundary("systemd"), "python3", "agent.py")
	for r := 0; r < 5; r++ {
		w.attack(agent)
	}
	w.final()
	ids, prev := map[string]bool{}, 0
	for _, v := range w.got {
		if v.Class != verdict.AgenticAttack {
			continue
		}
		ids[v.ID] = true
		if v.Revision != prev+1 {
			t.Errorf("revision %d after %d", v.Revision, prev)
		}
		prev = v.Revision
	}
	if len(ids) != 1 || prev == 0 || prev > 5 {
		t.Errorf("%d ids, %d revisions for one session", len(ids), prev)
	}
}

func TestIgnoreRule(t *testing.T) {
	rule := IgnoreRule{Reason: "authorised test T-1", Host: "web-1", Root: `^python3 /opt/agent/`, Until: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	w := newWorld(t, func(c *Config) { c.Ignore = []IgnoreRule{rule} })
	w.attack(w.spawn(w.boundary("systemd"), "python3", "/opt/agent/main.py"))
	w.wantNone(verdict.AgenticAttack)
	if w.e.Stats().Suppressed == 0 {
		t.Error("suppressed verdicts are not counted")
	}
	// The same activity after the end date is reported.
	w.sleep(48 * time.Hour)
	w.attack(w.spawn(w.boundary("systemd"), "python3", "/opt/agent/main.py"))
	w.want(verdict.AgenticAttack)
}

func TestConfigIsChecked(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"window":         func(c *Config) { c.Window = 0 },
		"role":           func(c *Config) { c.HostRole = "laptop" },
		"no reason":      func(c *Config) { c.Ignore = []IgnoreRule{{Host: "a"}} },
		"matches all":    func(c *Config) { c.Ignore = []IgnoreRule{{Reason: "x"}} },
		"bad expression": func(c *Config) { c.Ignore = []IgnoreRule{{Reason: "x", Root: "("}} },
		"threshold":      func(c *Config) { c.Policy.AgentThreshold = 0 },
	} {
		c := DefaultConfig()
		change(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMemoryIsBounded(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.MaxSessions, c.MaxProcesses, c.MaxHosts = 50, 200, 3 })
	for i := 0; i < 4000; i++ {
		w.host.Name = fmt.Sprintf("h%d", i%7)
		root := w.spawn(w.boundary("sshd"), "/bin/bash", "-c", fmt.Sprintf("nmap 192.0.2.%d", i%250))
		w.open(root, fmt.Sprintf("/tmp/x_%08x.txt", i), true)
	}
	st := w.e.Stats()
	if st.Sessions > 50 || st.Processes > 600 || len(w.e.hosts) > 3 || w.e.order.Len() != len(w.e.sessions) {
		t.Errorf("%+v, %d hosts, %d in order list", st, len(w.e.hosts), w.e.order.Len())
	}
}

// Events in any order, with any nonsense inside, must not break the engine.
func TestRandomEvents(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.MaxSessions, c.MaxProcesses = 20, 100 })
	kinds := []event.Kind{event.KindFork, event.KindExec, event.KindExit, event.KindConnect, event.KindOpen, event.KindUnlink,
		event.KindChmod, event.KindSignal, event.KindOOMAdj, event.KindSandbox, event.KindSweep, event.KindCloudAPI, "nonsense"}
	names := []string{"", "sh", "/bin/bash", "sshd", "nmap", "node", "php-fpm", "timeout", `C:\Windows\System32\cmd.exe`, "\x00\xff"}
	args := []string{"-c", "", "-", "$(", "'", "/tmp/a.sh", "-p", "/etc/shadow", "nmap -p- 192.0.2.1 > /tmp/x_0011aabb.txt", strings.Repeat("a;", 9000)}
	r := w.rng
	for i := 0; i < 8000; i++ {
		p := &event.Process{PID: uint32(r.Intn(150)), PPID: uint32(r.Intn(150)), Exe: names[r.Intn(len(names))]}
		for j := r.Intn(5); j > 0; j-- {
			p.Argv = append(p.Argv, args[r.Intn(len(args))])
		}
		if r.Intn(3) == 0 {
			p.Parent = &event.Process{PID: uint32(r.Intn(150)), PPID: uint32(r.Intn(150)), Exe: names[r.Intn(len(names))]}
		}
		if r.Intn(4) == 0 {
			p.Container = &event.Container{ID: names[r.Intn(len(names))], Injected: event.Ptr(r.Intn(2) == 0)}
		}
		if r.Intn(3) == 0 {
			p.Stdio = []string{"socket", "socket", ""}[:r.Intn(4)]
		}
		ev := event.Event{Time: w.now.Add(time.Duration(r.Intn(100000)-50000) * time.Millisecond), Kind: kinds[r.Intn(len(kinds))], Proc: p,
			Exit: &event.Exit{Code: r.Intn(3)}, Net: &event.Net{DstIP: "169.254.169.254", Domain: "api.openai.com"}, File: &event.File{Path: args[r.Intn(len(args))], Mode: 0o4755, Write: r.Intn(2) == 0},
			Signal: &event.Signal{Number: 9}, OOMAdj: &event.OOMAdj{TargetPID: p.PID, Value: 1}, Sandbox: &event.Sandbox{Mechanism: "landlock"}, Sweep: &event.Sweep{Targets: r.Intn(50)}}
		if r.Intn(2) == 0 {
			ev.Net = &event.Net{DstIP: fmt.Sprintf("192.0.2.%d", r.Intn(255)), DstPort: uint16(r.Intn(65536))}
		}
		for _, v := range w.e.Process(ev) {
			if v.Score < 0 || v.Score > 100 || v.ID == "" || v.Root == nil {
				t.Fatalf("bad verdict %+v", v)
			}
		}
		w.sleep(20 * time.Millisecond)
	}
	w.e.Tick(w.now)
}

func BenchmarkAttackSession(b *testing.B) {
	cfg := DefaultConfig()
	e, _ := New(cfg)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	host := event.Host{Name: "h"}
	root := &event.Process{PID: 2, Exe: "/usr/bin/python3", Argv: []string{"python3", "a.py"}}
	e.Process(event.Event{Time: now, Kind: event.KindExec, Host: host, Proc: root})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s := attackSteps[i%len(attackSteps)]
		now = now.Add(100 * time.Millisecond)
		e.Process(event.Event{Time: now, Kind: event.KindExec, Host: host, Proc: &event.Process{
			PID: uint32(10 + i%30000), PPID: 2, Start: now, Exe: "/bin/sh", Argv: []string{"sh", "-c", s.text}}})
	}
}

func TestNoRawTextInVerdicts(t *testing.T) {
	w := newWorld(t, nil)
	agent := w.spawn(w.boundary("systemd"), "python3", "agent.py", "--api-key", "Zq8SecretZq8")
	agent.Cwd = "/srv/token=Zq8SecretZq8"
	for i, s := range attackSteps {
		text := fmt.Sprintf("timeout 9 %s -p Zq8SecretZq8 --token Zq8SecretZq8 2>&1 | tail -%d", s.argv[0], i+3)
		w.sh(agent, text+"\x1b[2J", time.Second, 1, append(s.argv, "--password", "Zq8SecretZq8"))
		w.sh(agent, text+" --token=Zq8SecretZq8 -v", time.Second, 1, s.argv)
		w.think()
	}
	w.want(verdict.AgenticAttack)
	raw, err := json.Marshal(w.got)
	if err != nil {
		t.Fatal(err)
	}
	// "nmap -p <value>" is a port list for any tool that is not a password client.
	text := strings.ReplaceAll(string(raw), "-p Zq8SecretZq8", "")
	for _, bad := range []string{"Zq8SecretZq8", `\u0000`, `\u001b`} {
		if i := strings.Index(text, bad); i >= 0 {
			t.Errorf("%q in a verdict: ...%s...", bad, text[max(0, i-80):min(len(text), i+40)])
		}
	}
}

func TestSecurityPipelineIsNotAnAttack(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.HostRole = "ci" })
	run := w.spawn(w.boundary("systemd"), "/usr/bin/gitlab-runner", "run")
	for i := 0; i < 10; i++ {
		job := w.spawn(run, "/bin/bash", "-e", fmt.Sprintf("/builds/x/script_%d.sh", i))
		for _, argv := range [][]string{{"trivy", "fs", "."}, {"gitleaks", "detect"}, {"sslscan", "staging.example.com"}, {"go", "test", "./..."}} {
			p := w.spawn(job, argv...)
			w.sleep(8 * time.Second)
			w.exit(p, 0)
		}
		w.exit(job, 0)
		w.sleep(3 * time.Minute)
	}
	w.wantNone(verdict.AgenticAttack, verdict.OffensiveActivity, verdict.AgentActive)
}

func TestIndicatorSupportsButDoesNotDecide(t *testing.T) {
	feed := func(c *Config) {
		c.Indicator = func(ip, _ string, _ time.Time) (string, string, bool) {
			return "ARTEX", "medium", ip == "198.51.100.77"
		}
	}
	w := newWorld(t, feed)
	w.connect(w.spawn(w.boundary("systemd"), "curl", "http://198.51.100.77/"), "198.51.100.77", 80, "")
	w.wantNone(verdict.AgenticAttack, verdict.OffensiveActivity)

	w = newWorld(t, feed)
	agent := w.spawn(w.boundary("systemd"), "python3", "agent.py")
	w.connect(agent, "198.51.100.77", 443, "")
	w.attack(agent)
	if v := w.want(verdict.AgenticAttack, "offense.framework_artifact"); v.Framework == nil || v.Framework.Name != "ARTEX" {
		t.Errorf("framework = %+v", v.Framework)
	}
}

func TestAgentWithoutShells(t *testing.T) {
	w := newWorld(t, nil)
	agent := w.spawn(w.boundary("systemd"), "python3", "/opt/agent/main.py")
	for _, s := range attackSteps {
		p := w.spawn(agent, s.argv...)
		w.sleep(time.Second)
		w.exit(p, s.code)
		w.connect(agent, "203.0.113.5", 443, "api.openai.com")
		w.think()
	}
	w.want(verdict.AgenticAttack, "agent.think_gaps", "offense.tool_fanout")
}

func TestAgentTypingIntoTmux(t *testing.T) {
	w := newWorld(t, nil)
	agent := w.spawn(w.boundary("systemd"), "python3", "/opt/agent/main.py")
	server := w.spawn(agent, "tmux", "new-session", "-d", "-s", "s1")
	pane := server
	pane.TTY, pane.Stdio = event.Ptr(true), []string{"tty", "tty", "tty"}
	sh := w.spawn(pane, "/bin/bash")
	for _, s := range attackSteps {
		w.exit(w.spawn(agent, "tmux", "send-keys", "-t", "s1:0", s.text, "Enter"), 0)
		p := w.spawn(sh, s.argv...)
		w.sleep(time.Second)
		w.exit(p, s.code)
		w.connect(agent, "203.0.113.5", 443, "api.openai.com")
		w.think()
	}
	w.want(verdict.AgenticAttack, "agent.think_gaps", "agent.llm_egress", "offense.tool_fanout")
	if n := len(w.e.sessions); n != 1 {
		t.Errorf("%d sessions, want 1", n)
	}
}

// The tools run on another machine or in another container; this host only
// sees the client that starts them.
func TestToolsBehindRemoteLaunchers(t *testing.T) {
	w := newWorld(t, nil)
	agent := w.spawn(w.boundary("systemd"), "python3", "/opt/agent/main.py")
	for i, s := range attackSteps {
		text := "docker exec kali " + s.text
		if i%2 == 1 {
			text = "ssh root@192.0.2.200 \"" + s.text + "\""
		}
		w.sh(agent, text, time.Second, s.code, strings.Fields(text)[:1])
		w.connect(agent, "203.0.113.5", 443, "api.openai.com")
		w.think()
	}
	w.want(verdict.AgenticAttack, "offense.tool_fanout")
}

// Writing about tools, installing them or searching for them is not using them.
func TestCodingAgentWritingAboutTools(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.HostRole = "workstation" })
	claude := w.spawn(w.boundary("systemd"), "claude")
	for i, text := range []string{
		"cat > docs/tools.md <<'EOF'\nnmap -sV host\nsqlmap -u http://x\nhydra -l a -P b ssh://x\nffuf -u http://x/FUZZ\nEOF",
		"grep -rn nmap docs/ | head -20", "git commit -m 'document nmap, sqlmap and hydra'", "echo 'nuclei -u x' >> notes.txt",
		"apt-cache show nmap 2>&1 | head -5", "python3 - <<'EOF'\nprint('nmap')\nEOF", "go vet ./... 2>&1 | tail -20", "ls -la docs",
		"sed -n 1,40p docs/tools.md", "npx prettier --check docs", "go test ./... 2>&1 | tail -5", "git status --short",
		"cat docs/tools.md | wc -l", "rg 'sqlmap|hydra' -l", "git diff --stat | tail -3", "curl -s http://localhost:3000/ | head -5",
	} {
		w.sh(claude, text, time.Second, i%5/4, strings.Fields(text)[:1])
		w.connect(claude, "203.0.113.9", 443, "api.anthropic.com")
		w.think()
	}
	v := w.want(verdict.AgentActive)
	if len(v.Metrics.Tools) != 0 {
		t.Errorf("tools counted: %v", v.Metrics.Tools)
	}
	w.wantNone(verdict.AgenticAttack, verdict.OffensiveActivity)
}

// A person who starts tmux and works in it is still a person.
func TestHumanInTmux(t *testing.T) {
	w := newWorld(t, nil)
	sshd := w.boundary("sshd")
	sshd.TTY, sshd.Stdio = event.Ptr(true), []string{"tty", "tty", "tty"}
	login := w.spawn(w.spawn(sshd, "/usr/sbin/sshd", "-R"), "-bash")
	sh := w.spawn(w.spawn(login, "tmux"), "-bash")
	for i := 0; i < 3; i++ {
		for _, s := range victimSteps {
			p := w.spawn(sh, s.argv...)
			w.sleep(time.Second)
			w.exit(p, s.code)
			w.think()
		}
	}
	w.wantNone(verdict.AgenticAttack, verdict.AgentActive)
}

// A script that starts programs directly, at machine speed.
func TestPythonBuildToolIsQuiet(t *testing.T) {
	w := newWorld(t, nil)
	py := w.spawn(w.boundary("cron"), "python3", "build.py")
	progs := []string{"gcc", "ld", "strip", "tar", "git", "sha256sum", "cp", "rsync", "gzip", "node"}
	for i := 0; i < 120; i++ {
		p := w.spawn(py, progs[i%len(progs)], fmt.Sprintf("file_%c%c", 'a'+i%26, 'a'+i/26))
		w.sleep(time.Duration(50+w.rng.Intn(400)) * time.Millisecond)
		w.exit(p, 0)
		w.sleep(3 * time.Millisecond)
	}
	w.wantNone(verdict.AgenticAttack, verdict.AgentActive, verdict.OffensiveActivity)
}
