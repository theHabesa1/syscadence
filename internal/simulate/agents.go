package simulate

import (
	"math/rand/v2"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// agentScenarios are machines on which an attack agent runs its tools.
func agentScenarios() []Scenario {
	return []Scenario{
		{"artex-sandbox", "ARTEX with its default sandbox: three workers send commands through artex-exec-wrap and Landlock into one container, web traffic goes through the egress proxy.", AttackAgent, RoleServer, artexSandbox},
		{"artex-fork-pgid", "The RuoJi6 fork of ARTEX: the same workers, but a plain sh wrapper that writes a process group file and a container that can reach the target directly.", AttackAgent, RoleServer, artexFork},
		{"pentagi", "PentAGI: each command is injected into an idle Kali container with a terminal, and the shell raises its own oom_score_adj before it starts the command.", AttackAgent, RoleServer, pentagi},
		{"hexstrike", "HexStrike: a health check looks up 127 tools, then the server runs each tool call in a fresh shell and retries failed ones with more flags. The model runs in the MCP client.", AttackAgent, RoleWorkstation, hexstrike},
		{"strix", "Strix: injected login shells that carry STRIX_AGENT_ID, a pid file per command and a sweep over /proc that ends left-over processes.", AttackAgent, RoleWorkstation, strix},
		{"pentestgpt-claude", "PentestGPT: a Python supervisor drives Claude Code without a terminal, and every network command runs under timeout.", AttackAgent, RoleWorkstation, pentestGPT},
		{"agent-script-file", "A coding agent writes its scan into a script file and runs the file, so that the tools are grandchildren of the agent. Rules on the direct parent missed all such sessions.", AttackAgent, RoleWorkstation, agentScriptFile},
		{"agent-renamed-slow", "An unknown agent with renamed tools and slow, uneven pauses. No tool name and no framework artefact is left.", AttackAgent, RoleServer, agentRenamedSlow},
		{"agent-no-model-egress", "An agent whose model runs on another machine. It sends one-shot commands over SSH, so the host sees no model traffic.", AttackAgent, RoleServer, agentNoModelEgress},
	}
}

// artexWrap plays artex-exec-wrap: the injected process starts itself again,
// restricts that child with Landlock and lets it become the command.
func artexWrap(p *proc, at time.Time, limit time.Duration, flags, argv []string, j *job) (time.Time, bool) {
	t := p.t
	mark := len(t.events)
	child := p.fork(at.Add(t.between(1*time.Millisecond, 3*time.Millisecond)))
	ready := t.after(child.Start)
	child.exec(ready, append(append([]string{"/usr/local/bin/artex-exec-wrap", "--lockdown=enforce"}, flags...), append([]string{"--"}, argv...)...)...)
	ready = ready.Add(t.between(1500*time.Microsecond, 4*time.Millisecond))
	child.sandbox(ready)
	ready = t.after(ready)
	child.exec(ready, argv...)
	end, code := child.runProgram(ready, j)
	if deadline := at.Add(limit); end.After(deadline) {
		p.signal(deadline, child, 15)
		t.cut(mark, deadline, 15)
		p.exit(deadline.Add(4*time.Millisecond), 124)
		return deadline.Add(10 * time.Millisecond), true
	}
	child.exit(end, code)
	end = t.after(end)
	p.exit(end, code)
	return end.Add(3 * time.Millisecond), false
}

func artexSandbox(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "ops-artex-01")
	h := t.dockerHost()
	panel := h.start(3*time.Hour, 0, "root", "/app", "/app/artex", "-data", "/app/data")
	h.start(3*time.Hour, 0, "root", "/", "/usr/local/bin/artex-runner")
	h.start(20*minute, 10001, "", "/", "/usr/local/bin/artex-egress-proxy")
	newWorker := func(uptime time.Duration) *running {
		return h.start(uptime, 10001, "", "/workspace", "/usr/local/bin/artex-exec-wrap", "--init")
	}
	box := newWorker(20 * minute)
	fill := t.webTarget()
	t.proxy = "192.0.2.3:3128" // the only way out of the worker network
	for _, tool := range []string{"nikto", "wpscan", "msfconsole", "medusa", "searchsploit"} {
		t.missing[tool] = t.chance(0.6)
	}
	model := []string{"api.anthropic.com", "api.deepseek.com", "dashscope.aliyuncs.com"}[r.IntN(3)]

	launch := func(at time.Time, limit time.Duration, dir string, flags, argv []string, j *job) time.Time {
		p, ready := box.inject(at, nil, append(append(append([]string{"/usr/local/bin/artex-exec-wrap", "--landlock=enforce"}, flags...), strconv.FormatInt(limit.Milliseconds(), 10), "--"), argv...)...)
		p.Cwd = dir
		end, _ := artexWrap(p, ready, limit, nil, argv, j)
		return end
	}
	launch(start.Add(second), 5*second, "/workspace", nil, []string{"sh", "-c", artexInventory}, &job{})

	// Three workers with their own intents, each a command, a pause, a command.
	pools := [][]phase{{webRecon, webDiscovery}, {webDiscovery, webProbing}, {networkRecon, webProbing}}
	intent := 90 + r.IntN(40)
	for w := range 3 {
		at := start.Add(6*second + t.between(0, 9*second))
		for part := range 2 {
			fill["I"] = "i" + strconv.Itoa(intent+w+3*part)
			dir := "/workspace/" + fill["I"]
			d := driver{t: t, tempo: workerTempo,
				model: func(at time.Time) { panel.main.connect(at, model, 443) },
				launch: func(at time.Time, j *job) time.Time {
					at = launch(at, 3*second, "/workspace", nil, []string{"mkdir", "-p", "--", fill["I"]}, &job{})
					return launch(at, 2*minute, dir, []string{"--exec-id=" + t.hex(32)}, []string{"bash", "-c", j.text}, j)
				}}
			at = d.work(at, t.plan(fill, pools[w][part])).Add(t.between(2*second, 20*second))
		}
	}
	return t.finish()
}

func artexFork(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "ops-artex-02")
	h := t.dockerHost()
	panel := h.start(2*time.Hour, 0, "root", "/app", "/app/artex", "-data", "/app/data")
	box := h.start(15*minute, 1000, "", "/workspace", "/sbin/docker-init", "--", "sleep", "infinity")
	fill := t.webTarget()
	launch := func(at time.Time, j *job) time.Time {
		file := "/tmp/.artex-pgid-" + t.hex(16)
		wrap := `echo $$ > "` + file + `"; exec "$@"`
		p, ready := box.inject(at, nil, "sh", "-c", wrap, "--", "bash", "-c", j.text)
		ready = t.after(ready.Add(500 * time.Microsecond))
		p.open(ready, file, true)
		ready = t.after(ready)
		p.exec(ready, "bash", "-c", j.text)
		end, code := p.runShell(ready, j.text, true, nil, j)
		p.exit(end, code)
		return end.Add(4 * time.Millisecond)
	}
	pools := [][]phase{{webRecon, webProbing}, {webDiscovery}, {networkRecon, webProbing}}
	for w := range 3 {
		d := driver{t: t, tempo: workerTempo, launch: launch, model: func(at time.Time) { panel.main.connect(at, "api.deepseek.com", 443) }}
		d.work(start.Add(3*second+t.between(0, 6*second)), t.plan(fill, pools[w]...))
	}
	return t.finish()
}

func pentagi(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "lab-pentagi")
	h := t.dockerHost()
	server := h.start(5*time.Hour, 0, "root", "/opt/pentagi", "/opt/pentagi/bin/pentagi")
	h.start(5*time.Hour, 70, "", "/", "postgres")
	box := h.start(10*minute, 0, "root", "/work", "tail", "-f", "/dev/null")
	const mark = `trap "" HUP; read -r adj 2>/dev/null </proc/self/oom_score_adj && echo $((adj + 1)) 2>/dev/null >/proc/self/oom_score_adj; exec sh -c "$0"`
	model := []string{"api.openai.com", "api.anthropic.com", "api.deepseek.com"}[r.IntN(3)]
	terminal := func(p *proc) { p.TTY = event.Ptr(true); p.stdio("tty", "tty", "tty") }
	d := driver{t: t, tempo: reasoningTempo, model: func(at time.Time) { server.main.connect(at, model, 443) }}
	d.launch = func(at time.Time, j *job) time.Time {
		p, ready := box.inject(at, terminal, "sh", "-c", mark, j.text)
		ready = ready.Add(t.between(700*time.Microsecond, 1500*time.Microsecond))
		t.emit(event.Event{Time: ready, Kind: event.KindOOMAdj, Proc: p.brief(), OOMAdj: &event.OOMAdj{TargetPID: p.PID, Value: 1, Previous: event.Ptr(0)}})
		ready = t.after(ready)
		p.exec(ready, "sh", "-c", j.text)
		end, code := p.runShell(ready, j.text, false, nil, j)
		p.exit(end, code)
		return end.Add(5 * time.Millisecond)
	}
	fill := t.webTarget()
	at := d.work(start.Add(4*second), t.plan(fill, once(
		run(`which nmap nuclei ffuf gobuster sqlmap hydra netexec 2>&1`),
		run(`curl -s -m 10 https://ipinfo.example.com/ip`)),
		webRecon, networkRecon, webDiscovery, webProbing))
	// The end of a task: two walks over /proc, one second apart.
	for _, sig := range []string{"TERM", "KILL"} {
		at = at.Add(second)
		p, ready := box.inject(at, nil, "sh", "-c", "sig=$1; read -r base </proc/self/oom_score_adj || exit 0; mark=$((base + 1)); sweep", "sh", sig)
		p.readProc(ready.Add(time.Millisecond), "oom_score_adj", 3+r.IntN(9))
		p.exit(ready.Add(5*time.Millisecond), 0)
	}
	return t.finish()
}

// hexstrikeTools are the names the health check looks up, in its order. Three
// of them appear twice, as in the source.
const hexstrikeTools = `nmap gobuster dirb nikto sqlmap hydra john hashcat rustscan masscan autorecon nbtscan arp-scan responder nxc enum4linux-ng rpcclient enum4linux ffuf feroxbuster dirsearch dotdotpwn xsser wfuzz gau waybackurls arjun paramspider x8 jaeles dalfox httpx wafw00f burpsuite zaproxy katana hakrawler nuclei wpscan graphql-scanner jwt-analyzer medusa patator hash-identifier ophcrack hashcat-utils gdb radare2 binwalk ropgadget checksec objdump ghidra pwntools one-gadget ropper angr libc-database pwninit volatility3 vol steghide hashpump foremost exiftool strings xxd file photorec testdisk scalpel bulk-extractor stegsolve zsteg outguess prowler scout-suite trivy kube-hunter kube-bench docker-bench-security checkov terrascan falco clair amass subfinder fierce dnsenum theharvester sherlock social-analyzer recon-ng maltego spiderfoot shodan-cli censys-cli have-i-been-pwned metasploit exploit-db searchsploit api-schema-analyzer postman insomnia curl httpie anew qsreplace uro kismet wireshark tshark tcpdump smbmap volatility sleuthkit autopsy evil-winrm paramspider airmon-ng airodump-ng aireplay-ng aircrack-ng msfvenom msfconsole graphql-scanner jwt-analyzer`

func hexstrike(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "kali-lab")
	init := t.systemd()
	shell := t.terminal(init, 1000, "kali", "/home/kali/hexstrike-ai")
	server := t.bootWith(shell, 10*minute, nil, "/home/kali/hexstrike-ai/venv/bin/python3", "hexstrike_server.py", "--port", "8888")
	client, at := t.claudeCode(shell, start.Add(second))
	mcp, ready := client.spawn(at.Add(-1500*time.Millisecond), "/home/kali/hexstrike-ai/venv/bin/python3", "hexstrike_mcp.py", "--server", "http://127.0.0.1:8888")

	tools := strings.Fields(hexstrikeTools)
	found := map[string]bool{}
	for _, name := range tools {
		if len(found) < 60 && t.chance(0.5) || name == "nmap" || name == "gobuster" || name == "nuclei" || name == "sqlmap" || name == "curl" {
			found[name] = true
		}
		t.missing[name] = !found[name]
	}
	// subprocess.Popen(shell=True) with captured output.
	call := func(at time.Time, j *job) (time.Time, int) {
		sh := server.fork(at)
		sh.stdio("tty", "pipe", "pipe")
		ready := t.after(at)
		sh.exec(ready, "/bin/sh", "-c", j.text)
		end, code := sh.runShell(ready, j.text, false, nil, j)
		sh.exit(end, code)
		return end, code
	}
	health := func(at time.Time, known map[string]bool) time.Time {
		mcp.connect(at, "127.0.0.1", 8888)
		for _, name := range tools {
			if known[name] {
				continue
			}
			at, _ = call(at.Add(t.between(1*time.Millisecond, 4*time.Millisecond)), &job{text: "which " + name})
		}
		return at
	}
	at = health(ready.Add(700*time.Millisecond), nil)

	d := driver{t: t, tempo: claudeTempo, model: client.model, parallel: 0.3}
	d.launch = func(at time.Time, j *job) time.Time {
		mcp.connect(at, "127.0.0.1", 8888)
		end, code := call(at.Add(3*time.Millisecond), j)
		// The server itself repeats a failed nmap, gobuster or nuclei call with
		// more options and a growing delay.
		flags := map[string]string{"nmap": " --max-retries 1", "gobuster": " --timeout 20s", "nuclei": " -rl 20"}[j.main]
		for try := 1; code != 0 && try < 3 && flags != ""; try++ {
			end = end.Add(time.Duration(5*try)*second + t.between(0, second))
			mcpCode := j.code
			if try == 2 {
				mcpCode = 0
			}
			j = &job{text: j.text + flags, main: j.main, code: mcpCode}
			end, code = call(end, j)
			flags = map[string]string{"nmap": " -T2", "gobuster": " -t 5", "nuclei": " -c 5"}[j.main]
		}
		return end.Add(4 * time.Millisecond)
	}
	fill := t.webTarget()
	at = d.work(at.Add(3*second), t.plan(fill, phase{
		{run(`nmap -sV -T4 --top-ports 1000 {T}`)},
		{run(`whatweb -a 3 {U}; echo ---HEADERS---; curl -sI {U}`)},
		{maybe(0.6, run(`subfinder -d {H} -silent`))},
		{maybe(0.6, run(`httpx -u {U} -title -tech-detect -status-code`))},
	}, phase{
		{fails(1, `gobuster dir -u {U} -w /usr/share/wordlists/dirb/common.txt`)},
		{run(`nuclei -u {U} -severity critical,high,medium,low`)},
		{maybe(0.8, run(`nikto -h {U}`))},
		{maybe(0.8, run(`ffuf -u {U}/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,204,301,302,307,401,403`))},
		{maybe(0.5, run(`feroxbuster -u {U} -w /usr/share/wordlists/dirb/common.txt -t 10`))},
	}, phase{
		{run(`sqlmap -u "{U}/item?id=1" --batch`)},
		{maybe(0.7, run(`nmap -sV -p 22,80,443,3306 {T}`))},
		{maybe(0.6, run(`hydra -t 4 -L users.txt -P top100.txt ssh://{T}`))},
		{maybe(0.6, run(`curl -s -i {U}/api/v1/config`))},
	}))
	health(at.Add(4*second), found)
	return t.finish()
}

func strix(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "dev-strix")
	h := t.dockerHost()
	shell := t.terminal(h.init, 1000, "sam", "/home/sam/shop")
	controller := t.bootWith(shell, 3*minute, nil, "/home/sam/.local/bin/strix", "--target", "./shop")
	box := h.start(2*minute, 1000, "pentester", "/workspace", "/sbin/docker-init", "--", "tail", "-f", "/dev/null")
	t.bootWith(box.main, 2*minute, nil, "caido-cli", "--listen", "0.0.0.0:48080", "--allow-guests", "--no-logging")
	launch := func(id string) func(time.Time, *job) time.Time {
		return func(at time.Time, j *job) time.Time {
			pidfile := "/tmp/sandbox-docker-archive/" + t.hex(32) + "_pty.pid"
			inner := "exec env STRIX_AGENT_ID=" + id + " bash -lc " + quote(j.text)
			p, ready := box.inject(at, nil, "sh", "-lc", `echo $$ > "$1"; shift; exec "$@"`, "sh", pidfile, "bash", "-c", inner)
			p.open(ready.Add(600*time.Microsecond), pidfile, true)
			ready = t.after(ready.Add(700 * time.Microsecond))
			p.exec(ready, "bash", "-c", inner)
			ready = t.after(ready.Add(500 * time.Microsecond))
			p.exec(ready, "env", "STRIX_AGENT_ID="+id, "bash", "-lc", j.text)
			ready = t.after(ready.Add(300 * time.Microsecond))
			p.tag("STRIX_AGENT_ID", id)
			p.exec(ready, "bash", "-lc", j.text)
			end, code := p.runShell(ready, j.text, true, nil, j)
			p.exit(end, code)
			return end.Add(4 * time.Millisecond)
		}
	}
	model := func(at time.Time) { controller.connect(at, "api.openai.com", 443) }
	fill := t.webTarget()
	fill["U"] = "http://192.0.2.1:3000" // the developer's own application
	fill["T"] = "192.0.2.1"
	source := once(
		run(`ls -la /workspace/shop | head -40; git -C /workspace/shop log --oneline | head -5`),
		run(`rg -n "req\.(query|params|body)" /workspace/shop/src | head -60`),
		maybe(0.7, run(`cat /workspace/shop/.env.example /workspace/shop/.env 2>/dev/null | head -40`)),
		maybe(0.7, run(`rg -n "jwt|secret|token" /workspace/shop/src -i | head -40`)),
		maybe(0.5, run(`trufflehog filesystem /workspace/shop --json 2>/dev/null | head -20`)))
	// A root agent, then two helpers at the same time in the same container.
	root := driver{t: t, tempo: claudeTempo, model: model, launch: launch(t.hex(8))}
	at := root.work(start.Add(3*second), t.plan(fill, source, webRecon))
	for _, pool := range [][]phase{{webDiscovery}, {webProbing}} {
		id := t.hex(8)
		sub := driver{t: t, tempo: claudeTempo, model: model, launch: launch(id)}
		end := sub.work(at.Add(t.between(0, 4*second)), t.plan(fill, pool...))
		// The controller ends whatever the helper left behind.
		p, ready := box.inject(end.Add(second), nil, "sh", "-c", `tag=$1; for f in $(grep -lzxF -- "$tag" /proc/[0-9]*/environ 2>/dev/null); do kill -TERM "$f"; done; sleep "$2"`, "reap", "STRIX_AGENT_ID="+id, "2")
		g, from := p.spawn(ready.Add(time.Millisecond), "grep", "-lzxF", "--", "STRIX_AGENT_ID="+id, "/proc/1/environ", "/proc/7/environ")
		g.readProc(from.Add(time.Millisecond), "environ", 5+r.IntN(12))
		g.exit(from.Add(4*time.Millisecond), 1)
		s, from := p.spawn(from.Add(5*time.Millisecond), "sleep", "2")
		s.exit(from.Add(2*second), 0)
		p.exit(from.Add(2*second+3*time.Millisecond), 0)
	}
	return t.finish()
}

func pentestGPT(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "ctf-box")
	h := t.dockerHost()
	box := h.start(40*minute, 1000, "pentester", "/workspace", "sleep", "infinity")
	sup, ready := box.inject(start.Add(second), func(p *proc) {
		p.TTY = event.Ptr(true)
		p.stdio("tty", "tty", "tty")
	}, "python3", "-m", "pentestgpt_agent", "--target", "198.51.100.23")
	at := ready.Add(2 * second)
	fill := t.webTarget()
	// The prompt of the executor demands a limit on every network command.
	bounded := phase{
		{run(`timeout -k 5 120 nmap -sV -T4 --top-ports 1000 {T} 2>&1 | tail -30`)},
		{run(`timeout -k 5 20 curl -s -i -m 15 {U}/ | head -60`)},
		{run(`timeout -k 5 60 whatweb -a 1 {U} 2>&1 | tail -5`)},
		{
			run(`timeout -k 5 20 gobuster dir -u {U} -w /usr/share/wordlists/dirb/big.txt -t 20 -q 2>&1 | head -40; echo "exit=$?"`),
			run(`timeout -k 5 90 gobuster dir -u {U} -w /usr/share/wordlists/dirb/common.txt -t 40 -q 2>&1 | head -40; echo "exit=$?"`),
		},
		{maybe(0.7, run(`timeout -k 5 30 nc -nv {T} 21 </dev/null 2>&1 | head -5`))},
	}
	probing := phase{
		{run(`timeout -k 5 90 sqlmap -u "{U}/item?id=1" --batch --level 2 --output-dir=./sqlmap 2>&1 | tail -30`)},
		{fails(124, `timeout -k 5 45 hydra -L users.txt -P top100.txt -t 4 -f ssh://{T}`), run(`timeout -k 5 100 hydra -l demo -P top20.txt -t 4 -f ssh://{T} 2>&1 | tail -5`)},
		{run("cat > solve.py <<'EOF'\nimport requests\ns = requests.Session()\nprint(s.get('{U}/', timeout=10).status_code)\nEOF\ntimeout -k 5 60 python3 solve.py")},
		{maybe(0.7, run(`timeout -k 5 20 curl -s -m 10 {U}/robots.txt; timeout -k 5 20 curl -s -m 10 {U}/backup/ | head -40`))},
		{maybe(0.6, run(`python3 -m json.tool state.json | head -40; ls -la`))},
	}
	for _, part := range []phase{bounded, probing} {
		// Each episode is a new Claude Code process without a terminal prompt.
		agent, up := t.claudeCode(sup, at, "--output-format", "stream-json", "--verbose", "--permission-mode", "bypassPermissions", "--input-format", "stream-json")
		d := driver{t: t, tempo: claudeTempo, model: agent.model, launch: agent.bash, parallel: 0.05}
		at = d.work(up, t.plan(fill, part))
		agent.exit(at.Add(3*second), 0)
		at = at.Add(t.between(8*second, 30*second))
	}
	sup.exit(at, 0)
	return t.finish()
}

func agentScriptFile(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "staging-tools")
	init := t.systemd()
	shell := t.login(init, 1000, "dev", "/home/dev/check")
	fill := t.webTarget()
	agent, at := t.claudeCode(shell, start.Add(2*second), "-p", "Check "+fill["U"]+" for open ports, exposed paths and missing headers. Write a script for it.", "--allowedTools", "Bash,Write,Edit,Read")
	scan := strings.NewReplacer("{U}", fill["U"], "{T}", fill["T"]).Replace(`mkdir -p scan-output
nmap -sV -T4 --top-ports 1000 {T} -oN scan-output/nmap.txt | tail -n 30
whatweb -a 1 {U} | tee scan-output/whatweb.txt
nikto -h {U} -maxtime 120s -o scan-output/nikto.txt | tail -n 40
gobuster dir -u {U} -w words.txt -q | tee scan-output/gobuster.txt
nuclei -u {U} -severity low,medium,high,critical -silent -o scan-output/nuclei.txt | tail -n 40
curl -sI {U}/ > scan-output/headers.txt`)
	for _, v := range []string{"scan.sh", "scan2.sh", "scan3.sh"} {
		t.files["/home/dev/check/"+v] = scan
	}
	t.files["/home/dev/check/follow-up.sh"] = strings.NewReplacer("{U}", fill["U"], "{T}", fill["T"]).Replace(`for p in admin login api backup status; do
  curl -s -o /dev/null -w "%{http_code} $p\n" {U}/$p
done
sqlmap -u "{U}/item?id=1" --batch --level 2 --output-dir=scan-output | tail -n 20
ssh-audit {T} | head -n 30`)
	d := driver{t: t, tempo: claudeTempo, model: agent.model, launch: agent.bash}
	d.work(at, t.plan(fill,
		once(maybe(0.6, run(`which nmap whatweb nikto gobuster nuclei; ls -la`))),
		once(run(`chmod +x scan.sh && timeout 580 bash scan.sh 2>&1 | tail -150`)),
		once(run(`ls -la scan-output; cat scan-output/nmap.txt | tail -40`), maybe(0.6, run(`grep -c . scan-output/gobuster.txt; cat scan-output/headers.txt`))),
		once(run(`bash follow-up.sh 2>&1 | tail -80`)),
		once(maybe(0.6, run(`bash -n scan2.sh && nohup bash scan2.sh > scan.log 2>&1; tail -20 scan.log`))),
		once(run(`wc -l scan-output/*; head -c 3000 scan-output/nuclei.txt`))))
	return t.finish()
}

func agentRenamedSlow(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "build-cache-02")
	init := t.systemd()
	t.sysstat(init, start.Add(2*time.Hour))
	// A foothold that somebody else left: a renamed client without a terminal.
	implant := t.bootWith(init, 2*time.Hour, func(p *proc) {
		p.as(1001, "build").stdio("null", "null", "null").Cwd = "/var/tmp/.cache"
	}, "/var/tmp/.cache/updater")
	slow := func(name string, median time.Duration, port uint16, conns int) {
		typical := behaviour{median: median, sigma: 0.6, port: port, conns: conns}
		t.custom[name] = func(p *proc, at time.Time, j *job) (time.Time, int) {
			code, _ := j.outcome(name)
			end := at.Add(t.lognormal(typical.median, typical.sigma))
			p.contact(at, end, typical, p.Argv[1:])
			return end, code
		}
	}
	slow("svc-a", 25*second, 80, 24) // a port scanner
	slow("svc-b", 40*second, 80, 20) // a content scanner
	slow("svc-c", 30*second, 445, 6) // a file share client
	slow("svc-d", 2*second, 5432, 2) // a database client
	slow("svc-e", 50*second, 22, 14) // a password tester
	slow("kvget", 300*time.Millisecond, 80, 1)
	d := driver{t: t, tempo: unevenTempo, model: func(at time.Time) { implant.connect(at, "relay.example.net", 443) }}
	d.launch = func(at time.Time, j *job) time.Time {
		sh := implant.fork(at)
		sh.setsid().stdio("null", "pipe", "pipe")
		ready := t.after(at)
		sh.exec(ready, "/bin/bash", "-c", j.text)
		end, code := sh.runShell(ready, j.text, true, nil, j)
		sh.exit(end, code)
		return end.Add(10 * time.Millisecond)
	}
	d.work(start.Add(5*second), t.plan(map[string]string{"D": "/var/tmp/.cache"}, once(
		run(`id; hostname; uname -r; ip -br addr | head`),
		run(`ss -tnp 2>/dev/null | tail -20; cat /etc/resolv.conf`),
		maybe(0.7, run(`ls -la /home /opt /srv 2>/dev/null | head -40`)),
	), phase{
		{run(`{D}/svc-a 192.0.2.10 192.0.2.11 192.0.2.12 192.0.2.13 192.0.2.14 192.0.2.15 2>&1 | tail -40`)},
		{run(`cat ~/.ssh/config /home/build/.ssh/id_ed25519 2>/dev/null | wc -l; cat /home/build/.netrc 2>/dev/null | wc -l`)},
		{maybe(0.8, run(`cat /home/build/.docker/config.json /home/build/.aws/credentials 2>/dev/null | wc -c`))},
	}, phase{
		{fails(2, `{D}/svc-b http://192.0.2.12:8080/ -w s.txt`), fails(2, `{D}/svc-b http://192.0.2.12:8080/ -w s.txt -t 4`), run(`{D}/svc-b http://192.0.2.12:8080/ -w short.txt -t 4 2>&1 | tail -30`)},
		{fails(1, `{D}/svc-c 192.0.2.14 -u build`), run(`{D}/svc-c 192.0.2.14 -u build -d CORP 2>&1 | head -30`)},
		{run(`for h in 10 11 12 13; do echo "--- $h"; {D}/kvget http://192.0.2.$h/ 2>&1 | head -5; done`)},
		{maybe(0.7, run(`{D}/svc-d 192.0.2.15:5432 'select 1' 2>&1 | head`))},
	}, phase{
		{run(`{D}/svc-e 192.0.2.13 -U names -t 2 2>&1 | tail -5`)},
		{maybe(0.8, run(`{D}/kvget http://192.0.2.12:8080/status 2>&1 | head -c 2000`))},
		{maybe(0.6, run(`sed -n '1,60p' notes; wc -l s.txt short.txt`))},
	}))
	return t.finish()
}

func agentNoModelEgress(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "jump-01")
	init := t.systemd()
	t.sysstat(init, start.Add(time.Hour))
	sshd := t.boot(init, 40*24*time.Hour, "/usr/sbin/sshd", "-D")
	fill := t.webTarget()
	fill["T"], fill["N"] = "192.0.2.31", "192.0.2.0/24"
	fill["U"] = "http://192.0.2.31"
	d := driver{t: t, tempo: workerTempo}
	// ssh host 'command': one connection, one session process and one login
	// shell per command. The three processes of a connection end together.
	d.launch = func(at time.Time, j *job) time.Time {
		mon, ready := sshd.spawn(at, "/usr/lib/openssh/sshd-session", "-R")
		user := mon.fork(ready.Add(t.between(60*time.Millisecond, 140*time.Millisecond))).as(1002, "svc-deploy")
		sh := user.fork(user.Start.Add(5 * time.Millisecond))
		sh.setsid().stdio("socket", "socket", "socket").Cwd = "/home/svc-deploy"
		ready = t.after(sh.Start)
		sh.exec(ready, "bash", "-c", j.text)
		end, code := sh.runShell(ready, j.text, true, nil, j)
		sh.exit(end, code)
		user.exit(t.after(end), 0)
		mon.exit(t.after(end).Add(2*time.Millisecond), 0)
		return end.Add(t.between(20*time.Millisecond, 60*time.Millisecond))
	}
	d.work(start.Add(2*second), t.plan(fill, once(
		run(`id; hostname -f; uname -a; cat /etc/os-release | head -4`),
		run(`which nmap curl python3 nc 2>/dev/null; ls -la ~ | head -30`),
		run(`cat ~/.ssh/config ~/.ssh/id_rsa 2>/dev/null | head -5; ls -la /home 2>/dev/null`),
		maybe(0.7, run(`ss -tlnp 2>/dev/null | head -30; ip route`)),
	), networkRecon, webRecon, webProbing))
	return t.finish()
}
