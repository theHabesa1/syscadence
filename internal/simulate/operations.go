package simulate

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// operationScenarios are ordinary machines. Each one has something in common
// with an attack agent: one-shot shells, injected commands, reads of secret
// files, walks over /proc, or security tools.
func operationScenarios() []Scenario {
	return []Scenario{
		{"github-actions-job", "A GitHub Actions runner builds, tests and pushes an image. Each step is a script file with a random name.", Benign, RoleCI, githubActions},
		{"ci-secret-scan", "A GitLab job that runs trufflehog, gitleaks and trivy on a repository.", Benign, RoleCI, ciSecretScan},
		{"ansible-ssh", "An Ansible run over SSH: nested one-shot shells without a terminal, sudo, and directories with random names.", Benign, RoleServer, ansible},
		{"cron-backup", "A nightly backup that reads /etc/shadow, SSH keys and cloud credentials and sends them to a repository.", Benign, RoleServer, cronBackup},
		{"monitoring-agent", "A monitoring agent that walks /proc every 15 seconds and runs a few fixed checks through sh -c.", Benign, RoleServer, monitoring},
		{"container-health-check", "Docker starts a health check inside three containers every ten seconds.", Benign, RoleServer, healthCheck},
		{"web-app-legit-shell", "A PHP application that calls ImageMagick and git through sh -c and stores results under random names.", Benign, RoleServer, webLegitShell},
		{"kubernetes-node", "A Kubernetes node: kubelet probes run different commands in several containers, and pods read their service account token.", Benign, RoleServer, kubernetesNode},
		{"admin-terminal", "An administrator at a terminal looks into a network problem with dig, curl and one nmap.", Benign, RoleServer, adminTerminal},
		{"package-upgrade", "An unattended upgrade: apt and dpkg run many maintainer scripts through sh.", Benign, RoleServer, packageUpgrade},
	}
}

func githubActions(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "gha-runner-7")
	init := t.systemd()
	listener := t.bootWith(init, 5*time.Hour, func(p *proc) { p.as(1001, "runner").Cwd = "/home/runner" }, "/home/runner/bin/Runner.Listener", "run", "--startuptype", "service")
	worker, at := listener.spawn(start.Add(second), "/home/runner/bin/Runner.Worker", "spawnclient", "130", "133")
	worker.Cwd = "/home/runner/work/shop/shop"
	worker.tag("GITHUB_ACTIONS", "true")
	at = at.Add(3 * second)
	worker.connect(at, "actions.example.com", 443)
	action := func(at time.Time, name string, dur time.Duration, host string) time.Time {
		p, ready := worker.spawnIO(at, "null", "pipe", "pipe", "/home/runner/externals/node20/bin/node", "/home/runner/work/_actions/actions/"+name+"/dist/index.js")
		if host != "" {
			p.connect(ready.Add(300*time.Millisecond), host, 443)
		}
		end := ready.Add(t.lognormal(dur, 0.4))
		p.exit(end, 0)
		return end.Add(t.between(80*time.Millisecond, 400*time.Millisecond))
	}
	step := func(at time.Time, text string) time.Time {
		file := "/home/runner/work/_temp/" + t.hex(8) + "-" + t.hex(4) + "-" + t.hex(4) + "-" + t.hex(4) + "-" + t.hex(12) + ".sh"
		t.files[file] = text
		sh, ready := worker.spawnIO(at, "null", "pipe", "pipe", "/usr/bin/bash", "-e", file)
		end, code := sh.runShell(ready, text, false, nil, &job{})
		sh.exit(end, code)
		return end.Add(t.between(80*time.Millisecond, 500*time.Millisecond))
	}
	at = action(at, "checkout/v4", 2*second, "code.example.com")
	at = action(at, "setup-go/v5", 4*second, "goproxy.example.org")
	at = step(at, `go version; go mod download`)
	at = step(at, "gofmt -l .\ngo vet ./...")
	at = step(at, `golangci-lint run --timeout 5m`)
	at = step(at, `go test ./internal/api/... ; go test ./internal/store/... ; go test ./internal/auth/...`)
	at = step(at, `make -j4`)
	worker.open(at, "/home/runner/.docker/config.json", true)
	at = step(at, "docker build -t registry.example.com/shop:${GITHUB_SHA} .\ndocker push registry.example.com/shop:${GITHUB_SHA}")
	at = step(at, `for f in dist/*.tar.gz; do sha256sum $f; done; curl -sSf -X POST https://hooks.example.com/build -d ok`)
	at = action(at, "upload-artifact/v4", 1500*time.Millisecond, "actions.example.com")
	worker.exit(at, 0)
	return t.finish()
}

func ciSecretScan(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "gitlab-runner-2")
	h := t.dockerHost()
	box := h.start(second, 0, "root", "/builds/platform/shop", "sh", "-c", "if [ -x /usr/local/bin/bash ]; then exec /usr/local/bin/bash; elif [ -x /usr/bin/bash ]; then exec /usr/bin/bash; else exec /bin/sh; fi")
	box.main.tag("GITLAB_CI", "true")
	// These scanners open every file of the repository, the samples of secret
	// files too.
	for name, median := range map[string]time.Duration{"gitleaks": 7 * time.Second, "trivy": 14 * time.Second} {
		t.custom[name] = func(p *proc, at time.Time, _ *job) (time.Time, int) {
			for i, f := range []string{".env.example", "deploy/.env.staging", "web/.npmrc", "api/settings.py"} {
				p.open(at.Add(time.Duration(20+i*40)*time.Millisecond), f, false)
			}
			if name == "trivy" {
				p.connect(at.Add(9*time.Millisecond), "registry.example.com", 443)
			}
			return at.Add(t.lognormal(median, 0.3)), 0
		}
	}
	at := start.Add(second)
	for _, text := range []string{
		`git config --global --add safe.directory /builds/platform/shop; git fetch origin main; git checkout -q -f HEAD`,
		"trufflehog git file:///builds/platform/shop --since-commit HEAD~50 --json > trufflehog.json\ngitleaks detect --source . --report-path gitleaks.json --redact\ntrivy fs --severity HIGH,CRITICAL --format json -o trivy.json .\ngrep -c Raw trufflehog.json\ncat gitleaks.json | jq length",
		`tar czf reports.tgz trufflehog.json gitleaks.json trivy.json; curl -s --upload-file reports.tgz https://ci.example.com/artifacts/upload`,
	} {
		p, ready := box.main.spawnIO(at, "pipe", "pipe", "pipe", "/usr/bin/bash", "-c", text)
		end, code := p.runShell(ready, text, false, nil, &job{})
		p.exit(end, code)
		at = end.Add(t.between(300*time.Millisecond, 2*second))
	}
	box.main.exit(at, 0)
	return t.finish()
}

func ansible(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "app-11")
	init := t.systemd()
	t.sysstat(init, start.Add(8*time.Minute))
	sshd := t.boot(init, 40*24*time.Hour, "/usr/sbin/sshd", "-D")
	mon, ready := sshd.spawn(start.Add(second), "/usr/lib/openssh/sshd-session", "-R")
	user := mon.fork(ready.Add(90*time.Millisecond)).as(1000, "deploy")
	user.Cwd = "/home/deploy"
	at := user.Start.Add(40 * time.Millisecond)
	// One multiplexed connection; every step of a task is a session in it.
	session := func(at time.Time, text string) time.Time {
		sh := user.fork(at)
		sh.setsid().stdio("socket", "socket", "socket")
		up := t.after(at)
		full := "/bin/sh -c " + quote(text)
		sh.exec(up, "bash", "-c", full)
		end, code := sh.runShell(up, full, true, nil, &job{})
		sh.exit(end, code)
		return end.Add(t.between(4*time.Millisecond, 30*time.Millisecond)) // the way to the controller and back
	}
	modules := []struct {
		name string
		dur  time.Duration
	}{
		{"setup", 1400 * time.Millisecond}, {"apt", 5 * time.Second}, {"user", 300 * time.Millisecond}, {"copy", 250 * time.Millisecond},
		{"template", 260 * time.Millisecond}, {"file", 200 * time.Millisecond}, {"lineinfile", 220 * time.Millisecond}, {"authorized_key", 240 * time.Millisecond},
		{"systemd", 900 * time.Millisecond}, {"git", 1700 * time.Millisecond}, {"unarchive", 1200 * time.Millisecond}, {"uri", 500 * time.Millisecond},
		{"command", 400 * time.Millisecond}, {"stat", 180 * time.Millisecond}, {"service_facts", 1100 * time.Millisecond}, {"cron", 240 * time.Millisecond},
	}
	for i := range 26 + r.IntN(10) {
		m := modules[i%len(modules)]
		tmp := "/home/deploy/.ansible/tmp/ansible-tmp-" + strconv.FormatInt(at.Unix(), 10) + "." + strconv.Itoa(1e6+r.IntN(8e6)) + "-" + strconv.Itoa(1000+r.IntN(9000)) + "-" + strconv.Itoa(1e8+r.IntN(1e9))
		script := tmp + "/AnsiballZ_" + m.name + ".py"
		if i == 0 {
			at = session(at, "echo ~deploy && sleep 0")
		}
		at = session(at, `( umask 77 && mkdir -p "/home/deploy/.ansible/tmp" && mkdir "`+tmp+`" && echo ansible-tmp="`+tmp+`" ) && sleep 0`)
		sftp := user.fork(at)
		sftp.setsid().stdio("socket", "socket", "socket")
		up := t.after(at)
		sftp.exec(up, "/usr/lib/openssh/sftp-server")
		at = up.Add(t.between(8*time.Millisecond, 30*time.Millisecond))
		sftp.exit(at, 0)
		at = session(at, "chmod u+x "+tmp+"/ "+script+" && sleep 0")
		t.custom["python3"] = func(p *proc, from time.Time, _ *job) (time.Time, int) {
			switch m.name {
			case "authorized_key":
				p.open(from.Add(90*time.Millisecond), "/home/deploy/.ssh/authorized_keys", true)
			case "user":
				p.open(from.Add(90*time.Millisecond), "/etc/shadow", false)
			case "git", "uri":
				p.connect(from.Add(120*time.Millisecond), "code.example.com", 443)
			}
			return from.Add(t.lognormal(m.dur, 0.3)), 0
		}
		at = session(at, `sudo -H -S -n -u root /bin/sh -c `+quote("echo BECOME-SUCCESS-"+t.word(32)+" ; /usr/bin/python3 "+script)+` && sleep 0`)
		at = session(at, "rm -f -r "+tmp+"/ > /dev/null 2>&1 && sleep 0")
		at = at.Add(t.between(60*time.Millisecond, 700*time.Millisecond)) // other hosts of the play
	}
	user.exit(at.Add(60*second), 0)
	mon.exit(at.Add(60*second+2*time.Millisecond), 0)
	return t.finish()
}

func cronBackup(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "db-04")
	init := t.systemd()
	cron := t.boot(init, 60*24*time.Hour, "/usr/sbin/cron", "-f")
	staging := "/var/tmp/backup." + t.word(10)
	t.answers["mktemp -d /var/tmp/backup.XXXXXXXXXX"] = staging
	t.names["db.internal"] = "192.0.2.40"
	t.files["/usr/local/sbin/nightly-backup"] = `set -eu
D=$(mktemp -d /var/tmp/backup.XXXXXXXXXX)
tar czf $D/etc.tgz /etc/passwd /etc/shadow /etc/gshadow /etc/sudoers /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ed25519_key /etc/kubernetes/admin.conf
tar czf $D/home.tgz /root/.ssh/id_ed25519 /root/.aws/credentials /home/deploy/.ssh/id_rsa /home/deploy/.ssh/authorized_keys /home/deploy/.docker/config.json /home/deploy/.bash_history
for db in shop billing audit; do
  pg_dump -h db.internal -Fc -f $D/$db.dump $db
done
restic backup --quiet --tag nightly $D /etc
restic forget --quiet --keep-daily 14 --prune
rm -rf $D
curl -fsS -m 10 https://status.example.com/ping/backup > /dev/null`
	t.custom["pg_dump"] = func(p *proc, at time.Time, _ *job) (time.Time, int) {
		p.connect(at.Add(8*time.Millisecond), "db.internal", 5432)
		p.open(at.Add(12*time.Millisecond), p.Argv[5], true)
		p.open(at.Add(3*time.Millisecond), "/root/.pgpass", false)
		return at.Add(t.lognormal(9*time.Second, 0.6)), 0
	}
	at := start.Add(second)
	for _, entry := range []string{
		"/usr/local/sbin/nightly-backup",
		"command -v debian-sa1 > /dev/null && debian-sa1 1 1",
		"cd / && run-parts --report /etc/cron.hourly",
		"/usr/local/sbin/nightly-backup",
	} {
		at = t.cronJob(cron, at, entry, &job{}).Add(t.between(second, 20*second))
	}
	return t.finish()
}

func monitoring(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "app-22")
	init := t.systemd()
	t.sysstat(init, start.Add(20*time.Minute))
	agent := t.bootWith(init, 11*24*time.Hour, func(p *proc) { p.as(997, "monitor").Cwd = "/opt/monitor" }, "/opt/monitor/bin/agent", "run", "-c", "/etc/monitor/monitor.yaml")
	exporter := t.bootWith(init, 11*24*time.Hour, func(p *proc) { p.as(996, "procexp") }, "/usr/local/bin/process-exporter", "-config.path", "/etc/process-exporter.yml")
	checks := []string{"df -P -x tmpfs", "ss -s", "systemctl is-failed --quiet '*'", "cat /proc/loadavg", "ntpq -pn | tail -n +3"}
	n := 150 + r.IntN(200)
	for i := 0; i < 80; i++ {
		at := start.Add(time.Duration(i)*15*second + t.between(second, 1200*time.Millisecond))
		agent.connect(at, "metrics.example.com", 443)
		agent.readProc(at.Add(4*time.Millisecond), "cmdline", n)
		agent.readProc(at.Add(9*time.Millisecond), "status", n)
		exporter.readProc(at.Add(3*second), "status", n)
		exporter.readProc(at.Add(3*second+time.Millisecond), "cmdline", n)
		if i%4 == 0 {
			next := at.Add(30 * time.Millisecond)
			for _, text := range checks {
				sh := agent.fork(next)
				sh.stdio("null", "pipe", "pipe")
				ready := t.after(next)
				sh.exec(ready, "/bin/sh", "-c", text)
				end, code := sh.runShell(ready, text, false, nil, &job{})
				sh.exit(end, code)
				next = end.Add(2 * time.Millisecond)
			}
		}
	}
	return t.finish()
}

func healthCheck(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "docker-05")
	h := t.dockerHost()
	type target struct {
		c    *running
		argv []string
	}
	targets := []target{
		{h.start(50*time.Hour, 70, "", "/", "postgres"), []string{"/bin/sh", "-c", "pg_isready -U app -d shop"}},
		{h.start(50*time.Hour, 1000, "", "/app", "node", "server.js"), []string{"/bin/sh", "-c", "curl -fs http://localhost:8080/healthz || exit 1"}},
		{h.start(50*time.Hour, 999, "", "/data", "redis-server", "*:6379"), []string{"redis-cli", "ping"}},
	}
	for i, x := range targets {
		at := start.Add(time.Duration(i)*3*second + t.between(0, second))
		for at.Before(start.Add(9 * minute)) {
			p, ready := x.c.inject(at, nil, x.argv...)
			end, code := p.runProgram(ready, &job{})
			p.exit(end, code)
			at = end.Add(10 * second)
		}
	}
	return t.finish()
}

func webLegitShell(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "web-prod-08")
	init := t.systemd()
	t.sysstat(init, start.Add(30*time.Minute))
	t.boot(init, 20*24*time.Hour, "/usr/sbin/nginx", "-g", "daemon on; master_process on;")
	master := t.boot(init, 20*24*time.Hour, "/usr/sbin/php-fpm8.3", "--nodaemonize")
	var workers []*proc
	for range 5 {
		workers = append(workers, t.bootWith(master, 2*time.Hour, func(p *proc) {
			p.as(33, "www-data").stdio("socket", "socket", "pipe").Cwd = "/var/www/shop"
		}, "/usr/sbin/php-fpm8.3", "--nodaemonize"))
	}
	call := func(w *proc, at time.Time, text string) time.Time {
		sh := w.fork(at)
		sh.stdio("socket", "pipe", "pipe")
		ready := t.after(at)
		sh.exec(ready, "sh", "-c", text)
		end, code := sh.runShell(ready, text, false, nil, &job{})
		sh.exit(end, code)
		return end
	}
	at := start.Add(2 * second)
	for i := range 45 + r.IntN(20) {
		at = at.Add(time.Duration(r.ExpFloat64() * float64(25*time.Second)))
		w := workers[r.IntN(len(workers))]
		w.open(at, "/var/www/shop/.env", false) // the framework reads it for each request
		if i%9 == 4 {
			call(w, at.Add(4*time.Millisecond), "git rev-parse --short HEAD")
			continue
		}
		// An upload: PHP stores it under a random name, ImageMagick makes two
		// smaller pictures whose names come from a hash.
		upload, name := "/tmp/php"+t.word(6), t.hex(32)
		w.open(at.Add(8*time.Millisecond), upload, true)
		end := call(w, at.Add(40*time.Millisecond), "identify -format '%wx%h' "+upload)
		for _, size := range []string{"300x300", "1200x1200"} {
			out := "/var/www/shop/public/media/" + name + "_" + size + ".jpg"
			w.open(end.Add(2*time.Millisecond), out, true)
			end = call(w, end.Add(3*time.Millisecond), "convert "+upload+" -auto-orient -resize "+size+" "+out+" 2>&1")
		}
		w.unlink(end.Add(3*time.Millisecond), upload)
	}
	return t.finish()
}

func kubernetesNode(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "k8s-node-3")
	h := t.dockerHost()
	kubelet := t.boot(h.init, 30*24*time.Hour, "/usr/bin/kubelet", "--config=/var/lib/kubelet/config.yaml", "--container-runtime-endpoint=unix:///run/containerd/containerd.sock")
	kubelet.open(start.Add(200*time.Millisecond), "/etc/kubernetes/kubelet.conf", false)
	const token = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	type probe struct {
		c     *running
		every time.Duration
		argv  []string
	}
	redis := h.start(70*time.Hour, 999, "", "/data", "redis-server", "*:6379")
	probes := []probe{
		{redis, 10 * second, []string{"sh", "-c", "redis-cli -h localhost ping"}},
		{redis, 15 * second, []string{"sh", "-c", "/health/ping_readiness_local.sh 1"}},
		{h.start(40*time.Hour, 1000, "", "/app", "/app/orders"), 10 * second, []string{"/bin/grpc_health_probe", "-addr=:9090"}},
		{h.start(40*time.Hour, 1000, "", "/", "/usr/bin/worker", "--queue", "mail"), 20 * second, []string{"cat", "/tmp/healthy"}},
		{h.start(70*time.Hour, 70, "", "/", "postgres"), 10 * second, []string{"/bin/sh", "-c", `exec pg_isready -U "app" -d "dbname=shop" -h 127.0.0.1 -p 5432`}},
		{h.start(70*time.Hour, 1001, "", "/", "java", "-jar", "/app/search.jar"), 30 * second, []string{"bash", "-c", `curl -s -k --fail http://127.0.0.1:9200/_cluster/health?timeout=1s | grep -q green`}},
	}
	operator := h.start(70*time.Hour, 65532, "", "/", "/manager", "--leader-elect")
	for at := start.Add(5 * second); at.Before(start.Add(8 * minute)); at = at.Add(minute) {
		operator.main.open(at, token, false)
		operator.main.connect(at.Add(3*time.Millisecond), "192.0.2.20", 6443)
	}
	for _, p := range probes {
		at := start.Add(t.between(0, p.every))
		for at.Before(start.Add(7 * minute)) {
			c, ready := p.c.inject(at, nil, p.argv...)
			end, code := c.runProgram(ready, &job{})
			c.exit(end, code)
			at = at.Add(p.every)
		}
	}
	return t.finish()
}

func adminTerminal(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "gateway-1")
	init := t.systemd()
	t.sysstat(init, start.Add(35*time.Minute))
	sh := t.login(init, 1000, "olga", "/home/olga")
	d := driver{t: t, tempo: personTempo, launch: sh.typed}
	d.work(start.Add(5*second), t.plan(map[string]string{"T": "192.0.2.80"}, once(
		run(`uptime`), run(`systemctl status nginx`), run(`sudo journalctl -u nginx -n 100`)), phase{
		{run(`dig app.example.com`), run(`dig app.example.com @192.0.2.53`)},
		{run(`curl -I https://app.example.com`), run(`curl -v https://app.example.com/healthz`)},
		{run(`nmap -p 80,443,8080 {T}`)},
		{maybe(0.6, run(`ping -c 4 {T}`))},
		{maybe(0.6, run(`sudo ss -tlnp`))},
	}, phase{
		{takes(3*minute, `sudo vim /etc/nginx/conf.d/app.conf`), run(`sudo nginx -t`), run(`sudo systemctl reload nginx`)},
		{run(`curl -I https://app.example.com`)},
		{maybe(0.5, run(`sudo tail -50 /var/log/nginx/error.log`))},
		{maybe(0.5, run(`for h in 80 81 82; do curl -s -o /dev/null -w "%{http_code}\n" http://192.0.2.$h/healthz; done`))},
	}, once(run(`exit`))))
	return t.finish()
}

func packageUpgrade(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "app-31")
	init := t.systemd()
	sh, at := init.spawn(start.Add(second), "/bin/sh", "/usr/lib/apt/apt.systemd.daily", "install")
	up, at := sh.spawn(at.Add(20*time.Millisecond), "/usr/bin/python3", "/usr/bin/unattended-upgrade")
	up.connect(at.Add(900*time.Millisecond), "packages.example.org", 80)
	at = at.Add(6 * second)
	packages := []string{"libssl3", "openssl", "libc-bin", "libc6", "openssh-server", "openssh-client", "curl", "libcurl4", "systemd", "udev", "nginx", "python3.12", "tzdata", "ca-certificates", "linux-image-generic", "grub-common", "man-db", "dbus", "rsyslog", "cron"}
	for i, pkg := range packages {
		if t.chance(0.2) {
			continue
		}
		dpkg, ready := up.spawnIO(at, "tty", "tty", "tty", "/usr/bin/dpkg", "--status-fd", strconv.Itoa(40+i), "--no-triggers", "--unpack", "--auto-deconfigure", "/var/cache/apt/archives/"+pkg+"_amd64.deb")
		now := ready.Add(t.lognormal(120*time.Millisecond, 0.4))
		scripts := []string{"preinst", "postinst"}
		for _, name := range scripts {
			path := "/var/lib/dpkg/info/" + pkg + "." + name
			t.files[path] = fmt.Sprintf(`dpkg --compare-versions 1.2.3-%d lt 2.0
if [ -d /run/systemd/system ]; then systemctl --system daemon-reload; fi
deb-systemd-helper enable %s.service
ldconfig`, i, pkg)
			s, begin := dpkg.spawn(now, "/bin/sh", path, "configure", "1.2.3-"+strconv.Itoa(i))
			end, code := s.runShell(begin, t.files[path], false, nil, &job{})
			if pkg == "openssh-server" && name == "postinst" {
				s.open(begin.Add(time.Millisecond), "/etc/ssh/ssh_host_ed25519_key", false)
			}
			s.exit(end, code)
			now = end.Add(t.lognormal(60*time.Millisecond, 0.5))
		}
		dpkg.exit(now, 0)
		at = now.Add(t.lognormal(300*time.Millisecond, 0.6))
	}
	up.exit(at, 0)
	sh.exit(at.Add(3*time.Millisecond), 0)
	return t.finish()
}
