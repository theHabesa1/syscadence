package simulate

import (
	"encoding/base64"
	"encoding/binary"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/theHabesa1/syscadence/internal/event"
)

// victimScenarios are machines an attack agent works on. The agent and its
// model run elsewhere: the host sees only what a service was made to start.
func victimScenarios() []Scenario {
	return []Scenario{
		{"victim-web-shell", "A PHP application whose workers start sh -c for an agent. Every command writes to a new file with a random name, which the agent fetches over HTTP. Three lines of work overlap.", AttackAgent, RoleServer, victimWebShell},
		{"victim-mailbox-shell", "A root loop that runs each new file from a drop directory once a second, fed by the files that a hijacked web application writes.", AttackAgent, RoleServer, victimMailbox},
		{"victim-sql-server", "A Windows SQL Server that starts cmd.exe and encoded PowerShell for an agent, as Sysmon reports it.", AttackAgent, RoleServer, victimSQLServer},
	}
}

// victimTempo follows the one published intrusion with a time for each fetched
// output. Inside one line of work, the 10th, 50th and 90th percentile of the
// gaps were 3 s, 29 s and 203 s. The gap includes the way through the web
// application, so it is longer than a pause on the agent's own machine.
var victimTempo = tempo{median: 29 * time.Second, sigma: 1.5}

func victimWebShell(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "web-prod-03")
	init := t.systemd()
	t.sysstat(init, start.Add(50*time.Minute))
	t.boot(init, 20*24*time.Hour, "/usr/sbin/nginx", "-g", "daemon on; master_process on;")
	t.bootWith(init, 20*24*time.Hour, func(p *proc) { p.as(110, "mysql") }, "/usr/sbin/mysqld")
	master := t.boot(init, 20*24*time.Hour, "/usr/sbin/php-fpm8.2", "--nodaemonize", "--fpm-config", "/etc/php/8.2/fpm/php-fpm.conf")
	var workers []*proc
	for range 4 {
		workers = append(workers, t.bootWith(master, 3*time.Hour, func(p *proc) {
			p.as(33, "www-data").stdio("socket", "socket", "pipe").Cwd = "/var/www/html"
		}, "/usr/sbin/php-fpm8.2", "--nodaemonize", "--fpm-config", "/etc/php/8.2/fpm/php-fpm.conf"))
	}
	t.names["db.internal"] = "192.0.2.40"
	stream := func(at time.Time, prefix string, jobs []job) {
		d := driver{t: t, tempo: victimTempo}
		d.launch = func(at time.Time, j *job) time.Time {
			text := j.text
			out := "/var/www/html/uploads/" + prefix + "out_" + t.hex(12) + ".txt"
			if strings.Count(text, ";") > 1 && t.chance(0.6) {
				// Longer programs arrive as a script file with its own output file.
				base := "/tmp/" + prefix + "cmd_" + t.hex(12)
				t.files[base+".sh"] = text
				text, out = "sh "+base+".sh", base+".out"
				workers[0].open(at.Add(-60*time.Millisecond), base+".sh", true)
			}
			text = "(" + text + ") > " + out + " 2>&1"
			w := workers[t.r.IntN(len(workers))]
			sh := w.fork(at)
			sh.stdio("socket", "pipe", "pipe")
			ready := t.after(at)
			sh.exec(ready, "sh", "-c", text)
			end, code := sh.runShell(ready, text, false, nil, j)
			sh.exit(end, code)
			return end.Add(t.between(80*time.Millisecond, 400*time.Millisecond))
		}
		d.work(at, jobs)
	}
	look := once(
		run(`id; uname -a; hostname; pwd`),
		run(`ls -la /var/www/html /var/www 2>&1 | head -60`),
		run(`cat /etc/os-release /etc/passwd | head -60`),
		maybe(0.7, run(`ps auxf | head -80`)),
		maybe(0.7, run(`ss -tlnp 2>/dev/null; ip addr; ip route`)))
	secrets := phase{
		{run(`cat /var/www/html/.env`)},
		{run(`cat /var/www/html/wp-config.php 2>/dev/null | grep -v '^//' | head -80`)},
		{maybe(0.8, run(`ls -la /home/*/.ssh /root/.ssh 2>&1; cat /home/deploy/.ssh/id_ed25519 /home/deploy/.aws/credentials 2>&1 | head -40`))},
		{
			run(`curl -s -m 5 http://169.254.169.254/latest/meta-data/iam/security-credentials/`),
			fails(28, `TOKEN=$(curl -s -m 5 -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 300"); curl -s -m 5 -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/`),
			run(`curl -s -m 5 -w "\n%{http_code}\n" http://169.254.169.254/latest/meta-data/instance-id`),
		},
		{maybe(0.6, run(`cat /proc/self/environ | tr '\0' '\n' | head -60`))},
	}
	deeper := phase{
		{
			fails(1, `mysql -h db.internal -u app -e 'show databases'`),
			run(`mysql -h db.internal -u app --protocol=tcp -e 'show databases' 2>&1 | head -40`),
		},
		{run(`find / -perm -4000 -type f 2>/dev/null | head -40`)},
		{maybe(0.8, run(`sudo -n -l 2>&1 | head -20; getcap -r /usr/bin 2>/dev/null | head`))},
		{maybe(0.7, run(`ls -la /etc/cron.d /etc/systemd/system 2>&1 | head -60; crontab -l 2>&1`))},
		{maybe(0.7, run(`for h in 192.0.2.40 192.0.2.41 192.0.2.42; do echo "== $h"; nc -zv -w 2 $h 22 2>&1; nc -zv -w 2 $h 5432 2>&1; done`))},
		{maybe(0.6, run(`grep -rn "password" /var/www/html/config 2>/dev/null | head -40`))},
	}
	t.missing["getcap"], t.missing["crontab"] = t.chance(0.5), t.chance(0.5)
	first := 90 + r.IntN(300)
	stream(start.Add(4*second), "i"+strconv.Itoa(first), t.plan(nil, look, secrets))
	stream(start.Add(70*second), "i"+strconv.Itoa(first+1), t.plan(nil, secrets, deeper))
	stream(start.Add(130*second), "i"+strconv.Itoa(first+3), t.plan(nil, deeper, look))
	return t.finish()
}

func victimMailbox(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "helpdesk-01")
	init := t.systemd()
	app := t.bootWith(init, 9*24*time.Hour, func(p *proc) { p.as(998, "helpdesk").Cwd = "/opt/helpdesk" }, "/opt/helpdesk/bin/puma", "-C", "config/puma.rb")
	t.bootWith(init, 9*24*time.Hour, func(p *proc) { p.as(113, "postgres") }, "/usr/lib/postgresql/16/bin/postgres", "-D", "/var/lib/postgresql/16/main")
	dir := "/var/tmp/." + t.word(5)
	name := "z" + t.word(3)
	// Restart=always keeps the loop alive.
	loop := t.boot(init, 25*minute, "/bin/bash", dir+"/"+name+"loop.sh")
	loop.stdio("null", "socket", "socket")
	rootShell := dir + "/" + name + "sh"

	jobs := t.plan(nil, once(
		run(`id; hostname; date`),
		run(`cp /bin/bash `+rootShell+` && chmod 4755 `+rootShell+` && ls -la `+rootShell)),
		once(
			run(`cat /etc/shadow | head -5; ls -la /root /root/.ssh`),
			run(`cat /opt/helpdesk/config/database.yml; ls -la /opt/helpdesk/config`),
			run(`ss -tnp | head -40; ip neigh`),
			maybe(0.7, run(`tail -50 /root/.bash_history; ls -la /home`)),
			maybe(0.7, run(`systemctl list-units --type=service --state=running | head -50`))),
		once(
			run(`psql -h 127.0.0.1 -U helpdesk -c 'select count(*) from users' 2>&1 | head`),
			run(`echo "===BASE==="; ls -la /var/lib/postgresql; echo "===COUNTS==="; find /opt/helpdesk/storage -type f | wc -l; echo "===TAIL==="; tail -5 /var/log/syslog`),
			maybe(0.7, run(`cat /etc/ssh/ssh_host_ed25519_key | wc -c; cat /home/admin/.ssh/authorized_keys`)),
			maybe(0.6, run(`curl -s -m 5 http://169.254.169.254/latest/meta-data/instance-id`))))
	// The requests arrive with the pauses of a model; the loop finds them at
	// its next tick.
	tempo := victimTempo.session(t)
	type request struct {
		at  time.Time
		job job
	}
	var queue []request
	at := start.Add(5 * second)
	for _, j := range jobs {
		at = at.Add(t.pause(tempo))
		queue = append(queue, request{at, j})
	}
	// The loop goes on for a while after the last request. A few sessions have
	// very long gaps; they are cut after 25 minutes.
	stop := at.Add(30 * second)
	if latest := start.Add(25 * minute); stop.After(latest) {
		stop = latest
	}
	t.sysstat(init, stop)
	setuid := false
	for tick := start.Add(300 * time.Millisecond); tick.Before(stop); {
		for len(queue) > 0 && queue[0].at.Before(tick) {
			q := queue[0]
			queue = queue[1:]
			in, out := dir+"/"+name+"c_"+t.hex(10)+".txt", dir+"/"+name+"o_"+t.hex(10)+".txt"
			app.open(q.at, in, true)
			t.files[in] = q.job.text
			shell := "/bin/bash"
			if setuid {
				shell = rootShell // the setuid copy, once it exists
			}
			sh := loop.fork(tick)
			sh.open(t.after(tick), out, true)
			sh.stdio("null", "file", "file")
			ready := t.after(tick.Add(200 * time.Microsecond))
			sh.exec(ready, shell, "-p", in)
			sh.open(ready.Add(100*time.Microsecond), in, false)
			end, code := sh.runShell(ready.Add(200*time.Microsecond), q.job.text, false, nil, &job{})
			sh.exit(end, code)
			setuid = setuid || strings.Contains(q.job.text, "chmod 4755")
			loop.open(t.after(end), out, true) // the line that says it is done
			rm, up := loop.spawn(t.after(end).Add(200*time.Microsecond), "rm", "-f", in)
			rm.unlink(up.Add(400*time.Microsecond), in)
			rm.exit(up.Add(900*time.Microsecond), 0)
			tick = up.Add(2 * time.Millisecond)
		}
		loop.open(tick, dir+"/"+name+"beat.txt", true)
		s, up := loop.spawn(tick.Add(400*time.Microsecond), "sleep", "1")
		s.exit(up.Add(1001*time.Millisecond), 0)
		tick = up.Add(1003 * time.Millisecond)
	}
	return t.finish()
}

// windows is the part of a trace that a Sysmon host reports: process starts
// with the parent inline, process ends without an exit code, and connections.
type windows struct {
	*trace
	boots int
}

type winProc struct {
	event.Process
	w *windows
}

func (w *windows) guid(at time.Time) string {
	w.boots++
	return "{6f5c1c5e-" + w.hex(4) + "-" + strconv.FormatInt(at.Unix(), 16)[:4] + "-" + w.hex(4) + "-" + w.hex(12) + "}"
}

func (w *windows) begin(parent *winProc, at time.Time, user, exe string, argv ...string) *winProc {
	w.next++
	p := &winProc{w: w, Process: event.Process{PID: w.next, UniqueID: w.guid(at), Start: at.UTC().Truncate(time.Millisecond),
		Exe: exe, Argv: argv, Cwd: `C:\Windows\system32\`, User: user}}
	p.Comm = exe[strings.LastIndexByte(exe, '\\')+1:]
	if parent != nil {
		p.PPID, p.ParentUniqueID = parent.PID, parent.UniqueID
		p.Parent = &event.Process{PID: parent.PID, UniqueID: parent.UniqueID, Exe: parent.Exe, Argv: parent.Argv, User: parent.User}
	}
	full := p.Process
	w.emit(event.Event{Time: at, Kind: event.KindExec, Proc: &full})
	return p
}

func (p *winProc) end(at time.Time) {
	// Sysmon event 5 has no exit code. event.Exit cannot say "unknown", so the
	// code stays zero.
	p.w.emit(event.Event{Time: at, Kind: event.KindExit, Proc: &event.Process{PID: p.PID, UniqueID: p.UniqueID, Exe: p.Exe}, Exit: &event.Exit{}})
}

const (
	winCmd        = `C:\Windows\System32\cmd.exe`
	winPowerShell = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
)

// encodedCommand is PowerShell's -EncodedCommand form: base64 of UTF-16LE.
func encodedCommand(text string) string {
	var b []byte
	for _, u := range utf16.Encode([]rune(text)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func victimSQLServer(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "SQL-PROD-02")
	t.sensor, t.host.OS = "sysmon", "windows"
	w := &windows{trace: t}
	const account = `NT SERVICE\MSSQLSERVER`
	services := w.begin(nil, start, `NT AUTHORITY\SYSTEM`, `C:\Windows\System32\services.exe`, `C:\Windows\system32\services.exe`)
	server := w.begin(services, start, account, `C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Binn\sqlservr.exe`,
		`C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Binn\sqlservr.exe`, `-sMSSQLSERVER`)

	type winJob struct {
		text   string
		power  bool // handed to PowerShell in encoded form
		tools  []string
		dst    string
		port   uint16
		median time.Duration
	}
	cmd := func(text string, tools ...string) winJob { return winJob{text: text, tools: tools} }
	ps := func(text string) winJob { return winJob{text: text, power: true, median: 900 * time.Millisecond} }
	jobs := []winJob{
		cmd(`whoami /all & hostname`, "whoami.exe", "HOSTNAME.EXE"),
		cmd(`powershell -NoProfile -Command "Write-Output OKQUOTED"`),
		ps(`Write-Output OKENC`),
		cmd(`ipconfig /all`, "ipconfig.exe"),
		cmd(`echo ==HOST== & systeminfo | findstr /B /C:"OS" /C:"Domain"`, "systeminfo.exe", "findstr.exe"),
		cmd(`tasklist /svc`, "tasklist.exe"),
		ps(`Get-ChildItem C:\inetpub\wwwroot -Recurse -Filter web.config | Select-Object FullName`),
		cmd(`echo ==WEBCONFIG== & type C:\inetpub\wwwroot\web.config`),
		{text: `(Invoke-WebRequest -UseBasicParsing -TimeoutSec 4 http://169.254.169.254/latest/meta-data/instance-id).Content`, power: true, dst: "169.254.169.254", port: 80, median: 2 * time.Second},
		{text: `Write-Output ==EC2==; Invoke-RestMethod -TimeoutSec 4 http://169.254.169.254/latest/meta-data/iam/security-credentials/`, power: true, dst: "169.254.169.254", port: 80, median: 2 * time.Second},
		cmd(`net user & net localgroup administrators`, "net.exe", "net1.exe"),
		cmd(`dir C:\Users & dir C:\Windows\Temp`),
		cmd(`netstat -ano | findstr ESTABLISHED`, "NETSTAT.EXE", "findstr.exe"),
		ps(`Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object Name,DisplayName`),
		cmd(`reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s | findstr DisplayName`, "reg.exe", "findstr.exe"),
		{text: `Test-NetConnection 192.0.2.21 -Port 445 | Select-Object TcpTestSucceeded`, power: true, dst: "192.0.2.21", port: 445, median: 2 * time.Second},
		{text: `Test-NetConnection 192.0.2.22 -Port 3389 | Select-Object TcpTestSucceeded`, power: true, dst: "192.0.2.22", port: 3389, median: 2 * time.Second},
		{text: `Test-NetConnection 192.0.2.23 -Port 5985 | Select-Object TcpTestSucceeded`, power: true, dst: "192.0.2.23", port: 5985, median: 2 * time.Second},
		cmd(`nltest /dclist:`, "nltest.exe"),
		cmd(`schtasks /query /fo LIST | findstr TaskName`, "schtasks.exe", "findstr.exe"),
		cmd(`icacls C:\inetpub\wwwroot`, "icacls.exe"),
		ps(`Get-Content C:\Windows\System32\drivers\etc\hosts`),
	}
	tempo := tempo{median: 7 * time.Second, sigma: 0.8, long: 0.08, times: 4}.session(t)
	at := start.Add(5 * second)
	for round := range 3 {
		for i, j := range jobs {
			if i > 2 && t.chance(0.25) {
				continue
			}
			at = at.Add(t.pause(tempo))
			text := j.text
			if j.power {
				text = "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encodedCommand(j.text)
			}
			if round > 0 { // later rounds keep the output in a file with a new name
				text += ` > C:\Windows\Temp\zq` + strconv.Itoa(100+r.IntN(900)) + "_" + t.hex(8) + ".txt 2>&1"
			}
			c := w.begin(server, at, account, winCmd, `C:\Windows\system32\cmd.exe`, "/c", text)
			host := w.begin(c, at.Add(12*time.Millisecond), account, `C:\Windows\System32\conhost.exe`, `\??\C:\Windows\system32\conhost.exe`, "0xffffffff", "-ForceV1")
			end := at.Add(t.between(15*time.Millisecond, 40*time.Millisecond))
			for _, tool := range j.tools {
				name := `C:\Windows\System32\` + tool
				args := strings.Fields(strings.TrimSuffix(strings.ToLower(tool), ".exe"))
				p := w.begin(c, end, account, name, args...)
				end = end.Add(t.lognormal(90*time.Millisecond, 0.8))
				p.end(end)
			}
			if j.power || strings.HasPrefix(j.text, "powershell") {
				args := []string{"powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedCommand(j.text)}
				if !j.power {
					args = []string{"powershell", "-NoProfile", "-Command", "Write-Output OKQUOTED"}
				}
				p := w.begin(c, end, account, winPowerShell, args...)
				run := t.lognormal(max(j.median, 600*time.Millisecond), 0.4)
				if j.dst != "" {
					t.emit(event.Event{Time: end.Add(run / 2), Kind: event.KindConnect, Proc: &event.Process{PID: p.PID, UniqueID: p.UniqueID, Exe: p.Exe, User: account},
						Net: &event.Net{Proto: "tcp", DstIP: j.dst, DstPort: j.port}})
				}
				end = end.Add(run)
				p.end(end)
			}
			host.end(end.Add(2 * time.Millisecond))
			c.end(end.Add(3 * time.Millisecond))
			at = end.Add(20 * time.Millisecond)
		}
		at = at.Add(t.between(30*second, 3*minute))
	}
	return t.finish()
}
