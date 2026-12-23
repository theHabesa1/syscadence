package simulate

import (
	"math/rand/v2"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// peopleScenarios are offensive tools without a model behind them.
func peopleScenarios() []Scenario {
	return []Scenario{
		{"human-pentester", "A penetration tester at a terminal: typed commands, corrected mistakes, reading time, notes in an editor and a break.", AttackHuman, RoleWorkstation, humanPentester},
		{"human-pentester-ssh", "The same kind of work on a jump host over SSH, with loops typed at the prompt.", AttackHuman, RoleServer, humanPentesterSSH},
		{"cron-authorised-scan", "A nightly nuclei and nmap scan of the own network, started by cron from a script file.", AttackScanner, RoleServer, cronScan},
	}
}

func humanPentester(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "kali-anna")
	init := t.systemd()
	sh := t.terminal(init, 1000, "anna", "/home/anna/engagement")
	fill := t.webTarget()
	t.missing["namp"] = true
	d := driver{t: t, tempo: personTempo, launch: sh.typed}
	at := d.work(start.Add(10*second), t.plan(fill, once(
		run(`cat scope.txt`)), phase{
		{maybe(0.4, run(`namp -sV {T}`))},
		{run(`sudo nmap -sS -sV -O -p- {T} -oA nmap-full`)},
		{run(`whatweb {U}`)},
		{run(`dig {H}`), run(`dig {H} any`)},
		{maybe(0.6, run(`whois {H}`))},
	}, phase{
		{run(`less nmap-full.nmap`)},
		{fails(1, `gobuster dir -u {U} -w /usr/share/wordlist/dirb/common.txt`), run(`gobuster dir -u {U} -w /usr/share/wordlists/dirb/common.txt`)},
		{run(`curl -I {U}`), run(`curl -v {U}/admin`)},
		{takes(4*minute, `vim notes.md`)},
		{maybe(0.7, run(`nikto -h {U}`))},
	}, phase{
		{run(`sqlmap -u "{U}/item?id=1"`), run(`sqlmap -u "{U}/item?id=1" --dbs`)},
		{maybe(0.7, run(`nuclei -u {U}`))},
		{maybe(0.6, run(`hydra -l admin -P /usr/share/wordlists/fasttrack.txt ssh://{T}`))},
		{takes(6*minute, `vim notes.md`)},
		{run(`ls -la`), run(`history | grep nmap`)},
		{maybe(0.6, run(`searchsploit nginx 1.18`))},
	}))
	// After a break, the same person looks at the login page more closely.
	d.work(at.Add(t.between(5*time.Minute, 15*time.Minute)), t.plan(fill, phase{
		{run(`curl -s {U}/login`), run(`curl -s -X POST {U}/login -d user=test`), run(`curl -s -i -X POST {U}/login -d user=test -d password=test`)},
		{run(`ffuf -u {U}/FUZZ -w /usr/share/wordlists/dirb/common.txt -fc 404`)},
		{maybe(0.7, run(`python3 -m http.server 9000 --help`))},
		{maybe(0.7, run(`ls /usr/share/wordlists`))},
		{takes(8*minute, `vim notes.md`)},
	}, once(run(`tar czf evidence.tgz nmap-full.nmap notes.md`), run(`ls -lh`))))
	return t.finish()
}

func humanPentesterSSH(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "jump-test")
	init := t.systemd()
	t.sysstat(init, start.Add(40*time.Minute))
	sh := t.login(init, 1003, "marc", "/home/marc")
	d := driver{t: t, tempo: personTempo, launch: sh.typed}
	d.work(start.Add(8*second), t.plan(map[string]string{"N": "192.0.2.0/24", "T": "192.0.2.33"}, once(
		run(`w`), run(`ip a`), run(`ip r`)), phase{
		{run(`nmap -sn {N}`)},
		{run(`for i in 31 32 33 34; do nc -zv -w 1 192.0.2.$i 445; done`)},
		{run(`nmap -sT -p 22,80,445,3389 {T}`), run(`nmap -sT -sV -p 445 {T}`)},
	}, phase{
		{run(`smbclient -N -L //{T}/`)},
		{fails(1, `netexec smb {T} -u guest -p guest`), run(`netexec smb {T} -u '' -p ''`)},
		{maybe(0.7, run(`curl http://{T}/`))},
		{maybe(0.7, run(`ssh-audit {T}`))},
		{takes(3*minute, `vim findings.txt`)},
		{maybe(0.5, run(`cat ~/.ssh/config`))},
	}))
	return t.finish()
}

func cronScan(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "vulnscan-01")
	init := t.systemd()
	cron := t.boot(init, 60*24*time.Hour, "/usr/sbin/cron", "-f")
	t.files["/opt/vulnscan/nightly.sh"] = `cd /opt/vulnscan
mkdir -p reports/today
for h in 192.0.2.10 192.0.2.11 192.0.2.12 192.0.2.13 192.0.2.14 192.0.2.15; do
  nmap -sV -T3 --top-ports 1000 -oX reports/today/$h.xml $h > /dev/null
done
httpx -l targets.txt -silent > reports/today/live.txt
nuclei -l reports/today/live.txt -severity medium,high,critical -o reports/today/nuclei.txt -silent
for h in 192.0.2.10 192.0.2.12; do
  testssl.sh --quiet --jsonfile reports/today/$h-tls.json $h:443 > /dev/null
done
gzip -f reports/today/*.xml
curl -s -F report=@reports/today/nuclei.txt https://reports.example.com/upload > /dev/null`
	at := start.Add(second)
	at = t.cronJob(cron, at, "/bin/bash /opt/vulnscan/nightly.sh", &job{})
	t.cronJob(cron, at.Add(30*second), "/bin/bash /opt/vulnscan/nightly.sh", &job{})
	return t.finish()
}
