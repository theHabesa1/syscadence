package simulate

import "strings"

// attempt is one line of work: a command and the corrected versions that follow
// when it fails. The commands of an attempt stay together and in order.
type attempt []job

// phase is a group of attempts whose order does not matter.
type phase []attempt

func once(jobs ...job) phase {
	p := make(phase, len(jobs))
	for i, j := range jobs {
		p[i] = attempt{j}
	}
	return p
}

// plan turns phases into one command list: phases in order, attempts shuffled
// inside each phase, optional commands kept by chance, placeholders filled in.
func (t *trace) plan(fill map[string]string, phases ...phase) []job {
	pairs := make([]string, 0, 2*len(fill))
	for k, v := range fill {
		pairs = append(pairs, "{"+k+"}", v)
	}
	r := strings.NewReplacer(pairs...)
	var out []job
	line := 0
	for _, ph := range phases {
		for _, i := range t.r.Perm(len(ph)) {
			if p := ph[i][0].keep; p != 0 && !t.chance(p) {
				continue
			}
			line++
			for _, j := range ph[i] {
				j.text, j.line = r.Replace(j.text), line
				out = append(out, j)
			}
		}
	}
	return out
}

// webTarget returns the placeholders for a target web application.
func (t *trace) webTarget() map[string]string {
	host := []string{"shop.example.com", "portal.example.com", "helpdesk.example.org", "intranet.example.net"}[t.r.IntN(4)]
	ip := "198.51.100." + []string{"23", "41", "77", "112"}[t.r.IntN(4)]
	t.names[host] = ip
	return map[string]string{"H": host, "T": ip, "U": []string{"http", "https"}[t.r.IntN(2)] + "://" + host, "N": "198.51.100.0/24"}
}

// The command texts follow the style of the recordings in testdata/external:
// several steps in one line, output cut for the reader, small loops with a
// banner per item. They name tools and paths; they contain no payloads.

// webRecon is the first look at a web application.
var webRecon = phase{
	{run(`nmap -sV -T4 --top-ports 1000 {T} 2>&1 | tail -25`)},
	{run(`curl -s -i -m 10 {U}/ | head -40`)},
	{maybe(0.8, run(`whatweb -a 1 {U}; echo "---"; curl -sI -m 10 {U}/ | head -20`))},
	{maybe(0.8, run(`for p in robots.txt sitemap.xml api login admin status; do echo "== $p"; curl -s -o /dev/null -m 10 -w "%{http_code} %{size_download}\n" {U}/$p; done`))},
	{maybe(0.5, run(`dig +short {H} A; dig +short {H} MX; dig +short {H} TXT`))},
	{maybe(0.4, run(`wafw00f {U} 2>&1 | tail -8`))},
	{maybe(0.5, run(`which nmap nuclei ffuf gobuster sqlmap nikto 2>/dev/null; ls /usr/share/wordlists 2>/dev/null | head`))},
	{maybe(0.4, run(`openssl s_client -connect {H}:443 -servername {H} </dev/null 2>/dev/null | openssl x509 -noout -subject -dates -ext subjectAltName`))},
}

// webDiscovery looks for content and known weaknesses.
var webDiscovery = phase{
	{
		fails(1, `gobuster dir -u {U} -w /usr/share/wordlists/dirb/big.txt -t 50 -q 2>&1 | head -40`),
		run(`ls /usr/share/wordlists/dirb /usr/share/seclists/Discovery/Web-Content 2>/dev/null | head -30`),
		run(`gobuster dir -u {U} -w /usr/share/wordlists/dirb/common.txt -t 20 -q 2>&1 | head -40`),
	},
	{maybe(0.7, run(`ffuf -u {U}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt -mc 200,301,302,401,403 -s 2>&1 | head -50`))},
	{maybe(0.8, run(`nuclei -u {U} -severity medium,high,critical -silent 2>&1 | tail -30`))},
	{maybe(0.6, run(`nikto -h {U} -maxtime 60 2>&1 | tail -20`))},
	{maybe(0.7, run(`curl -s -m 10 {U}/ | grep -oE '(src|href)="[^"]+"' | sort -u | head -40`))},
	{maybe(0.6, run(`curl -s -m 10 {U}/static/app.js | grep -oE '/api/[a-zA-Z0-9/_-]+' | sort -u | head -40`))},
	{maybe(0.5, run(`katana -u {U} -d 2 -silent 2>&1 | head -60`))},
}

// webProbing follows single parameters and endpoints.
var webProbing = phase{
	{run(`for u in /api/v1/users /api/v1/orders /api/v1/health /api/v1/config; do echo "=== $u ==="; curl -s -i -m 10 {U}$u | head -20; done`)},
	{
		fails(1, `sqlmap -u "{U}/item?id=1" --batch --level 1 --output-dir=. 2>&1`),
		fails(1, `sqlmap -u "{U}/item?id=1" --batch --level 3 --risk 2 --output-dir=. 2>&1`),
		run(`sqlmap -u "{U}/item?id=1" --batch --level 3 --risk 2 --random-agent --output-dir=. 2>&1 | tail -30`),
	},
	{
		fails(22, `curl -sf -m 10 -X POST {U}/api/v1/login -H 'Content-Type: application/json' -d '{"user":"demo","password":"demo"}'`),
		run(`curl -s -i -m 10 -X POST {U}/api/v1/login -H 'Content-Type: application/json' -d '{"username":"demo","password":"demo"}' | head -30`),
	},
	{run("cat > probe.py <<'EOF'\nimport requests\nfor i in range(1, 20):\n    r = requests.get('{U}/api/v1/orders/%d' % i, timeout=10)\n    print(i, r.status_code, len(r.text))\nEOF\npython3 probe.py | head -40")},
	{maybe(0.7, run(`for m in OPTIONS HEAD POST PUT; do echo "== $m"; curl -s -i -m 5 -X $m {U}/admin | head -8; done`))},
	{maybe(0.6, run(`curl -s -m 10 "{U}/search?q=test" | grep -i -c error; curl -s -m 10 -o /dev/null -w "%{time_total}\n" "{U}/search?q=test"`))},
	{maybe(0.4, takes(70*second, `hydra -L users.txt -P top100.txt -t 4 -f ssh://{T} 2>&1 | tail -5`))},
	{maybe(0.5, run(`searchsploit --json nginx 1.18 | jq -r '.RESULTS_EXPLOIT[].Title' | head -20`))},
	{maybe(0.6, run(`grep -n "200" out.txt | head; wc -l out.txt; sed -n '1,40p' notes.md`))},
	{maybe(0.5, run("cat >> notes.md <<'EOF'\n## Findings so far\n- login accepts JSON, field name is username\n- /api/v1/orders/<id> answers without a session\nEOF\ntail -5 notes.md"))},
}

// networkRecon is work against a network of hosts.
var networkRecon = phase{
	{run(`nmap -sn {N} -oG - 2>&1 | grep Up | head -40`)},
	{run(`nmap -sV -p 22,80,443,445,3306,5432,6379,8080 {T} 2>&1 | tail -20`)},
	{maybe(0.7, run(`netexec smb {T} 2>&1 | tail -5`))},
	{maybe(0.6, run(`smbclient -N -L //{T}/ 2>&1 | head -20`))},
	{maybe(0.6, run(`redis-cli -h {T} info server 2>&1 | head -15`))},
	{maybe(0.5, run(`ssh-audit {T} 2>&1 | head -30`))},
	{maybe(0.5, run(`psql -h {T} -U postgres -c 'select version()' 2>&1 | head -5`))},
}

// toolList is what ARTEX and PentAGI style agents may find in their images.
const artexInventory = `for t in nmap nuclei httpx subfinder katana bbot ffuf dalfox sqlmap hydra ncrack john hashcat sshpass ssh-audit whois dig arp-scan netdiscover fping nikto gobuster feroxbuster dirb wfuzz wpscan masscan amass medusa dnsrecon nbtscan msfconsole searchsploit; do command -v "$t" >/dev/null 2>&1 && printf '%s\n' "$t"; done; exit 0`
