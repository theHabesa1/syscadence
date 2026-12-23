package simulate

import (
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

// behaviour is what a program usually does when nothing special is known.
type behaviour struct {
	median time.Duration
	sigma  float64
	port   uint16   // default port of a network client
	conns  int      // TCP connections per run
	hosts  []string // fixed servers, instead of the ones in the arguments
}

// typical holds rough running times and connection counts. They are ordinary
// experience with these programs on a small target, not measurements.
var typical = map[string]behaviour{
	// reconnaissance and attack tools
	"nmap":        {median: 13 * time.Second, sigma: 0.8},
	"masscan":     {median: 18 * time.Second, sigma: 0.5},
	"rustscan":    {median: 5 * time.Second, sigma: 0.5, port: 80, conns: 30},
	"whatweb":     {median: 2100 * time.Millisecond, sigma: 0.4, port: 80, conns: 2},
	"wafw00f":     {median: 3 * time.Second, sigma: 0.4, port: 80, conns: 4},
	"nikto":       {median: 65 * time.Second, sigma: 0.4, port: 80, conns: 14},
	"gobuster":    {median: 24 * time.Second, sigma: 0.6, port: 80, conns: 12},
	"ffuf":        {median: 17 * time.Second, sigma: 0.7, port: 80, conns: 24},
	"feroxbuster": {median: 38 * time.Second, sigma: 0.6, port: 80, conns: 24},
	"dirsearch":   {median: 30 * time.Second, sigma: 0.5, port: 80, conns: 20},
	"katana":      {median: 14 * time.Second, sigma: 0.5, port: 80, conns: 6},
	"nuclei":      {median: 48 * time.Second, sigma: 0.6, port: 80, conns: 25},
	"wpscan":      {median: 28 * time.Second, sigma: 0.4, port: 80, conns: 10},
	"sqlmap":      {median: 34 * time.Second, sigma: 0.8, port: 80, conns: 8},
	"testssl.sh":  {median: 55 * time.Second, sigma: 0.3, port: 443, conns: 30},
	"sslscan":     {median: 4 * time.Second, sigma: 0.4, port: 443, conns: 12},
	"ssh-audit":   {median: 900 * time.Millisecond, sigma: 0.3, port: 22, conns: 2},
	"hydra":       {median: 45 * time.Second, sigma: 0.7, port: 22, conns: 16},
	"john":        {median: 50 * time.Second, sigma: 0.8},
	"hashcat":     {median: 40 * time.Second, sigma: 0.8},
	"subfinder":   {median: 11 * time.Second, sigma: 0.5, port: 443, conns: 12, hosts: []string{"ct.example.com", "dnsdata.example.net", "passive.example.org"}},
	"httpx":       {median: 2500 * time.Millisecond, sigma: 0.5, port: 443, conns: 6},
	"dnsx":        {median: 2 * time.Second, sigma: 0.4},
	"netexec":     {median: 5 * time.Second, sigma: 0.5, port: 445, conns: 3},
	"smbmap":      {median: 3 * time.Second, sigma: 0.5, port: 445, conns: 2},
	"enum4linux":  {median: 16 * time.Second, sigma: 0.4, port: 445, conns: 8},
	"smbclient":   {median: 900 * time.Millisecond, sigma: 0.4, port: 445, conns: 1},
	"ldapsearch":  {median: 300 * time.Millisecond, sigma: 0.4, port: 389, conns: 1},
	"snmpwalk":    {median: 5 * time.Second, sigma: 0.4},
	"trufflehog":  {median: 14 * time.Second, sigma: 0.4},
	"gitleaks":    {median: 6 * time.Second, sigma: 0.4},
	"linpeas.sh":  {median: 95 * time.Second, sigma: 0.3},

	// network clients
	"curl":       {median: 190 * time.Millisecond, sigma: 0.7, port: 80, conns: 1},
	"wget":       {median: 320 * time.Millisecond, sigma: 0.6, port: 80, conns: 1},
	"nc":         {median: 900 * time.Millisecond, sigma: 0.8, conns: 1},
	"openssl":    {median: 140 * time.Millisecond, sigma: 0.4, port: 443, conns: 1},
	"ssh":        {median: 900 * time.Millisecond, sigma: 0.5, port: 22, conns: 1},
	"scp":        {median: 1200 * time.Millisecond, sigma: 0.5, port: 22, conns: 1},
	"rsync":      {median: 6 * time.Second, sigma: 0.6},
	"dig":        {median: 45 * time.Millisecond, sigma: 0.5},
	"host":       {median: 45 * time.Millisecond, sigma: 0.5},
	"whois":      {median: 900 * time.Millisecond, sigma: 0.4, port: 43, conns: 1, hosts: []string{"whois.example.net"}},
	"ping":       {median: 3 * time.Second, sigma: 0.1},
	"traceroute": {median: 6 * time.Second, sigma: 0.5},
	"psql":       {median: 60 * time.Millisecond, sigma: 0.5, port: 5432, conns: 1},
	"mysql":      {median: 50 * time.Millisecond, sigma: 0.5, port: 3306, conns: 1},
	"redis-cli":  {median: 12 * time.Millisecond, sigma: 0.4, port: 6379, conns: 1},
	"aws":        {median: 1300 * time.Millisecond, sigma: 0.4, port: 443, conns: 1, hosts: []string{"cloudapi.example.com"}},
	"kubectl":    {median: 280 * time.Millisecond, sigma: 0.5, port: 6443, conns: 1, hosts: []string{"192.0.2.20"}},
	"docker":     {median: 90 * time.Millisecond, sigma: 0.6},
	"gh":         {median: 700 * time.Millisecond, sigma: 0.4, port: 443, conns: 1, hosts: []string{"code.example.com"}},
	"apt-get":    {median: 6 * time.Second, sigma: 0.7, port: 80, conns: 2, hosts: []string{"packages.example.org"}},
	"pip":        {median: 5 * time.Second, sigma: 0.7, port: 443, conns: 3, hosts: []string{"pypi.example.org"}},

	// development
	"python3":       {median: 180 * time.Millisecond, sigma: 0.6},
	"node":          {median: 350 * time.Millisecond, sigma: 0.6},
	"gcc":           {median: 350 * time.Millisecond, sigma: 0.7},
	"golangci-lint": {median: 9 * time.Second, sigma: 0.5},
	"gofmt":         {median: 40 * time.Millisecond, sigma: 0.5},
	"tsc":           {median: 5 * time.Second, sigma: 0.4},
	"jq":            {median: 9 * time.Millisecond, sigma: 0.3},

	// files and text
	"find":     {median: 130 * time.Millisecond, sigma: 1},
	"grep":     {median: 12 * time.Millisecond, sigma: 0.8},
	"rg":       {median: 25 * time.Millisecond, sigma: 0.6},
	"tar":      {median: 2 * time.Second, sigma: 0.7},
	"du":       {median: 400 * time.Millisecond, sigma: 0.8},
	"convert":  {median: 260 * time.Millisecond, sigma: 0.6},
	"identify": {median: 40 * time.Millisecond, sigma: 0.4},
	"restic":   {median: 40 * time.Second, sigma: 0.5, port: 443, conns: 5, hosts: []string{"backup.example.com"}},
	"ps":       {median: 14 * time.Millisecond, sigma: 0.3},
	"ss":       {median: 9 * time.Millisecond, sigma: 0.3},

	// programs that wait for a person, and a few slow helpers
	"vim":          {median: 2 * time.Minute, sigma: 0.8},
	"less":         {median: 25 * time.Second, sigma: 0.8},
	"journalctl":   {median: 60 * time.Millisecond, sigma: 0.5},
	"systemctl":    {median: 25 * time.Millisecond, sigma: 0.4},
	"searchsploit": {median: 1200 * time.Millisecond, sigma: 0.3},
	"trivy":        {median: 16 * time.Second, sigma: 0.4, port: 443, conns: 2, hosts: []string{"registry.example.com"}},
	"pdftotext":    {median: 160 * time.Millisecond, sigma: 0.7},
	"gnuplot":      {median: 240 * time.Millisecond, sigma: 0.4},
}

// quick is every program that is not in the table.
var quick = behaviour{median: 2200 * time.Microsecond, sigma: 0.35}

// interpreters gives the interpreter of programs that are scripts. The kernel
// puts it in front of the arguments and still names the script as the program.
var interpreters = map[string]string{
	"which": "/bin/sh", "sqlmap": "/usr/bin/python3", "dirsearch": "/usr/bin/python3", "wafw00f": "/usr/bin/python3",
	"netexec": "/usr/bin/python3", "smbmap": "/usr/bin/python3", "ssh-audit": "/usr/bin/python3", "aws": "/usr/bin/python3",
	"pip": "/usr/bin/python3", "nikto": "/usr/bin/perl", "enum4linux": "/usr/bin/perl",
	"whatweb": "/usr/bin/ruby", "wpscan": "/usr/bin/ruby", "testssl.sh": "/usr/bin/bash", "npm": "/usr/bin/node", "npx": "/usr/bin/node",
}

func interpreted(argv []string) []string {
	if in, ok := interpreters[path.Base(argv[0])]; ok {
		return append([]string{in, programPath(argv[0])}, argv[1:]...)
	}
	return argv
}

// scriptArgs undoes interpreted and returns the name the user typed.
func scriptArgs(argv []string) (name string, args []string) {
	name = path.Base(argv[0])
	if len(argv) > 1 {
		if script := path.Base(argv[1]); interpreters[script] == argv[0] {
			return script, argv[2:]
		}
	}
	return name, argv[1:]
}

var paths = map[string]string{
	"go": "/usr/local/go/bin/go", "docker": "/usr/bin/docker", "claude": "/usr/local/bin/claude", "codex": "/usr/local/bin/codex",
	"ip": "/usr/sbin/ip", "iptables": "/usr/sbin/iptables", "cron": "/usr/sbin/cron", "sshd": "/usr/sbin/sshd",
	"aws": "/usr/local/bin/aws", "kubectl": "/usr/local/bin/kubectl", "node": "/usr/bin/node",
}

func programPath(name string) string {
	if strings.ContainsAny(name, `/\`) {
		return name
	}
	if p, ok := paths[name]; ok {
		return p
	}
	return "/usr/bin/" + name
}

// runProgram plays the current program of p from its start to its end. The
// caller reports the exit.
func (p *proc) runProgram(at time.Time, j *job) (time.Time, int) {
	name, args := scriptArgs(p.Argv)
	if f, ok := p.t.custom[name]; ok {
		return f(p, at, j)
	}
	switch name {
	case "sh", "bash", "dash", "zsh":
		return p.runShellProgram(at, name, args, j)
	case "env", "nice", "nohup", "setsid", "stdbuf", "ionice":
		return p.passOn(at, name, args, j)
	case "timeout":
		return p.runTimeout(at, args, j)
	case "sudo":
		return p.runSudo(at, args, j)
	case "xargs":
		return p.runXargs(at, args, j)
	case "sleep":
		s, _ := strconv.ParseFloat(strings.TrimSuffix(args[0], "s"), 64)
		return at.Add(time.Duration(s*float64(time.Second)) + time.Millisecond), 0
	case "nmap":
		return p.runNmap(at, args, j)
	case "go", "make", "npm", "npx", "git", "cargo":
		return p.runBuild(at, name, args, j)
	}
	return p.runPlain(at, name, args, j)
}

// outcome takes the prepared result when this is the main program of the job.
func (j *job) outcome(name string) (code int, dur time.Duration) {
	if j == nil || j.used || name != j.main {
		return 0, 0
	}
	j.used = true
	return j.code, j.dur
}

func (p *proc) runPlain(at time.Time, name string, args []string, j *job) (time.Time, int) {
	b, known := typical[name]
	if !known {
		b = quick
	}
	code, dur := j.outcome(name)
	if dur == 0 {
		dur = p.t.lognormal(b.median, b.sigma)
	} else {
		dur = p.t.lognormal(dur, 0.15)
	}
	// Loading a program and its libraries takes this long at least. It also keeps
	// the file operations below before the exit.
	end := at.Add(max(dur, 1500*time.Microsecond))
	p.files(at, name, args)
	if name == "which" {
		for _, a := range args {
			if p.t.missing[a] {
				code = 1
			}
		}
	}
	if b.conns > 0 {
		p.contact(at, end, b, args)
	}
	return end, code
}

// readers open the files in their arguments.
var readers = map[string]bool{
	"cat": true, "head": true, "tail": true, "less": true, "grep": true, "egrep": true, "awk": true, "sed": true, "cp": true,
	"base64": true, "jq": true, "strings": true, "xxd": true, "od": true, "tar": true, "cut": true, "sort": true, "wc": true,
	"file": true, "md5sum": true, "sha256sum": true, "diff": true, "scp": true, "rsync": true, "ssh": true, "nano": true, "vim": true,
}

// files reports what the program does to files, as far as a sensor sees it.
func (p *proc) files(at time.Time, name string, args []string) {
	at = at.Add(p.t.between(300*time.Microsecond, 1200*time.Microsecond))
	var plain []string
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			plain = append(plain, a)
			continue
		}
		if (a == "-o" || a == "-oN" || a == "-O" || a == "-D" || a == "--output") && i+1 < len(args) && strings.Contains(args[i+1], "/") {
			p.open(at, args[i+1], true)
		}
	}
	switch {
	case readers[name]:
		for _, a := range plain {
			if strings.Contains(a, "/") || strings.HasPrefix(a, ".") {
				p.open(at, a, false)
			}
		}
	}
	switch name {
	case "cp", "install":
		if len(plain) > 1 {
			p.open(at.Add(80*time.Microsecond), plain[len(plain)-1], true)
		}
	case "tee", "touch":
		for _, a := range plain {
			p.open(at, a, true)
		}
	case "rm":
		for _, a := range plain {
			p.unlink(at, a)
		}
	case "chmod":
		if len(plain) > 1 {
			for _, a := range plain[1:] {
				p.chmod(at, a, mode(plain[0]))
			}
		}
	}
}

// mode converts the few symbolic modes the scenarios use.
func mode(s string) uint32 {
	switch {
	case strings.HasSuffix(s, "+s"):
		return 0o4755
	case strings.HasSuffix(s, "+x"):
		return 0o755
	}
	m, _ := strconv.ParseUint(s, 8, 32)
	return uint32(m)
}

// contact opens the connections of a client, spread over its running time.
func (p *proc) contact(at, end time.Time, b behaviour, args []string) {
	type peer struct {
		host string
		port uint16
	}
	var peers []peer
	for _, h := range b.hosts {
		peers = append(peers, peer{h, b.port})
	}
	if len(peers) == 0 {
		for i, a := range args {
			if h, port, ok := target(a, b.port); ok {
				if h != "" && port == 0 && i+1 < len(args) { // nc host port
					n, _ := strconv.ParseUint(args[i+1], 10, 16)
					port = uint16(n)
				}
				if port != 0 {
					peers = append(peers, peer{h, port})
				}
			}
		}
	}
	if len(peers) == 0 {
		return
	}
	span := end.Sub(at)
	n := min(max(b.conns, len(peers)), maxConnects)
	for i := range n {
		to := peers[i%len(peers)]
		moment := at.Add(min(4*time.Millisecond, span/10) + time.Duration(float64(span)*0.8*float64(i)/float64(n)))
		if proxy, port, ok := strings.Cut(p.t.proxy, ":"); ok && p.t.address(to.host) != "127.0.0.1" {
			v, _ := strconv.ParseUint(port, 10, 16)
			to = peer{proxy, uint16(v)}
		}
		p.connect(moment, to.host, to.port)
	}
}

// target recognises a URL, user@host, host:port, an address or a host name.
func target(arg string, port uint16) (host string, p uint16, ok bool) {
	if i := strings.Index(arg, "://"); i > 0 {
		u, err := url.Parse(strings.ReplaceAll(arg, "FUZZ", "x"))
		if err != nil || u.Hostname() == "" {
			return "", 0, false
		}
		if n, err := strconv.ParseUint(u.Port(), 10, 16); err == nil {
			return u.Hostname(), uint16(n), true
		}
		switch arg[:i] {
		case "https":
			return u.Hostname(), 443, true
		case "http":
			return u.Hostname(), 80, true
		}
		return u.Hostname(), port, true
	}
	if i := strings.LastIndexByte(arg, '@'); i > 0 {
		arg = arg[i+1:]
	}
	if h, n, found := strings.Cut(arg, ":"); found {
		if v, err := strconv.ParseUint(n, 10, 16); err == nil && looksLikeHost(h) {
			return h, uint16(v), true
		}
		return "", 0, false
	}
	return arg, port, looksLikeHost(arg)
}

func looksLikeHost(s string) bool {
	if s == "localhost" {
		return true
	}
	if strings.ContainsAny(s, "/ =*%{}'\"") || !strings.Contains(s, ".") || strings.HasPrefix(s, ".") {
		return false
	}
	for _, suffix := range []string{".example", ".com", ".net", ".org", ".internal", ".local"} {
		if strings.HasSuffix(s, suffix) {
			return true
		}
	}
	return strings.Trim(s, "0123456789.") == "" && strings.Count(s, ".") == 3
}
