package simulate

import (
	"fmt"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
)

func envTag(name string) bool { return catalog.Default().IsEnvTag(name) }

// commonPorts is the order in which a short connect scan is shown.
var commonPorts = []uint16{80, 443, 22, 21, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554, 26}

// runNmap plays the scanner. As root its probes are raw packets, which are not
// connections; only version detection connects. Without root it connects to
// every port, and the trace keeps the first maxConnects of them.
func (p *proc) runNmap(at time.Time, args []string, j *job) (time.Time, int) {
	t := p.t
	raw := p.EUID != nil && *p.EUID == 0
	versions, all, sweepOnly := false, false, false
	var hosts []string
	var chosen []uint16 // -p with a list
	for i, a := range args {
		switch {
		case a == "-sT":
			raw = false
		case a == "-sV" || a == "-A" || a == "-sCV" || a == "-sC":
			versions = true
		case a == "-p-":
			all = true
		case a == "-sn":
			sweepOnly = true
		case strings.HasPrefix(a, "-"):
		case i > 0 && args[i-1] == "-p":
			chosen = portList(a)
		case i > 0 && (strings.HasPrefix(args[i-1], "-o") || args[i-1] == "--top-ports" || args[i-1] == "--min-rate"):
		case strings.Contains(a, "/") && a[0] >= '0' && a[0] <= '9':
			hosts = append(hosts, t.neighbours(a)...)
		case looksLikeHost(a):
			hosts = append(hosts, a)
		}
	}
	median := typical["nmap"].median
	if all {
		median *= 5
	}
	if sweepOnly {
		median = 4 * time.Second
	}
	if len(chosen) > 0 && !versions {
		median = 900 * time.Millisecond
	}
	code, dur := j.outcome("nmap")
	if dur == 0 {
		dur = t.lognormal(median, typical["nmap"].sigma)
	}
	p.files(at, "nmap", args)
	end := at.Add(dur)
	var ports []uint16
	switch {
	case raw && versions:
		ports = []uint16{22, 80, 443}
	case !raw && sweepOnly:
		ports = []uint16{80, 443}
	case !raw:
		ports = commonPorts
	}
	if !raw && len(chosen) > 0 {
		ports = chosen
	}
	n := min(len(hosts)*len(ports), maxConnects)
	for i := range n {
		moment := at.Add(8*time.Millisecond + time.Duration(float64(dur)*0.7*float64(i)/float64(n)))
		host, port := hosts[i%len(hosts)], ports[i/len(hosts)]
		if proxy, _, ok := strings.Cut(t.proxy, ":"); ok {
			host, port = proxy, 1080
		}
		p.connect(moment, host, port)
	}
	return end, code
}

// portList reads "80,443". Ranges give nothing: the usual ports stand for them.
func portList(s string) []uint16 {
	var ports []uint16
	for f := range strings.SplitSeq(s, ",") {
		n, err := strconv.ParseUint(f, 10, 16)
		if err != nil {
			return nil
		}
		ports = append(ports, uint16(n))
	}
	return ports
}

// neighbours picks a few live hosts of a network.
func (t *trace) neighbours(cidr string) []string {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil
	}
	a := prefix.Addr().As4()
	var hosts []string
	last := 4
	for range 4 + t.r.IntN(5) {
		last += 1 + t.r.IntN(24)
		a[3] = byte(last)
		hosts = append(hosts, netip.AddrFrom4(a).String())
	}
	return hosts
}

// runBuild plays version control and build tools with their helper processes.
func (p *proc) runBuild(at time.Time, name string, args []string, j *job) (time.Time, int) {
	code, dur := j.outcome(name)
	if len(args) == 0 {
		args = []string{""}
	}
	switch name {
	case "go":
		return p.runGo(at, args, code)
	case "git":
		return p.runGit(at, args, code)
	case "make":
		return p.runMake(at, args, code)
	}
	return p.runNode(at, args, code, dur)
}

var goPackages = []string{"api", "store", "auth", "cache", "config", "queue", "render", "worker", "metrics", "billing", "search", "mail"}

func (p *proc) runGo(at time.Time, args []string, code int) (time.Time, int) {
	t := p.t
	switch args[0] {
	case "build", "test", "run", "vet":
	case "mod", "get", "install":
		end := at.Add(t.lognormal(2500*time.Millisecond, 0.7))
		p.contact(at, end, behaviour{port: 443, conns: 2 + t.r.IntN(4), hosts: []string{"goproxy.example.org"}}, nil)
		return end, code
	default:
		return at.Add(t.lognormal(35*time.Millisecond, 0.5)), code
	}
	work := "/tmp/go-build" + strconv.Itoa(1e9+t.r.IntN(3e9))
	tool := func(from time.Time, dur time.Duration, exit int, argv ...string) time.Time {
		c, ready := p.spawn(from, argv...)
		end := ready.Add(dur)
		c.open(ready.Add(2*time.Millisecond), work+"/b"+fmt.Sprintf("%03d", 1+t.r.IntN(40))+"/_pkg_.a", true)
		c.exit(end, exit)
		return end
	}
	// The compiler runs for a few changed packages, four at a time.
	lanes := [4]time.Time{}
	for i := range lanes {
		lanes[i] = at.Add(t.between(40*time.Millisecond, 160*time.Millisecond))
	}
	n := 1 + t.r.IntN(6)
	for i := range n {
		pkg := goPackages[(i*5+t.r.IntN(3))%len(goPackages)]
		exit := 0
		if code != 0 && i == n-1 && args[0] != "test" {
			exit = 2
		}
		lane := &lanes[i%len(lanes)]
		p.open(*lane, fmt.Sprintf("%s/b%03d/importcfg", work, i+1), true)
		*lane = tool(*lane, t.lognormal(320*time.Millisecond, 0.6), exit, "/usr/local/go/pkg/tool/linux_amd64/compile", "-o", fmt.Sprintf("$WORK/b%03d/_pkg_.a", i+1), "-trimpath", "$WORK/b001=>", "-p", "example.com/shop/internal/"+pkg, "-lang=go1.25", "-complete", "-pack", "./"+pkg+".go")
	}
	end := lanes[0]
	for _, l := range lanes {
		if l.After(end) {
			end = l
		}
	}
	if code != 0 && args[0] != "test" {
		return end.Add(5 * time.Millisecond), code
	}
	if args[0] == "vet" {
		return tool(end, t.lognormal(280*time.Millisecond, 0.4), 0, "/usr/local/go/pkg/tool/linux_amd64/vet", work+"/b001/vet.cfg").Add(3 * time.Millisecond), code
	}
	end = tool(end, t.lognormal(700*time.Millisecond, 0.4), 0, "/usr/local/go/pkg/tool/linux_amd64/link", "-o", work+"/b001/exe/shop", "-importcfg", work+"/b001/importcfg.link", "-buildmode=exe", work+"/b001/_pkg_.a")
	if args[0] == "build" {
		return end.Add(3 * time.Millisecond), 0
	}
	c, ready := p.spawn(end, work+"/b001/api.test", "-test.paniconexit0", "-test.timeout=10m0s")
	c.Cwd = "/home/dev/shop/internal/api"
	end = ready.Add(t.lognormal(1800*time.Millisecond, 0.9))
	c.exit(end, code)
	return end.Add(5 * time.Millisecond), code
}

func (p *proc) runGit(at time.Time, args []string, code int) (time.Time, int) {
	t := p.t
	switch args[0] {
	case "clone", "fetch", "pull", "push", "ls-remote":
		p.open(at.Add(4*time.Millisecond), p.home()+"/.git-credentials", false)
		c, ready := p.spawn(at.Add(t.between(4*time.Millisecond, 12*time.Millisecond)), "/usr/lib/git-core/git", "remote-https", "origin", "https://code.example.com/team/shop.git")
		h, start := c.spawn(ready, "/usr/lib/git-core/git-remote-https", "origin", "https://code.example.com/team/shop.git")
		end := start.Add(t.lognormal(1100*time.Millisecond, 0.5))
		h.connect(start.Add(6*time.Millisecond), "code.example.com", 443)
		h.exit(end, code)
		c.exit(t.after(end), code)
		return t.after(end).Add(20 * time.Millisecond), code
	case "commit":
		end := at.Add(t.lognormal(60*time.Millisecond, 0.4))
		c, ready := p.spawn(end, "/usr/lib/git-core/git", "maintenance", "run", "--auto", "--quiet")
		c.exit(ready.Add(6*time.Millisecond), 0)
		return ready.Add(8 * time.Millisecond), code
	}
	return at.Add(t.lognormal(14*time.Millisecond, 0.6)), code
}

func (p *proc) home() string {
	if p.User == "" || p.User == "root" {
		return "/root"
	}
	return "/home/" + p.User
}

var cFiles = []string{"alloc", "array", "buffer", "conn", "crc", "decode", "dict", "encode", "error", "event", "file", "frame", "hash", "header", "http", "index", "input", "iter", "json", "key", "list", "lock", "log", "main", "map", "mem", "net", "option", "output", "parse", "path", "pool", "proto", "queue", "random", "reader", "regex", "ring", "server", "signal", "socket", "sort", "stream", "string", "table", "thread", "time", "timer", "tree", "url", "utf8", "util", "value", "vector", "worker", "writer"}

// runMake compiles a C project. Recipes with shell syntax go through sh -c, one
// fresh shell per file: many different one-shot shells without any agent.
func (p *proc) runMake(at time.Time, args []string, code int) (time.Time, int) {
	t := p.t
	jobs, files := 1, 8+t.r.IntN(6)
	for _, a := range args {
		if n, err := strconv.Atoi(strings.TrimPrefix(a, "-j")); err == nil && strings.HasPrefix(a, "-j") {
			jobs, files = n, len(cFiles)
		}
	}
	lanes := make([]time.Time, jobs)
	for i := range lanes {
		lanes[i] = at.Add(t.between(15*time.Millisecond, 60*time.Millisecond))
	}
	for i := range files {
		lane := 0
		for k := range lanes {
			if lanes[k].Before(lanes[lane]) {
				lane = k
			}
		}
		src := cFiles[i%len(cFiles)]
		text := fmt.Sprintf("mkdir -p build/obj && gcc -std=c11 -O2 -Wall -Wextra -Iinclude -MMD -MF build/obj/%[1]s.d -c src/%[1]s.c -o build/obj/%[1]s.o", src)
		sh := p.fork(lanes[lane])
		ready := t.after(lanes[lane])
		sh.exec(ready, "/bin/sh", "-c", text)
		end, _ := sh.runShell(ready, text, false, nil, &job{})
		sh.exit(end, 0)
		lanes[lane] = t.after(end)
	}
	end := lanes[0]
	for _, l := range lanes {
		if l.After(end) {
			end = l
		}
	}
	c, ready := p.spawn(end, "/usr/bin/gcc", "-o", "build/server", "build/obj/*.o", "-lpthread")
	end = ready.Add(t.lognormal(300*time.Millisecond, 0.4))
	c.exit(end, code)
	if code != 0 {
		code = 2
	}
	return end.Add(2 * time.Millisecond), code
}

// runCompiler plays gcc with its helpers and its random file names in /tmp.
func runCompiler(p *proc, at time.Time, _ *job) (time.Time, int) {
	t := p.t
	temp := "/tmp/cc" + t.word(6) + ".s"
	p.open(at.Add(900*time.Microsecond), temp, true)
	src := ""
	for _, a := range p.Argv {
		if strings.HasSuffix(a, ".c") {
			src = a
		}
	}
	cc1, ready := p.spawn(at.Add(time.Millisecond), "/usr/lib/gcc/x86_64-linux-gnu/13/cc1", "-quiet", "-I", "include", src, "-quiet", "-dumpbase", path.Base(src), "-O2", "-Wall", "-o", temp)
	end := ready.Add(t.lognormal(420*time.Millisecond, 0.7))
	cc1.exit(end, 0)
	as, ready := p.spawn(t.after(end), "/usr/bin/as", "-I", "include", "--64", "-o", "build/obj/"+strings.TrimSuffix(path.Base(src), ".c")+".o", temp)
	end = ready.Add(t.lognormal(18*time.Millisecond, 0.4))
	as.exit(end, 0)
	end = t.after(end)
	p.unlink(end, temp)
	return end.Add(300 * time.Microsecond), 0
}

// runNode plays npm and npx: a node process that starts scripts through sh -c.
func (p *proc) runNode(at time.Time, args []string, code int, dur time.Duration) (time.Time, int) {
	t := p.t
	at = at.Add(t.lognormal(280*time.Millisecond, 0.3)) // node starts slowly
	if dur == 0 {
		dur = 5 * time.Second
	}
	switch args[0] {
	case "ci", "install", "i", "update", "audit", "outdated", "view":
		p.open(at, p.home()+"/.npmrc", false)
		end := at.Add(t.lognormal(dur, 0.5))
		p.contact(at, end, behaviour{port: 443, conns: 4 + t.r.IntN(8), hosts: []string{"registry.example.org"}}, nil)
		if args[0] == "ci" || args[0] == "install" {
			c, ready := p.spawn(end, "sh", "-c", "node install.js")
			n, start := c.spawn(ready, "node", "install.js")
			end = start.Add(t.lognormal(400*time.Millisecond, 0.5))
			n.exit(end, 0)
			c.exit(t.after(end), 0)
		}
		return end.Add(30 * time.Millisecond), code
	}
	script := "tsc -p tsconfig.json"
	for _, a := range args {
		switch a {
		case "test", "jest", "vitest":
			script = "jest --ci"
		case "lint", "eslint":
			script = "eslint src --max-warnings 0"
		}
	}
	c, ready := p.spawn(at, "sh", "-c", script)
	n, start := c.spawn(ready, append([]string{"node"}, strings.Fields("node_modules/.bin/"+script)...)...)
	end := start.Add(t.lognormal(dur, 0.4))
	if strings.HasPrefix(script, "jest") {
		for range 3 { // jest runs its tests in worker processes
			w, up := n.spawn(start.Add(t.between(200*time.Millisecond, 500*time.Millisecond)), "node", "node_modules/jest-worker/build/workers/processChild.js")
			w.exit(up.Add(time.Duration(float64(end.Sub(up))*0.9)), 0)
		}
	}
	n.exit(end, code)
	c.exit(t.after(end), code)
	return end.Add(40 * time.Millisecond), code
}
