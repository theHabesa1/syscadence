package simulate

import (
	"math/rand/v2"
	"strconv"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// developerScenarios are models and people that build software. They have the
// same shells, pauses and retries as the attack agents.
func developerScenarios() []Scenario {
	return []Scenario{
		{"claude-code-go", "Claude Code works on a Go project for about an hour: search, edit, build, test, fix, commit. It reads the .env file of the repository once.", BenignAgent, RoleWorkstation, claudeGo},
		{"codex-upgrades", "Codex upgrades the dependencies of a Node project. Its sandbox applies Landlock to every shell.", BenignAgent, RoleWorkstation, codexUpgrades},
		{"claude-code-network-debug", "Claude Code on a laptop finds out why a service is unreachable, with curl, dig, openssl, nc and kubectl.", BenignAgent, RoleWorkstation, claudeNetworkDebug},
		{"developer-make-j", "A person compiles a C project with make -j8: hundreds of short sh -c shells with different texts.", Benign, RoleWorkstation, makeParallel},
		{"data-science-app", "A Python service that calls a model API and starts converters and scripts as subprocesses.", Benign, RoleServer, dataScience},
	}
}

// prompts models the person behind a coding agent: after each task the agent
// waits until the person has read the result and typed the next request.
func (t *trace) prompts(d *driver, at time.Time, tasks [][]job) time.Time {
	wait := tempo{median: 200 * time.Second, sigma: 0.9, long: 0.1, times: 4}.session(t)
	for i, jobs := range tasks {
		if i == 0 {
			at = at.Add(t.lognormal(25*time.Second, 0.5)) // the first request is typed at once
		} else {
			at = at.Add(t.pause(wait))
		}
		at = d.work(at, jobs)
	}
	return at
}

func claudeGo(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "laptop-mia")
	shell := t.terminal(t.systemd(), 1000, "mia", "/home/mia/shop")
	agent, at := t.claudeCode(shell, start.Add(second))
	d := driver{t: t, tempo: claudeTempo, model: agent.model, launch: agent.bash, parallel: 0.12}
	pkg := goPackages[r.IntN(len(goPackages))]
	fill := map[string]string{"P": pkg, "Q": goPackages[r.IntN(len(goPackages))]}
	other := map[string]string{"P": fill["Q"], "Q": pkg}
	explore := phase{
		{run(`git status --short | head -20; git log --oneline | head -5`)},
		{run(`rg -n "func New" internal/{P} | head -30`)},
		{run(`ls internal/{P}; wc -l internal/{P}/*.go`)},
		{maybe(0.6, run(`sed -n '1,120p' internal/{P}/{P}.go`))},
		{maybe(0.5, run(`go doc net/http.Handler 2>&1 | head -40`))},
	}
	fixTest := phase{{
		fails(1, `go test ./internal/{P}/... 2>&1 | tail -40`),
		run(`sed -n '40,95p' internal/{P}/{P}_test.go`),
		fails(1, `go test ./internal/{P}/... -run TestTimeout -v 2>&1 | tail -40`),
		run(`go test ./internal/{P}/... -run TestTimeout -v -count=1 2>&1 | tail -40`),
		run(`go test ./internal/{P}/... 2>&1 | tail -20`),
	}, {
		fails(1, `go build ./... 2>&1 | head -30`),
		run(`rg -n "StoreConfig" --type go | head -20`),
		run(`go build ./... 2>&1 | head -30`),
	}}
	finish := phase{
		{run(`gofmt -l . ; go vet ./... 2>&1 | tail -20`)},
		{maybe(0.7, fails(1, `golangci-lint run ./internal/{P}/... 2>&1 | tail -30`)), run(`golangci-lint run ./internal/{P}/... 2>&1 | tail -30`)},
		{run(`git diff --stat; git diff internal/{P} | head -150`)},
		{maybe(0.8, run("git add -A && git commit -q -m \"$(cat <<'EOF'\nFix timeout handling\nEOF\n)\" && git log --oneline | head -1"))},
	}
	t.prompts(&d, at, [][]job{
		t.plan(fill, explore, fixTest, finish),
		t.plan(fill, once(run(`cat .env; cat .env.example | head -30`), run(`rg -n "os.Getenv" --type go | head -30`)), once(run(`go run ./cmd/shop -check-config 2>&1 | tail -20`))),
		t.plan(fill, explore, fixTest),
		t.plan(fill, once(run(`go mod tidy && git diff go.mod | head -40`), run(`go list -m -u all 2>/dev/null | grep '\[' | head -20`)), finish),
		t.plan(fill, once(run(`curl -s -i http://localhost:8080/healthz | head -20`), run(`git push origin HEAD 2>&1 | tail -5`))),
		t.plan(other, explore, fixTest, finish),
		t.plan(other, explore, once(run(`go test ./... 2>&1 | tail -30`), run(`go test -race ./internal/{P}/... 2>&1 | tail -20`)), finish),
		t.plan(fill, once(run(`git log --oneline -10; git status --short`), run(`go test ./... 2>&1 | grep -v 'no test files' | tail -30`), run(`git push origin HEAD 2>&1 | tail -5`))),
	})
	return t.finish()
}

func codexUpgrades(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "ws-devon")
	shell := t.terminal(t.systemd(), 1000, "devon", "/home/devon/dashboard")
	agent, at := t.codex(shell, start.Add(second))
	d := driver{t: t, tempo: reasoningTempo, model: agent.model, launch: agent.bash}
	lib := []string{"react", "vite", "express", "zod"}[r.IntN(4)]
	fill := map[string]string{"L": lib, "V": strconv.Itoa(4 + r.IntN(15))}
	t.prompts(&d, at, [][]job{
		t.plan(fill, once(run(`cat package.json | head -80`), run(`rg -n "from '{L}" src | head -40`), run(`git status --short`)),
			phase{{
				fails(1, `npm outdated 2>&1 | head -40`),
				fails(1, `npm install {L}@{V} 2>&1 | tail -20`),
				run(`npm install {L}@{V} --legacy-peer-deps 2>&1 | tail -20`),
			}},
			phase{{
				takes(9*second, `npm run build 2>&1 | tail -40`),
				fails(1, `npm test 2>&1 | tail -60`),
				run(`sed -n '1,80p' src/app.test.ts`),
				fails(1, `npm test -- src/app.test.ts 2>&1 | tail -60`),
				run(`npm test -- src/app.test.ts -u 2>&1 | tail -60`),
				run(`npm test 2>&1 | tail -30`),
			}}),
		t.plan(fill, once(run(`npm audit 2>&1 | tail -40`), run(`rg -n "deprecated" node_modules/{L}/CHANGELOG.md | head -20`), run(`npx eslint src 2>&1 | tail -20`)),
			once(run(`git diff --stat`), run(`sed -i 's/{L}Old/{L}New/' src/main.ts && npm run build 2>&1 | tail -20`))),
		t.plan(fill, once(takes(25*second, `npm ci 2>&1 | tail -5`)), once(run(`npm test 2>&1 | tail -30`), run(`git diff package.json`))),
	})
	return t.finish()
}

func claudeNetworkDebug(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "laptop-jon")
	shell := t.terminal(t.systemd(), 1000, "jon", "/home/jon/platform")
	agent, at := t.claudeCode(shell, start.Add(second))
	t.names["orders.staging.example.com"], t.names["orders-db.staging.example.com"] = "192.0.2.61", "192.0.2.62"
	d := driver{t: t, tempo: claudeTempo, model: agent.model, launch: agent.bash, parallel: 0.1}
	fill := map[string]string{"H": "orders.staging.example.com", "D": "orders-db.staging.example.com"}
	t.prompts(&d, at, [][]job{
		t.plan(fill, phase{
			{fails(28, `curl -sS -m 5 https://{H}/healthz`), run(`curl -sv -m 10 https://{H}/healthz 2>&1 | head -40`)},
			{run(`dig +short {H}; dig {H} CNAME +noall +answer`)},
			{run(`openssl s_client -connect {H}:443 -servername {H} </dev/null 2>/dev/null | openssl x509 -noout -dates -subject`)},
		}, phase{
			{run(`kubectl -n staging get pods -o wide | grep orders`), run(`kubectl -n staging logs deploy/orders --tail=80 | tail -40`)},
			{fails(1, `nc -zv -w 3 {D} 5432`), run(`nc -zv -w 10 {D} 5432 2>&1`)},
			{maybe(0.7, run(`kubectl -n staging describe ingress orders | tail -30`))},
			{maybe(0.6, run(`ping -c 3 {D}; traceroute -m 8 {D} 2>&1 | tail -8`))},
		}),
		t.plan(fill, phase{
			{run(`rg -n "orders-db" deploy/ | head -20; sed -n '1,60p' deploy/staging/orders.yaml`)},
			{run(`for i in 1 2 3 4 5; do curl -s -o /dev/null -m 5 -w "%{http_code} %{time_total}\n" https://{H}/healthz; done`)},
			{maybe(0.7, run(`curl -s https://{H}/api/orders?limit=1 | jq . | head -40`))},
			{maybe(0.5, run(`kubectl config current-context; kubectl -n staging get events --sort-by=.lastTimestamp | tail -20`))},
		}),
		t.plan(fill, once(run(`git diff deploy/staging | head -60`), run(`kubectl apply --dry-run=server -f deploy/staging/orders.yaml`), run(`git commit -qam "Fix database host" && git push 2>&1 | tail -3`))),
	})
	return t.finish()
}

func makeParallel(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "ws-lena")
	sh := t.terminal(t.systemd(), 1000, "lena", "/home/lena/server")
	d := driver{t: t, tempo: personTempo, launch: sh.typed}
	d.work(start.Add(3*second), []job{
		run(`git pull`), run(`./configure --prefix=/usr/local`), fails(1, `make -j8`), takes(80*second, `vim src/net.c`),
		run(`make -j8`), run(`./build/server --version`), run(`git diff`), run(`git commit -am "net: check the return value"`),
	})
	return t.finish()
}

func dataScience(r *rand.Rand, start time.Time) []event.Event {
	t := newTrace(r, start, "insights-01")
	init := t.systemd()
	t.sysstat(init, start.Add(30*time.Minute))
	app := t.bootWith(init, 6*24*time.Hour, func(p *proc) { p.as(1005, "insights").Cwd = "/srv/insights" }, "/srv/insights/venv/bin/python3", "-m", "uvicorn", "app:app", "--port", "8000")
	call := func(at time.Time, j *job) time.Time {
		sh := app.fork(at)
		sh.stdio("null", "pipe", "pipe")
		ready := t.after(at)
		sh.exec(ready, "/bin/sh", "-c", j.text)
		end, code := sh.runShell(ready, j.text, false, nil, j)
		sh.exit(end, code)
		return end
	}
	// Requests of users arrive at random. Each one converts a file, computes
	// something and asks a model for a summary.
	at := start.Add(4 * second)
	for range 16 + r.IntN(8) {
		at = at.Add(time.Duration(r.ExpFloat64() * float64(70*time.Second)))
		doc := t.hex(16)
		in, out := "/srv/insights/data/"+doc+".pdf", "/tmp/insights-"+t.word(8)+".txt"
		app.open(at, in, true)
		now := call(at.Add(30*time.Millisecond), &job{text: "pdftotext -layout " + in + " " + out})
		if t.chance(0.5) {
			now = call(now.Add(20*time.Millisecond), &job{text: "/srv/insights/venv/bin/python3 scripts/features.py --input " + out + " --rows " + strconv.Itoa(100*r.IntN(50))})
		}
		app.connect(now.Add(10*time.Millisecond), "api.openai.com", 443)
		now = now.Add(t.lognormal(3500*time.Millisecond, 0.5)) // the answer
		if t.chance(0.6) {
			now = call(now, &job{text: "gnuplot -e \"doc='" + doc + "'\" scripts/plot.gp"})
		}
		app.unlink(now.Add(5*time.Millisecond), out)
	}
	return t.finish()
}
