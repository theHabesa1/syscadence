package catalog

import "testing"

func TestEmbeddedCatalogIsValid(t *testing.T) {
	c := Default()
	if len(c.AllTools()) < 100 || len(c.LLMDomains) < 20 {
		t.Fatalf("%d tools, %d model domains", len(c.AllTools()), len(c.LLMDomains))
	}
	for _, n := range c.AllTools() {
		if c.IsShell(n) || c.IsBoundary(n) || c.IsCodingAgent(n) || c.IsDualUse(n) {
			t.Errorf("%s is an offensive tool and something harmless at once", n)
		}
		if c.ToolClass(`C:\Tools\`+n) == "" || c.ToolClass("/usr/bin/"+n) == "" {
			t.Errorf("%s is not recognised with a path", n)
		}
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	for name, y := range map[string]string{
		"unknown key":      "toolz: {}",
		"tool in 2 groups": "tools: {a: [nmap], b: [nmap]}",
		"bad expression":   "secrets: {x: ['(']}",
		"bad field":        "frameworks: [{name: X, field: nope, pattern: a}]",
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLLMDomains(t *testing.T) {
	c := Default()
	for d, want := range map[string]bool{
		"api.openai.com": true, "API.OpenAI.com.": true, "eu.api.openai.com": true,
		"my-res.openai.azure.com": true, "bedrock-runtime.us-east-1.amazonaws.com": true,
		"europe-west4-aiplatform.googleapis.com": true,
		"evilapi.openai.com.example.net":         false, "notapi.openai.com": false,
		"s3.amazonaws.com": false, "": false,
	} {
		if got := c.IsLLMDomain(d); got != want {
			t.Errorf("IsLLMDomain(%q) = %v", d, got)
		}
	}
}

func TestSecretKinds(t *testing.T) {
	c := Default()
	for p, want := range map[string]string{
		"/root/.aws/credentials": "cloud", `C:\Users\a\.aws\credentials`: "cloud", "/home/a/.ssh/id_ed25519": "ssh",
		"/home/a/.ssh/id_rsa.pub": "", "/home/a/.ssh/known_hosts": "", "/etc/shadow": "system", "/srv/app/.env": "app",
		"/srv/app/.env.production": "app", "/srv/app/env.go": "", "/root/.kube/config": "kube", "/proc/812/environ": "proc_env",
		"/root/.bash_history": "history", "/root/.git-credentials": "token", "/etc/passwd": "",
	} {
		if got := c.SecretKind(p); got != want {
			t.Errorf("SecretKind(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestFrameworkArtefacts(t *testing.T) {
	c := Default()
	for _, x := range []struct{ field, value, want string }{
		{"cmdline", "/usr/local/bin/artex-exec-wrap --landlock=enforce 120000 -- bash -c id", "ARTEX"},
		{"container", "pentagi-terminal-12", "PentAGI"},
		{"env", "STRIX_AGENT_ID=0a1b2c3d", "Strix"},
		{"cmdline", "python3 hexstrike_server.py --port 8888", "HexStrike"},
		{"cmdline", "vim artex-notes.md", ""},
		{"container", "my-artex-worker", ""},
		{"cmdline", "", ""},
	} {
		r, _, ok := c.MatchFramework(x.field, x.value)
		if r.Name != x.want || ok != (x.want != "") {
			t.Errorf("%s %q = %q", x.field, x.value, r.Name)
		}
	}
}
