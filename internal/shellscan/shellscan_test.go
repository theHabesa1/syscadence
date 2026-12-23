package shellscan

import (
	"strings"
	"testing"
)

func TestShape(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`nmap -sV 192.0.2.7`, "nmap"},
		{`curl -s http://a/ | jq . | head -20`, "curl jq head"},
		{`cd /tmp && ls -la; id`, "cd ls id"},
		{`FOO=1 BAR=2 /usr/bin/python3 x.py`, "python3"},
		{`timeout -k 5 60 nmap x`, "timeout nmap"},
		{`timeout 55 nmap x`, "timeout nmap"},
		{`sudo -u www-data env A=b id`, "sudo env id"},
		{`echo "a; rm b | c"`, "echo"},
		{`x=$(whoami) && echo $x`, "whoami echo"},
		{`ls 2>&1 | tail -5`, "ls tail"},
		{`ls &>/dev/null`, "ls"},
		{`sleep 5 & id`, "sleep id"},
		{`if [ -f a ]; then cat a; fi`, "[ cat"},
		{"# note\nid", "id"},
		{"cat > notes.md <<'EOF'\nnmap -sV host\nsqlmap -u x\nEOF\nls", "cat ls"},
		{"cat <<-END > f\n\thydra x\n\tEND\nid", "cat id"},
		{"bash <<EOF\nnmap x\nEOF", "bash nmap"},
		{"python3 - <<EOF\nimport os\nEOF", "python3"},
		{"cat <<< nmap; id", "cat id"},
		{"cat <<EOF\nnever closed\nnmap x", "cat"},
		{`docker run --rm -v /a:/b projectdiscovery/nuclei:latest -u http://x`, "docker nuclei"},
		{`docker exec -it -w /work kali nmap -sV x`, "docker nmap"},
		{`docker exec kali bash -c "sqlmap -u x | tail -5"`, "docker bash sqlmap tail"},
		{`docker compose ps`, "docker"},
		{`kubectl -n a exec pod-1 -- ffuf -u x`, "kubectl ffuf"},
		{`kubectl get pods`, "kubectl"},
		{`ssh -i k -o A=b me@box "nmap -p- x; id"`, "ssh nmap id"},
		{`ssh me@box`, "ssh"},
		{`timeout 9 bash -lc "nuclei -u x"`, "timeout bash nuclei"},
		{`find . -name 'a b' -exec grep x {} \;`, "find"},
		{``, ""},
	} {
		if got := Shape(Commands(c.in)); got != c.want {
			t.Errorf("Shape(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestInline(t *testing.T) {
	enc := "aQBkAA==" // "id" as UTF-16LE
	for _, c := range []struct {
		shell string
		argv  []string
		want  string
		ok    bool
	}{
		{"/bin/sh", []string{"sh", "-c", "id"}, "id", true},
		{"bash", []string{"bash", "-lc", "id; ls"}, "id; ls", true},
		{"bash", []string{"bash", "-e", "-c", "id"}, "id", true},
		{"bash", []string{"bash", "--norc", "-c", "id"}, "id", true},
		{"sh", []string{"sh", "-c", `exec "$0"`, "nmap x"}, `exec "$0" nmap x`, true},
		{"bash", []string{"bash", "script.sh", "-c", "id"}, "", false},
		{"bash", []string{"-bash"}, "", false},
		{"bash", []string{"bash", "-i"}, "", false},
		{"cmd.exe", []string{"cmd.exe", "/c", "whoami", "/all"}, "whoami /all", true},
		{"cmd.exe", []string{"cmd.exe", "/d", "/s", "/c", "dir"}, "dir", true},
		{"powershell.exe", []string{"powershell.exe", "-NoProfile", "-enc", enc}, "id", true},
		{"pwsh", []string{"pwsh", "-Command", "Get-Service"}, "Get-Service", true},
		{"powershell.exe", []string{"powershell.exe", "-File", "x.ps1"}, "", false},
	} {
		got, ok := Inline(c.shell, c.argv)
		if got != c.want || ok != c.ok {
			t.Errorf("Inline(%q, %q) = %q, %v; want %q, %v", c.shell, c.argv, got, ok, c.want, c.ok)
		}
	}
}

func TestRemoteTarget(t *testing.T) {
	for in, want := range map[string]string{
		"curl http://user:pw@Shop.example.com:8080/x": "shop.example.com",
		"nmap -p- 192.0.2.9":                          "192.0.2.9",
		"curl http://localhost:3000/health":           "",
		"curl http://127.0.0.1:1/ 198.51.100.4":       "198.51.100.4",
		"go test ./...":                               "",
	} {
		if got := RemoteTarget(in); got != want {
			t.Errorf("RemoteTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormaliseAndSimilarity(t *testing.T) {
	if a, b := Normalise("curl  /item/12?x=deadbeef01"), Normalise("curl /item/99?x=0badc0de77"); a != b {
		t.Errorf("templates differ: %q %q", a, b)
	}
	if s := Similarity("nmap -sV host", "nmap -sV -Pn host"); s <= 0.5 || s >= 1 {
		t.Errorf("mutated command similarity = %v", s)
	}
	if s := Similarity("nmap host", "cat file"); s != 0 {
		t.Errorf("unrelated similarity = %v", s)
	}
}

func FuzzCommands(f *testing.F) {
	for _, s := range []string{"", "'", `"`, `\`, "$(", "a|b", "timeout", "sudo -u", "`", "2>&1", strings.Repeat("(", 100)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if n := len(Commands(s)); n > maxCommands {
			t.Fatalf("%d commands returned", n)
		}
		Normalise(s)
		RemoteTarget(s)
		Inline("sh", []string{"sh", "-c", s})
		Inline("powershell", []string{"powershell", "-enc", s})
		Inline("cmd", []string{"cmd", s})
	})
}

func TestKeys(t *testing.T) {
	for _, c := range []struct {
		argv []string
		want string
		ok   bool
	}{
		{[]string{"tmux", "send-keys", "-t", "main:0", "nmap -sV x", "Enter"}, "nmap -sV x", true},
		{[]string{"tmux", "-S", "/tmp/s.sock", "send-keys", "-t", "=s1:", "-H", "69", "64", "0a"}, "id", true},
		{[]string{"tmux", "send-keys", "-t", "a", "-l", "ls -la"}, "ls -la", true},
		{[]string{"screen", "-S", "x", "-X", "stuff", "id\n"}, "id", true},
		{[]string{"tmux", "capture-pane", "-p"}, "", false},
		{[]string{"tmux", "send-keys", "-H", "zz"}, "", false},
	} {
		if got, ok := Keys(c.argv); got != c.want || ok != c.ok {
			t.Errorf("Keys(%q) = %q, %v", c.argv, got, ok)
		}
	}
}

// Nested launchers must not multiply the work.
func TestNestingIsBounded(t *testing.T) {
	s := "nmap x"
	for i := 0; i < 12; i++ {
		s = "sudo bash -c '" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		if len(s) > 200000 {
			break
		}
	}
	if n := len(Commands(s + ";" + strings.Repeat("ssh h 'id;id';", 3000))); n > maxCommands {
		t.Fatalf("%d commands", n)
	}
}
