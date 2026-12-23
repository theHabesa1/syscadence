package redact

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSecretsAreMasked(t *testing.T) {
	for _, c := range []struct{ in, secret string }{
		{"mysql -u root -pHunter2x -h db", "Hunter2x"},
		{"sshpass -p 'Hunter 2x' ssh a@b", "Hunter 2x"},
		{"sshpass -pHunter2x ssh a@b", "Hunter2x"},
		{"curl -u admin:Hunter2x http://a/", "Hunter2x"},
		{"curl -H 'Authorization: Bearer abc.def.ghi' http://a/", "abc.def.ghi"},
		{"curl -H \"X-Api-Key: Zm9vYmFy\" http://a/", "Zm9vYmFy"},
		{"git clone https://bob:Hunter2x@example.com/r.git", "Hunter2x"},
		{"export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG", "wJalrXUtnFEMI"},
		{"app --password Hunter2x --port 1", "Hunter2x"},
		{"app --db-password=Hunter2x", "Hunter2x"},
		{"grep secret --token Hunter2x", "Hunter2x"},
		{"nmap --top-secret-token 9 --token Hunter2x", "Hunter2x"},
		{"Connect-X -Password Hunter2x -Verbose", "Hunter2x"},
		{"mysql -e \"create user a identified by 'Hunter2x'\"", "Hunter2x"},
		{"agent.py --api-key Hunter2x", "Hunter2x"},
		{"tool --access-key=Hunter2x --private-key Hunter2x", "Hunter2x"},
		{"tool --key-passphrase 'Hunter2x y'", "Hunter2x"},
		{"PGPASSWORD=Hunter2x psql -h db", "Hunter2x"},
		{"hydra -l root -p Hunter2x ssh://192.0.2.1", "Hunter2x"},
		{"nxc smb 192.0.2.1 -u bob -p Hunter2x", "Hunter2x"},
		{"secretsdump.py corp/bob:Hunter2x@192.0.2.1", "Hunter2x"},
		{"evil-winrm -i 192.0.2.1 -u bob -H aad3b435b51404ee", "aad3b435"},
		{"wmiexec.py -hashes aad3b435b51404ee:31d6cfe0 corp/bob@192.0.2.1", "31d6cfe0"},
		{"smbclient //srv/share -U bob%Hunter2x -c ls", "Hunter2x"},
		{"curl -s --user bob:Hunter2x http://a/", "Hunter2x"},
		{"net user bob Hunter2x /add", "Hunter2x"},
		{"redis-cli -h db -a Hunter2x info", "Hunter2x"},
		{"openssl rsa -in k -passin pass:Hunter2x", "Hunter2x"},
		{"echo ghp_abcdefghijklmnopqrstuvwxyz0123456789", "abcdefghijklmnop"},
		{"key sk-ant-api03-AAAABBBBCCCCDDDDEEEE", "AAAABBBBCCCC"},
		{"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1r\n-----END OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1r"},
	} {
		if got := String(c.in); strings.Contains(got, c.secret) {
			t.Errorf("%q kept in %q", c.secret, got)
		}
	}
}

func TestOrdinaryTextSurvives(t *testing.T) {
	for _, s := range []string{
		"nmap -sV -p 80,443 192.0.2.10",
		"cat /etc/passwd | head -40",
		"find / -name '*.key' 2>/dev/null",
		"curl -s http://192.0.2.10/item?id=1",
		"net user bob /domain",
		"grep -ri password dump/ | head -50",
		"cat token.txt secret.txt",
		"curl -sI -H 'Accept: text/html' http://192.0.2.10/",
		"nmap -p 22 192.0.2.1; nxc smb 192.0.2.1 --shares",
	} {
		if got := String(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}

func TestEvidence(t *testing.T) {
	if got := Evidence("a\x1b[31mb\nc", 100); strings.ContainsAny(got, "\x1b\n") {
		t.Errorf("control characters kept: %q", got)
	}
	if got := Evidence(strings.Repeat("é", 500), 50); utf8.RuneCountInString(got) > 50 || !utf8.ValidString(got) {
		t.Errorf("bad cut: %q", got)
	}
	// The cut must not turn a recognisable secret into half of one.
	long := strings.Repeat("password=x ", 170) + "https://bob:" + strings.Repeat("Hunter2x", 400) + "@example.com/"
	if got := Evidence(long, 100); strings.Contains(got, "Hunter2x") {
		t.Errorf("secret kept after cut: %q", got)
	}
}

func FuzzEvidence(f *testing.F) {
	f.Add("curl -u a:b http://x", 20)
	f.Add("\xff\xfe", 1)
	f.Fuzz(func(t *testing.T, s string, max int) {
		if max < 0 || max > 4096 {
			return
		}
		Evidence(s, max)
	})
}
