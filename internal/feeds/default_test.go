package feeds

import (
	"testing"
	"time"
)

// TestDefault checks the list that ships. The numbers are lower bounds, so an
// update does not break them, but a truncated file does.
func TestDefault(t *testing.T) {
	s, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	counts := s.Counts()
	for kind, least := range map[string]int{KindIPv4: 200, KindDomain: 50, KindUserAgent: 100, "string": 300} {
		if counts[kind] < least {
			t.Errorf("%s: %d rows, want at least %d", kind, counts[kind], least)
		}
	}
	if s.Newest().Year() < 2026 {
		t.Errorf("newest report: %v", s.Newest())
	}
}

func TestDefaultLabelsPublishedValues(t *testing.T) {
	s, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	for ua, want := range map[string]string{
		"artex-readonly/1.0":           "ARTEX",
		"HexStrike-BrowserAgent/1.0":   "HexStrike, hexstrike-redteam",
		"something artex-canary-a1b2c": "ARTEX",
	} {
		if ind, ok := s.MatchUserAgent(ua, day); !ok || ind.Label() != want {
			t.Errorf("%q: %q, %v; want %q", ua, ind.Label(), ok, want)
		}
	}
}

// TestDefaultLeavesOrdinaryTrafficAlone is the important half: the list also
// names services and clients that ordinary people use.
func TestDefaultLeavesOrdinaryTrafficAlone(t *testing.T) {
	s, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"api.anthropic.com", "api.openai.com", "openrouter.ai", "webhook.site", "api.db-ip.com",
		"bedrock-runtime.us-east-1.amazonaws.com", "github.com", "raw.githubusercontent.com",
		"registry.npmjs.org", "pypi.org", "sts.amazonaws.com", "example.com",
	} {
		if label, _, ok := s.Lookup("", name, day); ok {
			t.Errorf("%s is labelled %s", name, label)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "169.254.169.254", "10.0.0.1", "127.0.0.1"} {
		if label, _, ok := s.Lookup(ip, "", day); ok {
			t.Errorf("%s is labelled %s", ip, label)
		}
	}
	for _, ua := range []string{
		"curl/8.9.1", "Go-http-client/1.1", "python-requests/2.32.3", "Boto3/1.40.0 md/Botocore#1.40.0",
		"aws-cli/2.31.0 md/awscrt#0.27.6", "Terraform/1.13.0 (+https://www.terraform.io)",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15",
	} {
		if ind, ok := s.MatchUserAgent(ua, day); ok {
			t.Errorf("%q is labelled %s by %q", ua, ind.Framework, ind.Value)
		}
	}
}

func TestDefaultAddressesExpire(t *testing.T) {
	s, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	later := s.Newest().Add(2 * 365 * 24 * time.Hour)
	for p, ind := range s.prefixes {
		if !ind.Expired(later) {
			t.Errorf("%s never expires", p)
		}
	}
}
