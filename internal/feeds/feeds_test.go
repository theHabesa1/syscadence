package feeds

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var (
	header = strings.Join(Header, ",") + "\n"
	day    = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
)

// row writes one line with the columns that matter for a test.
func row(kind, value, confidence, reported, reviewBy, framework string) string {
	return fmt.Sprintf("%s,%q,%s,context,actor,Example source,https://example.com/report,%s,%s,%s\n",
		kind, value, confidence, reported, reviewBy, framework)
}

func load(t *testing.T, rows ...string) *Set {
	t.Helper()
	s, err := Load(strings.NewReader(header + strings.Join(rows, "")))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMatchIP(t *testing.T) {
	s := load(t,
		row("ipv4", "198.51.100.7", "medium", "2026-12-01", "2027-05-30", "artex"),
		row("ipv4", "203.0.113.0/24", "low", "2026-12-01", "2027-05-30", "strix"),
		row("ipv4", "203.0.113.9", "high", "2026-12-01", "2027-05-30", "pentagi"),
		row("ipv6", "2001:db8::1", "high", "2026-12-01", "2027-05-30", "hexstrike"),
	)
	for ip, want := range map[string]string{
		"198.51.100.7":        "artex",
		"::ffff:198.51.100.7": "artex",
		"203.0.113.9":         "pentagi", // the single address beats its network
		"203.0.113.10":        "strix",
		"2001:db8::1":         "hexstrike",
		"2001:DB8:0:0::1":     "hexstrike",
		"198.51.100.8":        "",
		"2001:db8::2":         "",
		"":                    "",
		"198.51.100.7:443":    "",
		"not an address":      "",
	} {
		ind, ok := s.MatchIP(ip, day)
		if ok != (want != "") || ind.Framework != want {
			t.Errorf("MatchIP(%q) = %q, %v; want %q", ip, ind.Framework, ok, want)
		}
	}
	ind, _ := s.MatchIP("198.51.100.7", day)
	if ind.Confidence != "medium" || ind.Source != "Example source" || ind.Kind != KindIPv4 || ind.Value != "198.51.100.7" ||
		!ind.ReviewBy.Equal(time.Date(2027, 5, 30, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("indicator = %+v", ind)
	}
}

func TestExpiry(t *testing.T) {
	s := load(t,
		row("ipv4", "198.51.100.7", "high", "2026-06-01", "2026-12-20", "artex"),
		row("ipv4", "198.51.100.8", "high", "2026-06-01", "", "artex"), // 180 days after the report
		row("domain", "evil.example.com", "high", "2026-06-01", "", "artex"),
		row("domain", "old.example.com", "high", "2026-06-01", "2026-07-01", "artex"),
	)
	at := func(d string) time.Time {
		v, err := time.Parse(time.DateTime, d)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if _, ok := s.MatchIP("198.51.100.7", at("2026-12-20 23:59:59")); !ok {
		t.Error("the review day itself must still match")
	}
	if _, ok := s.MatchIP("198.51.100.7", at("2026-12-21 00:00:00")); ok {
		t.Error("an address matched after its review date")
	}
	if _, ok := s.MatchIP("198.51.100.8", at("2026-11-01 00:00:00")); !ok {
		t.Error("an address without a review date did not match in its first months")
	}
	if _, ok := s.MatchIP("198.51.100.8", at("2026-12-20 00:00:00")); ok {
		t.Error("an address without a review date must still expire")
	}
	if _, ok := s.MatchDomain("evil.example.com", at("2030-01-01 00:00:00")); !ok {
		t.Error("a domain without a review date does not expire")
	}
	if _, ok := s.MatchDomain("old.example.com", day); ok {
		t.Error("an expired domain matched")
	}
}

func TestMatchDomain(t *testing.T) {
	s := load(t,
		row("domain", "evil.example.com", "high", "", "", "artex"),
		row("domain", "deep.evil.example.com", "medium", "", "", "strix"),
	)
	for name, want := range map[string]string{
		"evil.example.com":                     "artex",
		"EVIL.Example.COM.":                    "artex",
		"a.b.evil.example.com":                 "artex",
		"x.deep.evil.example.com":              "strix",
		"notevil.example.com":                  "",
		"example.com":                          "",
		"evil.example.com.other.test":          "",
		"com":                                  "",
		"":                                     "",
		".":                                    "",
		strings.Repeat("a.", 5000) + "x":       "",
		strings.Repeat(".", 200) + "evil":      "",
		strings.Repeat("a", 250) + ".example.": "",
	} {
		ind, ok := s.MatchDomain(name, day)
		if ok != (want != "") || ind.Framework != want {
			t.Errorf("MatchDomain(%.40q) = %q, %v; want %q", name, ind.Framework, ok, want)
		}
	}
}

func TestMatchUserAgent(t *testing.T) {
	const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
	s := load(t,
		row("user_agent", "artex-canary-", "high", "", "", "artex"),
		row("user_agent", "HexStrike-HTTP-Framework/1.0", "high", "", "", "hexstrike hexstrike-redteam"),
		row("user_agent", "cyber", "high", "", "", "cyber-harness"),
		row("user_agent", "openhack", "medium", "", "", "openhack"),
		row("user_agent", "Boto3/1.43.125", "low", "", "", "hermes"),
		row("user_agent", "Mozilla/5.0 (Windows NT 10.0", "high", "", "", "strix"),
	)
	for ua, want := range map[string]string{
		"artex-canary-ab12cd34":                                    "artex",
		browser + " ARTEX-canary-ab12cd34":                         "artex",
		"HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)": "hexstrike hexstrike-redteam",
		"cyber":                        "cyber-harness",
		"cyberduck/8.0":                "", // a short value must be the whole string
		"cyber monday bot":             "",
		"openhack":                     "openhack",
		"openhack/2 (x)":               "openhack",
		"myopenhackathon":              "",
		"openhackathon":                "",
		"Boto3/1.43.125":               "hermes",
		"Boto3/1.43.125 md/Botocore":   "", // low confidence: only the exact value
		browser:                        "", // a listed browser prefix must not hit everyone
		"":                             "",
		strings.Repeat("artex-", 9000): "",
	} {
		ind, ok := s.MatchUserAgent(ua, day)
		if ok != (want != "") || ind.Framework != want {
			t.Errorf("MatchUserAgent(%.60q) = %q, %v; want %q", ua, ind.Framework, ok, want)
		}
	}
}

func TestLookupLeavesOutLowConfidence(t *testing.T) {
	s := load(t,
		row("domain", "api.example.com", "low", "", "", "artex"),
		row("domain", "c2.example.com", "high", "", "", "cairn strix hexstrike"),
		row("ipv4", "198.51.100.7", "medium", "2026-12-01", "", "artex"),
		row("ipv4", "198.51.100.8", "low", "2026-12-01", "", "artex"),
	)
	tests := []struct{ ip, domain, name, confidence string }{
		{"198.51.100.8", "", "", ""},
		{"192.0.2.1", "api.example.com", "", ""},
		{"198.51.100.7", "", "ARTEX", "medium"},
		{"198.51.100.7", "api.example.com", "ARTEX", "medium"}, // the address decides when the name cannot
		{"192.0.2.1", "c2.example.com", "cairn, Strix, HexStrike", "high"},
		{"", "", "", ""},
	}
	for _, c := range tests {
		name, confidence, ok := s.Lookup(c.ip, c.domain, day)
		if name != c.name || confidence != c.confidence || ok != (c.name != "") {
			t.Errorf("Lookup(%q, %q) = %q, %q, %v", c.ip, c.domain, name, confidence, ok)
		}
	}
}

func TestStrongerDuplicateWins(t *testing.T) {
	s := load(t,
		row("domain", "evil.example.com", "low", "", "", "artex"),
		row("domain", "Evil.example.com", "high", "", "", "strix"),
		row("domain", "evil.example.com", "medium", "", "", "artex"),
	)
	if ind, _ := s.MatchDomain("evil.example.com", day); ind.Confidence != "high" || ind.Framework != "strix" {
		t.Errorf("indicator = %+v", ind)
	}
}

func TestLoadRefuses(t *testing.T) {
	good := row("domain", "evil.example.com", "high", "", "", "artex")
	tests := map[string]string{
		"empty":                 "",
		"no header":             good,
		"renamed column":        strings.Replace(header, "confidence", "level", 1) + good,
		"short row":             header + "domain,evil.example.com,high\n",
		"long row":              header + strings.TrimSuffix(good, "\n") + ",extra\n",
		"open quote":            header + "domain,\"evil.example.com,high,,,,,,,artex\n",
		"html error page":       "<!DOCTYPE html><html><body>404</body></html>",
		"unknown confidence":    header + row("domain", "evil.example.com", "certain", "", "", "artex"),
		"no framework":          header + row("domain", "evil.example.com", "high", "", "", ""),
		"empty value":           header + row("domain", "", "high", "", "", "artex"),
		"bad type":              header + row("../type", "x", "high", "", "", "artex"),
		"bad date":              header + row("domain", "evil.example.com", "high", "20.12.2026", "", "artex"),
		"not an address":        header + row("ipv4", "198.51.100", "high", "2026-12-01", "", "artex"),
		"wrong family":          header + row("ipv4", "2001:db8::1", "high", "2026-12-01", "", "artex"),
		"private address":       header + row("ipv4", "10.1.2.3", "high", "2026-12-01", "", "artex"),
		"loopback":              header + row("ipv4", "127.0.0.1", "high", "2026-12-01", "", "artex"),
		"metadata service":      header + row("ipv4", "169.254.169.254", "high", "2026-12-01", "", "artex"),
		"whole internet":        header + row("ipv4", "0.0.0.0/0", "high", "2026-12-01", "", "artex"),
		"wide network":          header + row("ipv4", "198.0.0.0/8", "high", "2026-12-01", "", "artex"),
		"address without date":  header + row("ipv4", "198.51.100.7", "high", "", "", "artex"),
		"top-level domain":      header + row("domain", "com", "high", "", "", "artex"),
		"wildcard domain":       header + row("domain", "*.example.com", "high", "", "", "artex"),
		"control character":     header + "domain,evil.example.com,high,\"a\x1b[2J\",,,,,,artex\n",
		"long field":            header + "domain,evil.example.com,high," + strings.Repeat("a", maxField+1) + ",,,,,,artex\n",
		"too many rows":         header + strings.Repeat(good, maxRows+1),
		"too many bytes":        header + strings.Repeat("a", MaxBytes),
		"too many bytes quoted": header + "domain,\"" + strings.Repeat("a", MaxBytes),
	}
	for name, in := range tests {
		if s, err := Load(strings.NewReader(in)); err == nil || s != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Load(strings.NewReader(header + good)); err != nil {
		t.Errorf("the good row is refused: %v", err)
	}
}

func TestNilSetMatchesNothing(t *testing.T) {
	var s *Set
	if _, _, ok := s.Lookup("198.51.100.7", "evil.example.com", day); ok {
		t.Error("nil set matched")
	}
	if _, ok := s.MatchUserAgent("artex-agent", day); ok {
		t.Error("nil set matched")
	}
}

func FuzzLoad(f *testing.F) {
	f.Add(header+row("ipv4", "198.51.100.7", "high", "2026-12-01", "", "artex"), "198.51.100.7")
	f.Add(header+row("user_agent", "artex-canary-", "high", "", "", "artex"), "x artex-canary-1")
	f.Add(header+row("domain", "evil.example.com", "high", "", "", "artex"), "a.evil.example.com.")
	f.Add("\"", "::ffff:1.2.3.4%eth0")
	f.Fuzz(func(t *testing.T, list, query string) {
		s, err := Load(strings.NewReader(list))
		if err != nil {
			return
		}
		s.MatchIP(query, day)
		s.MatchDomain(query, day)
		s.MatchUserAgent(query, day)
		s.Lookup(query, query, day)
	})
}
