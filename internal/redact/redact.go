// Package redact removes credentials from text before it leaves the host.
//
// Command lines are the most useful evidence in a verdict and also where
// passwords and tokens end up. Redaction runs on every string that goes into a
// verdict. It is a safety net with known limits, not a guarantee: a secret in an
// unusual position can survive it.
package redact

import (
	"regexp"
	"strings"
)

const mask = "[REDACTED]"

type rule struct {
	re   *regexp.Regexp
	repl string
}

var rules = []rule{
	// Private key blocks.
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)`), mask},
	// Tokens with a recognisable prefix.
	{regexp.MustCompile(`\b(sk-ant-|sk-proj-|sk-or-|sk-)[A-Za-z0-9_\-]{16,}`), "${1}" + mask},
	{regexp.MustCompile(`\b(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|xox[abprs]-|npm_|pypi-|hf_|AIza)[A-Za-z0-9_\-]{10,}`), "${1}" + mask},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*\.?[A-Za-z0-9_\-]*`), mask},
	// Authorization headers, any scheme.
	{regexp.MustCompile(`(?i)\b((?:proxy-)?authorization\s*[:=]\s*["']?(?:bearer|basic|digest|token|negotiate|aws4-hmac-sha256)?)\s*[^"'\r\n]+`), "${1} " + mask},
	{regexp.MustCompile(`(?i)\b((?:set-)?cookie\s*:\s*)[^"'\r\n]+`), "${1}" + mask},
	{regexp.MustCompile(`(?i)\b(x-api-key|api-key|x-auth-token|x-amz-security-token)(\s*[:=]\s*)[^\s"']+`), "${1}${2}" + mask},
	// user:password@host in URLs.
	{regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@"']+:)[^\s@"']+@`), "${1}" + mask + "@"},
	// name=value for credential-like names, and --name value. A bare word such as
	// "secret" must not take the next option as its value: that would hide the
	// option and leave the real secret behind it in place.
	{regexp.MustCompile(`(?i)([A-Z0-9_.\-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|passphrase)[A-Z0-9_.\-]*)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s&;|"']+)`), "${1}${2}" + mask},
	{regexp.MustCompile(`(?i)((?:^|\s)--?[A-Z0-9_.\-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|passphrase)[A-Z0-9_.\-]*\s+)("[^"]*"|'[^']*'|[^\s&;|"'\-][^\s&;|"']*)`), "${1}" + mask},
	{regexp.MustCompile(`(?i)\b(identified\s+by\s+(?:password\s+)?)("[^"]*"|'[^']*'|\S+)`), "${1}" + mask},
	{regexp.MustCompile(`(?i)\b(net1?(?:\.exe)?\s+user\s+[^\s/]\S*\s+)([^\s/]\S*)`), "${1}" + mask},
	{regexp.MustCompile(`\b(pass:)[^\s"']+`), "${1}" + mask},
	// Attached and separate password flags of common clients.
	{regexp.MustCompile(`\b(sshpass\s+-p\s*)("[^"]*"|'[^']*'|\S+)`), "${1}" + mask},
	{regexp.MustCompile(`\b((?:mysql|mysqldump|mariadb)\b[^|;&]*?\s-p)([^\s"']+)`), "${1}" + mask},
	{regexp.MustCompile(`\b([A-Za-z0-9._\-]+/[A-Za-z0-9._\-$]+:)([^\s@"']+)(@[A-Za-z0-9._\-]+)`), "${1}" + mask + "${3}"},
}

// options lists command-line clients whose short options carry credentials. An
// option can appear more than once, so each command is masked as a whole.
var options = []struct{ command, option *regexp.Regexp }{
	{clientRE(`hydra|medusa|ncrack|nxc|netexec|crackmapexec|cme|evil-winrm|kerbrute|mongo|mongosh|rubeus|certipy|bloodhound-python`),
		regexp.MustCompile(`(\s-(?:p|H|hashes)\s*)("[^"]*"|'[^']*'|[^\s"']+)`)},
	{clientRE(`curl|wget|smbclient|rpcclient|enum4linux|enum4linux-ng|smbmap`),
		regexp.MustCompile(`(\s-(?:u|U)\s*|\s--(?:proxy-)?user[\s=]+)("[^"]*"|'[^']*'|[^\s"']+)`)},
	{clientRE(`redis-cli|smbmap`), regexp.MustCompile(`(\s-(?:a|p)\s+)("[^"]*"|'[^']*'|[^\s"']+)`)},
	{clientRE(`(?:impacket-)?[a-z0-9]+(?:\.py)?`), regexp.MustCompile(`(\s-hashes\s+)(\S+)`)},
}

// clientRE matches one simple command that starts with one of the names.
func clientRE(names string) *regexp.Regexp {
	return regexp.MustCompile(`\b(?:` + names + `)(?:\.exe)?\s[^|;&\n]*`)
}

// String returns s with recognised credentials masked.
func String(s string) string {
	for _, o := range options {
		s = o.command.ReplaceAllStringFunc(s, func(cmd string) string {
			return o.option.ReplaceAllString(cmd, "${1}"+mask)
		})
	}
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// Evidence redacts, flattens control characters and shortens s to max runes.
// Terminal escapes in an attacker-controlled command line must not reach an
// analyst's console.
func Evidence(s string, max int) string {
	if limit := 8*max + 1024; max > 0 && len(s) > limit {
		// Command lines can be megabytes long. Cut first, and drop the last
		// word: half a secret may not look like one any more.
		s = s[:limit]
		if i := strings.LastIndexAny(s, " \t\n"); i >= 0 {
			s = s[:i]
		} else {
			s = mask
		}
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return '\uFFFD'
		}
		return r
	}, String(s))
	rs := []rune(s)
	if max > 1 && len(rs) > max {
		return string(rs[:max-1]) + "…"
	}
	return s
}
