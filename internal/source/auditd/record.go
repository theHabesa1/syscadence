package auditd

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// record is one line of an audit log.
type record struct {
	kind string // SYSCALL, EXECVE, ...
	node string // from name_format in auditd.conf, usually empty
	id   string // node and "timestamp:serial": the key that joins records
	time time.Time
	body string
	// enriched holds the names that auditd adds after a separator byte when
	// log_format is ENRICHED.
	enriched string
}

// Numbers of the record types, from include/uapi/linux/audit.h. The kernel log
// writes the number, auditd writes the name.
var kinds = map[string]string{
	"1300": "SYSCALL", "1302": "PATH", "1306": "SOCKADDR", "1307": "CWD", "1309": "EXECVE",
	"1318": "OBJ_PID", "1320": "EOE", "1327": "PROCTITLE", "1337": "OPENAT2",
}

var errNotAudit = errors.New("auditd: the line is not an audit record")

// parseRecord splits a line into its frame and its body. It accepts the form of
// audit.log, the same behind a syslog prefix, and the form of the kernel log:
//
//	node=web type=SYSCALL msg=audit(1766498400.123:4242): arch=c000003e ...
//	audit: type=1300 audit(1766498400.123:4242): arch=c000003e ...
func parseRecord(line string) (record, error) {
	var r record
	start := strings.Index(line, "type=")
	if start < 0 {
		return r, errNotAudit
	}
	for word := range strings.FieldsSeq(line[:start]) {
		if node, ok := strings.CutPrefix(word, "node="); ok {
			r.node = clip(node, maxField)
		}
	}
	kind, rest, ok := strings.Cut(line[start+len("type="):], " ")
	if !ok {
		return r, errNotAudit
	}
	if name, ok := kinds[kind]; ok {
		kind = name
	}
	r.kind = kind
	rest = strings.TrimPrefix(rest, "msg=")
	stamp, body, ok := strings.Cut(rest, "):")
	stamp, isAudit := strings.CutPrefix(stamp, "audit(")
	if !ok || !isAudit || len(stamp) > 64 {
		return r, errNotAudit
	}
	clock, serial, ok := strings.Cut(stamp, ":")
	if !ok || !isDigits(serial) {
		return r, errNotAudit
	}
	if r.time, ok = parseTime(clock); !ok {
		return r, errNotAudit
	}
	r.id = r.node + "|" + stamp
	r.body, r.enriched, _ = strings.Cut(strings.TrimSpace(body), "\x1d")
	return r, nil
}

// parseTime reads seconds and milliseconds.
func parseTime(s string) (time.Time, bool) {
	sec, frac, _ := strings.Cut(s, ".")
	v, err := strconv.ParseInt(sec, 10, 64)
	if err != nil || v <= 0 || v > 1<<35 { // far future, but a year that JSON can hold
		return time.Time{}, false
	}
	ms := int64(0)
	if frac != "" {
		if ms, err = strconv.ParseInt(frac, 10, 64); err != nil || ms < 0 || ms > 999 || len(frac) != 3 {
			return time.Time{}, false
		}
	}
	return time.Unix(v, ms*int64(time.Millisecond)).UTC(), true
}

func isDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// eachField calls fn for every key=value pair. The value keeps its quotes: they
// tell a plain string from a hex-encoded one. The kernel never puts a quote or a
// space inside a quoted value (audit_string_contains_control).
func eachField(body string, fn func(key, value string)) {
	for body != "" {
		body = strings.TrimLeft(body, " ")
		eq := strings.IndexByte(body, '=')
		if eq < 0 {
			return
		}
		key := body[:eq]
		if sp := strings.LastIndexByte(key, ' '); sp >= 0 {
			key = key[sp+1:] // skip words without a value
		}
		body = body[eq+1:]
		end := strings.IndexByte(body, ' ')
		if strings.HasPrefix(body, `"`) {
			if q := strings.IndexByte(body[1:], '"'); q >= 0 {
				end = q + 2
			}
		}
		if end < 0 || end > len(body) {
			end = len(body)
		}
		fn(key, body[:end])
		body = body[end:]
	}
}

func fields(body string) map[string]string {
	out := map[string]string{}
	eachField(body, func(k, v string) {
		if _, dup := out[k]; !dup && len(out) < 64 {
			out[k] = v
		}
	})
	return out
}

// text decodes a string that a user process controls. The kernel writes it in
// quotes when every byte is printable and is not a quote or a space, and as
// upper-case hex without quotes otherwise. A missing string is "(null)".
func text(v string) string {
	if strings.HasPrefix(v, `"`) {
		return strings.Trim(v, `"`)
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		return ""
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

// number reads a decimal value of 32 bits.
func number(v string) (uint32, bool) {
	n, err := strconv.ParseUint(v, 10, 32)
	return uint32(n), err == nil
}

// clip bounds a string that comes from the log.
func clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}
