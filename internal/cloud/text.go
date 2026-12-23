package cloud

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/theHabesa1/syscadence/internal/redact"
)

// text is evidence that is safe to show: no credentials, no control characters.
// It is its own type so that a raw string from a log cannot become evidence by
// mistake.
type text string

// free makes evidence from a string the caller may have chosen.
func free(s string, max int) text { return text(redact.Evidence(s, max)) }

// arn matches an Amazon Resource Name. It is an identifier. The redaction rules
// would hide the interesting part of "arn:aws:secretsmanager:...:secret:prod/db"
// because of the words in it.
var arn = regexp.MustCompile(`^arn:[a-z-]+:[a-z0-9-]+:[a-z0-9-]*:[a-z0-9]*:[A-Za-z0-9/_+=.@:*$-]+$`)

// describe names a call and its target. The name itself was cleaned by token.
// The result is kept, because redaction is slow and sessions are measured often.
func (c *call) describe() text {
	if c.shown != "" {
		return c.shown
	}
	out := c.name()
	if arn.MatchString(c.resource) {
		out += " " + c.resource
	} else if c.resource != "" {
		out += " " + string(free(c.resource, 160))
	}
	c.shown = text(out)
	return c.shown
}

// token keeps the characters that occur in service names, action names and error
// codes. Everything else becomes a question mark.
func token(s string, max int) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-/", r) {
			return r
		}
		return '?'
	}, clip(s, max))
}

// count writes "1 key" or "3 keys".
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// texts keeps distinct evidence in order.
type texts struct {
	seen set
	list []text
}

func (t *texts) add(v text) bool {
	if !t.seen.add(string(v)) {
		return false
	}
	t.list = append(t.list, v)
	return true
}

func (t *texts) len() int { return len(t.list) }

func (t *texts) head(n int) []text { return t.list[:min(n, len(t.list))] }
