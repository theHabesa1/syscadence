package simulate

import (
	"fmt"
	"strings"
)

// The parser below reads the command texts of the scenarios, so that a trace
// contains the processes a real shell would have started for them. It knows the
// part of the shell language that the scenarios use: lists, pipelines, for
// loops, if, groups, quotes, redirections, here-documents and substitutions.
// The input is this package's own source code, never data from outside.

type list []statement

type statement struct {
	when       string // "", "&&" or "||": how it depends on the one before
	pipe       []command
	background bool
}

// command is a simple command or one of the compound forms.
type command struct {
	words   []word
	assigns []assign
	loop    *loop
	cond    *cond
	group   list // ( ... ) or { ...; }
	forked  bool // the group runs in a subshell

	in, out, err string // stdio kinds; "" keeps the inherited one
	writes       []word // files that redirections create
}

type assign struct {
	name  string
	value word
}

type loop struct {
	name  string
	items []word
	body  list
}

type cond struct{ test, then, other list }

// word is a sequence of literal text, expandable text and substitutions.
type word []segment

type segment struct {
	text    string
	literal bool // from single quotes: no expansion
	sub     list
	isSub   bool // text holds the source of the substitution
}

type token struct {
	op   string // operator, or "" for a word
	word word
	raw  string // the word when it is plain unquoted text
}

func parseShell(src string) (list, error) {
	toks, err := lexShell(src)
	if err != nil {
		return nil, fmt.Errorf("%w in %q", err, src)
	}
	p := &shellParser{toks: toks}
	l, err := p.list()
	if err != nil {
		return nil, fmt.Errorf("%w in %q", err, src)
	}
	if p.pos < len(p.toks) {
		return nil, fmt.Errorf("unexpected %q in %q", p.toks[p.pos].op+p.toks[p.pos].raw, src)
	}
	return l, nil
}

var shellOps = []string{"2>&1", "1>&2", "&>>", "2>>", "&>", "2>", "&&", "||", ">>", ">|", ">", "<", ";", "|", "&", "(", ")", "\n"}

func lexShell(src string) ([]token, error) {
	var toks []token
	var heredocs []string
	i := 0
scan:
	for i < len(src) {
		rest := src[i:]
		switch {
		case rest[0] == ' ' || rest[0] == '\t':
			i++
			continue
		case strings.HasPrefix(rest, "\\\n"):
			i += 2
			continue
		case rest[0] == '#':
			if n := strings.IndexByte(rest, '\n'); n >= 0 {
				i += n
				continue
			}
			break scan
		case strings.HasPrefix(rest, "<<"):
			end := strings.IndexAny(rest, "\n ;|>")
			if end < 0 {
				return nil, fmt.Errorf("here-document without a body")
			}
			heredocs = append(heredocs, strings.Trim(rest[2:end], "-'\""))
			toks = append(toks, token{op: "<<"})
			i += end
			continue
		}
		for _, op := range shellOps {
			if !strings.HasPrefix(rest, op) {
				continue
			}
			toks = append(toks, token{op: op})
			i += len(op)
			if op == "\n" {
				for _, delim := range heredocs {
					end := strings.Index(src[i:]+"\n", "\n"+delim+"\n")
					if end < 0 {
						return nil, fmt.Errorf("here-document %s has no end", delim)
					}
					i = min(i+end+len(delim)+1, len(src))
				}
				heredocs = nil
			}
			continue scan
		}
		w, raw, n, err := lexWord(rest)
		if err != nil {
			return nil, err
		}
		toks = append(toks, token{word: w, raw: raw})
		i += n
	}
	return toks, nil
}

// lexWord reads one word and returns its length in the source.
func lexWord(s string) (w word, raw string, n int, err error) {
	var plain strings.Builder
	quoted := false
	flush := func() {
		if plain.Len() > 0 {
			w = append(w, segment{text: plain.String()})
			plain.Reset()
		}
	}
	substitute := func(text string) error {
		sub, err := parseShell(text)
		if err != nil {
			return err
		}
		flush()
		w = append(w, segment{isSub: true, sub: sub, text: text})
		return nil
	}
	inDouble := false
	i := 0
	for i < len(s) {
		c := s[i]
		if !inDouble && strings.IndexByte(" \t\n;|&()<>", c) >= 0 {
			break
		}
		switch {
		case c == '\'' && !inDouble:
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				return nil, "", 0, fmt.Errorf("open single quote")
			}
			flush()
			w = append(w, segment{text: s[i+1 : i+1+end], literal: true})
			quoted = true
			i += end + 2
		case c == '"':
			inDouble, quoted = !inDouble, true
			i++
		case c == '\\' && i+1 < len(s):
			flush()
			text := s[i+1 : i+2]
			if inDouble && !strings.Contains("$`\"\\", text) {
				text = s[i : i+2] // between double quotes only these four are special
			}
			w = append(w, segment{text: text, literal: true})
			quoted = true
			i += 2
		case c == '`':
			end := strings.IndexByte(s[i+1:], '`')
			if end < 0 {
				return nil, "", 0, fmt.Errorf("open backquote")
			}
			if err := substitute(s[i+1 : i+1+end]); err != nil {
				return nil, "", 0, err
			}
			quoted = true
			i += end + 2
		case strings.HasPrefix(s[i:], "$(("):
			end := strings.Index(s[i:], "))")
			if end < 0 {
				return nil, "", 0, fmt.Errorf("open arithmetic")
			}
			flush()
			w = append(w, segment{text: s[i : i+end+2], literal: true})
			quoted = true
			i += end + 2
		case strings.HasPrefix(s[i:], "$("):
			end := closing(s[i+2:])
			if end < 0 {
				return nil, "", 0, fmt.Errorf("open substitution")
			}
			if err := substitute(s[i+2 : i+2+end]); err != nil {
				return nil, "", 0, err
			}
			quoted = true
			i += end + 3
		default:
			plain.WriteByte(c)
			i++
		}
	}
	if inDouble {
		return nil, "", 0, fmt.Errorf("open double quote")
	}
	if !quoted {
		raw = plain.String()
	}
	flush()
	if w == nil {
		w = word{{literal: true}} // an empty quoted argument
	}
	return w, raw, i, nil
}

// closing finds the parenthesis that ends a substitution.
func closing(s string) int {
	depth := 0
	var quote byte
	for i := range len(s) {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

type shellParser struct {
	toks []token
	pos  int
}

func (p *shellParser) peek() token {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return token{op: "end"}
}

func (p *shellParser) take(raw string) bool {
	if t := p.peek(); t.op == raw || t.op == "" && t.raw == raw {
		p.pos++
		return true
	}
	return false
}

func (p *shellParser) need(raw string) error {
	if !p.take(raw) {
		return fmt.Errorf("expected %q", raw)
	}
	return nil
}

// list reads statements until something that cannot start one.
func (p *shellParser) list() (list, error) {
	var l list
	when := ""
	for {
		for p.take("\n") || p.take(";") {
		}
		t := p.peek()
		if t.op == "end" || t.op == ")" || t.op == "" && isCloser(t.raw) {
			return l, nil
		}
		st := statement{when: when}
		for {
			c, err := p.command()
			if err != nil {
				return nil, err
			}
			st.pipe = append(st.pipe, c)
			if !p.take("|") {
				break
			}
		}
		when = ""
		switch {
		case p.take("&&"):
			when = "&&"
		case p.take("||"):
			when = "||"
		case p.take("&"):
			st.background = true
		}
		l = append(l, st)
	}
}

func isCloser(raw string) bool {
	switch raw {
	case "done", "do", "then", "else", "fi", "}":
		return true
	}
	return false
}

func (p *shellParser) command() (command, error) {
	var c command
	var err error
	switch {
	case p.take("for"):
		c.loop, err = p.loop()
	case p.take("if"):
		c.cond, err = p.cond()
	case p.take("("):
		c.forked = true
		if c.group, err = p.list(); err == nil {
			err = p.need(")")
		}
	case p.take("{"):
		if c.group, err = p.list(); err == nil {
			err = p.need("}")
		}
	}
	if err != nil {
		return c, err
	}
	compound := c.loop != nil || c.cond != nil || c.group != nil
	for {
		t := p.peek()
		switch t.op {
		case "":
			if compound {
				return c, nil
			}
			p.pos++
			if name, value, ok := assignment(t); ok && len(c.words) == 0 {
				c.assigns = append(c.assigns, assign{name, value})
				continue
			}
			c.words = append(c.words, t.word)
		case "2>&1":
			p.pos++
			c.err = "out"
		case "1>&2":
			p.pos++
			c.out = "err"
		case "<<":
			p.pos++
			c.in = "file" // the shell writes the text to a temporary file or a pipe
		case ">", ">>", ">|", "2>", "2>>", "&>", "&>>", "<":
			p.pos++
			target := p.peek()
			if target.op != "" {
				return c, fmt.Errorf("redirection without a target")
			}
			p.pos++
			c.redirect(t.op, target)
		default:
			return c, nil
		}
	}
}

func (c *command) redirect(op string, target token) {
	kind := "file"
	if target.raw == "/dev/null" {
		kind = "null"
	} else if op != "<" {
		c.writes = append(c.writes, target.word)
	}
	switch op {
	case "<":
		c.in = kind
	case "2>", "2>>":
		c.err = kind
	case "&>", "&>>":
		c.out, c.err = kind, kind
	default:
		c.out = kind
	}
}

// assignment splits NAME=value.
func assignment(t token) (name string, value word, ok bool) {
	if len(t.word) == 0 || t.word[0].literal || t.word[0].isSub {
		return "", nil, false
	}
	first := t.word[0].text
	eq := strings.IndexByte(first, '=')
	if eq <= 0 || strings.Trim(first[:eq], "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_0123456789") != "" {
		return "", nil, false
	}
	value = append(word{{text: first[eq+1:]}}, t.word[1:]...)
	return first[:eq], value, true
}

func (p *shellParser) loop() (*loop, error) {
	l := &loop{name: p.peek().raw}
	p.pos++
	if err := p.need("in"); err != nil {
		return nil, err
	}
	for p.peek().op == "" {
		l.items = append(l.items, p.peek().word)
		p.pos++
	}
	for p.take(";") || p.take("\n") {
	}
	if err := p.need("do"); err != nil {
		return nil, err
	}
	var err error
	if l.body, err = p.list(); err != nil {
		return nil, err
	}
	return l, p.need("done")
}

func (p *shellParser) cond() (*cond, error) {
	c := &cond{}
	var err error
	if c.test, err = p.list(); err != nil {
		return nil, err
	}
	if err = p.need("then"); err != nil {
		return nil, err
	}
	if c.then, err = p.list(); err != nil {
		return nil, err
	}
	if p.take("else") {
		if c.other, err = p.list(); err != nil {
			return nil, err
		}
	}
	return c, p.need("fi")
}
