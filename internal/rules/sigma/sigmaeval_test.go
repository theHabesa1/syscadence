package sigma

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// This file evaluates the detection part of a generated Sigma rule, for the
// modifiers the backend emits. The tests compare its answer with the reference
// evaluator of package rules.

func decodeAll(text string) ([]map[string]any, error) {
	dec := yaml.NewDecoder(bytes.NewReader([]byte(text)))
	var docs []map[string]any
	for {
		var d map[string]any
		if err := dec.Decode(&d); err != nil {
			if err.Error() == "EOF" {
				return docs, nil
			}
			return nil, err
		}
		docs = append(docs, d)
	}
}

func evalDetection(det map[string]any, ev map[string]string) bool {
	tokens := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(det["condition"].(string)))
	p := &condParser{tokens: tokens, det: det, ev: ev}
	got := p.or()
	if len(p.tokens) > 0 {
		panic("text after the condition")
	}
	return got
}

type condParser struct {
	tokens []string
	det    map[string]any
	ev     map[string]string
}

func (p *condParser) take(tok string) bool {
	if len(p.tokens) > 0 && p.tokens[0] == tok {
		p.tokens = p.tokens[1:]
		return true
	}
	return false
}

func (p *condParser) or() bool {
	v := p.and()
	for p.take("or") {
		w := p.and()
		v = v || w
	}
	return v
}

func (p *condParser) and() bool {
	v := p.term()
	for p.take("and") {
		w := p.term()
		v = v && w
	}
	return v
}

func (p *condParser) term() bool {
	if p.take("not") {
		return !p.term()
	}
	if p.take("(") {
		v := p.or()
		if !p.take(")") {
			panic("missing )")
		}
		return v
	}
	sel, ok := p.det[p.tokens[0]]
	if !ok {
		panic("unknown selection " + p.tokens[0])
	}
	p.tokens = p.tokens[1:]
	if list, ok := sel.([]any); ok {
		return slices.ContainsFunc(list, func(m any) bool { return evalMap(m.(map[string]any), p.ev) })
	}
	return evalMap(sel.(map[string]any), p.ev)
}

func evalMap(m map[string]any, ev map[string]string) bool {
	for key, want := range m {
		parts := strings.Split(key, "|")
		v, ok := ev[parts[0]]
		values, isList := want.([]any)
		if !isList {
			values = []any{want}
		}
		if !ok || !slices.ContainsFunc(values, func(w any) bool { return compare(parts[1:], v, w) }) {
			return false
		}
	}
	return true
}

func compare(modifiers []string, v string, want any) bool {
	mod := strings.Join(modifiers, "|")
	w := fmt.Sprint(want)
	switch mod {
	case "exists":
		return v != ""
	case "re|i":
		return regexp.MustCompile("(?i)" + w).MatchString(v)
	case "gte", "lte":
		a, err := strconv.ParseFloat(v, 64)
		b, _ := strconv.ParseFloat(w, 64)
		return err == nil && (mod == "gte" && a >= b || mod == "lte" && a <= b)
	case "", "contains", "startswith", "endswith":
		before, after := "^", "$"
		if mod == "contains" || mod == "endswith" {
			before = ""
		}
		if mod == "contains" || mod == "startswith" {
			after = ""
		}
		return regexp.MustCompile("(?is)" + before + wildcards(w) + after).MatchString(v)
	}
	panic("unknown modifier " + mod)
}

// wildcards translates a Sigma string to a regular expression, as the
// specification describes the backslash.
func wildcards(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s) && strings.IndexByte(`\*?`, s[i+1]) >= 0:
			i++
			b.WriteString(regexp.QuoteMeta(s[i : i+1]))
		case s[i] == '*':
			b.WriteString(".*")
		case s[i] == '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(s[i : i+1]))
		}
	}
	return b.String()
}

// record translates a canonical test event into Sigma field names. Program
// names become paths, because that is all Sigma has.
func record(s rules.Source, ev map[string]string) map[string]string {
	out := map[string]string{}
	windows := strings.EqualFold(ev["host.os"], "windows")
	for canonical, v := range ev {
		f, ok := targets[s].fields[canonical]
		if !ok {
			continue
		}
		switch f.kind {
		case image:
			if windows {
				v = `C:\tools\` + v + ".exe"
			} else {
				v = "/usr/bin/" + v
			}
		case statusCode:
			codes, err := ruleutil.StatusCodes(rules.Expr{Field: canonical, Op: rules.OpEq, Value: v})
			if err == nil {
				v = strconv.Itoa(codes[0])
			}
		}
		if _, set := out[f.name]; set && f.kind == image {
			continue // the event has the full path as well
		}
		out[f.name] = v
	}
	return out
}
