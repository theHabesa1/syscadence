package sigma

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

const maxDepth = 32

// builder turns an expression into named Sigma selections and a condition.
type builder struct {
	fields     map[string]field
	os         string
	names      []string
	selections map[string]*yaml.Node
}

func unsupported(format string, args ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, args...), rules.ErrUnsupported)
}

func isLeaf(e rules.Expr) bool { return e.Field != "" }

// build returns the condition for e. Selections that only appear negated are
// called filter, as is usual in Sigma.
func (b *builder) build(e rules.Expr, prefix string, depth int) (string, error) {
	if depth > maxDepth {
		return "", errors.New("expression is too deep")
	}
	switch {
	case isLeaf(e):
		item, err := b.item(e)
		if err != nil {
			return "", err
		}
		return b.add(prefix, mapping(item)), nil
	case e.Not != nil:
		s, err := b.build(*e.Not, "filter", depth+1)
		return "not " + s, err
	case len(e.Any) > 0:
		return b.any(e.Any, prefix, depth)
	case len(e.All) > 0:
		return b.all(e.All, prefix, depth)
	}
	return "", errors.New("expression is empty")
}

// all puts plain comparisons into one selection, whose entries Sigma joins with
// AND. A map cannot hold a key twice, so a repeated key starts a new selection.
func (b *builder) all(parts []rules.Expr, prefix string, depth int) (string, error) {
	var maps [][]entry
	var rest []rules.Expr
	for _, p := range parts {
		if !isLeaf(p) {
			rest = append(rest, p)
			continue
		}
		it, err := b.item(p)
		if err != nil {
			return "", err
		}
		placed := false
		for i := range maps {
			if !hasKey(maps[i], it.key) {
				maps[i], placed = append(maps[i], it), true
				break
			}
		}
		if !placed {
			maps = append(maps, []entry{it})
		}
	}
	var conds []string
	for _, m := range maps {
		conds = append(conds, b.add(prefix, mapping(m...)))
	}
	for _, p := range rest {
		s, err := b.build(p, prefix, depth+1)
		if err != nil {
			return "", err
		}
		conds = append(conds, s)
	}
	return group(conds, " and "), nil
}

// any writes plain comparisons as a list of maps, which Sigma joins with OR.
func (b *builder) any(parts []rules.Expr, prefix string, depth int) (string, error) {
	list := &yaml.Node{Kind: yaml.SequenceNode}
	var rest []rules.Expr
	for _, p := range parts {
		if !isLeaf(p) {
			rest = append(rest, p)
			continue
		}
		it, err := b.item(p)
		if err != nil {
			return "", err
		}
		list.Content = append(list.Content, mapping(it))
	}
	var conds []string
	if len(list.Content) > 0 {
		conds = append(conds, b.add(prefix, list))
	}
	for _, p := range rest {
		s, err := b.build(p, prefix, depth+1)
		if err != nil {
			return "", err
		}
		conds = append(conds, s)
	}
	return group(conds, " or "), nil
}

func group(conds []string, op string) string {
	if len(conds) == 1 {
		return conds[0]
	}
	return "(" + strings.Join(conds, op) + ")"
}

// add stores a selection and returns its name.
func (b *builder) add(prefix string, n *yaml.Node) string {
	name := prefix
	for i := 2; b.selections[name] != nil; i++ {
		name = fmt.Sprintf("%s_%d", prefix, i)
	}
	b.selections[name] = n
	b.names = append(b.names, name)
	return name
}

// entry is one "field|modifier: value" line.
type entry struct {
	key   string
	value *yaml.Node
}

func hasKey(items []entry, key string) bool {
	for _, it := range items {
		if it.key == key {
			return true
		}
	}
	return false
}

func (b *builder) item(e rules.Expr) (entry, error) {
	f, ok := b.fields[e.Field]
	if !ok {
		return entry{}, unsupported("Sigma has no field for %s in this place", e.Field)
	}
	values := e.Values
	if len(values) == 0 && e.Value != "" {
		values = []string{e.Value}
	}
	switch {
	case e.Op == rules.OpExists:
		return entry{f.name + "|exists", scalar("!!bool", "true")}, nil
	case e.Op == rules.OpRegex:
		if f.kind == image {
			return entry{}, unsupported("a pattern on %s cannot be moved to the full path that Sigma has", e.Field)
		}
		return entry{f.name + "|re|i", text1(e.Value)}, nil
	case f.kind == statusCode:
		codes, err := ruleutil.StatusCodes(e)
		if err != nil {
			return entry{}, err
		}
		list := make([]*yaml.Node, len(codes))
		for i, c := range codes {
			list[i] = scalar("!!int", strconv.Itoa(c))
		}
		return entry{f.name, oneOrList(list)}, nil
	case f.kind == image:
		return b.imageItem(f, e, values)
	}
	modifier, ok := map[rules.Op]string{
		rules.OpEq: "", rules.OpIn: "", rules.OpContains: "|contains", rules.OpContainsAny: "|contains",
		rules.OpStartsWith: "|startswith", rules.OpEndsWith: "|endswith", rules.OpCIDR: "|cidr",
		rules.OpGTE: "|gte", rules.OpLTE: "|lte",
	}[e.Op]
	if !ok {
		return entry{}, fmt.Errorf("unknown operator %q", e.Op)
	}
	list := make([]*yaml.Node, len(values))
	for i, v := range values {
		_, err := strconv.ParseFloat(v, 64)
		switch {
		case err == nil && (f.kind == number || e.Op == rules.OpGTE || e.Op == rules.OpLTE):
			list[i] = plainNumber(v)
		case e.Op == rules.OpCIDR:
			list[i] = text1(v)
		default:
			list[i] = text1(escape(v))
		}
	}
	return entry{f.name + modifier, oneOrList(list)}, nil
}

// imageItem matches a program name at the end of the path. The separator in
// front of it keeps "nmap" from matching "/usr/bin/xnmap".
func (b *builder) imageItem(f field, e rules.Expr, values []string) (entry, error) {
	var list []*yaml.Node
	for _, v := range values {
		before := ""
		switch e.Op {
		case rules.OpEq, rules.OpIn:
			before = "/"
		case rules.OpEndsWith:
		default:
			return entry{}, unsupported("%s on %s cannot be moved to the full path that Sigma has", e.Op, e.Field)
		}
		if b.os != "windows" {
			list = append(list, text1(escape(before+v)))
		}
		if b.os == "windows" || b.os == "" {
			if before != "" {
				before = `\`
			}
			exe := v
			if !strings.HasSuffix(strings.ToLower(v), ".exe") {
				exe += ".exe"
			}
			list = append(list, text1(escape(before+exe)))
		}
	}
	return entry{f.name + "|endswith", oneOrList(list)}, nil
}

// escape protects the characters that are wildcards in a Sigma string. A
// backslash needs protection only in front of a wildcard or another backslash,
// or at the end; doubling it elsewhere would be correct but hard to read.
func escape(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		switch c := v[i]; c {
		case '*', '?':
			b.WriteByte('\\')
		case '\\':
			if i+1 == len(v) || strings.IndexByte(`\*?`, v[i+1]) >= 0 {
				b.WriteByte('\\')
			}
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

func scalar(tag, v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: v}
}

func plainNumber(v string) *yaml.Node {
	if strings.ContainsAny(v, ".eE") {
		return scalar("!!float", v)
	}
	return scalar("!!int", v)
}

// text1 is a quoted string, so that no value can turn into another YAML type.
func text1(v string) *yaml.Node {
	n := scalar("!!str", v)
	n.Style = yaml.SingleQuotedStyle
	return n
}

func oneOrList(items []*yaml.Node) *yaml.Node {
	if len(items) == 1 {
		return items[0]
	}
	return &yaml.Node{Kind: yaml.SequenceNode, Content: items}
}

func mapping(items ...entry) *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode}
	for _, it := range items {
		m.Content = append(m.Content, scalar("!!str", it.key), it.value)
	}
	return m
}
