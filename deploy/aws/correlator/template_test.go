package main

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// These tests check what can be checked without AWS: the templates parse, every
// reference has a target, permissions stay narrow, and the event pattern lets
// through what the engine looks for. They do not replace a deployment.

// intrinsic converts a YAML node to plain values and writes the short forms
// (!Ref x) as the long ones ({"Ref": x}).
func intrinsic(n *yaml.Node) (any, error) {
	var plain any
	switch n.Kind {
	case yaml.DocumentNode:
		return intrinsic(n.Content[0])
	case yaml.MappingNode:
		m := map[string]any{}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i].Value
			if _, dup := m[key]; dup {
				return nil, fmt.Errorf("line %d: duplicate key %s", n.Content[i].Line, key)
			}
			v, err := intrinsic(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			m[key] = v
		}
		plain = m
	case yaml.SequenceNode:
		list := []any{}
		for _, c := range n.Content {
			v, err := intrinsic(c)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		plain = list
	case yaml.ScalarNode:
		if strings.HasPrefix(n.Tag, "!!") {
			if err := n.Decode(&plain); err != nil {
				return nil, err
			}
		} else {
			plain = n.Value
		}
	default:
		return nil, fmt.Errorf("line %d: aliases are not supported by CloudFormation", n.Line)
	}
	switch tag := n.Tag; {
	case strings.HasPrefix(tag, "!!"), tag == "":
		return plain, nil
	case tag == "!Ref":
		return map[string]any{"Ref": plain}, nil
	case tag == "!GetAtt":
		name, attr, _ := strings.Cut(fmt.Sprint(plain), ".")
		return map[string]any{"Fn::GetAtt": []any{name, attr}}, nil
	case slices.Contains([]string{"!Sub", "!If", "!Equals", "!Not", "!Split"}, tag):
		return map[string]any{"Fn::" + tag[1:]: plain}, nil
	default:
		return nil, fmt.Errorf("line %d: unknown tag %s", n.Line, tag)
	}
}

func loadTemplate(t *testing.T, name string) map[string]any {
	t.Helper()
	data, err := os.ReadFile("../" + name)
	if err != nil {
		t.Fatal(err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	v, err := intrinsic(&root)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v.(map[string]any)
}

// conditionFunctions finds functions that CloudFormation does not support inside
// a condition.
// https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/intrinsic-function-reference-conditions.html
func conditionFunctions(v any) (errs []string) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			errs = append(errs, conditionFunctions(x)...)
		}
	case map[string]any:
		for k, x := range v {
			if strings.HasPrefix(k, "Fn::") && !slices.Contains([]string{"Fn::And", "Fn::Equals", "Fn::Not", "Fn::Or", "Fn::FindInMap"}, k) {
				errs = append(errs, k+" is not supported in a condition")
			}
			errs = append(errs, conditionFunctions(x)...)
		}
	}
	return errs
}

func section(tpl map[string]any, name string) map[string]any {
	m, _ := tpl[name].(map[string]any)
	return m
}

// attributes lists the GetAtt names that the resource references document.
var attributes = map[string][]string{
	"AWS::Events::Rule":     {"Arn"},
	"AWS::SQS::Queue":       {"Arn", "QueueName", "QueueUrl"},
	"AWS::DynamoDB::Table":  {"Arn"},
	"AWS::Logs::LogGroup":   {"Arn"},
	"AWS::IAM::Role":        {"Arn", "RoleId"},
	"AWS::Lambda::Function": {"Arn"},
}

var pseudo = []string{"AWS::NoValue", "AWS::Partition", "AWS::Region", "AWS::AccountId", "AWS::URLSuffix", "AWS::StackName"}

var subVariable = regexp.MustCompile(`\$\{([^}!]+)\}`)

type references struct {
	tpl  map[string]any
	used map[string]bool            // parameters and conditions
	deps map[string]map[string]bool // resource to resource
	errs []string
}

func (r *references) name(from, name string) {
	if slices.Contains(pseudo, name) {
		return
	}
	if section(r.tpl, "Parameters")[name] != nil {
		r.used[name] = true
		return
	}
	if section(r.tpl, "Resources")[name] == nil {
		r.errs = append(r.errs, from+": dangling reference to "+name)
		return
	}
	r.edge(from, name)
}

func (r *references) edge(from, to string) {
	if r.deps[from] == nil {
		r.deps[from] = map[string]bool{}
	}
	r.deps[from][to] = true
}

func (r *references) attribute(from, name, attr string) {
	res, _ := section(r.tpl, "Resources")[name].(map[string]any)
	if res == nil {
		r.errs = append(r.errs, from+": dangling GetAtt of "+name)
		return
	}
	if !slices.Contains(attributes[res["Type"].(string)], attr) {
		r.errs = append(r.errs, fmt.Sprintf("%s: %s has no attribute %q", from, res["Type"], attr))
	}
	r.edge(from, name)
}

func (r *references) condition(from, name string) {
	if section(r.tpl, "Conditions")[name] == nil {
		r.errs = append(r.errs, from+": unknown condition "+name)
	}
	r.used[name] = true
}

func (r *references) walk(from string, v any) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			r.walk(from, x)
		}
	case map[string]any:
		for k, x := range v {
			switch k {
			case "Ref":
				r.name(from, x.(string))
			case "Fn::GetAtt":
				p := x.([]any)
				r.attribute(from, p[0].(string), p[1].(string))
			case "Fn::Sub":
				for _, m := range subVariable.FindAllStringSubmatch(x.(string), -1) {
					if name, attr, ok := strings.Cut(m[1], "."); ok {
						r.attribute(from, name, attr)
					} else {
						r.name(from, m[1])
					}
				}
			case "Fn::If":
				p := x.([]any)
				if len(p) != 3 {
					r.errs = append(r.errs, from+": If needs three values")
					continue
				}
				r.condition(from, p[0].(string))
				r.walk(from, p[1:])
			default:
				r.walk(from, x)
			}
		}
	}
}

func (r *references) cycle() string {
	state := map[string]int{}
	var visit func(string) string
	visit = func(n string) string {
		switch state[n] {
		case 1:
			return n
		case 2:
			return ""
		}
		state[n] = 1
		for d := range r.deps[n] {
			if c := visit(d); c != "" {
				return n + " -> " + c
			}
		}
		state[n] = 2
		return ""
	}
	for n := range r.deps {
		if c := visit(n); c != "" {
			return c
		}
	}
	return ""
}

func TestTemplatesHaveNoDanglingReferences(t *testing.T) {
	for _, name := range []string{"template.yaml", "forwarder.yaml"} {
		tpl := loadTemplate(t, name)
		for key := range tpl {
			if !slices.Contains([]string{"AWSTemplateFormatVersion", "Description", "Parameters", "Conditions", "Resources", "Outputs"}, key) {
				t.Errorf("%s: unknown section %s", name, key)
			}
		}
		r := &references{tpl: tpl, used: map[string]bool{}, deps: map[string]map[string]bool{}}
		r.walk("Conditions", tpl["Conditions"])
		r.errs = append(r.errs, conditionFunctions(tpl["Conditions"])...)
		r.walk("Outputs", tpl["Outputs"])
		for id, raw := range section(tpl, "Resources") {
			res := raw.(map[string]any)
			for key := range res {
				if !slices.Contains([]string{"Type", "Properties", "Condition"}, key) {
					t.Errorf("%s: %s has an unknown key %s", name, id, key)
				}
			}
			if c, ok := res["Condition"].(string); ok {
				r.condition(id, c)
			}
			r.walk(id, res["Properties"])
		}
		for _, e := range r.errs {
			t.Errorf("%s: %s", name, e)
		}
		if c := r.cycle(); c != "" {
			t.Errorf("%s: circular dependency %s", name, c)
		}
		for _, kind := range []string{"Parameters", "Conditions"} {
			for p := range section(tpl, kind) {
				if !r.used[p] {
					t.Errorf("%s: %s is never used", name, p)
				}
			}
		}
		if data, _ := os.ReadFile("../" + name); len(data) > 51200 {
			t.Errorf("%s: %d bytes is too long to be passed directly", name, len(data))
		}
	}
}

// The checker itself must find mistakes.
func TestCheckerFindsMistakes(t *testing.T) {
	src := "Resources:\n  A: {Type: 'AWS::SQS::Queue', Properties: {X: !Ref B, Y: !GetAtt C.Arn, Z: !Sub '${D}', W: !GetAtt A.Nope}}\n"
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(src), &root); err != nil {
		t.Fatal(err)
	}
	v, err := intrinsic(&root)
	if err != nil {
		t.Fatal(err)
	}
	tpl := v.(map[string]any)
	r := &references{tpl: tpl, used: map[string]bool{}, deps: map[string]map[string]bool{}}
	r.walk("A", tpl["Resources"])
	if len(r.errs) != 4 || r.cycle() == "" {
		t.Errorf("found %q", r.errs)
	}
	if errs := conditionFunctions(map[string]any{"Fn::Equals": []any{map[string]any{"Fn::Join": nil}, "x"}}); len(errs) != 1 {
		t.Errorf("found %q", errs)
	}
}

func properties(t *testing.T, tpl map[string]any, id string) map[string]any {
	t.Helper()
	res, _ := section(tpl, "Resources")[id].(map[string]any)
	if res == nil {
		t.Fatalf("no resource %s", id)
	}
	return res["Properties"].(map[string]any)
}

// pattern returns the event pattern without and with excluded roles.
func pattern(t *testing.T, tpl map[string]any, exclude ...any) map[string]any {
	t.Helper()
	p := properties(t, tpl, "ApiCalls")
	if p["State"] != "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS" {
		t.Errorf("state = %v: read-only calls would be missed", p["State"])
	}
	return resolve(p["EventPattern"], exclude).(map[string]any)
}

// resolve does what CloudFormation does with the pattern.
func resolve(v any, exclude []any) any {
	switch v := v.(type) {
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = resolve(v[i], exclude)
		}
		return out
	case map[string]any:
		if _, ok := v["Fn::Split"]; ok {
			return exclude
		}
		if choice, ok := v["Fn::If"].([]any); ok {
			if len(exclude) > 0 {
				return resolve(choice[1], exclude)
			}
			return resolve(choice[2], exclude)
		}
		out := map[string]any{}
		for k, x := range v {
			if y := resolve(x, exclude); !reflect.DeepEqual(y, map[string]any{"Ref": "AWS::NoValue"}) {
				out[k] = y
			}
		}
		return out
	}
	return v
}

// matches is a small version of EventBridge matching: exact values, prefix,
// exists and anything-but on leaves, nested objects and $or.
func matches(pattern, ev map[string]any) bool {
	for key, want := range pattern {
		if key == "$or" {
			if !slices.ContainsFunc(want.([]any), func(p any) bool { return matches(p.(map[string]any), ev) }) {
				return false
			}
			continue
		}
		have, present := ev[key]
		if sub, ok := want.(map[string]any); ok {
			inner, _ := have.(map[string]any)
			if !matches(sub, inner) {
				return false
			}
			continue
		}
		if !slices.ContainsFunc(want.([]any), func(w any) bool {
			m, ok := w.(map[string]any)
			if !ok {
				return present && reflect.DeepEqual(w, have)
			}
			text, isText := have.(string)
			for op, arg := range m {
				switch op {
				case "exists":
					return present == arg.(bool)
				case "prefix":
					return isText && strings.HasPrefix(text, arg.(string))
				case "anything-but":
					return present && !slices.Contains(arg.([]any), have)
				}
			}
			return false
		}) {
			return false
		}
	}
	return true
}

func TestPatternSendsWholeSessions(t *testing.T) {
	const busy = "arn:aws:iam::111122223333:role/Busy"
	tpl := loadTemplate(t, "template.yaml")
	plain, excluding := pattern(t, tpl), pattern(t, tpl, busy)
	forwarder := loadTemplate(t, "forwarder.yaml")
	if !reflect.DeepEqual(plain, pattern(t, forwarder)) || !reflect.DeepEqual(excluding, pattern(t, forwarder, busy)) {
		t.Error("the forwarder sends other events than the correlator expects")
	}
	envelope := func(action, invokedBy, role string) map[string]any {
		who := map[string]any{"type": "IAMUser"}
		if invokedBy != "" {
			who["invokedBy"] = invokedBy
		}
		if role != "" {
			who["sessionContext"] = map[string]any{"sessionIssuer": map[string]any{"arn": role}}
		}
		return map[string]any{"detail-type": "AWS API Call via CloudTrail", "detail": map[string]any{"eventName": action, "userIdentity": who}}
	}
	for _, tc := range []struct {
		name          string
		ev            map[string]any
		plain, strict bool
	}{
		{"a read call", envelope("GetBucketPolicy", "", ""), true, true},
		{"a change", envelope("CreateAccessKey", "", ""), true, true},
		{"a role", envelope("ListBuckets", "", "arn:aws:iam::111122223333:role/Other"), true, true},
		{"an excluded role", envelope("ListBuckets", "", busy), true, false},
		{"a service", envelope("DescribeInstances", "autoscaling.amazonaws.com", ""), false, false},
		{"another event", map[string]any{"detail-type": "EC2 Instance State-change Notification", "detail": map[string]any{}}, false, false},
	} {
		if got := matches(plain, tc.ev); got != tc.plain {
			t.Errorf("%s: sent = %v", tc.name, got)
		}
		if got := matches(excluding, tc.ev); got != tc.strict {
			t.Errorf("%s with an excluded role: sent = %v", tc.name, got)
		}
	}
}

func TestPermissionsAreNarrow(t *testing.T) {
	allowed := []string{
		"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "dynamodb:PutItem", "dynamodb:Query", "sns:Publish",
		"logs:CreateLogStream", "logs:PutLogEvents", "securityhub:BatchImportFindings", "kms:GenerateDataKey*", "kms:Decrypt",
	}
	role := properties(t, loadTemplate(t, "template.yaml"), "Role")
	if role["ManagedPolicyArns"] != nil {
		t.Error("managed policies grant more than needed")
	}
	statements := role["Policies"].([]any)[0].(map[string]any)["PolicyDocument"].(map[string]any)["Statement"].([]any)
	for _, raw := range statements {
		s := raw.(map[string]any)
		if choice, ok := s["Fn::If"].([]any); ok {
			s = choice[1].(map[string]any)
		}
		actions, ok := s["Action"].([]any)
		if !ok {
			actions = []any{s["Action"]}
		}
		for _, a := range actions {
			if !slices.Contains(allowed, a.(string)) {
				t.Errorf("unexpected permission %v", a)
			}
		}
		if text := fmt.Sprint(s["Resource"]); s["Resource"] == nil || strings.Contains(text, "*") {
			t.Errorf("resource %q of %v is not specific", text, actions)
		}
	}
}

func TestQueueFitsTheFunction(t *testing.T) {
	tpl := loadTemplate(t, "template.yaml")
	visible := properties(t, tpl, "Events")["VisibilityTimeout"].(int)
	function := properties(t, tpl, "Correlator")
	mapping := properties(t, tpl, "Source")
	timeout := function["Timeout"].(int)
	if visible < 6*timeout+mapping["MaximumBatchingWindowInSeconds"].(int) {
		t.Errorf("visibility timeout %d is too short for a function timeout of %d", visible, timeout)
	}
	if lease := int(leaseTime / time.Second); lease <= timeout || lease >= visible {
		t.Errorf("lease of %d s must be between the function timeout %d and the visibility timeout %d", lease, timeout, visible)
	}
	if !reflect.DeepEqual(mapping["FunctionResponseTypes"], []any{"ReportBatchItemFailures"}) {
		t.Error("single failed messages would be lost")
	}
	redrive := properties(t, tpl, "Events")["RedrivePolicy"].(map[string]any)
	if redrive["maxReceiveCount"].(int) < 5 {
		t.Error("messages reach the dead-letter queue too early")
	}
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for name := range function["Environment"].(map[string]any)["Variables"].(map[string]any) {
		if !strings.Contains(string(source), `"`+name+`"`) {
			t.Errorf("the function never reads %s", name)
		}
	}
	for _, id := range []string{"FailedMessages", "QueueAge", "LostEvents", "FunctionErrors", "LoggedErrorsAlarm"} {
		if len(properties(t, tpl, id)["AlarmActions"].([]any)) == 0 {
			t.Errorf("%s tells nobody", id)
		}
	}
}
