package cloud

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

var t0 = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

const (
	stolenKey = "AKIAIOSFODNN7EXAMPLE"
	cliAgent  = "aws-cli/2.17.0 md/awscrt#0.20.11 ua/2.0 os/linux#6.8 md/arch#x86_64 lang/python#3.11.8"
	botoAgent = "Boto3/1.34.0 md/Botocore#1.34.0 ua/2.0 os/linux#6.8 lang/python#3.11.8"
	browser   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)

// tape writes synthetic CloudTrail events. Times are cut to whole seconds, as
// in real records.
type tape struct {
	who    event.Cloud
	at     time.Time
	n      int
	prefix string // of the event ids
	events []event.Event
}

func aws(principal, credential, ip, agent string) *tape {
	return &tape{at: t0, prefix: "e", who: event.Cloud{
		Provider: "aws", Account: "111122223333", Region: "us-east-1",
		Principal: principal, Credential: credential, SourceIP: ip, UserAgent: agent,
	}}
}

// call adds one call, written "service:Action[/resource][!ErrorCode]".
func (t *tape) call(spec string) *tape {
	spec, code, _ := strings.Cut(spec, "!")
	service, rest, _ := strings.Cut(spec, ":")
	action, resource, _ := strings.Cut(rest, "/")
	c := t.who
	if c.Provider == "aws" {
		c.Service = service + ".amazonaws.com"
	} else {
		c.Service = service + ".googleapis.com"
	}
	t.n++
	c.Action, c.Resource, c.ErrorCode = action, resource, code
	c.EventID = fmt.Sprintf("%s-%05d", t.prefix, t.n)
	t.events = append(t.events, event.Event{Time: t.at.Truncate(time.Second), Kind: event.KindCloudAPI, Sensor: "cloudtrail", Cloud: &c})
	return t
}

// step adds calls 300 ms apart.
func (t *tape) step(specs ...string) *tape {
	for _, s := range specs {
		t.call(s)
		t.wait(300 * time.Millisecond)
	}
	return t
}

func (t *tape) wait(d time.Duration) *tape { t.at = t.at.Add(d); return t }

func run(e *Engine, events []event.Event) []verdict.Verdict {
	var out []verdict.Verdict
	for _, ev := range events {
		out = append(out, e.Process(ev)...)
	}
	return out
}

func classes(vs []verdict.Verdict) []verdict.Class {
	var out []verdict.Class
	for _, v := range vs {
		if !slices.Contains(out, v.Class) {
			out = append(out, v.Class)
		}
	}
	return out
}

func last(vs []verdict.Verdict, class verdict.Class) *verdict.Verdict {
	for i := len(vs) - 1; i >= 0; i-- {
		if vs[i].Class == class {
			return &vs[i]
		}
	}
	return nil
}

func dump(t *testing.T, vs []verdict.Verdict) {
	t.Helper()
	for _, v := range vs {
		t.Logf("%s r%d %s score=%d agent=%d offensive=%d ip=%s", v.Class, v.Revision, v.Severity, v.Score, v.AgentScore, v.OffensiveScore, v.Cloud.SourceIP)
		for _, s := range v.Signals {
			t.Logf("    %-26s %.2f x %.2f  %s", s.ID, s.Weight, s.Strength, s.Summary)
		}
	}
}

// final measures the window as it is after all events, whatever was reported.
func final(cfg Config, events []event.Event) finding {
	e := New(cfg)
	var id *identity
	for i := range events {
		if got, _, _ := e.record(&events[i]); got != nil {
			id = got
		}
	}
	return e.assess(id.all)
}

func strength(f finding, id string) float64 {
	for _, s := range f.signals {
		if s.ID == id {
			return s.Strength
		}
	}
	return 0
}

// thief is a session on a stolen access key, driven by a model: an identity
// check, probing with pauses, secrets, a new key.
func thief(ip string) *tape {
	t := aws("arn:aws:iam::111122223333:user/ci-deploy", stolenKey, ip, cliAgent)
	t.step("sts:GetCallerIdentity").wait(7 * time.Second)
	t.step("iam:ListUsers!AccessDenied").wait(11 * time.Second)
	t.step("iam:ListAttachedUserPolicies!AccessDenied", "s3:ListBuckets").wait(6 * time.Second)
	t.step("ec2:DescribeInstances!Client.UnauthorizedOperation", "ec2:RunInstances!Client.DryRunOperation").wait(23 * time.Second)
	t.step("ec2:DescribeSecurityGroups!Client.UnauthorizedOperation").wait(9 * time.Second)
	t.step("lambda:ListFunctions20150331", "rds:DescribeDBInstances!AccessDenied").wait(14 * time.Second)
	t.step("dynamodb:ListTables", "sns:ListTopics", "sqs:ListQueues").wait(8 * time.Second)
	t.step("kms:ListKeys!AccessDeniedException").wait(17 * time.Second)
	t.step("kms:ListAliases").wait(5 * time.Second)
	t.step("logs:DescribeLogGroups", "ecr:DescribeRepositories").wait(12 * time.Second)
	t.step("secretsmanager:ListSecrets", "ssm:DescribeParameters").wait(10 * time.Second)
	t.step("secretsmanager:GetSecretValue/prod/db", "secretsmanager:GetSecretValue/prod/stripe", "secretsmanager:GetSecretValue/prod/jwt").wait(13 * time.Second)
	t.step("ssm:GetParameter//app/token", "ssm:GetParameter//app/dsn", "secretsmanager:GetSecretValue/ci/npm").wait(19 * time.Second)
	t.step("iam:GetUser!AccessDenied").wait(8 * time.Second)
	t.step("iam:CreateAccessKey/ci-deploy").wait(9 * time.Second)
	return t.step("sts:GetCallerIdentity")
}

// scan is a posture scanner: every service, every resource, no pauses, a few
// missing permissions.
func scan(perCall time.Duration, denyEvery int) *tape {
	t := aws("arn:aws:sts::111122223333:assumed-role/Posture/scan", "ASIAEXAMPLESCAN", "198.51.100.20", botoAgent)
	t.call("sts:GetCallerIdentity").wait(perCall)
	rng := rand.New(rand.NewPCG(1, 2))
	n := 0
	for s := range 30 {
		for a := range 5 {
			for r := range 6 {
				n++
				spec := fmt.Sprintf("svc%02d:Describe%c%02d", s, 'A'+a, s)
				if r > 0 {
					spec = fmt.Sprintf("svc%02d:Get%cPolicy%02d", s, 'A'+a, s)
				}
				if denyEvery > 0 && n%denyEvery == 0 {
					spec += "!AccessDenied"
				}
				t.call(spec).wait(time.Duration(float64(perCall) * (0.5 + rng.Float64())))
			}
		}
	}
	return t.step("secretsmanager:ListSecrets", "ssm:DescribeParameters", "bedrock:ListFoundationModels")
}
