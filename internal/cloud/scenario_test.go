package cloud

import (
	"fmt"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

func TestStolenKeySessionIsAnAgenticAttack(t *testing.T) {
	vs := run(New(DefaultConfig()), thief("203.0.113.10").events)
	v := last(vs, verdict.AgenticAttack)
	if v == nil {
		dump(t, vs)
		t.Fatalf("classes = %v, want agentic-attack", classes(vs))
	}
	if v.Severity.Rank() < verdict.High.Rank() {
		t.Errorf("severity = %s", v.Severity)
	}
	got := map[string]bool{}
	for _, id := range v.SignalIDs() {
		got[id] = true
	}
	for _, id := range []string{"cloud.cadence", "cloud.identity_opener", "cloud.scripted_client", "cloud.permission_probe", "cloud.service_breadth"} {
		if !got[id] {
			t.Errorf("signal %s is missing from %v", id, v.SignalIDs())
		}
	}
	if v.Cloud.SourceIP != "203.0.113.10" || v.Cloud.Credential != stolenKey || v.Cloud.Account != "111122223333" {
		t.Errorf("identity = %+v", *v.Cloud)
	}
	if v.Cloud.Action != "" || v.Cloud.Resource != "" || v.Cloud.EventID != "" || v.Cloud.Service != "" {
		t.Errorf("cloud holds more than identity: %+v", *v.Cloud)
	}
	if v.Host != (event.Host{}) {
		t.Errorf("host = %+v, want empty", v.Host)
	}
}

func TestStolenKeySessionEndsWithEveryStage(t *testing.T) {
	f := final(DefaultConfig(), thief("203.0.113.10").events)
	for _, id := range []string{
		"cloud.cadence", "cloud.retry_mutation", "cloud.identity_opener", "cloud.scripted_client", "cloud.sustained_novelty",
		"cloud.permission_probe", "cloud.service_breadth", "cloud.secret_reads", "cloud.persistence",
	} {
		if strength(f, id) == 0 {
			t.Errorf("signal %s did not fire", id)
		}
	}
	if f.d.Class != verdict.AgenticAttack || f.d.Severity.Rank() < verdict.High.Rank() {
		t.Errorf("decision = %+v", f.d)
	}
	for _, s := range f.signals {
		t.Logf("%-26s %.2f x %.2f  %s %q", s.ID, s.Weight, s.Strength, s.Summary, s.Evidence)
	}
}

// ciDeploy is a pipeline: build steps between calls, waiting loops, a role and a
// secret.
func ciDeploy() *tape {
	t := aws("arn:aws:sts::111122223333:assumed-role/Deploy/run-1", "ASIAEXAMPLECI", "198.51.100.40", cliAgent)
	t.step("sts:GetCallerIdentity", "ecr:GetAuthorizationToken").wait(95 * time.Second)
	t.step("ecr:DescribeRepositories", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage").wait(12 * time.Second)
	t.step("secretsmanager:GetSecretValue/app/deploy").wait(6 * time.Second)
	t.step("cloudformation:DescribeStacks", "cloudformation:CreateChangeSet")
	for range 6 {
		t.wait(5 * time.Second).step("cloudformation:DescribeChangeSet")
	}
	t.step("cloudformation:ExecuteChangeSet")
	for range 14 {
		t.wait(30 * time.Second).step("cloudformation:DescribeStacks")
	}
	t.wait(9*time.Second).step("iam:CreateRole/app", "iam:PutRolePolicy", "iam:PassRole")
	t.wait(8*time.Second).step("ecs:DescribeTaskDefinition", "ecs:RegisterTaskDefinition", "ecs:UpdateService")
	for range 16 {
		t.wait(15 * time.Second).step("ecs:DescribeServices")
	}
	return t.wait(7*time.Second).step("cloudfront:CreateInvalidation", "s3:PutBucketTagging")
}

// terraform is a run of the HashiCorp provider: one burst of parallel reads and,
// for an apply, changes with waiting loops.
func terraform(apply bool, refused int) *tape {
	t := aws("arn:aws:sts::111122223333:assumed-role/Infra/tf", "ASIAEXAMPLETF", "198.51.100.30",
		"APN/1.0 HashiCorp/1.0 Terraform/1.9.0 (+https://www.terraform.io) terraform-provider-aws/5.60.0 aws-sdk-go-v2/1.30.0")
	t.call("sts:GetCallerIdentity")
	for s := range 14 {
		for r := range 7 {
			spec := fmt.Sprintf("svc%02d:Describe%c%02d", s, 'A'+r%4, s)
			if refused > 0 && r == 0 {
				refused--
				spec += "!AccessDenied"
			}
			t.call(spec).wait(80 * time.Millisecond)
		}
	}
	for i := range 4 {
		t.call(fmt.Sprintf("secretsmanager:GetSecretValue/app/%d", i))
	}
	if !apply {
		return t
	}
	for i := range 5 {
		t.step(fmt.Sprintf("iam:CreateRole/r%d", i), "iam:AttachRolePolicy/arn:aws:iam::aws:policy/ReadOnlyAccess", "iam:PutRolePolicy")
	}
	for i := range 12 {
		t.step(fmt.Sprintf("svc%02d:Create%02d", i, i))
		for range 4 {
			t.wait(10 * time.Second).step(fmt.Sprintf("svc%02d:DescribeA%02d", i, i))
		}
	}
	return t
}

// console is a person with read-only rights who looks around in the AWS console:
// pages load in bursts, some widgets are refused, reading takes time.
func console() *tape {
	t := aws("arn:aws:sts::111122223333:assumed-role/ReadOnly/jane", "ASIAEXAMPLEWEB", "198.51.100.50", browser)
	pauses := []int{8, 21, 5, 44, 13, 30, 9, 17, 26, 7, 12, 38}
	for i, p := range pauses {
		s := i
		t.step(fmt.Sprintf("svc%02d:DescribeA", s), fmt.Sprintf("svc%02d:DescribeB!AccessDenied", s),
			fmt.Sprintf("svc%02d:ListC", s), "health:DescribeEventAggregates!AccessDenied", "ce:GetCostAndUsage!AccessDenied")
		t.wait(time.Duration(p) * time.Second)
		t.step(fmt.Sprintf("svc%02d:ListD", s)).wait(time.Duration(p/2+4) * time.Second)
	}
	return t
}

// application is a service that reads its secrets, calls a model and repeats.
func application() *tape {
	t := aws("arn:aws:sts::111122223333:assumed-role/App/i-0abc", "ASIAEXAMPLEAPP", "198.51.100.60", botoAgent)
	for i := range 8 {
		t.step(fmt.Sprintf("secretsmanager:GetSecretValue/app/%d", i))
	}
	for i := range 200 {
		t.wait(time.Duration(3+i%7)*time.Second).step("bedrock:InvokeModel/anthropic.claude", "sqs:ReceiveMessage", "bedrock:ListFoundationModels")
	}
	return t
}

func TestLegitimateAutomationIsNoAgenticAttack(t *testing.T) {
	for name, tc := range map[string]struct {
		tape *tape
		// quiet means that nothing at all may be reported.
		quiet bool
	}{
		"posture scanner":                       {scan(60*time.Millisecond, 40), true},
		"posture scanner, slow":                 {scan(900*time.Millisecond, 40), true},
		"posture scanner, very slow":            {scan(2500*time.Millisecond, 40), true},
		"posture scanner with few permissions":  {scan(60*time.Millisecond, 9), false},
		"posture scanner, slow and few permits": {scan(1500*time.Millisecond, 9), false},
		"terraform plan":                        {terraform(false, 0), true},
		"terraform plan, some reads refused":    {terraform(false, 4), false},
		"terraform apply":                       {terraform(true, 0), true},
		"ci deployment":                         {ciDeploy(), true},
		"person in the console":                 {console(), false},
		"application":                           {application(), true},
	} {
		t.Run(name, func(t *testing.T) {
			vs := run(New(DefaultConfig()), tc.tape.events)
			f := final(DefaultConfig(), tc.tape.events)
			t.Logf("final agent=%.2f offensive=%.2f", f.d.Agent, f.d.Offensive)
			if last(vs, verdict.AgenticAttack) != nil || f.d.Class == verdict.AgenticAttack {
				dump(t, vs)
				t.Fatal("reported as agentic-attack")
			}
			if tc.quiet && len(vs) > 0 {
				dump(t, vs)
				t.Fatalf("reported %v, want nothing", classes(vs))
			}
		})
	}
}
