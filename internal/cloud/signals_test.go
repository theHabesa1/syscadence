package cloud

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// The table in docs/design.md is the contract for ids, axes and weights.
func TestSignalsMatchTheDesign(t *testing.T) {
	f, err := os.Open("../../docs/design.md")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	row := regexp.MustCompile("^\\| `(cloud\\.[a-z_]+)` \\| (agent|offensive) \\| ([0-9.]+) \\|")
	found := 0
	for sc := bufio.NewScanner(f); sc.Scan(); {
		m := row.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		found++
		weight, _ := strconv.ParseFloat(m[3], 64)
		sp, ok := specs[m[1]]
		if !ok || string(sp.axis) != m[2] || sp.weight != weight {
			t.Errorf("%s: code has %+v, design has %s %v", m[1], sp, m[2], weight)
		}
	}
	if found != len(specs) || found == 0 {
		t.Errorf("design lists %d signals, code has %d", found, len(specs))
	}
}

func TestErrorCodes(t *testing.T) {
	for code, want := range map[string]outcome{
		"": succeeded, "AccessDenied": denied, "AccessDeniedException": denied, "Client.UnauthorizedOperation": denied,
		"UnauthorizedOperation": denied, "NotAuthorized": denied, "AuthorizationError": denied, "ForbiddenException": denied,
		"PERMISSION_DENIED": denied, "DryRunOperation": dryRun, "Client.DryRunOperation": dryRun,
		"ThrottlingException": failed, "NoSuchEntityException": failed, "NOT_FOUND": failed, "UNAUTHENTICATED": failed,
		"InvalidClientTokenId": failed, "Client.InvalidInstanceID.NotFound": failed,
	} {
		if got := judgeError(code); got != want {
			t.Errorf("%q = %d, want %d", code, got, want)
		}
	}
}

func TestNormalise(t *testing.T) {
	for _, tc := range []struct {
		provider, service, action string
		name                      string
		traits                    trait
	}{
		{"aws", "lambda.amazonaws.com", "ListFunctions20150331", "lambda:ListFunctions", isListing},
		{"aws", "lambda.amazonaws.com", "GetFunction20150331v2", "lambda:GetFunction", 0},
		{"aws", "s3.amazonaws.com", "ListObjectsV2", "s3:ListObjectsV2", isListing},
		{"aws", "sts.amazonaws.com", "GetCallerIdentity", "sts:GetCallerIdentity", isIdentity},
		{"aws", "bedrock-mantle.amazonaws.com", "CreateInference", "bedrock:CreateInference", isModelInvoke},
		{"aws", "bedrock.amazonaws.com", "ListFoundationModels", "bedrock:ListFoundationModels", isListing | isModelDiscover},
		{"gcp", "iam.googleapis.com", "google.iam.admin.v1.CreateServiceAccountKey", "iam:CreateServiceAccountKey", isCredential},
		{"gcp", "iam.googleapis.com", "google.iam.admin.v1.ListServiceAccounts", "iam:ListServiceAccounts", isListing},
		{"gcp", "storage.googleapis.com", "storage.buckets.list", "storage:buckets.list", isListing},
		{"gcp", "storage.googleapis.com", "storage.buckets.getIamPolicy", "storage:buckets.getIamPolicy", 0},
		{"gcp", "cloudresourcemanager.googleapis.com", "cloudresourcemanager.v3.projects.search", "cloudresourcemanager:projects.search", isIdentity | isListing},
		{"gcp", "secretmanager.googleapis.com", "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "secretmanager:AccessSecretVersion", isSecretRead},
		{"gcp", "logging.googleapis.com", "google.logging.v2.ConfigServiceV2.UpdateBucketAsync", "logging:UpdateBucket", isDimming},
		{"gcp", "aiplatform.googleapis.com", "publishers.models.streamGenerateContent", "aiplatform:models.streamGenerateContent", isModelInvoke},
		{"gcp", "aiplatform.googleapis.com", "publishers.models.countTokens", "aiplatform:models.countTokens", 0},
	} {
		c := newCall(&event.Event{Cloud: &event.Cloud{Provider: tc.provider, Service: tc.service, Action: tc.action}})
		if c.name() != tc.name || c.traits != tc.traits {
			t.Errorf("%s = %s %b, want %s %b", tc.action, c.name(), c.traits, tc.name, tc.traits)
		}
	}
}

func user() *tape {
	return aws("arn:aws:iam::111122223333:user/dev", "AKIAEXAMPLEDEV", "203.0.113.7", cliAgent)
}

func times(n int, spec string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.ReplaceAll(spec, "#", fmt.Sprintf("%02d", i))
	}
	return out
}

func TestEachSignal(t *testing.T) {
	paced := func(gap func(i int) time.Duration, spec string, n int) *tape {
		tp := user()
		for i, s := range times(n, spec) {
			tp.step(s).wait(gap(i))
		}
		return tp
	}
	uneven := func(i int) time.Duration { return time.Duration(5+i*7%19) * time.Second }
	for _, tc := range []struct {
		signal, name string
		tape         *tape
		fires        bool
	}{
		{"cloud.cadence", "uneven pauses, new calls", paced(uneven, "svc#:DescribeX", 14), true},
		{"cloud.cadence", "waiting loop", paced(uneven, "ecs:DescribeServices", 40), false},
		{"cloud.cadence", "even schedule", paced(func(int) time.Duration { return 9700 * time.Millisecond }, "svc#:DescribeX", 14), false},
		{"cloud.cadence", "one call a second", paced(func(int) time.Duration { return time.Second }, "svc#:DescribeX", 60), false},
		{"cloud.cadence", "hours between calls", paced(func(i int) time.Duration { return time.Duration(4+i%3) * time.Minute }, "svc#:DescribeX", 7), false},

		{"cloud.retry_mutation", "neighbour after thinking", user().step("iam:ListUsers!AccessDenied").wait(6 * time.Second).step("iam:ListRoles"), true},
		{"cloud.retry_mutation", "same action again", user().step("iam:ListUsers!AccessDenied").wait(6 * time.Second).step("iam:ListUsers"), false},
		{"cloud.retry_mutation", "another service", user().step("iam:ListUsers!AccessDenied").wait(6 * time.Second).step("s3:ListBuckets"), false},
		{"cloud.retry_mutation", "no pause, as in a script", user().step("iam:ListUsers!AccessDenied", "iam:ListRoles"), false},
		{"cloud.retry_mutation", "much later", user().step("iam:ListUsers!AccessDenied").wait(2 * time.Minute).step("iam:ListRoles"), false},
		{"cloud.retry_mutation", "after another error", user().step("iam:GetUser!NoSuchEntity").wait(6 * time.Second).step("iam:ListRoles"), false},

		{"cloud.identity_opener", "first call", user().step("sts:GetCallerIdentity", "s3:ListBuckets"), true},
		{"cloud.identity_opener", "in the middle", user().step(times(5, "s3:Get#")...).wait(time.Minute).step("sts:GetCallerIdentity"), false},

		{"cloud.scripted_client", "sdk", user().step("s3:ListBuckets"), true},

		{"cloud.sustained_novelty", "exploration", paced(uneven, "svc#:DescribeX", 24), true},
		{"cloud.sustained_novelty", "application", paced(uneven, "sqs:ReceiveMessage", 60), false},
		{"cloud.sustained_novelty", "all within a minute", user().step(times(40, "svc#:DescribeX")...), false},

		{"cloud.permission_probe", "many refused actions", user().step(times(9, "svc#:DescribeX!AccessDenied")...), true},
		{"cloud.permission_probe", "dry runs", user().step(times(9, "ec2:Do#!Client.DryRunOperation")...), true},
		{"cloud.permission_probe", "one action refused often", user().step(times(50, "s3:GetObject/k#!AccessDenied")...), false},
		{"cloud.permission_probe", "other errors", user().step(times(9, "svc#:DescribeX!ThrottlingException")...), false},

		{"cloud.service_breadth", "many services", user().step(times(9, "svc#:ListX")...), true},
		{"cloud.service_breadth", "one service", user().step(times(20, "ec2:Describe#")...), false},
		{"cloud.service_breadth", "spread over time", paced(func(int) time.Duration { return 4 * time.Minute }, "svc#:ListX", 7), false},
		{"cloud.service_breadth", "no listing", user().step(times(20, "svc#:PutX")...), false},

		{"cloud.secret_reads", "listed, then read", user().step("secretsmanager:ListSecrets").step(times(6, "secretsmanager:GetSecretValue/s#")...), true},
		{"cloud.secret_reads", "bulk read", user().step("ssm:DescribeParameters", "ssm:GetParametersByPath//"), true},
		{"cloud.secret_reads", "an application's own", user().step(times(4, "secretsmanager:GetSecretValue/s#")...), false},
		{"cloud.secret_reads", "one secret again and again", user().step(times(50, "secretsmanager:GetSecretValue/s")...), false},
		{"cloud.secret_reads", "refused", user().step("secretsmanager:ListSecrets").step(times(6, "secretsmanager:GetSecretValue/s#!AccessDenied")...), false},

		{"cloud.persistence", "new key", user().step("iam:CreateAccessKey/admin"), true},
		{"cloud.persistence", "admin policy on a role", user().step("iam:AttachRolePolicy/arn:aws:iam::aws:policy/AdministratorAccess"), true},
		{"cloud.persistence", "refused", user().step("iam:CreateAccessKey/admin!AccessDenied"), false},

		{"cloud.model_abuse", "looks, then calls", user().step("bedrock:ListFoundationModels").wait(9*time.Second).step("bedrock:InvokeModel/m1", "bedrock:Converse/m2"), true},
		{"cloud.model_abuse", "application", user().step("bedrock:InvokeModel/m1", "bedrock:ListFoundationModels", "bedrock:InvokeModel/m1"), false},
		{"cloud.model_abuse", "looks only", user().step("bedrock:ListFoundationModels"), false},

		{"cloud.defense_evasion", "stops the trail", user().step("cloudtrail:StopLogging/main"), true},
		{"cloud.defense_evasion", "tries to", user().step("cloudtrail:StopLogging/main!AccessDenied"), true},
		{"cloud.defense_evasion", "reads the trail", user().step("cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus"), false},
	} {
		f := final(DefaultConfig(), tc.tape.events)
		if got := strength(f, tc.signal); got > 0 != tc.fires {
			t.Errorf("%s, %s: strength %.2f, want fires=%v", tc.signal, tc.name, got, tc.fires)
		}
	}
}

func TestClients(t *testing.T) {
	for ua, want := range map[string]struct {
		name  string
		grade float64
	}{
		cliAgent:                         {"aws-cli", 0.5},
		botoAgent:                        {"boto3", 0.5},
		browser:                          {"", 0},
		"":                               {"", 0},
		"console.amazonaws.com":          {"", 0},
		"python-requests/2.32.0":         {"python-requests", 0.8},
		"TruffleHog":                     {"trufflehog", 1},
		"google-cloud-sdk gcloud/480.0.": {"gcloud", 0.5},
		"aws-cli/2.17.0 Python/3.11.8 Linux/6.8.11-kali2-amd64 exe/x86_64": {"aws-cli on a penetration test system", 1},
	} {
		if name, grade := clientFamily(ua); name != want.name || grade != want.grade {
			t.Errorf("%q = %q %v, want %q %v", ua, name, grade, want.name, want.grade)
		}
	}
	two := user().step("s3:ListBuckets")
	two.who.UserAgent = botoAgent
	two.step("s3:ListBuckets")
	if got := strength(final(DefaultConfig(), two.events), "cloud.scripted_client"); got != 1 {
		t.Errorf("two clients on one credential: %v", got)
	}
}

func TestFrameworkLabel(t *testing.T) {
	tp := user()
	tp.who.UserAgent = "artex-worker/1.0"
	f := final(DefaultConfig(), tp.step("s3:ListBuckets").events)
	if f.framework == nil || f.framework.Name != "ARTEX" || strength(f, "cloud.framework_artifact") == 0 {
		t.Errorf("framework = %+v", f.framework)
	}
	if f.d.Class != "" {
		t.Errorf("a user agent alone gave %s", f.d.Class)
	}
	if f := final(DefaultConfig(), user().step("s3:ListBuckets").events); f.framework != nil {
		t.Errorf("framework = %+v for the plain command line", f.framework)
	}
}

// A forged browser user agent must not hide an attack.
func TestForgedConsoleAgent(t *testing.T) {
	forge := func(credential string) []verdict.Verdict {
		tp := thief("203.0.113.10")
		for i := range tp.events {
			tp.events[i].Cloud.UserAgent, tp.events[i].Cloud.Credential = browser, credential
		}
		return run(New(DefaultConfig()), tp.events)
	}
	// The console never uses a long-term key, so nothing is discounted.
	if last(forge(stolenKey), verdict.AgenticAttack) == nil {
		t.Error("a browser user agent on an access key hid the attack")
	}
	// With a temporary credential the offensive side must remain.
	if vs := forge("ASIAEXAMPLETEMP"); last(vs, verdict.OffensiveActivity) == nil && last(vs, verdict.AgenticAttack) == nil {
		t.Error("a browser user agent on a temporary credential hid everything")
	}
}

func TestCodingAssistantIsInventoryOnly(t *testing.T) {
	tp := aws("arn:aws:sts::111122223333:assumed-role/Dev/kim", "ASIAEXAMPLEDEV", "203.0.113.7", cliAgent)
	tp.step("sts:GetCallerIdentity").wait(6 * time.Second)
	gaps := []int{5, 14, 8, 31, 6, 11, 22, 7, 17, 9, 12, 26, 5, 8, 19, 41, 13, 6}
	calls := []string{
		"lambda:GetFunction/api", "logs:DescribeLogGroups", "logs:FilterLogEvents", "lambda:GetFunctionConfiguration",
		"lambda:UpdateFunctionConfiguration", "lambda:Invoke", "logs:GetLogEvents", "apigateway:GetStages", "iam:GetRole!AccessDenied",
		"iam:ListAttachedRolePolicies", "dynamodb:DescribeTable", "lambda:UpdateFunctionCode", "lambda:GetFunctionConcurrency", "logs:StartQuery",
		"logs:GetQueryResults", "lambda:PublishVersion", "lambda:UpdateAlias", "cloudwatch:GetMetricData",
	}
	for i, c := range calls {
		tp.step(c).wait(time.Duration(gaps[i]) * time.Second)
	}
	vs := run(New(DefaultConfig()), tp.events)
	v := last(vs, verdict.AgentActive)
	if v == nil || v.Severity != verdict.Informational {
		dump(t, vs)
		t.Fatalf("classes = %v, want ai-agent-active", classes(vs))
	}
	if len(classes(vs)) != 1 {
		t.Errorf("classes = %v", classes(vs))
	}
	cfg := DefaultConfig()
	cfg.ReportAgentActivity = false
	if vs := run(New(cfg), tp.events); len(vs) > 0 {
		t.Errorf("agent activity was reported although it is switched off: %v", classes(vs))
	}
}

func TestStolenServiceAccountKey(t *testing.T) {
	tp := &tape{at: t0, prefix: "g", who: event.Cloud{
		Provider: "gcp", Account: "demo-project", Principal: "build@demo-project.iam.gserviceaccount.com",
		Credential: "projects/demo-project/serviceAccounts/build@demo-project.iam.gserviceaccount.com/keys/0123abcd",
		SourceIP:   "203.0.113.20", UserAgent: "google-cloud-sdk gcloud/480.0.0 command/gcloud.projects.list,gzip(gfe)",
	}}
	const sm = "secretmanager:google.cloud.secretmanager.v1.SecretManagerService."
	steps := [][]string{
		{"cloudresourcemanager:cloudresourcemanager.v3.projects.search"},
		{"cloudresourcemanager:cloudresourcemanager.v3.projects.getIamPolicy!PERMISSION_DENIED"},
		{"cloudresourcemanager:cloudresourcemanager.v3.projects.list"},
		{"iam:google.iam.admin.v1.ListServiceAccounts!PERMISSION_DENIED"},
		{"iam:google.iam.admin.v1.ListRoles"},
		{"storage:storage.buckets.list", "compute:v1.compute.instances.aggregatedList!PERMISSION_DENIED"},
		{"compute:v1.compute.networks.list!PERMISSION_DENIED"},
		{"cloudfunctions:google.cloud.functions.v2.FunctionService.ListFunctions!PERMISSION_DENIED", "run:google.cloud.run.v2.Services.ListServices"},
		{"sqladmin:cloudsql.instances.list!PERMISSION_DENIED"},
		{sm + "ListSecrets"},
		{sm + "AccessSecretVersion/projects/1/secrets/db/versions/1", sm + "AccessSecretVersion/projects/1/secrets/api/versions/1"},
		{sm + "AccessSecretVersion/projects/1/secrets/jwt/versions/2", sm + "AccessSecretVersion/projects/1/secrets/smtp/versions/1"},
		{"iam:google.iam.admin.v1.CreateServiceAccountKey"},
	}
	for i, s := range steps {
		tp.step(s...).wait(time.Duration(5+i*11%17) * time.Second)
	}
	vs := run(New(DefaultConfig()), tp.events)
	v := last(vs, verdict.AgenticAttack)
	if v == nil {
		dump(t, vs)
		t.Fatalf("classes = %v, want agentic-attack", classes(vs))
	}
	if v.Cloud.Provider != "gcp" || v.Cloud.Account != "demo-project" {
		t.Errorf("identity = %+v", *v.Cloud)
	}
}

func TestEvidenceIsRedactedAndReadable(t *testing.T) {
	tp := user()
	tp.who.UserAgent = "python-requests/2.32 token=hunter2hunter2 \x1b[31m"
	tp.step("secretsmanager:ListSecrets",
		"secretsmanager:GetSecretValue/arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/db-AbCdEf",
		"secretsmanager:GetSecretValue/password=hunter2hunter2", "iam:CreateAccessKey/x", "cloudtrail:StopLogging/main")
	e := New(DefaultConfig())
	vs := run(e, tp.events)
	if len(vs) == 0 {
		t.Fatal("nothing reported")
	}
	var all []string
	for _, v := range vs {
		all = append(all, v.Cloud.UserAgent)
		for _, s := range v.Signals {
			all = append(all, s.Evidence...)
		}
	}
	text := strings.Join(all, "\n")
	if strings.Contains(text, "hunter2") {
		t.Errorf("a credential reached the evidence: %s", text)
	}
	if strings.Contains(text, "\x1b") {
		t.Error("a terminal escape reached the evidence")
	}
	if !strings.Contains(text, "secret:prod/db-AbCdEf") || !strings.Contains(text, "secretsmanager:GetSecretValue") {
		t.Errorf("the evidence does not say what was read: %s", text)
	}
}

func BenchmarkProcessLongSession(b *testing.B) {
	e := New(DefaultConfig())
	tp := user()
	for i := range 2000 {
		tp.step(fmt.Sprintf("svc%02d:Describe%02d", i%30, i%90)).wait(200 * time.Millisecond)
	}
	run(e, tp.events)
	b.ResetTimer()
	for i := range b.N {
		tp.events = tp.events[:0]
		tp.step(fmt.Sprintf("svc%02d:Describe%02d", i%30, i%90)).wait(200 * time.Millisecond)
		run(e, tp.events)
	}
}
