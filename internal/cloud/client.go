package cloud

import (
	"regexp"
	"slices"
	"strings"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Clients by a word in their user agent, most specific first: the AWS command
// line also names botocore, and Terraform also names the Go SDK.
//
// The caller chooses the user agent, so it only adds a little weight.
var clientWords = []struct {
	word, name string
	grade      float64
}{
	{"terraform", "Terraform", 0.5},
	{"pulumi", "Pulumi", 0.5},
	{"awspowershell", "AWS Tools for PowerShell", 0.5},
	{"aws-cli", "aws-cli", 0.5},
	{"google-cloud-sdk", "gcloud", 0.5},
	{"gcloud", "gcloud", 0.5},
	{"boto", "boto3", 0.5},
	{"aws-sdk", "AWS SDK", 0.5},
	{"google-api-", "Google API client", 0.5},
	{"google-cloud-", "Google API client", 0.5},
	{"gl-python", "Google API client", 0.5},
	// A general HTTP library means that somebody built the request by hand.
	{"python-requests", "python-requests", 0.8},
	{"python-urllib", "python-urllib", 0.8},
	{"aiohttp", "aiohttp", 0.8},
	{"httpx", "httpx", 0.8},
	{"go-http-client", "Go HTTP client", 0.8},
	{"curl/", "curl", 0.8},
	{"axios", "axios", 0.8},
	{"okhttp", "okhttp", 0.8},
}

// attackSystems appear in SDK user agents that were built on a distribution for
// penetration tests. GuardDuty has findings for the same three.
var attackSystems = regexp.MustCompile(`\b(kali|parrot|pentoo)[0-9]*\b`)

// clientFamily names the program behind a user agent and grades how scripted it
// is. It returns an empty name for browsers and unknown programs.
func clientFamily(ua string) (name string, grade float64) {
	low := strings.ToLower(ua)
	for _, w := range words(low) {
		if catalog.Default().ToolClass(w) == "cloud" {
			return w, 1
		}
	}
	for _, c := range clientWords {
		if strings.Contains(low, c.word) {
			name, grade = c.name, c.grade
			break
		}
	}
	if attackSystems.MatchString(low) {
		return strings.TrimSpace(name + " on a penetration test system"), 1
	}
	return name, grade
}

// words splits a user agent at everything that is not part of a product name.
func words(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	})
}

// atConsole reports whether the session looks like a person in a web console.
//
// It rests on the user agent, which the caller can forge, so it only weakens
// signals and never removes them. Two things that a console cannot do rule it
// out: using a long-term access key (AKIA), and calling through an SDK as well.
func atConsole(who event.Cloud, agents []string) bool {
	if strings.HasPrefix(who.Credential, "AKIA") || len(agents) == 0 {
		return false
	}
	if who.Provider == "gcp" && (who.Credential != "" || strings.HasSuffix(who.Principal, "gserviceaccount.com")) {
		return false
	}
	for _, ua := range agents {
		if !consoleAgent(ua) {
			return false
		}
	}
	return true
}

func consoleAgent(ua string) bool {
	for _, p := range []string{"Mozilla/", "console.amazonaws.com", "signin.amazonaws.com", "AWS Internal", "[S3Console/", "S3Console/"} {
		if strings.HasPrefix(ua, p) {
			return true
		}
	}
	return false
}

var confidenceStrength = map[string]float64{"high": 1, "medium": 0.8, "low": 0.5}

// framework measures cloud.framework_artifact and names the framework.
func (m *measurer) framework(agents []string) *verdict.Framework {
	for _, ua := range agents {
		rule, match, ok := catalog.Default().MatchFramework("cloud_ua", ua)
		if !ok {
			continue
		}
		m.add("cloud.framework_artifact", confidenceStrength[rule.Confidence],
			"The user agent is one that "+rule.Name+" is known to send.", free(match, 120))
		return &verdict.Framework{Name: rule.Name, Confidence: rule.Confidence, Evidence: string(free(match, 120))}
	}
	return nil
}

// agentsOf returns the different user agents of the calls, sorted.
func agentsOf(calls []*call) []string {
	var s set
	for _, c := range calls {
		if c.agent != "" {
			s.add(c.agent)
		}
	}
	slices.Sort(s.list)
	return s.list
}
