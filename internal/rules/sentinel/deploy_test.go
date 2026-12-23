package sentinel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/catalog"
)

const deployDir = "../../../deploy/sentinel"

type armColumn struct{ Name, Type string }

type armResource struct {
	Type, APIVersion, Name, Kind, Location, Scope string
	Properties                                    json.RawMessage
}

func receiver(t *testing.T) map[string]armResource {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(deployDir, "azuredeploy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema     string `json:"$schema"`
		Parameters map[string]struct{ Type string }
		Resources  []armResource
		Outputs    map[string]struct{ Type, Value string }
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema == "" || len(doc.Parameters) == 0 || len(doc.Outputs) == 0 {
		t.Error("the template lacks a schema, parameters or outputs")
	}
	// A reference to a parameter that is not declared fails only at deployment.
	for _, m := range regexp.MustCompile(`parameters\('(\w+)'\)`).FindAllStringSubmatch(string(data), -1) {
		if _, ok := doc.Parameters[m[1]]; !ok {
			t.Errorf("parameter %s is used but not declared", m[1])
		}
	}
	out := map[string]armResource{}
	for _, r := range doc.Resources {
		if r.Type == "" || r.APIVersion == "" || r.Name == "" || len(r.Properties) == 0 {
			t.Errorf("resource %q lacks type, apiVersion, name or properties", r.Type)
		}
		out[r.Type] = r
	}
	return out
}

func wantColumns(datetime string) []armColumn {
	var out []armColumn
	for _, c := range Columns() {
		typ := c.Type
		if typ == "datetime" {
			typ = datetime
		}
		out = append(out, armColumn{c.Name, typ})
	}
	return out
}

func TestReceiverTableFollowsColumns(t *testing.T) {
	r := receiver(t)["Microsoft.OperationalInsights/workspaces/tables"]
	var p struct {
		Plan   string
		Schema struct {
			Name    string
			Columns []armColumn
		}
	}
	if err := json.Unmarshal(r.Properties, &p); err != nil {
		t.Fatal(err)
	}
	if p.Schema.Name != Table || p.Plan != "Analytics" {
		t.Errorf("table %q on plan %q", p.Schema.Name, p.Plan)
	}
	if !slices.Equal(p.Schema.Columns, wantColumns("dateTime")) {
		t.Errorf("table columns differ from Columns():\n%v", p.Schema.Columns)
	}
}

func TestReceiverRuleFollowsColumns(t *testing.T) {
	r := receiver(t)["Microsoft.Insights/dataCollectionRules"]
	var p struct {
		StreamDeclarations map[string]struct{ Columns []armColumn }
		Destinations       struct {
			LogAnalytics []struct{ Name, WorkspaceResourceID string }
		}
		DataFlows []struct {
			Streams, Destinations      []string
			TransformKql, OutputStream string
		}
	}
	if err := json.Unmarshal(r.Properties, &p); err != nil {
		t.Fatal(err)
	}
	if r.Kind != "Direct" || r.Location == "" {
		t.Errorf("kind %q, location %q", r.Kind, r.Location)
	}
	if !slices.Equal(p.StreamDeclarations[InputStream].Columns, wantColumns("datetime")) {
		t.Errorf("stream columns differ from Columns():\n%v", p.StreamDeclarations[InputStream].Columns)
	}
	if len(p.DataFlows) != 1 || len(p.Destinations.LogAnalytics) != 1 {
		t.Fatalf("want one flow and one destination, got %+v", p)
	}
	f := p.DataFlows[0]
	if f.OutputStream != OutputStream || !slices.Equal(f.Streams, []string{InputStream}) || f.TransformKql != "source" ||
		!slices.Equal(f.Destinations, []string{p.Destinations.LogAnalytics[0].Name}) {
		t.Errorf("data flow = %+v", f)
	}
}

// The sender gets one role on one resource.
func TestSenderRoleIsScopedToTheRule(t *testing.T) {
	r := receiver(t)["Microsoft.Authorization/roleAssignments"]
	if !strings.Contains(r.Scope, "Microsoft.Insights/dataCollectionRules") {
		t.Errorf("scope = %q", r.Scope)
	}
	if !strings.Contains(string(r.Properties), "3913510d-42f4-4e42-8a64-420c390055eb") {
		t.Error("the role is not Monitoring Metrics Publisher")
	}
}

func TestBicepFollowsColumns(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(deployDir, "receiver.bicep"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	_, list, found := strings.Cut(text, "var columns = [")
	list, _, closed := strings.Cut(list, "]")
	if !found || !closed {
		t.Fatal("no column list in receiver.bicep")
	}
	var got []armColumn
	for _, m := range regexp.MustCompile(`\{ name: '(\w+)', type: '(\w+)' \}`).FindAllStringSubmatch(list, -1) {
		got = append(got, armColumn{m[1], m[2]})
	}
	if !slices.Equal(got, wantColumns("datetime")) {
		t.Errorf("Bicep columns differ from Columns():\n%v", got)
	}
	for _, want := range []string{"'" + Table + "'", "'" + InputStream + "'", "kind: 'Direct'", "3913510d-42f4-4e42-8a64-420c390055eb"} {
		if !strings.Contains(text, want) {
			t.Errorf("receiver.bicep does not contain %s", want)
		}
	}
	// Both templates must create the same versions of the same resources.
	for typ, r := range receiver(t) {
		if !strings.Contains(text, "'"+typ+"@"+r.APIVersion+"'") {
			t.Errorf("receiver.bicep does not declare %s@%s", typ, r.APIVersion)
		}
	}
}

func TestHuntsFitASentinelQuery(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(deployDir, "hunting", "*.kql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no hunting queries found: %v", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := checked(query{text: string(data)}); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
		}
		if !strings.HasPrefix(string(data), "//") {
			t.Errorf("%s does not start with a comment that explains it", filepath.Base(f))
		}
	}
}

// The inventory hunt repeats two catalog lists. A new agent has to reach it.
func TestInventoryHuntFollowsTheCatalog(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(deployDir, "hunting", "ai-agent-inventory.kql"))
	if err != nil {
		t.Fatal(err)
	}
	c := catalog.Default()
	for _, name := range append(slices.Clone(c.CodingAgents), c.LLMDomains...) {
		if !strings.Contains(string(data), `"`+name+`"`) {
			t.Errorf("%s is in the catalog but not in the hunt", name)
		}
	}
	for _, name := range c.CodingAgents {
		if !regexp.MustCompile(`[(|]` + regexp.QuoteMeta(name) + `[|)]`).Match(data) {
			t.Errorf("%s is not in the pattern for scripts", name)
		}
	}
}
