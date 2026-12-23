package sentinel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// TemplateFile is the ARM template inside the bundle.
const TemplateFile = "analytics-rules.json"

const (
	alertRulesAPI = "2025-09-01"
	workspaceType = "Microsoft.OperationalInsights/workspaces"
	workspaceID   = "resourceId('" + workspaceType + "', parameters('workspaceName'))"
)

// Bundle returns one ARM template with every rule and one YAML file per rule in
// the style of the Azure-Sentinel repository. The template deploys; Sentinel
// Repositories does not take the YAML, which is there for review and for
// contributions upstream.
func (backend) Bundle(rs []*rules.Rule) ([]rules.Artifact, error) {
	slugs, err := ruleutil.Slugs(rs)
	if err != nil {
		return nil, err
	}
	tmpl := newTemplate()
	var arts []rules.Artifact
	for i, r := range rs {
		p, err := pack(r)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", r.Name, err)
		}
		tmpl.add(p)
		doc, err := p.yaml()
		if err != nil {
			return nil, fmt.Errorf("%q: %w", r.Name, err)
		}
		arts = append(arts, rules.Artifact{Path: "analytic-rules/" + slugs[i] + ".yaml", Content: doc})
	}
	doc, err := encodeJSON(tmpl)
	if err != nil {
		return nil, err
	}
	return append([]rules.Artifact{{Path: TemplateFile, Content: doc}}, arts...), nil
}

// packed is a rule with everything both output formats need.
type packed struct {
	rule       *rules.Rule
	query      query
	severity   string
	techniques []string // parents only
	entities   []entityMapping
	details    map[string]string
	nameFormat string
	sevColumn  string
}

type entityMapping struct {
	EntityType    string         `json:"entityType" yaml:"entityType"`
	FieldMappings []fieldMapping `json:"fieldMappings" yaml:"fieldMappings"`
}

type fieldMapping struct {
	Identifier string `json:"identifier" yaml:"identifier"`
	ColumnName string `json:"columnName" yaml:"columnName"`
}

func pack(r *rules.Rule) (packed, error) {
	q, err := compile(r)
	if err != nil {
		return packed{}, err
	}
	sev, ok := map[string]string{"low": "Low", "medium": "Medium", "high": "High", "critical": "High"}[r.Severity]
	if !ok {
		return packed{}, fmt.Errorf("severity %q is unknown", r.Severity)
	}
	p := packed{rule: r, query: q, severity: sev, techniques: parents(r.Attack)}
	t := tables[r.Source]
	p.entities = t.mappings(p.has(t))
	p.details = t.customDetails(r, q.native, p.has(t))
	if r.Source == rules.SourceVerdict && r.Threshold == nil && !q.native {
		p.nameFormat, p.sevColumn = "Syscadence: {{Title}}", "AlertSeverity"
	}
	return p, nil
}

// has returns a test for the columns in the result of the query.
func (p packed) has(t table) func(string) bool {
	if p.query.native {
		stored := func(name string) bool {
			return !slices.ContainsFunc(columnsOf(t), func(c column) bool { return c.computed() && c.name == name })
		}
		ends := nativeColumns(p.query.text)
		written := " " + strings.Join(wordRE.FindAllString(p.query.text, -1), " ") + " "
		return func(name string) bool {
			return ends(name) && (stored(name) || strings.Contains(written, " "+name+" "))
		}
	}
	th := p.rule.Threshold
	if th == nil {
		return func(string) bool { return true }
	}
	names := columnNames(t.carried(th.GroupBy))
	for _, f := range th.GroupBy {
		names = append(names, t.fields[f].name)
	}
	return func(name string) bool { return slices.Contains(names, name) }
}

func columnsOf(t table) []column {
	out := make([]column, 0, len(t.fields))
	for _, c := range t.fields {
		out = append(out, c)
	}
	return out
}

// mappings keeps the entities whose columns the query returns. A mapping may
// lose some of its identifiers, for example the process ID after grouping.
func (t table) mappings(has func(string) bool) []entityMapping {
	var out []entityMapping
	for _, e := range t.entities {
		var fields []fieldMapping
		for _, f := range e.fields {
			if has(f[1]) {
				fields = append(fields, fieldMapping{f[0], f[1]})
			}
		}
		if len(fields) == len(e.fields) {
			out = append(out, entityMapping{e.kind, fields})
		}
	}
	return out
}

func (t table) customDetails(r *rules.Rule, native bool, has func(string) bool) map[string]string {
	out := map[string]string{}
	for _, d := range t.details {
		if has(d[1]) {
			out[d[0]] = d[1]
		}
	}
	if th := r.Threshold; th != nil && !native {
		out["Events"] = "Events"
		if th.Distinct != "" {
			out["DistinctCount"], out["Values"] = "DistinctCount", "Values"
		}
	}
	return out
}

// parents reduces sub-techniques: the stable API version has no field for them.
func parents(attack []string) []string {
	out := []string{}
	for _, a := range attack {
		p, _, _ := strings.Cut(a, ".")
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// description adds what the alert itself cannot say. Sentinel shows at most
// 5,000 characters.
func (p packed) description() string {
	var b strings.Builder
	b.WriteString(strings.Join(strings.Fields(p.rule.Description), " "))
	if p.rule.Severity == "critical" {
		b.WriteString(" The rule's own severity is critical; Sentinel has no level above High.")
	}
	if len(p.rule.FalsePositives) > 0 {
		b.WriteString("\n\nKnown benign causes: " + strings.Join(p.rule.FalsePositives, "; "))
	}
	if len(p.rule.References) > 0 {
		b.WriteString("\n\nReferences: " + strings.Join(p.rule.References, " "))
	}
	text := []rune(b.String())
	return string(text[:min(len(text), 5000)])
}

type template struct {
	Schema         string               `json:"$schema"`
	ContentVersion string               `json:"contentVersion"`
	Metadata       map[string]string    `json:"metadata"`
	Parameters     map[string]parameter `json:"parameters"`
	Resources      []resource           `json:"resources"`
}

type parameter struct {
	Type          string            `json:"type"`
	DefaultValue  any               `json:"defaultValue,omitempty"`
	AllowedValues []string          `json:"allowedValues,omitempty"`
	Metadata      map[string]string `json:"metadata"`
}

type resource struct {
	Type       string     `json:"type"`
	APIVersion string     `json:"apiVersion"`
	Name       string     `json:"name"`
	Condition  string     `json:"condition"`
	Scope      string     `json:"scope"`
	Kind       string     `json:"kind"`
	Properties properties `json:"properties"`
}

type properties struct {
	DisplayName           string            `json:"displayName"`
	Description           string            `json:"description"`
	Enabled               string            `json:"enabled"`
	Severity              string            `json:"severity"`
	Query                 string            `json:"query"`
	QueryFrequency        string            `json:"queryFrequency"`
	QueryPeriod           string            `json:"queryPeriod"`
	TriggerOperator       string            `json:"triggerOperator"`
	TriggerThreshold      int               `json:"triggerThreshold"`
	SuppressionEnabled    bool              `json:"suppressionEnabled"`
	SuppressionDuration   string            `json:"suppressionDuration"`
	Tactics               []string          `json:"tactics"`
	Techniques            []string          `json:"techniques"`
	EntityMappings        []entityMapping   `json:"entityMappings,omitempty"`
	CustomDetails         map[string]string `json:"customDetails,omitempty"`
	AlertDetailsOverride  *override         `json:"alertDetailsOverride,omitempty"`
	EventGroupingSettings grouping          `json:"eventGroupingSettings"`
	IncidentConfiguration incident          `json:"incidentConfiguration"`
}

type override struct {
	NameFormat     string `json:"alertDisplayNameFormat" yaml:"alertDisplayNameFormat"`
	SeverityColumn string `json:"alertSeverityColumnName" yaml:"alertSeverityColumnName"`
}

type grouping struct {
	AggregationKind string `json:"aggregationKind" yaml:"aggregationKind"`
}

type incident struct {
	CreateIncident bool          `json:"createIncident"`
	Grouping       incidentGroup `json:"groupingConfiguration"`
}

type incidentGroup struct {
	Enabled          bool     `json:"enabled"`
	Reopen           bool     `json:"reopenClosedIncident"`
	LookbackDuration string   `json:"lookbackDuration"`
	MatchingMethod   string   `json:"matchingMethod"`
	ByDetails        []string `json:"groupByCustomDetails,omitempty"`
}

func newTemplate() *template {
	all := []string{}
	for _, s := range []rules.Source{rules.SourceVerdict, rules.SourceProcess, rules.SourceAWS, rules.SourceGCP, rules.SourceWeb, rules.SourceDNS} {
		all = append(all, string(s))
	}
	return &template{
		Schema:         "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
		ContentVersion: "1.0.0.0",
		Metadata:       map[string]string{"description": "Syscadence analytics rules for Microsoft Sentinel. Generated by syscadence compile; do not edit."},
		Parameters: map[string]parameter{
			"workspaceName": {Type: "string", Metadata: map[string]string{"description": "Log Analytics workspace that Sentinel runs on."}},
			"enabled":       {Type: "bool", DefaultValue: false, Metadata: map[string]string{"description": "Rules arrive disabled. Set to true after you have run the queries over your own data."}},
			"sources": {Type: "array", DefaultValue: []string{string(rules.SourceVerdict)}, Metadata: map[string]string{
				"description": "Which rules to deploy, by data source: " + strings.Join(all, ", ") + ". Sentinel refuses a rule whose table does not exist yet, so list only the sources you ingest.",
			}},
		},
		Resources: []resource{},
	}
}

func (t *template) add(p packed) {
	r := p.rule
	props := properties{
		DisplayName:           literal(r.Name),
		Description:           literal(p.description()),
		Enabled:               "[parameters('enabled')]",
		Severity:              p.severity,
		Query:                 literal(p.query.text),
		QueryFrequency:        isoSpan(p.query.schedule.frequency),
		QueryPeriod:           isoSpan(p.query.schedule.period),
		TriggerOperator:       "GreaterThan",
		SuppressionDuration:   "PT1H",
		Tactics:               slices.Clone(r.Tactics),
		Techniques:            p.techniques,
		EntityMappings:        p.entities,
		CustomDetails:         p.details,
		EventGroupingSettings: grouping{p.aggregation()},
		// Alerts without an incident do not show in the Defender portal.
		IncidentConfiguration: incident{true, incidentGroup{Enabled: true, LookbackDuration: "PT5H", MatchingMethod: "AllEntities"}},
	}
	if props.Tactics == nil {
		props.Tactics = []string{}
	}
	if len(p.entities) == 0 {
		props.IncidentConfiguration.Grouping.MatchingMethod = "AnyAlert"
	}
	if p.nameFormat != "" {
		props.AlertDetailsOverride = &override{p.nameFormat, p.sevColumn}
		// Later revisions of a verdict belong to the incident of its session.
		props.IncidentConfiguration.Grouping.MatchingMethod = "Selected"
		props.IncidentConfiguration.Grouping.ByDetails = []string{"SessionId"}
	}
	t.Resources = append(t.Resources, resource{
		Type:       "Microsoft.SecurityInsights/alertRules",
		APIVersion: alertRulesAPI,
		Name:       "[guid(" + workspaceID + ", '" + strings.ReplaceAll(r.ID, "'", "''") + "')]",
		Condition:  "[contains(parameters('sources'), '" + string(r.Source) + "')]",
		Scope:      "[" + workspaceID + "]",
		Kind:       "Scheduled",
		Properties: props,
	})
}

// aggregation gives verdicts and thresholds one alert per row, because a row is
// a finished story there. Raw events of one run share an alert.
func (p packed) aggregation() string {
	if p.rule.Source == rules.SourceVerdict || p.rule.Threshold != nil {
		return "AlertPerResult"
	}
	return "SingleAlert"
}

// literal protects text that ARM would evaluate as an expression.
func literal(s string) string {
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return "[" + s
	}
	return s
}

func encodeJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

type yamlRule struct {
	ID             string            `yaml:"id"`
	Name           string            `yaml:"name"`
	Description    string            `yaml:"description"`
	Severity       string            `yaml:"severity"`
	Status         string            `yaml:"status"`
	Connectors     []connector       `yaml:"requiredDataConnectors"`
	Frequency      string            `yaml:"queryFrequency"`
	Period         string            `yaml:"queryPeriod"`
	Operator       string            `yaml:"triggerOperator"`
	Threshold      int               `yaml:"triggerThreshold"`
	Tactics        []string          `yaml:"tactics"`
	Techniques     []string          `yaml:"relevantTechniques"`
	Query          string            `yaml:"query"`
	EntityMappings []entityMapping   `yaml:"entityMappings,omitempty"`
	CustomDetails  map[string]string `yaml:"customDetails,omitempty"`
	AlertDetails   *override         `yaml:"alertDetailsOverride,omitempty"`
	EventGrouping  grouping          `yaml:"eventGroupingSettings"`
	Version        string            `yaml:"version"`
	Kind           string            `yaml:"kind"`
}

func (p packed) yaml() ([]byte, error) {
	r := p.rule
	connectors := tables[r.Source].connector
	if connectors == nil {
		connectors = []connector{}
	}
	doc := yamlRule{
		ID: r.ID, Name: r.Name, Description: p.description(), Severity: p.severity, Status: "Available",
		Connectors: connectors,
		Frequency:  kqlSpan(p.query.schedule.frequency), Period: kqlSpan(p.query.schedule.period),
		Operator: "gt", Tactics: r.Tactics,
		// Sub-techniques are allowed here, unlike in the template.
		Techniques: r.Attack,
		Query:      p.query.text, EntityMappings: p.entities, CustomDetails: p.details,
		EventGrouping: grouping{p.aggregation()}, Version: "1.0.0", Kind: "Scheduled",
	}
	if p.nameFormat != "" {
		doc.AlertDetails = &override{p.nameFormat, p.sevColumn}
	}
	var b bytes.Buffer
	b.WriteString("# Generated by syscadence compile. Do not edit.\n")
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
