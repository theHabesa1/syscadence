// Package catalog holds the vocabulary shared by the engine and the SIEM rule
// compiler: which programs are offensive tools, which hosts serve models, which
// files hold secrets. Keeping it in one YAML file means a new tool name reaches
// the live engine and every compiled rule at once.
package catalog

import (
	"bytes"
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/event"
)

//go:embed catalog.yaml
var embedded []byte

// Catalog is the parsed vocabulary. Use the methods for matching.
type Catalog struct {
	Tools             map[string][]string `yaml:"tools"`
	DualUse           []string            `yaml:"dual_use"`
	Shells            []string            `yaml:"shells"`
	Wrappers          []string            `yaml:"wrappers"`
	Boundaries        []string            `yaml:"boundaries"`
	Services          []string            `yaml:"services"`
	CodingAgents      []string            `yaml:"coding_agents"`
	LLMDomains        []string            `yaml:"llm_domains"`
	LLMDomainPatterns []string            `yaml:"llm_domain_patterns"`
	LLMPorts          []uint16            `yaml:"llm_ports"`
	Secrets           map[string][]string `yaml:"secrets"`
	EnvTags           []string            `yaml:"env_tags"`
	MetadataIPs       []string            `yaml:"metadata_ips"`
	Frameworks        []FrameworkRule     `yaml:"frameworks"`

	class      map[string]string
	sets       map[string]map[string]bool
	secretRE   map[string]*regexp.Regexp
	kinds      []string // keys of secretRE, sorted
	llmRE      []*regexp.Regexp
	frameworks []*regexp.Regexp
}

// FrameworkRule names a framework by one of its artefacts.
type FrameworkRule struct {
	Name       string `yaml:"name"`
	Field      string `yaml:"field"` // cmdline, exe, container, image, env, cloud_ua
	Pattern    string `yaml:"pattern"`
	Confidence string `yaml:"confidence"`
}

// Default returns the embedded catalog. It panics if the embedded file is
// invalid, which the package tests rule out.
var Default = sync.OnceValue(func() *Catalog {
	c, err := Parse(embedded)
	if err != nil {
		panic(err)
	}
	return c
})

// Parse reads and compiles a catalog, rejecting unknown keys.
func Parse(data []byte) (*Catalog, error) {
	c := &Catalog{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	c.class = map[string]string{}
	for class, names := range c.Tools {
		for _, n := range names {
			if other, dup := c.class[n]; dup {
				return nil, fmt.Errorf("catalog: tool %q is in both %s and %s", n, other, class)
			}
			c.class[n] = class
		}
	}
	c.sets = map[string]map[string]bool{
		"dual": set(c.DualUse), "shell": set(c.Shells), "wrapper": set(c.Wrappers),
		"boundary": set(c.Boundaries), "service": set(c.Services), "agent": set(c.CodingAgents),
		"env": set(c.EnvTags), "meta": set(c.MetadataIPs),
	}
	c.secretRE = map[string]*regexp.Regexp{}
	for kind, patterns := range c.Secrets {
		re, err := regexp.Compile("(?i)(?:" + strings.Join(patterns, "|") + ")")
		if err != nil {
			return nil, fmt.Errorf("catalog: secrets.%s: %w", kind, err)
		}
		c.secretRE[kind] = re
		c.kinds = append(c.kinds, kind)
	}
	slices.Sort(c.kinds) // keeps answers stable if two kinds ever overlap
	for _, p := range c.LLMDomainPatterns {
		re, err := regexp.Compile("(?i)" + p)
		if err != nil {
			return nil, fmt.Errorf("catalog: llm_domain_patterns: %w", err)
		}
		c.llmRE = append(c.llmRE, re)
	}
	fields := set([]string{"cmdline", "exe", "container", "image", "env", "cloud_ua"})
	for _, f := range c.Frameworks {
		if !fields[f.Field] {
			return nil, fmt.Errorf("catalog: framework %s: unknown field %q", f.Name, f.Field)
		}
		re, err := regexp.Compile(f.Pattern)
		if err != nil {
			return nil, fmt.Errorf("catalog: framework %s: %w", f.Name, err)
		}
		c.frameworks = append(c.frameworks, re)
	}
	return c, nil
}

func set(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

// ToolClass returns the offensive class of a program name, or "".
func (c *Catalog) ToolClass(name string) string { return c.class[event.BaseName(name)] }

// AllTools returns every offensive tool name, sorted.
func (c *Catalog) AllTools() []string {
	names := make([]string, 0, len(c.class))
	for n := range c.class {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// IsDualUse reports whether the program is an everyday tool that also serves
// reconnaissance.
func (c *Catalog) IsDualUse(name string) bool { return c.sets["dual"][event.BaseName(name)] }

// IsShell reports whether the program is a command interpreter.
func (c *Catalog) IsShell(name string) bool { return c.sets["shell"][event.BaseName(name)] }

// IsWrapper reports whether the program only launches another one.
func (c *Catalog) IsWrapper(name string) bool { return c.sets["wrapper"][event.BaseName(name)] }

// IsBoundary reports whether sessions start below this program.
func (c *Catalog) IsBoundary(name string) bool { return c.sets["boundary"][event.BaseName(name)] }

// IsService reports whether the program is a network service or database.
func (c *Catalog) IsService(name string) bool { return c.sets["service"][event.BaseName(name)] }

// IsCodingAgent reports whether the program is a known coding assistant.
func (c *Catalog) IsCodingAgent(name string) bool { return c.sets["agent"][event.BaseName(name)] }

// IsEnvTag reports whether an environment variable may be collected.
func (c *Catalog) IsEnvTag(name string) bool { return c.sets["env"][name] }

// IsMetadataIP reports whether ip is a cloud instance metadata address.
func (c *Catalog) IsMetadataIP(ip string) bool { return c.sets["meta"][ip] }

// IsLLMDomain reports whether a host name belongs to a model API.
func (c *Catalog) IsLLMDomain(domain string) bool {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if domain == "" {
		return false
	}
	for _, d := range c.LLMDomains {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	for _, re := range c.llmRE {
		if re.MatchString(domain) {
			return true
		}
	}
	return false
}

// SecretKind returns the kind of secret a path holds, or "". Windows separators
// are accepted.
func (c *Catalog) SecretKind(path string) string {
	path = strings.ReplaceAll(path, `\`, "/")
	for _, k := range c.kinds {
		if c.secretRE[k].MatchString(path) {
			return k
		}
	}
	return ""
}

// MatchFramework checks one value against the framework artefacts for a field
// and returns the first match.
func (c *Catalog) MatchFramework(field, value string) (FrameworkRule, string, bool) {
	if value == "" {
		return FrameworkRule{}, "", false
	}
	for i, f := range c.Frameworks {
		if f.Field != field {
			continue
		}
		if m := c.frameworks[i].FindString(value); m != "" {
			return f, m, true
		}
	}
	return FrameworkRule{}, "", false
}
