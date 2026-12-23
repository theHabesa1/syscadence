// Package config reads the settings file of the syscadence program.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/cloud"
	"github.com/theHabesa1/syscadence/internal/engine"
	"github.com/theHabesa1/syscadence/internal/sink"
)

// Config is the whole settings file.
type Config struct {
	// HostRole is server, workstation, ci or empty.
	HostRole string         `yaml:"host_role"`
	Sources  []Source       `yaml:"sources"`
	Engine   engine.Config  `yaml:"engine"`
	Cloud    cloud.Config   `yaml:"cloud"`
	Sinks    []sink.Config  `yaml:"sinks"`
	Feeds    Feeds          `yaml:"feeds"`
	Status   StatusSettings `yaml:"status"`
}

// Source is one input.
type Source struct {
	Type string `yaml:"type"` // ebpf, native, tetragon, falco, auditd, sysmon, cloudtrail, gcpaudit
	File string `yaml:"file"` // path, or "-" for standard input; not used by ebpf
	// FromStart reads what is already in the file. The default is to report
	// only what is new, so a restart does not repeat old findings.
	FromStart bool `yaml:"from_start"`
	// NoModelLookup is for ebpf. The sensor resolves the names of model APIs from
	// time to time to recognise their addresses. Those lookups appear in your DNS
	// logs; this turns them off, and with them the model traffic signal.
	NoModelLookup bool `yaml:"no_model_lookup"`
}

// Feeds selects imported indicators.
type Feeds struct {
	// ThreatDefence turns the embedded indicator list on or off.
	ThreatDefence bool `yaml:"threatdefence"`
}

// StatusSettings controls the periodic health record on standard error.
type StatusSettings struct {
	Interval time.Duration `yaml:"interval"`
}

// FileInputs are the source types that read a file or standard input.
var FileInputs = []string{"native", "tetragon", "falco", "auditd", "sysmon", "cloudtrail", "gcpaudit"}

// Default returns the settings used for everything a file leaves out.
func Default() Config {
	return Config{
		Engine: engine.DefaultConfig(),
		Cloud:  cloud.DefaultConfig(),
		Feeds:  Feeds{ThreatDefence: true},
		Status: StatusSettings{Interval: 5 * time.Minute},
	}
}

// Load reads and checks a settings file.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	c, err := Parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("config: %s: %w", path, err)
	}
	return c, nil
}

// Parse reads settings. Unknown keys are errors: a misspelt setting must not be
// ignored in a security tool.
func Parse(data []byte) (Config, error) {
	c := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, err
	}
	if c.Engine.HostRole != "" && c.HostRole != "" && c.Engine.HostRole != c.HostRole {
		return Config{}, errors.New("host_role is set twice with different values")
	}
	if c.HostRole != "" {
		c.Engine.HostRole = c.HostRole
	}
	return c, c.check()
}

func (c *Config) check() error {
	if len(c.Sources) == 0 {
		return errors.New("sources: at least one is needed")
	}
	stdin := 0
	for i, s := range c.Sources {
		if s.Type == "ebpf" {
			if s.File != "" {
				return fmt.Errorf("sources[%d]: ebpf does not read a file", i)
			}
			continue
		}
		known := false
		for _, t := range FileInputs {
			known = known || t == s.Type
		}
		if !known {
			return fmt.Errorf("sources[%d]: unknown type %q", i, s.Type)
		}
		if s.File == "" {
			return fmt.Errorf("sources[%d]: %s needs a file, or \"-\" for standard input", i, s.Type)
		}
		if s.File == "-" {
			stdin++
		}
	}
	if stdin > 1 {
		return errors.New("sources: only one can read standard input")
	}
	if len(c.Sinks) == 0 {
		return errors.New("sinks: at least one is needed")
	}
	if err := sink.CheckConfigs(c.Sinks); err != nil {
		return fmt.Errorf("sinks: %w", err)
	}
	if c.Status.Interval != 0 && c.Status.Interval < time.Second {
		return errors.New("status.interval must be 0 (off) or at least 1s")
	}
	if _, err := engine.New(c.Engine); err != nil {
		return err
	}
	return c.Cloud.Validate()
}
