package sysmon

import (
	"encoding/xml"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/catalog"
)

type config struct {
	Schema string `xml:"schemaversion,attr"`
	Groups []struct {
		Name     string `xml:"name,attr"`
		Relation string `xml:"groupRelation,attr"`
		Events   []struct {
			XMLName xml.Name
			OnMatch string `xml:"onmatch,attr"`
			Filters []struct {
				XMLName   xml.Name
				Condition string `xml:"condition,attr"`
				Value     string `xml:",chardata"`
			} `xml:",any"`
		} `xml:",any"`
	} `xml:"EventFiltering>RuleGroup"`
}

// TestConfigsMatchDecoder checks that the shipped settings collect events which
// the decoder reads, with field and condition names from the Sysmon manifest.
func TestConfigsMatchDecoder(t *testing.T) {
	// Event name in the settings, its number, and the fields used as filters.
	numbers := map[string]string{
		"ProcessCreate": "1", "NetworkConnect": "3", "ProcessTerminate": "5",
		"FileCreate": "11", "DnsQuery": "22", "FileDeleteDetected": "26",
	}
	fields := []string{"Image", "DestinationIp", "DestinationPort", "QueryName", "TargetFilename"}
	conditions := []string{"is", "image", "begin with", "end with"}
	// The same folders as the drop directories of the engine.
	drop := regexp.MustCompile(`(?i)^(/tmp/|/var/tmp/|/dev/shm/|/var/www/|c:\\(windows\\temp|users\\public|inetpub)\\)$`)

	for file, want := range map[string][]string{
		"syscadence-windows.xml": {"1", "11", "22", "26", "3", "5"},
		"syscadence-linux.xml":   {"1", "11", "3", "5"},
	} {
		data, err := os.ReadFile("../../../deploy/sysmon/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var c config
		if err := xml.Unmarshal(data, &c); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if c.Schema != "4.82" {
			t.Errorf("%s: schema %q", file, c.Schema)
		}
		var got []string
		for _, g := range c.Groups {
			if len(g.Events) != 1 || g.Relation != "or" || !strings.HasPrefix(g.Name, "syscadence ") {
				t.Errorf("%s: group %q", file, g.Name)
				continue
			}
			ev := g.Events[0]
			got = append(got, numbers[ev.XMLName.Local])
			if (ev.OnMatch == "include") != (len(ev.Filters) > 0) {
				t.Errorf("%s: %s records nothing, or not everything", file, g.Name)
			}
			for _, f := range ev.Filters {
				if !slices.Contains(fields, f.XMLName.Local) || !slices.Contains(conditions, f.Condition) || f.Value == "" {
					t.Errorf("%s: %s: %+v", file, g.Name, f)
				}
				switch f.XMLName.Local {
				case "QueryName":
					if !catalog.Default().IsLLMDomain(f.Value) {
						t.Errorf("%s is not a model API in the catalog", f.Value)
					}
				case "TargetFilename":
					if !drop.MatchString(f.Value) {
						t.Errorf("%s is not a drop directory", f.Value)
					}
				}
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s collects %q, want %q", file, got, want)
		}
	}
}
