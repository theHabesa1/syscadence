// Package threatdefence carries a pinned copy of the indicator list of
// ThreatDefence/agentic-attack-detections. SOURCE.md names the commit, the
// licence and the checksum. Do not edit the list by hand: replace it with
// internal/feeds/cmd/update.
package threatdefence

import _ "embed"

// IndicatorsCSV is the list as published upstream.
//
//go:embed indicators.csv
var IndicatorsCSV string
