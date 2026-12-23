// Package detections holds the detection rules as files, one rule per file,
// ordered by the log they read. The compiler and the CLI read them from FS, so a
// built binary carries the rules it was tested with.
package detections

import "embed"

// FS contains every rule file. Load it with rules.Load(detections.FS).
//
//go:embed */*.yaml
var FS embed.FS
