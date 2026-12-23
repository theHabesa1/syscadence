// Package external holds recordings of real agent sessions made by other
// projects. README.md names their source and licence, and says what they can
// and cannot show.
package external

import "embed"

// FS holds the converted recordings and manifest.json, which labels them.
//
//go:embed manifest.json *.jsonl
var FS embed.FS
