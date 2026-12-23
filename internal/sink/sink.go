// Package sink delivers verdicts to SIEMs.
package sink

import (
	"context"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Sink delivers a batch of verdicts. Send must be safe to call again with the
// same batch after an error: verdict IDs are stable, so receivers can
// de-duplicate on (id, revision).
type Sink interface {
	Name() string
	Send(ctx context.Context, batch []verdict.Verdict) error
}
