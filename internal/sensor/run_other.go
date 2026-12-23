//go:build !linux || !(amd64 || arm64)

package sensor

import (
	"context"
	"fmt"
	"runtime"

	"github.com/theHabesa1/syscadence/internal/event"
)

// Run loads the sensor and calls emit for every event until ctx ends. On this
// platform it returns ErrUnsupported.
func Run(context.Context, Options, func(event.Event)) error {
	return fmt.Errorf("sensor: %w, this is %s/%s; use another source, such as sysmon", ErrUnsupported, runtime.GOOS, runtime.GOARCH)
}
