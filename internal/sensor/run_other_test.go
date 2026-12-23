//go:build !linux || !(amd64 || arm64)

package sensor

import (
	"errors"
	"testing"

	"github.com/theHabesa1/syscadence/internal/event"
)

func TestRunIsUnsupportedHere(t *testing.T) {
	err := Run(t.Context(), Options{}, func(event.Event) { t.Error("event on an unsupported platform") })
	if !errors.Is(err, ErrUnsupported) {
		t.Errorf("got %v", err)
	}
}
