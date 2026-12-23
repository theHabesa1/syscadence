// Package source defines how sensor output becomes normalised events. Each
// format lives in its own sub-package with a New function returning a Decoder.
package source

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/theHabesa1/syscadence/internal/event"
)

// Decoder turns one line of sensor output into zero or more events.
//
// Decode returns (nil, nil) for a well-formed record that is of no interest.
// It must never panic on malformed input: sensor logs carry strings chosen by
// attackers. Decoders are used from one goroutine.
type Decoder interface {
	Decode(line []byte) ([]event.Event, error)
	// Flush returns events still held back by decoders that assemble several
	// records into one (auditd). Others return nil.
	Flush() []event.Event
}

// Native decodes Syscadence's own JSON lines format.
type Native struct{}

// Decode implements Decoder.
func (Native) Decode(line []byte) ([]event.Event, error) {
	var e event.Event
	if err := json.Unmarshal(line, &e); err != nil {
		return nil, fmt.Errorf("native: %w", err)
	}
	if err := e.Validate(); err != nil {
		return nil, err
	}
	return []event.Event{e}, nil
}

// Flush implements Decoder.
func (Native) Flush() []event.Event { return nil }

// MaxLine is the longest input line accepted. Longer lines are an error rather
// than a silent truncation.
const MaxLine = 4 << 20

// Read decodes r line by line and calls emit for each event. Malformed lines
// are reported through onError and skipped, so one bad record cannot blind the
// sensor.
func Read(ctx context.Context, r io.Reader, d Decoder, emit func(event.Event), onError func(line int, err error)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), MaxLine)
	n := 0
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		n++
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		events, err := d.Decode(line)
		if err != nil {
			if onError != nil {
				onError(n, err)
			}
			continue
		}
		for _, e := range events {
			emit(e)
		}
	}
	for _, e := range d.Flush() {
		emit(e)
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return fmt.Errorf("source: line %d is longer than %d bytes", n+1, MaxLine)
		}
		return err
	}
	return nil
}
