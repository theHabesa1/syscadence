package simulate

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"github.com/theHabesa1/syscadence/internal/event"
)

// Limits for ReadEvents.
const (
	maxEventLine = 1 << 20
	maxEvents    = 1_000_000
)

// WriteEvents writes events as JSON lines, the native interchange format.
func WriteEvents(w io.Writer, events []event.Event) error {
	buf := bufio.NewWriter(w)
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false) // command lines are full of < > &
	for i := range events {
		if err := enc.Encode(&events[i]); err != nil {
			return fmt.Errorf("write event %d: %w", i, err)
		}
	}
	if err := buf.Flush(); err != nil {
		return fmt.Errorf("write events: %w", err)
	}
	return nil
}

// ReadEvents reads a trace written by WriteEvents. A line that is not a valid
// event is an error: a trace with holes would give wrong results.
func ReadEvents(r io.Reader) ([]event.Event, error) {
	var events []event.Event
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 0, 64<<10), maxEventLine)
	n := 0
	for lines.Scan() {
		n++
		if len(lines.Bytes()) == 0 {
			continue
		}
		if len(events) == maxEvents {
			return nil, fmt.Errorf("line %d: more than %d events", n, maxEvents)
		}
		var e event.Event
		if err := json.Unmarshal(lines.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if err := e.Validate(); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		events = append(events, e)
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("after line %d: %w", n, err)
	}
	return events, nil
}
