package simulate

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// SilexiSensor is the Sensor value of converted silexi recordings. The
// recorder looked at /proc every 20 ms, so it saw neither forks nor exits, and
// it missed processes that lived for less than one interval.
const SilexiSensor = "procfs-poll"

// Limits for FromSilexi. The largest line of the published files has 7 KB.
const (
	silexiMaxLine    = 1 << 20
	silexiMaxRecords = 200_000
	silexiMaxArgs    = 4096
)

// silexiRecord is one line of a recording in detection_kit/real_*. The note
// field is a remark for people and is not read.
type silexiRecord struct {
	Time     time.Time `json:"ts"`
	Category string    `json:"_category"`
	Host     string    `json:"host"`
	User     string    `json:"User"`
	PID      uint32    `json:"ProcessId"`
	PPID     uint32    `json:"ParentProcessId"`
	Image    string    `json:"Image"`
	Command  string    `json:"CommandLine"`
	DstHost  string    `json:"DestinationHostname"`
	DstPort  uint16    `json:"DestinationPort"`
}

// FromSilexi converts one JSON-lines recording of the project
// silexi/ai-pentest-agent-detection into events. Times are kept exactly.
//
// Process records become exec events and connection records become connect
// events. Two kinds of records are left out: "proxy" lines, which describe HTTP
// requests that no host sensor sees, and "file_event" lines, whose time is not
// the time of the operation. Everything the recorder did not see (start time,
// terminal, stdio, user id, exit) stays unknown.
func FromSilexi(r io.Reader) ([]event.Event, error) {
	var events []event.Event
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 0, 64<<10), silexiMaxLine)
	n := 0
	for lines.Scan() {
		n++
		if n > silexiMaxRecords {
			return nil, fmt.Errorf("silexi: more than %d records", silexiMaxRecords)
		}
		if len(lines.Bytes()) == 0 {
			continue
		}
		e, keep, err := silexiEvent(lines.Bytes())
		if err != nil {
			return nil, fmt.Errorf("silexi: line %d: %w", n, err)
		}
		if keep {
			events = append(events, e)
		}
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("silexi: after line %d: %w", n, err)
	}
	slices.SortStableFunc(events, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	return events, nil
}

func silexiEvent(line []byte) (e event.Event, keep bool, err error) {
	var rec silexiRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return e, false, err
	}
	switch rec.Category {
	case "proxy", "file_event":
		return e, false, nil
	case "process_creation", "network_connection":
	default:
		// A new record type should be looked at, not lost.
		return e, false, fmt.Errorf("unknown category %q", rec.Category)
	}
	if rec.Time.IsZero() {
		return e, false, errors.New("ts is missing")
	}
	if rec.PID == 0 {
		return e, false, errors.New("ProcessId is missing")
	}
	e = event.Event{
		Time:   rec.Time.UTC(),
		Sensor: SilexiSensor,
		Host:   event.Host{Name: rec.Host, OS: "linux"},
		Proc:   &event.Process{PID: rec.PID, PPID: rec.PPID, Exe: rec.Image, User: rec.User},
	}
	if rec.Category == "process_creation" {
		e.Kind = event.KindExec
		e.Proc.Argv, e.Proc.ArgvTruncated = splitJoined(rec.Command)
		return e, true, nil
	}
	e.Kind = event.KindConnect
	e.Net = &event.Net{Proto: "tcp", DstPort: rec.DstPort}
	if ip, err := netip.ParseAddr(rec.DstHost); err == nil {
		e.Net.DstIP = ip.String()
	} else {
		e.Net.Domain = rec.DstHost
	}
	return e, true, nil
}

// splitJoined turns a command line that was joined with spaces back into an
// argument list. The original boundaries are lost. The text after the -c of a
// shell or of Python is kept as one argument, which is what it was; every other
// argument with a space in it comes out as several.
func splitJoined(line string) (argv []string, truncated bool) {
	rest := strings.TrimLeft(line, " ")
	program := event.BaseName(firstWord(rest))
	inline := program == "bash" || program == "sh" || program == "dash" || strings.HasPrefix(program, "python")
	for rest != "" {
		if len(argv) == silexiMaxArgs {
			return argv, true
		}
		word := firstWord(rest)
		argv = append(argv, word)
		rest = strings.TrimLeft(rest[len(word):], " ")
		if !inline || len(argv) == 1 {
			continue
		}
		if !strings.HasPrefix(word, "-") {
			inline = false // the script file: everything after it belongs to the script
		} else if !strings.HasPrefix(word, "--") && strings.HasSuffix(word, "c") && rest != "" {
			return append(argv, rest), false
		}
	}
	return argv, false
}

func firstWord(s string) string {
	word, _, _ := strings.Cut(s, " ")
	return word
}
