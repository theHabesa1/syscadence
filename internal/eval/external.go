package eval

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/simulate"
)

// recordedPrefix starts the name of every case that comes from a recording. The
// report uses it to keep recorded and synthetic cases in separate tables.
const recordedPrefix = "recorded/"

// recording is one entry of manifest.json.
type recording struct {
	File     string         `json:"file"`
	Name     string         `json:"name"`
	Label    simulate.Label `json:"label"`
	HostRole string         `json:"host_role"`
	// SplitAt names a program. When it is set, the recording holds several
	// independent sessions, one below each topmost process of that program, and
	// each becomes a case of its own.
	SplitAt string `json:"split_at"`
}

// ExternalCases loads the recordings that manifest.json in fsys lists.
func ExternalCases(fsys fs.FS) ([]Case, error) {
	data, err := fs.ReadFile(fsys, "manifest.json")
	if err != nil {
		return nil, fmt.Errorf("external cases: %w", err)
	}
	var list []recording
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("external cases: manifest.json: %w", err)
	}
	var cases []Case
	for _, rec := range list {
		add, err := rec.load(fsys)
		if err != nil {
			return nil, fmt.Errorf("external cases: %s: %w", rec.File, err)
		}
		cases = append(cases, add...)
	}
	return cases, nil
}

func (rec recording) load(fsys fs.FS) ([]Case, error) {
	if rec.Name == "" {
		return nil, errors.New("the entry has no name")
	}
	if !slices.Contains(simulate.Labels(), rec.Label) {
		return nil, fmt.Errorf("unknown label %q", rec.Label)
	}
	f, err := fsys.Open(rec.File)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	events, err := simulate.ReadEvents(f)
	if err != nil {
		return nil, err
	}
	base := Case{Name: recordedPrefix + rec.Name, Label: rec.Label, HostRole: rec.HostRole, Events: events}
	if rec.SplitAt == "" {
		return []Case{base}, nil
	}
	var cases []Case
	for i, part := range split(events, rec.SplitAt) {
		c := base
		c.Name += "/" + strconv.Itoa(i+1)
		c.Events = part
		cases = append(cases, c)
	}
	if len(cases) == 0 {
		return nil, fmt.Errorf("no process is named %q", rec.SplitAt)
	}
	return cases, nil
}

// split cuts a recording into one part for each topmost process with the given
// program name. A part holds the events of that process, of everything below it
// and of its ancestors. It works on PIDs alone, so it is only right for
// recordings that reuse none.
func split(events []event.Event, program string) [][]event.Event {
	parent := map[uint32]uint32{}
	named := map[uint32]bool{}
	var order []uint32
	for i := range events {
		p := events[i].Proc
		if events[i].Kind != event.KindExec || p == nil {
			continue
		}
		parent[p.PID] = p.PPID
		if p.Name() == program && !named[p.PID] {
			named[p.PID] = true
			order = append(order, p.PID)
		}
	}
	// up walks from a process to the root. The step limit ends a cycle.
	up := func(pid uint32, visit func(uint32)) {
		for range len(parent) + 1 {
			visit(pid)
			next, ok := parent[pid]
			if !ok || next == 0 {
				return
			}
			pid = next
		}
	}
	var parts [][]event.Event
	for _, root := range order {
		above := 0
		ancestors := map[uint32]bool{}
		up(root, func(pid uint32) {
			ancestors[pid] = true
			if named[pid] {
				above++
			}
		})
		if above > 1 {
			continue // started by another process of the same program
		}
		var part []event.Event
		for i := range events {
			if events[i].Proc == nil {
				continue
			}
			mine := ancestors[events[i].Proc.PID]
			up(events[i].Proc.PID, func(pid uint32) { mine = mine || pid == root })
			if mine {
				part = append(part, events[i])
			}
		}
		parts = append(parts, part)
	}
	return parts
}
