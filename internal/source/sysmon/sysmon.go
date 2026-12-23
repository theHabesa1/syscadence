// Package sysmon decodes the XML events of Sysmon for Windows and Sysmon for
// Linux, one event per line. Text before the event, such as a syslog header, is
// skipped.
//
// Field names follow manifest.xml of github.com/microsoft/SysmonCommon (schema
// 4.90). The frame of Linux events follows outputxml.cpp of
// github.com/microsoft/SysmonForLinux.
//
// Sysmon reports no exit code, no standard streams, no terminal and no container.
// An exit is reported with code 0 because event.Exit cannot say "unknown".
package sysmon

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source"
)

// Sensor is the value of event.Event.Sensor for decoded records.
const Sensor = "sysmon"

const (
	providerWindows = "Microsoft-Windows-Sysmon"
	providerLinux   = "Linux-Sysmon"

	maxPath  = 32 << 10 // the longest path Windows allows
	maxField = 1024
)

// New returns a decoder for Sysmon events.
func New() source.Decoder {
	return &decoder{cat: catalog.Default(), first: newRecent[birth](), alias: newRecent[string]()}
}

type decoder struct {
	cat   *catalog.Catalog
	first recent[birth]  // host and PID to the process that has it
	alias recent[string] // later GUID to first GUID
}

// birth is what identifies one life of a PID on Linux.
type birth struct {
	start time.Time
	guid  string
}

// Decode implements source.Decoder.
func (d *decoder) Decode(line []byte) ([]event.Event, error) {
	raw, ok, err := parseEvent(line)
	if err != nil || !ok {
		return nil, err
	}
	linux := raw.provider == providerLinux
	if !linux && raw.provider != providerWindows {
		return nil, nil // other channels use the same event numbers
	}
	e := event.Event{Sensor: Sensor, Host: event.Host{Name: clip(raw.computer, maxField), OS: "windows"}}
	if linux {
		e.Host.OS = "linux"
	}
	logged := parseTime(raw.system)
	if e.Time = parseTime(raw.data["UtcTime"]); e.Time.IsZero() {
		e.Time = logged
	}
	if e.Time.IsZero() || !d.fill(&e, raw.id, raw.data) {
		return nil, nil
	}
	if e.Kind == event.KindExec {
		e.Proc.Start = parseTime(raw.data["UtcTime"])
		if linux {
			// On Linux UtcTime is the start of the process, which can be long
			// before it runs this program.
			if !logged.IsZero() {
				e.Time = logged
			}
			d.remember(&e)
		}
	}
	e.Proc.UniqueID = d.resolve(e.Proc.UniqueID)
	e.Proc.ParentUniqueID = d.resolve(e.Proc.ParentUniqueID)
	if e.Proc.Parent != nil {
		e.Proc.Parent.UniqueID = e.Proc.ParentUniqueID
	}
	return []event.Event{e}, nil
}

// Flush implements source.Decoder. Each line is a complete event.
func (d *decoder) Flush() []event.Event { return nil }

// fill sets the kind, the process and the details. It returns false for events
// that are of no interest.
func (d *decoder) fill(e *event.Event, id string, f map[string]string) bool {
	pid, ok := number(f["ProcessId"])
	if !ok || pid == 0 {
		return false
	}
	e.Proc = &event.Process{
		PID: pid, UniqueID: guid(f["ProcessGuid"]),
		Exe: value(f["Image"], maxPath), User: value(f["User"], maxField),
	}
	switch id {
	case "1": // ProcessCreate
		e.Kind = event.KindExec
		e.Proc.Cwd = value(f["CurrentDirectory"], maxPath)
		e.Proc.Argv, e.Proc.ArgvTruncated = d.split(e.Host.OS, f["CommandLine"])
		e.Proc.PPID, _ = number(f["ParentProcessId"])
		e.Proc.ParentUniqueID = guid(f["ParentProcessGuid"])
		if image := value(f["ParentImage"], maxPath); image != "" && e.Proc.PPID != 0 {
			parent := &event.Process{PID: e.Proc.PPID, Exe: image, User: value(f["ParentUser"], maxField)}
			parent.Argv, parent.ArgvTruncated = d.split(e.Host.OS, f["ParentCommandLine"])
			e.Proc.Parent = parent
		}
	case "3": // NetworkConnect, also used for accepted connections
		ip := address(f["DestinationIp"])
		port, err := strconv.ParseUint(f["DestinationPort"], 10, 16)
		if ip == "" || err != nil || !strings.EqualFold(f["Initiated"], "true") {
			return false
		}
		// DestinationHostname is a reverse lookup, whose answer the owner of the
		// address chooses. It is no evidence of the name that was used.
		e.Kind = event.KindConnect
		e.Net = &event.Net{Proto: strings.ToLower(clip(f["Protocol"], 16)), DstIP: ip, DstPort: uint16(port)}
	case "5": // ProcessTerminate
		e.Kind, e.Exit = event.KindExit, &event.Exit{}
	case "11": // FileCreate: created or overwritten
		return file(e, event.KindOpen, f, event.File{Write: true, Create: true})
	case "22": // DnsQuery
		// The event model has no kind for a lookup. It becomes a connection with
		// a name and without an address.
		name := strings.TrimSuffix(value(f["QueryName"], maxField), ".")
		if name == "" {
			return false
		}
		e.Kind, e.Net = event.KindConnect, &event.Net{Domain: strings.ToLower(name)}
	case "23", "26": // FileDelete, FileDeleteDetected
		return file(e, event.KindUnlink, f, event.File{})
	default:
		return false
	}
	return true
}

func file(e *event.Event, kind event.Kind, f map[string]string, detail event.File) bool {
	detail.Path = value(f["TargetFilename"], maxPath)
	e.Kind, e.File = kind, &detail
	return detail.Path != ""
}

func (d *decoder) split(system, line string) ([]string, bool) {
	line = value(line, maxArgBytes+1) // one more, so that a cut is noticed
	if system == "linux" {
		return splitLinux(d.cat, line)
	}
	return splitWindows(line)
}

func number(s string) (uint32, bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	return uint32(n), err == nil
}

// value drops the dash that Sysmon writes for a missing value.
func value(s string, limit int) string {
	if s == "-" {
		return ""
	}
	return clip(s, limit)
}

// guid normalises a GUID. Sysmon writes zeros when it does not know the process.
func guid(s string) string {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "{}"))
	if len(s) != 36 || strings.Trim(s, "0-") == "" {
		return ""
	}
	return s
}

// parseTime reads the two time formats of an event. Both are UTC.
func parseTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02 15:04:05.999999999", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil && t.Year() > 1970 {
			return t.UTC()
		}
	}
	return time.Time{}
}

func (d *decoder) resolve(id string) string {
	if first, ok := d.alias.get(id); ok {
		return first
	}
	return id
}

// remember keeps one identity for a process that runs one program after
// another. Sysmon for Linux derives the GUID from the start time and from the
// address of the program text (GenerateUniquePGUID in eventsCommon.cpp), so
// each execve gives the process a new GUID.
func (d *decoder) remember(e *event.Event) {
	p := e.Proc
	if p.UniqueID == "" || p.Start.IsZero() {
		return
	}
	key := e.Host.Name + "/" + strconv.FormatUint(uint64(p.PID), 10)
	if b, ok := d.first.get(key); ok && b.start.Equal(p.Start) {
		if b.guid != p.UniqueID {
			d.alias.put(p.UniqueID, b.guid)
		}
		return
	}
	d.first.put(key, birth{p.Start, p.UniqueID})
}

// recent is a map that forgets old entries. When the new half is full it becomes
// the old half, and the previous old half is dropped.
type recent[T any] struct{ young, old map[string]T }

const recentSize = 16384

func newRecent[T any]() recent[T] {
	return recent[T]{young: map[string]T{}}
}

func (r *recent[T]) get(key string) (T, bool) {
	if v, ok := r.young[key]; ok {
		return v, true
	}
	v, ok := r.old[key]
	if ok {
		r.put(key, v)
	}
	return v, ok
}

func (r *recent[T]) put(key string, v T) {
	if len(r.young) >= recentSize {
		r.young, r.old = map[string]T{}, r.young
	}
	r.young[key] = v
}

// address checks an IP address and writes it in its short form.
func address(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return a.Unmap().WithZone("").String()
}
