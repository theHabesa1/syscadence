// Package event defines the one normalised event that every sensor is
// translated into. Decoders (eBPF, Tetragon, Falco, auditd, Sysmon, CloudTrail,
// Google Cloud audit logs) produce it; the engines consume it.
//
// The JSON form of Event, one object per line, is also Syscadence's native
// interchange format ("syscadence.event/v1") and the format of every trace under
// testdata. Fields a sensor cannot see are left out rather than guessed: a nil
// pointer means "unknown", which is different from zero (uid 0 is root).
package event

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Schema identifies the native JSON encoding.
const Schema = "syscadence.event/v1"

// Kind says what happened.
type Kind string

const (
	KindFork     Kind = "fork"      // Proc is the child, Proc.PPID the real parent
	KindExec     Kind = "exec"      // Proc describes the process after execve
	KindExit     Kind = "exit"      // Exit is set
	KindConnect  Kind = "connect"   // Net is set
	KindOpen     Kind = "open"      // File is set; the sensor reports watched paths only
	KindUnlink   Kind = "unlink"    // File is set
	KindChmod    Kind = "chmod"     // File is set, File.Mode holds the new mode
	KindSignal   Kind = "signal"    // Signal is set
	KindOOMAdj   Kind = "oom_adj"   // OOMAdj is set
	KindSandbox  Kind = "sandbox"   // Sandbox is set (Landlock, no_new_privs)
	KindSweep    Kind = "sweep"     // Sweep is set: one process read many /proc/<pid> files
	KindCloudAPI Kind = "cloud_api" // Cloud is set
)

var kinds = map[Kind]bool{
	KindFork: true, KindExec: true, KindExit: true, KindConnect: true,
	KindOpen: true, KindUnlink: true, KindChmod: true, KindSignal: true,
	KindOOMAdj: true, KindSandbox: true, KindSweep: true, KindCloudAPI: true,
}

// Event is one normalised observation.
type Event struct {
	Time   time.Time `json:"time"`
	Kind   Kind      `json:"kind"`
	Sensor string    `json:"sensor,omitempty"` // ebpf, tetragon, falco, auditd, sysmon, cloudtrail, gcpaudit
	Host   Host      `json:"host"`

	Proc    *Process `json:"proc,omitempty"`
	Exit    *Exit    `json:"exit,omitempty"`
	Net     *Net     `json:"net,omitempty"`
	File    *File    `json:"file,omitempty"`
	Signal  *Signal  `json:"signal,omitempty"`
	OOMAdj  *OOMAdj  `json:"oom_adj,omitempty"`
	Sandbox *Sandbox `json:"sandbox,omitempty"`
	Sweep   *Sweep   `json:"sweep,omitempty"`
	Cloud   *Cloud   `json:"cloud,omitempty"`
}

// Host identifies the machine the event was seen on.
type Host struct {
	Name string `json:"name,omitempty"`
	ID   string `json:"id,omitempty"` // cloud instance id or machine-id
	IP   string `json:"ip,omitempty"`
	OS   string `json:"os,omitempty"` // linux, windows
}

// Key returns the most stable identifier available for the host.
func (h Host) Key() string {
	if h.ID != "" {
		return h.ID
	}
	return h.Name
}

// Process describes the acting process.
type Process struct {
	PID  uint32 `json:"pid"`
	PPID uint32 `json:"ppid,omitempty"`

	// UniqueID is the sensor's own process identity when it has one (Tetragon
	// exec_id, Sysmon ProcessGuid). ParentUniqueID is the same for the parent.
	UniqueID       string `json:"unique_id,omitempty"`
	ParentUniqueID string `json:"parent_unique_id,omitempty"`

	// Start is the process start time. With PID it separates reused PIDs.
	Start time.Time `json:"start,omitzero"`

	Comm string   `json:"comm,omitempty"`
	Exe  string   `json:"exe,omitempty"`
	Argv []string `json:"argv,omitempty"`
	// ArgvTruncated is set when the sensor could not capture all of argv.
	ArgvTruncated bool   `json:"argv_truncated,omitempty"`
	Cwd           string `json:"cwd,omitempty"`

	UID  *uint32 `json:"uid,omitempty"`
	EUID *uint32 `json:"euid,omitempty"`
	User string  `json:"user,omitempty"`
	TTY  *bool   `json:"tty,omitempty"` // controlling terminal present

	SID uint32 `json:"sid,omitempty"` // session id; equal to PID right after setsid
	// Stdio holds what file descriptors 0, 1 and 2 point at when the program
	// starts: pipe, socket, tty, null, file or "" (unknown). A machine-driven
	// shell has pipes or sockets where a person has a terminal.
	Stdio []string `json:"stdio,omitempty"`

	// EnvTags holds allow-listed marker variables only (for example
	// CLAUDECODE or STRIX_AGENT_ID). Whole environments are never collected:
	// they hold secrets.
	EnvTags map[string]string `json:"env_tags,omitempty"`

	Container *Container `json:"container,omitempty"`

	// Parent is filled by sensors that describe the parent inline (Tetragon,
	// Falco, Sysmon). It lets lineage recover ancestors whose own exec was
	// never seen.
	Parent *Process `json:"parent,omitempty"`
}

// Container describes the container the process runs in.
type Container struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name,omitempty"`
	Image string `json:"image,omitempty"`
	Pod   string `json:"pod,omitempty"`
	// Injected is true when the process entered the container from outside
	// (docker exec, kubectl exec): its parent is in another PID namespace.
	Injected *bool `json:"injected,omitempty"`
}

// Exit describes how a process ended.
type Exit struct {
	Code   int `json:"code"`
	Signal int `json:"signal,omitempty"`
}

// Failed reports whether the process ended with an error.
func (x Exit) Failed() bool { return x.Code != 0 || x.Signal != 0 }

// Net describes an outbound connection attempt.
type Net struct {
	Proto   string `json:"proto,omitempty"` // tcp, udp, raw
	DstIP   string `json:"dst_ip,omitempty"`
	DstPort uint16 `json:"dst_port,omitempty"`
	Domain  string `json:"domain,omitempty"` // from DNS or SNI when the sensor knows it
}

// File describes a file operation.
type File struct {
	Path  string `json:"path"`
	Write bool   `json:"write,omitempty"`
	// Create is set when the open could create the file (O_CREAT).
	Create bool `json:"create,omitempty"`
	// Mode is the permission mode for chmod events, including setuid (0o4000).
	Mode uint32 `json:"mode,omitempty"`
}

// Signal describes a signal sent by Proc.
type Signal struct {
	Number    int    `json:"number"`
	TargetPID uint32 `json:"target_pid"`
}

// OOMAdj describes a change of /proc/<pid>/oom_score_adj.
type OOMAdj struct {
	TargetPID uint32 `json:"target_pid"`
	Value     int    `json:"value"`
	Previous  *int   `json:"previous,omitempty"`
}

// Sandbox describes a process restricting itself.
type Sandbox struct {
	Mechanism string `json:"mechanism"` // landlock, no_new_privs
	Rules     int    `json:"rules,omitempty"`
}

// Sweep is an in-kernel aggregate: Proc opened the same /proc/<pid>/<File> for
// Targets distinct processes inside one second.
type Sweep struct {
	File    string `json:"file"` // environ, cmdline, status, oom_score_adj
	Targets int    `json:"targets"`
}

// Cloud describes one cloud control-plane call.
type Cloud struct {
	Provider   string `json:"provider"` // aws, gcp, azure
	Account    string `json:"account,omitempty"`
	Region     string `json:"region,omitempty"`
	Principal  string `json:"principal,omitempty"`
	Credential string `json:"credential,omitempty"` // access key id or service-account key name; never a secret
	SourceIP   string `json:"source_ip,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
	Service    string `json:"service,omitempty"`
	Action     string `json:"action,omitempty"`
	ErrorCode  string `json:"error_code,omitempty"`
	ReadOnly   *bool  `json:"read_only,omitempty"`
	Resource   string `json:"resource,omitempty"`
	EventID    string `json:"event_id,omitempty"`
	// ByService is set when a cloud service made the call for the principal.
	ByService bool `json:"by_service,omitempty"`
}

// Validate reports whether the event has the parts its kind needs.
func (e *Event) Validate() error {
	if e.Time.IsZero() {
		return errors.New("event: time is missing")
	}
	if !kinds[e.Kind] {
		return fmt.Errorf("event: unknown kind %q", e.Kind)
	}
	if e.Kind == KindCloudAPI {
		if e.Cloud == nil || e.Cloud.Action == "" {
			return errors.New("event: cloud_api needs cloud.action")
		}
		return nil
	}
	if e.Proc == nil {
		return fmt.Errorf("event: %s needs proc", e.Kind)
	}
	missing := false
	switch e.Kind {
	case KindExit:
		missing = e.Exit == nil
	case KindConnect:
		missing = e.Net == nil
	case KindOpen, KindUnlink, KindChmod:
		missing = e.File == nil
	case KindSignal:
		missing = e.Signal == nil
	case KindOOMAdj:
		missing = e.OOMAdj == nil
	case KindSandbox:
		missing = e.Sandbox == nil
	case KindSweep:
		missing = e.Sweep == nil
	}
	if missing {
		return fmt.Errorf("event: %s is missing its detail object", e.Kind)
	}
	return nil
}

// Name returns the program name: the basename of the executable, or comm, or
// argv[0], lower-cased and without a Windows ".exe" suffix.
func (p *Process) Name() string {
	if p == nil {
		return ""
	}
	n := p.Exe
	if n == "" {
		n = p.Comm
	}
	if n == "" && len(p.Argv) > 0 {
		n = p.Argv[0]
	}
	return BaseName(n)
}

// CommandLine joins argv with spaces. It is for display and matching, not for
// re-execution: quoting is lost.
func (p *Process) CommandLine() string {
	if p == nil {
		return ""
	}
	return strings.Join(p.Argv, " ")
}

// BaseName strips directories (either separator), a leading login-shell dash
// and a ".exe" suffix, and lower-cases the result.
func BaseName(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		path = path[i+1:]
	}
	path = strings.ToLower(strings.TrimPrefix(path, "-"))
	return strings.TrimSuffix(path, ".exe")
}

// Ptr returns a pointer to v. It keeps decoders and tests readable.
func Ptr[T any](v T) *T { return &v }
