package tetragon

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/theHabesa1/syscadence/internal/event"
)

// argument is one KprobeArgument. Exactly one member is set.
type argument struct {
	Label  string  `json:"label"`
	String *string `json:"string_arg"`
	Int    *number `json:"int_arg"`
	Uint   *number `json:"uint_arg"`
	Long   *number `json:"long_arg"`
	Size   *number `json:"size_arg"`
	File   *struct {
		Path string `json:"path"`
	} `json:"file_arg"`
	Path *struct {
		Path string `json:"path"`
	} `json:"path_arg"`
	Sock *struct {
		Family   string `json:"family"`
		Protocol string `json:"protocol"`
		Daddr    string `json:"daddr"`
		Dport    number `json:"dport"`
	} `json:"sock_arg"`
	Sockaddr *struct {
		Family string `json:"family"`
		Addr   string `json:"addr"`
		Port   number `json:"port"` // absent means zero
	} `json:"sockaddr_arg"`
}

func (a *argument) integer() (int64, bool) {
	if a == nil {
		return 0, false
	}
	for _, n := range []*number{a.Int, a.Uint, a.Long, a.Size} {
		if n != nil {
			return int64(*n), true
		}
	}
	return 0, false
}

// integerArg returns the integer with the given label. Without labels it is
// the integer at the given position among the integer arguments.
func (b *body) integerArg(label string, position int) (int64, bool) {
	for i := range b.Args {
		if b.Args[i].Label == label {
			return b.Args[i].integer()
		}
	}
	for i := range b.Args {
		v, ok := b.Args[i].integer()
		if !ok || b.Args[i].Label != "" {
			continue
		}
		if position == 0 {
			return v, true
		}
		position--
	}
	return 0, false
}

func (b *body) path() string {
	for _, a := range b.Args {
		if a.File != nil {
			return clip(a.File.Path, maxPath)
		}
		if a.Path != nil {
			return clip(a.Path.Path, maxPath)
		}
	}
	return ""
}

// failed reports whether the policy asked for the return value and it was an
// error. Without a return value the attempt counts.
func (b *body) failed() bool {
	v, ok := b.Return.integer()
	return ok && int32(v) < 0
}

// Values from include/uapi/asm-generic/fcntl.h and include/linux/fs.h. They are
// the same on amd64 and arm64.
const (
	openAccessMode = 0o3
	openCreate     = 0o100
	mayWrite       = 0x2
	atFDCWD        = -100
	atRemoveDir    = 0x200
)

// hook fills e from a kprobe or LSM event and reports whether it is of interest.
func hook(e *event.Event, b *body, m *image) bool {
	name := b.FunctionName
	// Syscall hooks carry the prefix of the architecture: __x64_sys_setsid.
	if i := strings.Index(name, "sys_"); i > 0 {
		name = name[i:]
	}
	if b.failed() {
		return false
	}
	switch name {
	case "security_socket_connect", "socket_connect", "tcp_connect":
		return connect(e, b)
	case "security_file_open", "file_open":
		path := b.path()
		if path == "" {
			return false
		}
		flags, _ := b.integerArg("f_flags", 0)
		e.Kind = event.KindOpen
		e.File = &event.File{Path: path, Write: flags&openAccessMode != 0, Create: flags&openCreate != 0}
	case "security_file_permission":
		path := b.path()
		mask, ok := b.integerArg("mask", 0)
		if path == "" || !ok {
			return false
		}
		e.Kind = event.KindOpen
		e.File = &event.File{Path: path, Write: mask&mayWrite != 0}
	case "security_path_chmod", "path_chmod":
		path := b.path()
		mode, ok := b.integerArg("mode", 0)
		if path == "" || !ok {
			return false
		}
		e.Kind = event.KindChmod
		e.File = &event.File{Path: path, Mode: uint32(mode) & 0o7777}
	case "sys_unlinkat":
		return unlink(e, b)
	case "security_task_kill", "task_kill":
		target, ok1 := b.integerArg("target", 0)
		number, ok2 := b.integerArg("sig", 1)
		if !ok1 || !ok2 || target <= 0 || target > invalidUID || number <= 0 || number > 64 {
			return false
		}
		e.Kind = event.KindSignal
		e.Signal = &event.Signal{Number: int(number), TargetPID: uint32(target)}
	case "sys_landlock_restrict_self":
		e.Kind = event.KindSandbox
		e.Sandbox = &event.Sandbox{Mechanism: "landlock"}
	case "sys_setsid":
		// There is no event for this. The new session id shows up as SID on
		// later events of the process and its children.
		if m != nil {
			m.sid = m.pid
		}
		return false
	default:
		return false
	}
	return true
}

func connect(e *event.Event, b *body) bool {
	n := &event.Net{}
	addr, port := "", number(0)
	for _, a := range b.Args {
		if s := a.Sock; s != nil {
			n.Proto = proto(s.Protocol)
			if addr == "" && b.FunctionName == "tcp_connect" {
				addr, port, n.Proto = s.Daddr, s.Dport, "tcp"
			}
		}
		if s := a.Sockaddr; s != nil {
			addr, port = s.Addr, s.Port
		}
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || port < 0 || port > 65535 {
		return false // a Unix socket, or an address family we do not follow
	}
	n.DstIP, n.DstPort = ip.Unmap().String(), uint16(port)
	e.Kind, e.Net = event.KindConnect, n
	return true
}

func proto(name string) string {
	switch p := strings.ToLower(strings.TrimPrefix(name, "IPPROTO_")); p {
	case "tcp", "udp", "raw":
		return p
	}
	return ""
}

func unlink(e *event.Event, b *body) bool {
	path := ""
	for _, a := range b.Args {
		if a.String != nil {
			path = clip(*a.String, maxPath)
			break
		}
	}
	if flags, _ := b.integerArg("flag", 1); path == "" || flags&atRemoveDir != 0 {
		return false
	}
	if !strings.HasPrefix(path, "/") {
		// A relative path means something only together with its directory.
		dir, ok := b.integerArg("dfd", 0)
		if !ok || int32(dir) != atFDCWD || e.Proc.Cwd == "" {
			return false
		}
		path = strings.TrimSuffix(e.Proc.Cwd, "/") + "/" + path
	}
	e.Kind, e.File = event.KindUnlink, &event.File{Path: path}
	return true
}

// tracepoint fills e from a tracepoint event. oom:oom_score_adj_update has the
// fields pid, comm and oom_score_adj (include/trace/events/oom.h); the policy
// asks for the two numbers in that order. The old value is not part of it.
func tracepoint(e *event.Event, b *body) bool {
	if b.Subsys != "oom" || b.Event != "oom_score_adj_update" {
		return false
	}
	target, ok1 := b.integerArg("pid", 0)
	value, ok2 := b.integerArg("oom_score_adj", 1)
	if !ok1 || !ok2 || target <= 0 || target > invalidUID || value < -1000 || value > 1000 {
		return false
	}
	e.Kind = event.KindOOMAdj
	e.OOMAdj = &event.OOMAdj{TargetPID: uint32(target), Value: int(value)}
	return true
}

// signalNumber maps the names Tetragon writes to numbers. They are the same on
// amd64 and arm64.
func signalNumber(name string) int {
	if n, ok := signals[name]; ok {
		return n
	}
	n, err := strconv.Atoi(name)
	if err != nil || n < 0 || n > 64 {
		return 0
	}
	return n
}

var signals = map[string]int{
	"SIGHUP": 1, "SIGINT": 2, "SIGQUIT": 3, "SIGILL": 4, "SIGTRAP": 5, "SIGABRT": 6, "SIGBUS": 7,
	"SIGFPE": 8, "SIGKILL": 9, "SIGUSR1": 10, "SIGSEGV": 11, "SIGUSR2": 12, "SIGPIPE": 13,
	"SIGALRM": 14, "SIGTERM": 15, "SIGSTKFLT": 16, "SIGCHLD": 17, "SIGCONT": 18, "SIGSTOP": 19,
	"SIGTSTP": 20, "SIGTTIN": 21, "SIGTTOU": 22, "SIGURG": 23, "SIGXCPU": 24, "SIGXFSZ": 25,
	"SIGVTALRM": 26, "SIGPROF": 27, "SIGWINCH": 28, "SIGIO": 29, "SIGPWR": 30, "SIGSYS": 31,
}
