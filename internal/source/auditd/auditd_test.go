package auditd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source"
)

func decode(t *testing.T, d source.Decoder, lines ...string) []event.Event {
	t.Helper()
	var out []event.Event
	for _, l := range lines {
		ev, err := d.Decode([]byte(l))
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		out = append(out, ev...)
	}
	return out
}

func TestSample(t *testing.T) {
	data, err := os.ReadFile("testdata/audit.log")
	if err != nil {
		t.Fatal(err)
	}
	var events []event.Event
	err = source.Read(context.Background(), bytes.NewReader(data), New(),
		func(e event.Event) { events = append(events, e) },
		func(line int, err error) { t.Errorf("line %d: %v", line, err) })
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		pid    uint32
		kind   event.Kind
		detail string
	}
	var got []row
	for i := range events {
		e := &events[i]
		if err := e.Validate(); err != nil {
			t.Errorf("event %d: %v", i, err)
		}
		var detail any
		switch e.Kind {
		case event.KindExec:
			detail = e.Proc.Argv
		case event.KindExit:
			detail = e.Exit
		case event.KindConnect:
			detail = e.Net
		case event.KindSignal:
			detail = e.Signal
		case event.KindSandbox:
			detail = e.Sandbox
		default:
			detail = e.File
		}
		b, _ := json.Marshal(detail)
		got = append(got, row{e.Proc.PID, e.Kind, string(b)})
	}
	want := []row{
		// The records of these two are mixed, and the child's call is complete
		// first. The parent must still come out first.
		{4101, event.KindExec, `["sh","-c","id; ls -la /srv \"two words\""]`},
		{4102, event.KindExec, `["ls","-la","/srv","two words"]`},
		{4102, event.KindExit, `{"code":2}`},
		{4110, event.KindConnect, `{"dst_ip":"198.51.100.20","dst_port":443}`},
		{4110, event.KindConnect, `{"dst_ip":"2001:db8::5","dst_port":80}`},
		{4120, event.KindOpen, `{"path":"/etc/shadow"}`},
		{4120, event.KindOpen, `{"path":"/tmp/i12out_5f0c9a77.txt","write":true,"create":true}`},
		{4120, event.KindChmod, `{"path":"/var/tmp/x/sh","mode":2541}`},
		{4120, event.KindUnlink, `{"path":"/tmp/c_19ab.txt"}`},
		{4120, event.KindSignal, `{"number":9,"target_pid":4102}`},
		{4120, event.KindSandbox, `{"mechanism":"landlock"}`},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("events\n got %v\nwant %v", got, want)
	}

	sh := events[0].Proc
	if sh.PPID != 900 || sh.Exe != "/usr/bin/dash" || sh.Comm != "sh" || sh.Cwd != "/var/www/html" || *sh.UID != 33 || *sh.EUID != 33 {
		t.Errorf("process %+v", sh)
	}
	if sh.TTY == nil || *sh.TTY {
		t.Errorf("tty=(none) means no terminal, got %v", sh.TTY)
	}
	if tty := events[5].Proc.TTY; tty == nil || !*tty {
		t.Errorf("tty=pts0 means a terminal, got %v", tty)
	}
	if sh.Stdio != nil || sh.Container != nil || !sh.Start.IsZero() || sh.Parent != nil {
		t.Errorf("audit logs do not say this: %+v", sh)
	}
	if ms := events[2].Time.UnixMilli() % 1000; ms != 20 {
		t.Errorf("time lost its milliseconds: %v", events[2].Time)
	}
}

const (
	head    = "msg=audit(1793696400.123:77): "
	syscall = "type=SYSCALL " + head + "arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=50 uid=0 euid=0 tty=(none) comm=\"sh\" exe=\"/bin/sh\""
	eoe     = "type=EOE " + head
)

func TestExecArguments(t *testing.T) {
	long := strings.Repeat("echo part; ", 1500)
	h := strings.ToUpper(hex.EncodeToString([]byte(long)))
	tests := map[string]struct {
		records   []string
		want      []string
		truncated bool
	}{
		"plain and hex": {[]string{`argc=3 a0="bash" a1="-c" a2=6964202D756E`}, []string{"bash", "-c", "id -un"}, false},
		"looks like hex but is quoted": {
			[]string{`argc=2 a0="echo" a1="CAFE"`}, []string{"echo", "CAFE"}, false,
		},
		"empty argument": {[]string{`argc=3 a0="x" a1="" a2="y"`}, []string{"x", "", "y"}, false},
		"split over records": {
			[]string{
				`argc=4 a0="sh" a1="-c" a2_len=33000 a2[0]=` + h[:7000],
				`a2[1]=` + h[7000:14000] + ` a2[2]=` + h[14000:20000],
				`a2[3]=` + h[20000:] + ` a3="tail"`,
			},
			[]string{"sh", "-c", long, "tail"}, false,
		},
		"argument lost": {[]string{`argc=3 a0="sh" a2="x"`}, []string{"sh", "", "x"}, true},
		"end lost":      {[]string{`argc=9 a0="sh"`}, []string{"sh"}, true},
		"part of an earlier argument comes late": {
			[]string{`argc=3 a0="sh" a1[0]="a" a2="b"`, `a1[1]="c"`}, []string{"sh", "ac", "b"}, false,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			lines := []string{syscall}
			for _, r := range tt.records {
				lines = append(lines, "type=EXECVE "+head+r)
			}
			ev := decode(t, New(), append(lines, eoe)...)
			if len(ev) != 1 {
				t.Fatalf("%d events", len(ev))
			}
			if p := ev[0].Proc; !slices.Equal(p.Argv, tt.want) || p.ArgvTruncated != tt.truncated {
				t.Errorf("got %.200q, truncated %v\nwant %.200q", p.Argv, p.ArgvTruncated, tt.want)
			}
		})
	}
	// Without EXECVE the process title is the next best source.
	ev := decode(t, New(), syscall, "type=PROCTITLE "+head+"proctitle=7368002D63006964202D756E")
	if len(ev) != 1 || !slices.Equal(ev[0].Proc.Argv, []string{"sh", "-c", "id -un"}) {
		t.Errorf("from the title: %+v", ev)
	}
}

func TestExecArgumentLimits(t *testing.T) {
	var many strings.Builder
	many.WriteString("argc=100000")
	for i := range 3000 {
		fmt.Fprintf(&many, ` a%d="x"`, i)
	}
	big := `argc=2 a0="sh" a1=` + strings.Repeat("41", 30000)
	d := New()
	ev := decode(t, d, syscall, "type=EXECVE "+head+many.String(), "type=EXECVE "+head+`a9999999="x"`, eoe)
	if p := ev[0].Proc; len(p.Argv) != maxArgs || !p.ArgvTruncated {
		t.Errorf("%d arguments, truncated %v", len(p.Argv), p.ArgvTruncated)
	}
	lines := []string{syscall}
	for range 5 {
		lines = append(lines, "type=EXECVE "+head+big)
	}
	ev = decode(t, New(), append(lines, eoe)...)
	if p := ev[0].Proc; len(p.Argv[1]) > maxArgBytes || !p.ArgvTruncated {
		t.Errorf("%d bytes, truncated %v", len(p.Argv[1]), p.ArgvTruncated)
	}
	if _, err := d.Decode(bytes.Repeat([]byte("type=EXECVE "), maxLine)); err == nil {
		t.Error("an oversized line was accepted")
	}
}

func exec(sec, serial, pid int) string {
	s := strings.Replace(syscall, "1793696400.123:77", fmt.Sprintf("%d.000:%d", 1793696400+sec, serial), 1)
	return strings.Replace(s, " pid=50", fmt.Sprintf(" pid=%d", pid), 1)
}

func endOf(sec, serial int) string {
	return fmt.Sprintf("type=EOE msg=audit(%d.000:%d): ", 1793696400+sec, serial)
}

func TestMissingEndOfEvent(t *testing.T) {
	d := New()
	if ev := decode(t, d, exec(0, 1, 10), exec(1, 2, 11)); len(ev) != 0 {
		t.Fatalf("released too early: %+v", ev)
	}
	ev := decode(t, d, exec(3, 3, 12))
	if len(ev) != 1 || ev[0].Proc.PID != 10 {
		t.Fatalf("after two seconds: %+v", ev)
	}
	rest := d.Flush()
	if len(rest) != 2 || rest[0].Proc.PID != 11 || rest[1].Proc.PID != 12 {
		t.Errorf("flush: %+v", rest)
	}
	if again := d.Flush(); len(again) != 0 {
		t.Errorf("second flush: %+v", again)
	}
	// A late record of a finished event must not start a new one.
	if ev := decode(t, d, strings.Replace(eoe, "1793696400.123:77", "1793696400.000:1", 1)); len(ev) != 0 || len(d.Flush()) != 0 {
		t.Error("a late record created an event")
	}
}

// A connect that waited a minute is logged with the time it began. Its records
// must still be joined.
func TestSlowCallIsNotReleasedEarly(t *testing.T) {
	d := New()
	if ev := decode(t, d, exec(60, 1, 10), endOf(60, 1)); len(ev) != 1 {
		t.Fatalf("the first call: %+v", ev)
	}
	slow := strings.Replace(syscall, "syscall=59", "syscall=42", 1)
	if ev := decode(t, d, slow); len(ev) != 0 {
		t.Fatalf("released before its address arrived: %+v", ev)
	}
	ev := decode(t, d, "type=SOCKADDR "+head+"saddr=02000050C0000207", eoe)
	if len(ev) != 1 || ev[0].Kind != event.KindConnect || ev[0].Net.DstIP != "192.0.2.7" {
		t.Errorf("got %+v", ev)
	}
}

// A finished call waits for one that began to be logged earlier, but not longer
// than the time limit.
func TestFinishedCallsKeepTheirOrder(t *testing.T) {
	d := New()
	if ev := decode(t, d, exec(0, 1, 10), exec(0, 2, 11), endOf(0, 2)); len(ev) != 0 {
		t.Fatalf("the later call overtook the earlier one: %+v", ev)
	}
	ev := decode(t, d, endOf(0, 1))
	if len(ev) != 2 || ev[0].Proc.PID != 10 || ev[1].Proc.PID != 11 {
		t.Fatalf("order: %+v", ev)
	}
	decode(t, d, exec(1, 3, 12), exec(1, 4, 13), endOf(1, 4))
	ev = decode(t, d, exec(4, 5, 14))
	if len(ev) != 2 || ev[0].Proc.PID != 12 || ev[1].Proc.PID != 13 {
		t.Errorf("a lost end of event blocks the queue: %+v", ev)
	}
}

func TestWaitingEventsAreBounded(t *testing.T) {
	d := New().(*decoder)
	released := 0
	for i := range 3 * maxPending {
		released += len(decode(t, d, exec(0, i, i+1)))
	}
	if len(d.pending) != maxPending || d.order.Len() != maxPending || released != 2*maxPending {
		t.Errorf("%d waiting, %d released", len(d.pending), released)
	}
}

func TestOtherForms(t *testing.T) {
	// The kernel log uses numbers and has no "msg=".
	r := strings.NewReplacer("type=SYSCALL msg=", "Dec 23 10:00:00 web kernel: audit: type=1300 ", "type=EOE msg=", "audit: type=1320 ")
	if ev := decode(t, New(), r.Replace(syscall), r.Replace(eoe)); len(ev) != 1 || ev[0].Kind != event.KindExec {
		t.Errorf("kernel log: %+v", ev)
	}
	// name_format and log_format=ENRICHED add a node and names.
	rich := "node=db-01.example.com " + syscall + "\x1dARCH=x86_64 SYSCALL=execve AUID=\"unset\" UID=\"root\" GID=\"root\""
	ev := decode(t, New(), rich, "node=db-01.example.com "+eoe)
	if len(ev) != 1 || ev[0].Host.Name != "db-01.example.com" || ev[0].Proc.User != "root" {
		t.Errorf("enriched: %+v", ev)
	}
	// Equal serials of two machines are two events.
	d := New()
	decode(t, d, "node=a "+syscall, "node=b "+syscall)
	if got := d.Flush(); len(got) != 2 {
		t.Errorf("two nodes gave %d events", len(got))
	}
	// Another architecture works when the log names the call.
	s390 := strings.Replace(syscall, "arch=c000003e syscall=59", "arch=80000016 syscall=11", 1)
	if ev := decode(t, New(), s390, eoe); len(ev) != 0 {
		t.Errorf("guessed a call: %+v", ev)
	}
	if ev := decode(t, New(), s390+"\x1dSYSCALL=execve", eoe); len(ev) != 1 {
		t.Errorf("named call: %+v", ev)
	}
	arm := strings.Replace(syscall, "arch=c000003e syscall=59", "arch=c00000b7 syscall=221", 1)
	if ev := decode(t, New(), arm, eoe); len(ev) != 1 || ev[0].Kind != event.KindExec {
		t.Errorf("arm64: %+v", ev)
	}
}

func TestIgnored(t *testing.T) {
	call := func(nr, args, extra string) []string {
		s := strings.Replace(syscall, "syscall=59", "syscall="+nr, 1)
		s = strings.Replace(s, "a0=0 a1=0 a2=0", args, 1)
		return []string{s, extra, eoe}
	}
	path := "type=PATH " + head
	tests := map[string][]string{
		"failed exec":           {strings.Replace(syscall, "success=yes", "success=no", 1), eoe},
		"unix socket":           call("42", "a0=1", "type=SOCKADDR "+head+"saddr=01002F72756E2F61"),
		"short address":         call("42", "a0=1", "type=SOCKADDR "+head+"saddr=0200"),
		"address is not hex":    call("42", "a0=1", "type=SOCKADDR "+head+"saddr=02zz0050C0000207"),
		"cut IPv6 address":      call("42", "a0=1", "type=SOCKADDR "+head+"saddr=0A0000500000000020010DB8"),
		"open without a name":   call("257", "a0=ffffff9c a1=0 a2=0", path+"item=0 name=(null) nametype=NORMAL"),
		"relative to a handle":  call("257", "a0=5 a1=0 a2=0", path+`item=0 name="x" nametype=NORMAL`),
		"directory removed":     call("263", "a0=ffffff9c a1=0 a2=200", path+`item=1 name="/tmp/d" nametype=DELETE`),
		"signal zero":           call("62", "a0=5 a1=0 a2=0", eoe),
		"a call we do not know": call("1", "a0=5 a1=0 a2=0", eoe),
		"no pid":                {strings.Replace(syscall, " pid=50", "", 1), eoe},
		"no SYSCALL record":     {"type=EXECVE " + head + `argc=1 a0="sh"`, eoe},
	}
	for name, lines := range tests {
		t.Run(name, func(t *testing.T) {
			d := New()
			if ev := append(decode(t, d, lines...), d.Flush()...); len(ev) != 0 {
				t.Errorf("got %+v", ev)
			}
		})
	}
}

// creat(2) takes a path as its first argument, not a directory.
func TestCreatRelativePath(t *testing.T) {
	s := strings.Replace(syscall, "syscall=59", "syscall=85", 1)
	s = strings.Replace(s, "a0=0", "a0=7ffc1234", 1)
	ev := decode(t, New(), s, "type=CWD "+head+`cwd="/tmp"`, "type=PATH "+head+`item=1 name="../tmp/a" nametype=CREATE`, eoe)
	if len(ev) != 1 || *ev[0].File != (event.File{Path: "/tmp/a", Write: true, Create: true}) {
		t.Errorf("got %+v", ev)
	}
}

func TestMalformed(t *testing.T) {
	for name, l := range map[string]string{
		"empty type":     "type=",
		"no stamp":       "type=SYSCALL secret-value",
		"bad serial":     "type=SYSCALL msg=audit(1793696400.123:x): a=1",
		"bad time":       "type=SYSCALL msg=audit(x.123:1): a=1",
		"negative time":  "type=SYSCALL msg=audit(-5.123:1): a=1",
		"huge time":      "type=SYSCALL msg=audit(99999999999999.123:1): a=1",
		"other log line": "Dec 23 10:00:00 web sshd[1]: password secret-value",
	} {
		t.Run(name, func(t *testing.T) {
			ev, err := New().Decode([]byte(l))
			if err == nil {
				t.Fatalf("no error, events %+v", ev)
			}
			if strings.Contains(err.Error(), "secret-value") {
				t.Errorf("the error repeats the input: %v", err)
			}
		})
	}
}

func TestEachField(t *testing.T) {
	got := map[string]string{}
	eachField(`  word a=1 b="x y" c= d="open e=2 =f g`, func(k, v string) { got[k] = v })
	want := map[string]string{"a": "1", "b": `"x y"`, "c": "", "d": `"open`, "e": "2", "": "f"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func FuzzDecode(f *testing.F) {
	data, err := os.ReadFile("testdata/audit.log")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte(syscall + "\ntype=EXECVE " + head + `argc=-1 a0[0]=41 a1="b" a0[1]=4 a]=1 a[=2` + "\n" + eoe))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := New()
		var events []event.Event
		for l := range bytes.Lines(b) {
			ev, err := d.Decode(bytes.TrimRight(l, "\n"))
			if err == nil {
				events = append(events, ev...)
			}
		}
		for _, e := range append(events, d.Flush()...) {
			if err := e.Validate(); err != nil {
				t.Errorf("invalid event: %v", err)
			}
			if _, err := json.Marshal(e); err != nil {
				t.Errorf("cannot be written: %v", err)
			}
		}
	})
}
