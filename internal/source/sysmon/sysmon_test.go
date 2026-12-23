package sysmon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source"
)

func TestSample(t *testing.T) {
	data, err := os.ReadFile("testdata/sysmon.log")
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
	var got []string
	for i := range events {
		e := &events[i]
		if err := e.Validate(); err != nil {
			t.Errorf("event %d: %v", i, err)
		}
		var detail any = e.Proc.Argv
		switch {
		case e.Net != nil:
			detail = e.Net
		case e.File != nil:
			detail = e.File
		case e.Exit != nil:
			detail = e.Exit
		}
		b, _ := json.Marshal(detail)
		got = append(got, fmt.Sprintf("%d %s %s", e.Proc.PID, e.Kind, b))
	}
	// Accepted connections, loaded libraries and other log lines are left out.
	want := []string{
		`5120 exec ["C:\\Windows\\System32\\cmd.exe","/d","/s","/c","whoami /all \u0026 ipconfig"]`,
		`5132 exec ["whoami","/all"]`,
		`5132 exit {"code":0}`,
		`5200 exec ["powershell.exe","-NoProfile","-Command","Get-ChildItem 'C:\\Users\\Public' | Select-Object Name"]`,
		`5200 connect {"proto":"tcp","dst_ip":"198.51.100.20","dst_port":443}`,
		`5200 connect {"domain":"api.anthropic.com"}`,
		`5200 open {"path":"C:\\Windows\\Temp\\out_5f0c.txt","write":true,"create":true}`,
		`5200 unlink {"path":"C:\\Windows\\Temp\\out_5f0c.txt"}`,
		`7001 exec ["sh","-c","id; exec python3 -c \"print(1)\""]`,
		`7001 exec ["python3","-c","print(1)` + "\uFFFD" + `[0m"]`,
		`7010 exec ["curl","-s","https://198.51.100.20/"]`,
		`7010 connect {"proto":"tcp","dst_ip":"2001:db8::5","dst_port":443}`,
		`7001 open {"path":"/tmp/i12out_5f0c9a77.txt","write":true,"create":true}`,
		`7001 exit {"code":0}`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("events\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}

	cmd, whoami := events[0], events[1].Proc
	if cmd.Host != (event.Host{Name: "WS-07.example.com", OS: "windows"}) {
		t.Errorf("host %+v", cmd.Host)
	}
	if p := cmd.Proc; p.ParentUniqueID != "" || p.PPID != 1500 || p.Parent.Name() != "w3wp" ||
		!slices.Equal(p.Parent.Argv, []string{"w3wp.exe", "-ap", "DefaultAppPool"}) {
		t.Errorf("parent %+v", p.Parent)
	}
	if whoami.ParentUniqueID != cmd.Proc.UniqueID || whoami.UniqueID == "" || whoami.Parent.UniqueID != cmd.Proc.UniqueID {
		t.Errorf("the GUIDs do not link child and parent: %+v", whoami)
	}
	if events[2].Proc.UniqueID != whoami.UniqueID {
		t.Error("the exit does not name the process that started")
	}
	if whoami.User != `EXAMPLE\svc-web` || whoami.Cwd != `C:\inetpub\wwwroot\` {
		t.Errorf("user or directory: %+v", whoami)
	}
	if whoami.TTY != nil || whoami.Stdio != nil || whoami.UID != nil || whoami.Container != nil {
		t.Errorf("Sysmon does not say this: %+v", whoami)
	}
	if want := time.Date(2026, 11, 3, 9, 0, 0, 200e6, time.UTC); !whoami.Start.Equal(want) || !events[1].Time.Equal(want) {
		t.Errorf("start %v, time %v", whoami.Start, events[1].Time)
	}

	sh, python, curl := events[8], events[9], events[10]
	if sh.Host.OS != "linux" || sh.Proc.Parent != nil {
		t.Errorf("a dash is not a parent: %+v", sh.Proc.Parent)
	}
	if python.Proc.UniqueID != sh.Proc.UniqueID {
		t.Error("one Linux process has two identities after its second exec")
	}
	if !python.Time.After(sh.Time) || !python.Proc.Start.Equal(sh.Proc.Start) {
		t.Errorf("times: %v then %v", sh.Time, python.Time)
	}
	if curl.Proc.ParentUniqueID != sh.Proc.UniqueID || events[13].Proc.UniqueID != sh.Proc.UniqueID {
		t.Error("a later GUID was not translated in the child or in the exit")
	}
}

func eventXML(id string, fields map[string]string) string {
	all := map[string]string{"UtcTime": "2026-11-03 09:00:00.123", "ProcessId": "10", "ProcessGuid": "{A1B2C3D4-0000-0000-0100-000000000900}"}
	for k, v := range fields {
		all[k] = v
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<Event><System><Provider Name='Linux-Sysmon'/><EventID>%s</EventID><Computer>h</Computer></System><EventData>", id)
	for k, v := range all {
		fmt.Fprintf(&b, "<Data Name='%s'>%s</Data>", k, v)
	}
	return b.String() + "</EventData></Event>"
}

// A reused PID has another start time and must not inherit the identity.
func TestReusedPIDIsNewProcess(t *testing.T) {
	d := New()
	ids := map[string]bool{}
	for i, start := range []string{"2026-11-03 09:00:00.123", "2026-11-03 09:30:00.000"} {
		ev, err := d.Decode([]byte(eventXML("1", map[string]string{
			"UtcTime": start, "ProcessGuid": fmt.Sprintf("{a1b2c3d4-0000-0000-000%d-000000000900}", i+1),
		})))
		if err != nil || len(ev) != 1 {
			t.Fatalf("%v, %v", ev, err)
		}
		ids[ev[0].Proc.UniqueID] = true
	}
	if len(ids) != 2 {
		t.Errorf("identities: %v", ids)
	}
}

func TestIgnored(t *testing.T) {
	tests := map[string]string{
		"no event":            "Dec 23 10:00:00 web sshd[1]: Accepted publickey",
		"another element":     "<Events><EventID>1</EventID></Events>",
		"another provider":    strings.Replace(eventXML("1", nil), "Linux-Sysmon", "Microsoft-Windows-Security-Auditing", 1),
		"state change":        eventXML("4", nil),
		"no process":          eventXML("1", map[string]string{"ProcessId": "-"}),
		"no time":             eventXML("1", map[string]string{"UtcTime": "-"}),
		"accepted connection": eventXML("3", map[string]string{"Initiated": "false", "DestinationIp": "192.0.2.1", "DestinationPort": "9"}),
		"address is a name":   eventXML("3", map[string]string{"Initiated": "true", "DestinationIp": "example.com", "DestinationPort": "9"}),
		"port out of range":   eventXML("3", map[string]string{"Initiated": "true", "DestinationIp": "192.0.2.1", "DestinationPort": "70000"}),
		"file without a name": eventXML("11", nil),
		"lookup without name": eventXML("22", map[string]string{"QueryName": "-"}),
	}
	for name, l := range tests {
		t.Run(name, func(t *testing.T) {
			if ev, err := New().Decode([]byte(l)); err != nil || len(ev) != 0 {
				t.Errorf("got %+v, error %v", ev, err)
			}
		})
	}
}

func TestUnknownGUID(t *testing.T) {
	for _, g := range []string{"", "-", "{00000000-0000-0000-0000-000000000000}", "{1}"} {
		if got := guid(g); got != "" {
			t.Errorf("guid(%q) = %q", g, got)
		}
	}
}

func TestMalformed(t *testing.T) {
	ok := eventXML("1", map[string]string{"CommandLine": "secret-value"})
	tests := map[string]struct {
		line string
		want error
	}{
		"cut by syslog":     {ok[:len(ok)-30], errCut},
		"broken tags":       {strings.Replace(ok, "</System>", "</Sys>", 1), errXML},
		"attribute":         {strings.Replace(ok, "Name='CommandLine'", "Name=secret-value", 1), errXML},
		"unknown entity":    {strings.Replace(ok, "secret-value", "&secret-value;", 1), errXML},
		"external entity":   {`<Event><!DOCTYPE x [<!ENTITY e SYSTEM "file:///secret-value">]><a>&e;</a></Event>`, errDTD},
		"too deep":          {"<Event>" + strings.Repeat("<a>", 5000) + strings.Repeat("</a>", 5000) + "</Event>", errDeep},
		"too many fields":   {strings.Replace(ok, "<EventData>", "<EventData>"+manyFields(500), 1), errDeep},
		"a second encoding": {`<Event><?xml version="1.0" encoding="secret-value"?></Event>`, errXML},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ev, err := New().Decode([]byte(tt.line))
			if err != tt.want {
				t.Fatalf("error %v, want %v; events %+v", err, tt.want, ev)
			}
		})
	}
}

func manyFields(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "<Data Name='f%d'>x</Data>", i)
	}
	return b.String()
}

// Characters that XML forbids must not hide a process.
func TestForbiddenCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"a&#27;b": "a\uFFFDb", "a&#x1B;b": "a\uFFFDb", "a\x1bb": "a\uFFFDb", "a\xffb": "a\uFFFDb",
		"a&#0;b": "a\uFFFDb", "a&#xD800;b": "a\uFFFDb", "a&#x99999999;b": "a\uFFFDb", "a&#9999999999;b": "a\uFFFDb", "a&#zz;b": "", "a&#65;b": "aAb", "a&amp;#27;b": "a&#27;b",
		"a&#x1F600;b": "a\U0001F600b",
	} {
		ev, err := New().Decode([]byte(eventXML("1", map[string]string{"CommandLine": in})))
		if want == "" {
			if err != errXML {
				t.Errorf("%q: error %v", in, err)
			}
			continue
		}
		if err != nil || len(ev) != 1 || ev[0].Proc.Argv[0] != want {
			t.Errorf("%q: %+v, error %v", in, ev, err)
		}
	}
}

func TestRecentIsBounded(t *testing.T) {
	r := newRecent[int]()
	for i := range 5 * recentSize {
		r.put(fmt.Sprint(i), i)
		if _, ok := r.get("0"); !ok {
			t.Fatalf("an entry in use was dropped at %d", i)
		}
	}
	if n := len(r.young) + len(r.old); n > 2*recentSize {
		t.Errorf("%d entries", n)
	}
	if _, ok := r.get("1"); ok {
		t.Error("an unused entry stayed")
	}
}

func FuzzDecode(f *testing.F) {
	data, err := os.ReadFile("testdata/sysmon.log")
	if err != nil {
		f.Fatal(err)
	}
	for l := range bytes.Lines(data) {
		f.Add(l)
	}
	f.Add([]byte(eventXML("1", map[string]string{"CommandLine": `"a\\" /c &#27; "`})))
	f.Fuzz(func(t *testing.T, b []byte) {
		events, err := New().Decode(b)
		if err != nil {
			return
		}
		for i := range events {
			if err := events[i].Validate(); err != nil {
				t.Errorf("invalid event: %v", err)
			}
			if n := len(events[i].Proc.Argv); n > maxArgs+1 {
				t.Errorf("%d arguments", n)
			}
		}
	})
}
