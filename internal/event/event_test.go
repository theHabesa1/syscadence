package event

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBaseName(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/Nmap": "nmap", `C:\Windows\System32\cmd.exe`: "cmd", "-bash": "bash", "": "", "/": "", "a.exe.exe": "a.exe",
	} {
		if got := BaseName(in); got != want {
			t.Errorf("BaseName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidate(t *testing.T) {
	now := time.Now()
	p := &Process{PID: 1}
	for name, c := range map[string]struct {
		e  Event
		ok bool
	}{
		"no time":      {Event{Kind: KindExec, Proc: p}, false},
		"unknown kind": {Event{Time: now, Kind: "x", Proc: p}, false},
		"no process":   {Event{Time: now, Kind: KindExec}, false},
		"exec":         {Event{Time: now, Kind: KindExec, Proc: p}, true},
		"exit":         {Event{Time: now, Kind: KindExit, Proc: p}, false},
		"open":         {Event{Time: now, Kind: KindOpen, Proc: p, File: &File{Path: "/a"}}, true},
		"cloud":        {Event{Time: now, Kind: KindCloudAPI, Cloud: &Cloud{Action: "ListUsers"}}, true},
		"cloud empty":  {Event{Time: now, Kind: KindCloudAPI, Cloud: &Cloud{}}, false},
	} {
		if err := c.e.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	for k := range kinds {
		e := Event{Time: now, Kind: k, Proc: p}
		if k != KindFork && k != KindExec && e.Validate() == nil {
			t.Errorf("%s without its detail object is accepted", k)
		}
	}
}

// Unknown must stay different from zero: uid 0 is root.
func TestUnknownIsNotZero(t *testing.T) {
	raw, _ := json.Marshal(Event{Time: time.Unix(0, 0).UTC(), Kind: KindExec, Proc: &Process{PID: 5}})
	for _, f := range []string{"uid", "tty", "start", "container", "exit"} {
		if strings.Contains(string(raw), `"`+f+`"`) {
			t.Errorf("unknown %s is written out: %s", f, raw)
		}
	}
	raw, _ = json.Marshal(Process{PID: 5, UID: Ptr(uint32(0)), TTY: Ptr(false)})
	if !strings.Contains(string(raw), `"uid":0`) || !strings.Contains(string(raw), `"tty":false`) {
		t.Errorf("known zero values are lost: %s", raw)
	}
}
