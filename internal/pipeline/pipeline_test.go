package pipeline

import (
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/engine"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

type fakeCloud struct{ n int }

func (f *fakeCloud) Process(event.Event) []verdict.Verdict {
	f.n++
	return []verdict.Verdict{{ID: "c"}}
}

func TestRouting(t *testing.T) {
	host, err := engine.New(engine.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	fc := &fakeCloud{}
	p := &Pipeline{Host: host, Cloud: fc, Version: "v1"}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	vs := p.Process(event.Event{Time: now, Kind: event.KindCloudAPI, Cloud: &event.Cloud{Action: "x"}})
	if fc.n != 1 || len(vs) != 1 || vs[0].Version != "v1" {
		t.Fatalf("cloud event: %d calls, %+v", fc.n, vs)
	}
	p.Process(event.Event{Time: now, Kind: event.KindExec, Proc: &event.Process{PID: 1}})
	if fc.n != 1 || host.Stats().Events != 1 {
		t.Fatal("host event went to the wrong engine")
	}
	// Without a cloud engine, cloud events are dropped, not misrouted.
	p.Cloud = nil
	if vs := p.Process(event.Event{Time: now, Kind: event.KindCloudAPI, Cloud: &event.Cloud{Action: "x"}}); vs != nil {
		t.Fatal(vs)
	}
}

func TestNothingBeforeTheFirstEvent(t *testing.T) {
	host, _ := engine.New(engine.DefaultConfig())
	p := &Pipeline{Host: host}
	if p.Idle(time.Hour) != nil || p.Finish() != nil {
		t.Fatal("verdicts out of nothing")
	}
}
