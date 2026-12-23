package sensor

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
)

func TestParseStat(t *testing.T) {
	s, ok := parseStat([]byte("77 (a) b (c d) S 12 77 70 34816 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0\n"))
	want := procStat{comm: "a) b (c d", state: 'S', ppid: 12, session: 70, tty: true, start: 12345 * tick}
	if !ok || s != want {
		t.Errorf("got %+v, want %+v", s, want)
	}
	for _, bad := range []string{
		"", "77", "77 (sh)", "77 )sh( S 1", "77 (sh) S 1 2 3", "77 (sh) S x 77 70 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 0",
		"77 (sh) S 1 77 70 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99999999999999999 0",
	} {
		if _, ok := parseStat([]byte(bad)); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestParseStatus(t *testing.T) {
	uid, euid, ns := parseStatus([]byte("Name:\tsh\nUid:\t1000\t0\t0\t0\nNSpid:\t4101\t57\t9\n"))
	if uid == nil || *uid != 1000 || euid == nil || *euid != 0 || ns != 9 {
		t.Errorf("got %v %v %d", uid, euid, ns)
	}
	if uid, euid, ns := parseStatus([]byte("Uid:\nNSpid:\nUid:\tx\ty\n")); uid != nil || euid != nil || ns != 0 {
		t.Error("made up values from malformed lines")
	}
}

func TestEnvironKeepsMarkersOnly(t *testing.T) {
	cat := catalog.Default()
	b := []byte("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\x00CLAUDECODE\x00=x\x00GITHUB_ACTIONS=true\x00GITHUB_ACTIONS=false\x00claudecode=1\x00\x00ARTEX_SANDBOX=required")
	want := map[string]string{"GITHUB_ACTIONS": "true", "ARTEX_SANDBOX": "required"}
	if got := parseEnviron(b, cat); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := parseEnviron([]byte("HOME=/root\x00"), cat); got != nil {
		t.Errorf("got %v, want nothing", got)
	}
}

func TestContainerID(t *testing.T) {
	for in, want := range map[string]string{
		"docker-" + hexA + ".scope": hexA, hexB: hexB, "crio-" + hexB + ".scope": hexB, "libpod-" + hexB + ".scope": hexB,
		"cri-containerd-" + hexA + ".scope": hexA,
		"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12ab_34cd.slice/cri-containerd-" + hexA + ".scope\n": hexA,
		"12:cpu:/docker/" + hexA + "/docker/" + hexB + "\n":                                                                     hexB, // nested: the inner one
		"libpod-conmon-" + hexB + ".scope":                                                                                      "",
		"session-3.scope":                                                                                                       "", "containerd.service": "", "": "",
		hexA + "0": "", hexA[1:]: "", "ABCDEF" + hexA[6:]: "",
	} {
		if got := containerID(in); got != want {
			t.Errorf("%.80q: got %q, want %q", in, got, want)
		}
	}
}

func TestLinkKind(t *testing.T) {
	for in, want := range map[string]string{
		"pipe:[123]": "pipe", "socket:[9]": "socket", "/dev/null": "null", "/dev/pts/4": "tty", "/dev/tty1": "tty", "/dev/console": "tty",
		"/var/log/x": "file", "/dev/urandom": "", "anon_inode:[eventpoll]": "", "": "",
	} {
		if got := linkKind(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestParsePasswd(t *testing.T) {
	got := parsePasswd([]byte("root:x:0:0:root:/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\n# note\nbad line\n:x:5:5::/:\nweb:x:33:33::/var/www:/usr/sbin/nologin"))
	if want := map[uint32]string{0: "root", 33: "web"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestSnapshot(t *testing.T) {
	const tail = " -1 0 0 0 0 0 0 0 0 0 20 0 1 0 "
	host, inner := "pid:[4026531836]", "pid:[4026532999]"
	proc := fakeProc{
		1: {"stat": "1 (systemd) S 0 1 1 0" + tail + "1 0 0", "cmdline": "/sbin/init\x00", "exe": "/usr/lib/systemd/systemd", "ns/pid": host,
			"status": "Uid:\t0\t0\t0\t0\nNSpid:\t1\n", "oom_score_adj": "0\n", "fd/0": "/dev/null", "fd/1": "/dev/null", "fd/2": "/dev/null"},
		2:  {"stat": "2 (kthreadd) S 0 0 0 0" + tail + "1 0 0"},
		50: {"stat": "50 (old) Z 1 50 50 0" + tail + "90 0 0", "cmdline": "old\x00"},
		// An injected shell that is older than its PID suggests, in an Alpine container.
		30: {"stat": "30 (sh) S 40 30 30 34816" + tail + "300 0 0", "cmdline": "/bin/sh\x00-i\x00", "exe": "/bin/busybox", "ns/pid": inner,
			"status": "Uid:\t0\t0\t0\t0\nNSpid:\t30\t12\n", "cgroup": "0::/docker/" + hexA + "\n", "oom_score_adj": "250\n",
			"fd/0": "/dev/pts/0", "fd/1": "/dev/pts/0", "fd/2": "/dev/pts/0", "environ": "CLAUDECODE=1\x00TOKEN=x\x00"},
		40: {"stat": "40 (containerd-shim) S 1 40 40 0" + tail + "200 0 0", "cmdline": "containerd-shim-runc-v2\x00", "exe": "/usr/bin/containerd-shim-runc-v2", "ns/pid": host,
			"status": "Uid:\t0\t0\t0\t0\nNSpid:\t40\n"},
		60: {"stat": "60 (new) S 1 60 60 0" + tail + "500 0 0", "cmdline": "new\x00", "exe": "/bin/new"},
	}
	d := testDecoder(proc)
	events := d.snapshot(500*tick, 600*tick)
	var pids []uint32
	for _, ev := range events {
		pids = append(pids, ev.Proc.PID)
		if err := ev.Validate(); err != nil || ev.Kind != event.KindExec || !ev.Time.Equal(ev.Proc.Start) {
			t.Errorf("pid %d: %v %s %v", ev.Proc.PID, err, ev.Kind, ev.Time)
		}
	}
	// No kernel thread, no zombie, nothing that started after the hooks.
	if !reflect.DeepEqual(pids, []uint32{1, 40, 30}) {
		t.Fatalf("got %v, want parents first: 1, 40, 30", pids)
	}
	if p := events[0].Proc; p.User != "root" || *p.TTY || p.Container != nil || !reflect.DeepEqual(p.Stdio, []string{"null", "null", "null"}) {
		t.Errorf("init: %+v", p)
	}
	p := events[2].Proc
	if p.Exe != "/bin/sh" || p.PPID != 40 || !*p.TTY || !p.Start.Equal(bootedAt.Add(3*time.Second)) || len(p.EnvTags) != 1 {
		t.Errorf("shell: %+v", p)
	}
	if c := p.Container; c == nil || c.ID != hexA || c.Injected == nil || !*c.Injected {
		t.Errorf("container: %+v", c)
	}

	// The value read from /proc is the "previous" one of the first change.
	ev := mustDecode(t, d, pairRaw(recOOMAdj, 30, 251).proc(30, 40, 300*tick+5, 200*tick).u16(offOOMAdj, 251))
	if ev.OOMAdj.Previous == nil || *ev.OOMAdj.Previous != 250 {
		t.Errorf("previous: %+v", ev.OOMAdj)
	}
	// An exec from before the snapshot was read is already part of it.
	old := execRaw("/bin/sh", "sh", "-i").proc(30, 40, 300*tick+5, 200*tick).u64(offTime, 599*tick)
	if _, ok, err := d.decode(old); ok || err != nil {
		t.Errorf("exec reported twice (err %v)", err)
	}
	if _, ok, _ := d.decode(old.u64(offTime, 601*tick)); !ok {
		t.Error("a later exec of the same process is missing")
	}
}

type fakeResolver map[string][]netip.Addr

func (r fakeResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok && network == "ip" {
		return a, nil
	}
	return nil, errors.New("no such host")
}

func TestModelIndex(t *testing.T) {
	addr := netip.MustParseAddr
	r := fakeResolver{
		"api.one.example":        {addr("198.51.100.7"), addr("::ffff:198.51.100.8"), addr("2001:db8::7")},
		"api.blocked.example":    {addr("127.0.0.1"), addr("0.0.0.0"), addr("10.0.0.1")},
		"storage.googleapis.com": {addr("203.0.113.9")},
	}
	x := newModelIndex(r, []string{"api.one.example", "api.gone.example", "api.blocked.example", "storage.googleapis.com"})
	now := time.Now()
	x.refresh(t.Context(), now)
	for ip, want := range map[string]string{
		"198.51.100.7": "api.one.example", "198.51.100.8": "api.one.example", "2001:db8::7": "api.one.example",
		"127.0.0.1": "", "10.0.0.1": "", "203.0.113.9": "", "192.0.2.1": "",
	} {
		if got := x.lookup(addr(ip)); got != want {
			t.Errorf("%s: got %q, want %q", ip, got, want)
		}
	}

	r["api.one.example"] = []netip.Addr{addr("198.51.100.20")}
	x.refresh(t.Context(), now.Add(30*time.Minute))
	if x.lookup(addr("198.51.100.7")) == "" {
		t.Error("an address was forgotten as soon as the answer changed")
	}
	x.refresh(t.Context(), now.Add(2*time.Hour))
	if x.lookup(addr("198.51.100.7")) != "" || x.lookup(addr("198.51.100.20")) == "" {
		t.Error("old addresses should expire and current ones stay")
	}
}

func TestRingSize(t *testing.T) {
	for in, want := range map[int]int{0: 8 << 20, -5: 8 << 20, 1: 1 << 18, 5 << 20: 8 << 20, 16 << 20: 16 << 20, 1 << 40: 1 << 28} {
		if got := ringSize(in); got != want {
			t.Errorf("%d: got %d, want %d", in, got, want)
		}
	}
}
