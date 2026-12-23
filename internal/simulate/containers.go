package simulate

import (
	"strconv"
	"time"
)

const (
	second = time.Second
	minute = time.Minute
)

// dockerHost is a Linux machine with a container runtime.
type dockerHost struct {
	t          *trace
	init       *proc
	containerd *proc
}

func (t *trace) dockerHost() *dockerHost {
	init := t.systemd()
	return &dockerHost{t: t, init: init, containerd: t.boot(init, 30*24*time.Hour, "/usr/bin/containerd")}
}

// running is a started container.
type running struct {
	host *dockerHost
	shim *proc
	box  *container
	main *proc
}

// start boots a container that already ran before the trace began.
func (h *dockerHost) start(uptime time.Duration, uid uint32, user, cwd string, argv ...string) *running {
	box := h.t.container()
	shim := h.t.boot(h.init, uptime, "/usr/bin/containerd-shim-runc-v2", "-namespace", "moby", "-id", box.ref.ID, "-address", "/run/containerd/containerd.sock")
	main := h.t.bootWith(shim, uptime, func(p *proc) {
		p.enter(box).as(uid, user).stdio("null", "pipe", "pipe").Cwd = cwd
	}, argv...)
	return &running{host: h, shim: shim, box: box, main: main}
}

// inject plays "docker exec": the shim starts runc, runc prepares a process
// inside the container's namespaces and leaves, and the process runs the
// command. prepare sets user, stdio and environment before the exec.
func (c *running) inject(at time.Time, prepare func(*proc), argv ...string) (*proc, time.Time) {
	t := c.host.t
	spec := "/tmp/runc-process" + strconv.Itoa(1e8+t.r.IntN(3e9))
	c.shim.open(at, spec, true)
	runc, ready := c.shim.spawn(t.after(at), "/usr/bin/runc", "--root", "/var/run/docker/runtime-runc/moby", "--log", "/run/containerd/io.containerd.runtime.v2.task/moby/"+c.box.ref.ID+"/log.json", "--log-format", "json", "exec", "--process", spec, "--detach", "--pid-file", "/run/containerd/io.containerd.runtime.v2.task/moby/"+c.box.ref.ID+"/"+t.hex(64)+".pid", c.box.ref.ID)
	stage, up := runc.spawn(ready.Add(t.between(6*time.Millisecond, 14*time.Millisecond)), "/usr/bin/runc", "init")
	p := runc.fork(up.Add(t.between(3*time.Millisecond, 8*time.Millisecond)))
	p.setsid().enter(c.box).as(c.uid()).stdio("null", "pipe", "pipe")
	p.EnvTags, p.Cwd = c.main.EnvTags, c.main.Cwd
	if prepare != nil {
		prepare(p)
	}
	p.Container = c.box.injected
	stage.exit(t.after(p.Start), 0)
	begin := p.Start.Add(t.between(9*time.Millisecond, 20*time.Millisecond))
	p.exec(begin, interpreted(argv)...)
	done := begin.Add(t.between(1*time.Millisecond, 4*time.Millisecond))
	runc.exit(done, 0)
	c.shim.unlink(t.after(done), spec)
	p.PPID = c.shim.PID // the kernel gives the orphan to the nearest subreaper
	return p, begin
}

func (c *running) uid() (uint32, string) { return *c.main.UID, c.main.User }
