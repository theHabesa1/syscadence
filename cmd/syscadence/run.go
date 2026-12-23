package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/theHabesa1/syscadence/internal/cloud"
	"github.com/theHabesa1/syscadence/internal/config"
	"github.com/theHabesa1/syscadence/internal/engine"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/feeds"
	"github.com/theHabesa1/syscadence/internal/pipeline"
	"github.com/theHabesa1/syscadence/internal/source"
	"github.com/theHabesa1/syscadence/internal/source/auditd"
	"github.com/theHabesa1/syscadence/internal/source/cloudtrail"
	"github.com/theHabesa1/syscadence/internal/source/falco"
	"github.com/theHabesa1/syscadence/internal/source/gcpaudit"
	"github.com/theHabesa1/syscadence/internal/source/sysmon"
	"github.com/theHabesa1/syscadence/internal/source/tetragon"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

func decoder(format string) (source.Decoder, error) {
	switch format {
	case "native":
		return source.Native{}, nil
	case "tetragon":
		return tetragon.New(), nil
	case "falco":
		return falco.New(), nil
	case "auditd":
		return auditd.New(), nil
	case "sysmon":
		return sysmon.New(), nil
	case "cloudtrail":
		return cloudtrail.New(), nil
	case "gcpaudit":
		return gcpaudit.New(), nil
	}
	return nil, usageError("unknown input format %q; known: %v", format, config.FileInputs)
}

// newPipeline builds both engines from the settings.
func newPipeline(c config.Config) (*pipeline.Pipeline, error) {
	if c.Feeds.ThreatDefence {
		set, err := feeds.Default()
		if err != nil {
			return nil, err
		}
		c.Engine.Indicator = indicatorLookup(set)
	}
	host, err := engine.New(c.Engine)
	if err != nil {
		return nil, err
	}
	return &pipeline.Pipeline{Host: host, Cloud: cloud.New(c.Cloud), Version: buildVersion()}, nil
}

func runCommand(ctx context.Context, args []string, out, errOut io.Writer) error {
	fs := flags("run", errOut)
	cfgPath := fs.String("config", "", "settings file")
	input := fs.String("input", "", "input format: native, tetragon, falco, auditd, sysmon, cloudtrail, gcpaudit")
	file := fs.String("file", "", "log to read once, or - for standard input")
	role := fs.String("host-role", "", "server, workstation or ci")
	if err := parse(fs, args); err != nil {
		return err
	}
	switch {
	case *cfgPath != "" && (*input != "" || *file != "" || *role != ""):
		return usageError("--config cannot be combined with other options")
	case *cfgPath != "":
		c, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		return live(ctx, c, errOut)
	case *input != "" && *file != "":
		c := config.Default()
		c.Engine.HostRole = *role
		return once(ctx, c, *input, *file, out, errOut)
	}
	return usageError("give --config, or --input and --file")
}

func replayCommand(ctx context.Context, args []string, out, errOut io.Writer) error {
	fs := flags("replay", errOut)
	file := fs.String("file", "", "trace in the native format, or - for standard input")
	role := fs.String("host-role", "", "server, workstation or ci")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *file == "" {
		return usageError("--file is required")
	}
	c := config.Default()
	c.Engine.HostRole = *role
	return once(ctx, c, "native", *file, out, errOut)
}

// once reads a log to its end and prints verdicts as JSON lines. Time is the
// time in the log.
func once(ctx context.Context, c config.Config, format, path string, out, errOut io.Writer) error {
	d, err := decoder(format)
	if err != nil {
		return err
	}
	p, err := newPipeline(c)
	if err != nil {
		return err
	}
	r := io.Reader(os.Stdin)
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	enc := json.NewEncoder(out)
	var writeErr error
	print := func(vs []verdict.Verdict) {
		for _, v := range vs {
			if writeErr == nil {
				writeErr = enc.Encode(v)
			}
		}
	}
	bad := newErrorLog(errOut, format)
	err = source.Read(ctx, r, d, func(ev event.Event) { print(p.Process(ev)) }, bad.line)
	print(p.Finish())
	bad.summary()
	return errors.Join(err, writeErr)
}

// errorLog reports the first decoding errors in full and counts the rest: a
// broken feed must not flood the log.
type errorLog struct {
	mu   sync.Mutex
	w    io.Writer
	name string
	n    int
}

func newErrorLog(w io.Writer, name string) *errorLog { return &errorLog{w: w, name: name} }

func (l *errorLog) line(n int, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n++; l.n <= 5 {
		fmt.Fprintf(l.w, "syscadence: %s line %d: %.300q\n", l.name, n, err.Error())
	}
}

func (l *errorLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.n
}

func (l *errorLog) summary() {
	if n := l.count(); n > 5 {
		fmt.Fprintf(l.w, "syscadence: %s: %d lines could not be read\n", l.name, n)
	}
}

const (
	eventBuffer = 16 << 10
	idleTick    = 5 * time.Second
)
