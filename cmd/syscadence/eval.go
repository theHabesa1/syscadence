package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/theHabesa1/syscadence/internal/config"
	"github.com/theHabesa1/syscadence/internal/eval"
	"github.com/theHabesa1/syscadence/testdata/external"
)

func evalCommand(_ context.Context, args []string, out, errOut io.Writer) error {
	fs := flags("eval", errOut)
	format := fs.String("format", "markdown", "markdown or json")
	file := fs.String("out", "", "write the report to this file instead of standard output")
	held := fs.Bool("held-out", true, "include the held-out synthetic cases")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *format != "markdown" && *format != "json" {
		return usageError("unknown format %q", *format)
	}
	cases := eval.DefaultCases()
	if *held {
		cases = append(cases, eval.HeldOutCases()...)
	}
	recorded, err := eval.ExternalCases(external.FS)
	if err != nil {
		return err
	}
	cases = append(cases, recorded...)

	// The indicator list is left out on purpose: the evaluation measures
	// behaviour, not whether an address is already known.
	cfg := config.Default()
	cfg.Feeds.ThreatDefence = false
	if _, err := newPipeline(cfg); err != nil {
		return err
	}
	rep := eval.Run(func(role string) eval.Processor {
		c := cfg
		c.Engine.HostRole = role
		p, err := newPipeline(c)
		if err != nil {
			panic(err) // the same settings were accepted a moment ago; only the role differs
		}
		return p
	}, cases)

	text := []byte(rep.Markdown())
	if *format == "json" {
		if text, err = rep.JSON(); err != nil {
			return err
		}
	}
	if *file != "" {
		return os.WriteFile(*file, text, 0o644)
	}
	_, err = fmt.Fprintln(out, string(text))
	return err
}
