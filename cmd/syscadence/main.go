// Command syscadence detects intrusions run by autonomous AI agents.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
)

// version is set by the release build.
var version = ""

const usage = `syscadence finds intrusions that are run by an AI agent.

Usage:
  syscadence run --config FILE              run as configured
  syscadence run --input FORMAT --file PATH read one log and print verdicts
  syscadence replay --file PATH             replay a recorded trace
  syscadence compile --target SIEM --out DIR
  syscadence validate                       check the detection rules and run their tests
  syscadence eval                           measure hits and false alarms on the test corpus
  syscadence version

Run "syscadence COMMAND -h" for the options of a command.
`

type command func(ctx context.Context, args []string, out, errOut io.Writer) error

var commands = map[string]command{
	"run":      runCommand,
	"replay":   replayCommand,
	"compile":  compileCommand,
	"validate": validateCommand,
	"eval":     evalCommand,
	"version": func(_ context.Context, _ []string, out, _ io.Writer) error {
		fmt.Fprintln(out, "syscadence", buildVersion())
		return nil
	},
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(dispatch(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func dispatch(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(errOut, usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	cmd, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(errOut, "syscadence: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	err := cmd(ctx, args[1:], out, errOut)
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprintln(errOut, "syscadence:", err)
		return 2
	default:
		fmt.Fprintln(errOut, "syscadence:", err)
		return 1
	}
}

var errUsage = errors.New("wrong arguments")

func usageError(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errUsage, fmt.Sprintf(format, a...))
}

// flags returns a flag set that reports mistakes as errors.
func flags(name string, errOut io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("syscadence "+name, flag.ContinueOnError)
	fs.SetOutput(errOut)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError("%v", err)
	}
	if fs.NArg() > 0 {
		return usageError("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return "devel-" + s.Value[:12]
			}
		}
	}
	return "devel"
}
