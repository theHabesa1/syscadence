package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/theHabesa1/syscadence/detections"
	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp"
	"github.com/theHabesa1/syscadence/internal/rules/rapid7"
	"github.com/theHabesa1/syscadence/internal/rules/secops"
	"github.com/theHabesa1/syscadence/internal/rules/sentinel"
	"github.com/theHabesa1/syscadence/internal/rules/sigma"
)

func backends() []rules.Backend {
	return []rules.Backend{rapid7.New(), sentinel.New(), secops.New(), gcp.New(), sigma.New()}
}

// loadRules reads rules from a folder, or the built-in ones.
func loadRules(dir string) ([]*rules.Rule, error) {
	var fsys fs.FS = detections.FS
	if dir != "" {
		fsys = os.DirFS(dir)
	}
	rs, err := rules.Load(fsys)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, errors.New("no detection rules found")
	}
	return rs, nil
}

func compileCommand(_ context.Context, args []string, out, errOut io.Writer) error {
	fs := flags("compile", errOut)
	target := fs.String("target", "all", "rapid7, sentinel, secops, gcp, sigma or all")
	dir := fs.String("out", "", "output folder; each target gets a folder of its own below it")
	from := fs.String("rules", "", "folder with detection rules (default: the built-in ones)")
	matrix := fs.String("coverage", "", "also write a table of rules by target to this file")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *dir == "" {
		return usageError("--out is required")
	}
	all := backends()
	chosen := all
	if *target != "all" {
		i := slices.IndexFunc(all, func(b rules.Backend) bool { return b.Name() == *target })
		if i < 0 {
			return usageError("unknown target %q", *target)
		}
		chosen = all[i : i+1]
	}
	rs, err := loadRules(*from)
	if err != nil {
		return err
	}
	if err := testRules(rs); err != nil {
		return err
	}
	for _, b := range chosen {
		arts, rep, err := rules.Compile(rs, b)
		if err != nil {
			return err
		}
		if err := rules.WriteBundle(filepath.Join(*dir, b.Name()), arts); err != nil {
			return err
		}
		fmt.Fprintf(out, "%-9s %3d rules, %3d files", b.Name(), len(rep.Compiled), len(arts))
		if len(rep.Skipped) > 0 {
			fmt.Fprintf(out, ", %d rules not possible there", len(rep.Skipped))
		}
		fmt.Fprintln(out)
		for _, s := range rep.Skipped {
			fmt.Fprintf(out, "          - %s: %s\n", s.Rule.Name, s.Reason)
		}
	}
	if *matrix != "" {
		text, err := rules.CoverageMatrix(rs, all)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*matrix, []byte(text), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func testRules(rs []*rules.Rule) error {
	var errs []error
	for _, r := range rs {
		errs = append(errs, r.RunTests())
	}
	return errors.Join(errs...)
}

func validateCommand(_ context.Context, args []string, out, errOut io.Writer) error {
	fs := flags("validate", errOut)
	from := fs.String("rules", "", "folder with detection rules (default: the built-in ones)")
	if err := parse(fs, args); err != nil {
		return err
	}
	rs, err := loadRules(*from)
	if err != nil {
		return err
	}
	if err := testRules(rs); err != nil {
		return err
	}
	tests, native := 0, 0
	for _, r := range rs {
		if r.Match.IsZero() {
			native++
			continue
		}
		tests += len(r.Tests)
	}
	var names []string
	for _, b := range backends() {
		if _, _, err := rules.Compile(rs, b); err != nil {
			return err
		}
		names = append(names, b.Name())
	}
	fmt.Fprintf(out, "%d rules are valid, %d rule tests passed, and all rules compile for %s.\n", len(rs), tests, strings.Join(names, ", "))
	if native > 0 {
		fmt.Fprintf(out, "%d rules exist only as native queries and have no tests.\n", native)
	}
	return nil
}
