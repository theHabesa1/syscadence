package rules

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Report says what happened to each rule for one backend.
type Report struct {
	Backend  string
	Compiled []*Rule
	Skipped  []Skip
}

// Skip is a rule that was not compiled, with the reason shown to the user.
type Skip struct {
	Rule   *Rule
	Reason string
}

// Compile renders all rules a backend can express. Rules it cannot express, or
// that exclude the backend, are listed in the report. Any other failure stops
// the build.
func Compile(rs []*Rule, b Backend) ([]Artifact, Report, error) {
	rep := Report{Backend: b.Name()}
	for _, r := range rs {
		reason, err := skipReason(r, b)
		if err != nil {
			return nil, rep, fmt.Errorf("rules: %s: %q: %w", b.Name(), r.Name, err)
		}
		if reason != "" {
			rep.Skipped = append(rep.Skipped, Skip{Rule: r, Reason: reason})
			continue
		}
		rep.Compiled = append(rep.Compiled, r)
	}
	arts, err := b.Bundle(rep.Compiled)
	if err != nil {
		return nil, rep, fmt.Errorf("rules: %s: bundle: %w", b.Name(), err)
	}
	if err := checkArtifacts(arts); err != nil {
		return nil, rep, fmt.Errorf("rules: %s: %w", b.Name(), err)
	}
	return arts, rep, nil
}

// skipReason returns why a backend does not get a rule, or "" if it does.
func skipReason(r *Rule, b Backend) (string, error) {
	if reason, ok := r.Exclude[b.Name()]; ok {
		return reason, nil
	}
	if r.Match.IsZero() && r.Native[b.Name()] == "" {
		return "needs a native query, and none is written for this target", nil
	}
	_, err := b.Query(r)
	if errors.Is(err, ErrUnsupported) {
		reason := strings.TrimSuffix(err.Error(), ": "+ErrUnsupported.Error())
		return strings.TrimPrefix(reason, ErrUnsupported.Error()+": "), nil
	}
	return "", err
}

func checkArtifacts(arts []Artifact) error {
	seen := map[string]bool{}
	for _, a := range arts {
		if err := checkPath(a.Path); err != nil {
			return err
		}
		// Compare without case: Windows and macOS would overwrite one of them.
		key := strings.ToLower(a.Path)
		if seen[key] {
			return fmt.Errorf("two artifacts are named %q", a.Path)
		}
		seen[key] = true
	}
	return nil
}

// checkPath accepts clean, slash-separated, relative paths that mean the same
// on every operating system.
func checkPath(p string) error {
	if !fs.ValidPath(p) || p == "." || strings.ContainsAny(p, "\\:\x00") || !filepath.IsLocal(filepath.FromSlash(p)) {
		return fmt.Errorf("artifact path %q leaves the output directory or is not portable", p)
	}
	return nil
}

// WriteBundle writes artifacts below dir, creating it if needed. All paths are
// checked before the first file is written. Files are opened through os.Root,
// so a symbolic link inside dir cannot redirect a write outside it either.
// Other files in dir are left alone.
func WriteBundle(dir string, arts []Artifact) error {
	if err := checkArtifacts(arts); err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	defer root.Close()
	for _, a := range arts {
		if parent := path.Dir(a.Path); parent != "." {
			if err := root.MkdirAll(parent, 0o755); err != nil {
				return fmt.Errorf("rules: %w", err)
			}
		}
		if err := root.WriteFile(a.Path, a.Content, 0o644); err != nil {
			return fmt.Errorf("rules: %w", err)
		}
	}
	return nil
}

// CoverageMatrix renders a Markdown table of rules by backend, followed by the
// reason for every gap.
func CoverageMatrix(rs []*Rule, backends []Backend) (string, error) {
	var b, gaps strings.Builder
	b.WriteString("| Source | Rule | Severity |")
	for _, be := range backends {
		fmt.Fprintf(&b, " %s |", be.Name())
	}
	b.WriteString("\n|---|---|---|" + strings.Repeat("---|", len(backends)) + "\n")

	sorted := slices.Clone(rs)
	slices.SortStableFunc(sorted, func(x, y *Rule) int { return strings.Compare(string(x.Source), string(y.Source)) })
	for _, r := range sorted {
		fmt.Fprintf(&b, "| %s | %s | %s |", r.Source, cell(r.Name), r.Severity)
		for _, be := range backends {
			reason, err := skipReason(r, be)
			if err != nil {
				return "", fmt.Errorf("rules: %s: %q: %w", be.Name(), r.Name, err)
			}
			switch {
			case reason != "":
				b.WriteString(" no |")
				fmt.Fprintf(&gaps, "- %s, %s: %s\n", cell(r.Name), be.Name(), cell(reason))
			case r.Native[be.Name()] != "":
				b.WriteString(" native |")
			default:
				b.WriteString(" yes |")
			}
		}
		b.WriteString("\n")
	}
	if gaps.Len() > 0 {
		b.WriteString("\nRules that a target does not get:\n\n" + gaps.String())
	}
	return b.String(), nil
}

// cell makes text safe inside a Markdown table cell.
func cell(s string) string {
	return strings.NewReplacer("|", `\|`, "\r", " ", "\n", " ").Replace(s)
}

// SplitOS separates a top-level "host.os eq X" from the rest of a match. Several
// targets express the operating system outside the query, and the name of a
// process has an ".exe" suffix on Windows only. The first result is "" if the
// rule does not fix the operating system; the expression is then unchanged.
func SplitOS(e Expr) (string, Expr) {
	isOS := func(c Expr) bool { return c.Field == "host.os" && c.Op == OpEq }
	if isOS(e) {
		return strings.ToLower(e.Value), Expr{}
	}
	i := slices.IndexFunc(e.All, isOS)
	if i < 0 {
		return "", e
	}
	rest := slices.Concat(e.All[:i], e.All[i+1:])
	if len(rest) == 1 {
		return strings.ToLower(e.All[i].Value), rest[0]
	}
	return strings.ToLower(e.All[i].Value), Expr{All: rest}
}
