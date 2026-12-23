package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/catalog"
)

// maxFileBytes bounds one rule file. The largest rule in the repository is a
// few kilobytes; the limit keeps a broken or hostile file from using up memory.
const maxFileBytes = 256 << 10

// Load reads every .yaml and .yml file below the root of fsys, one rule per
// file, expands catalog names and validates the result. It reports all problems
// it finds, not only the first, and returns no rules if there is any problem:
// a silently missing detection is worse than a failed build.
//
// Rules are returned sorted by path, so compiled output is reproducible.
func Load(fsys fs.FS) ([]*Rule, error) {
	var (
		rs   []*Rule
		errs []error
	)
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ext := path.Ext(p); d.IsDir() || (ext != ".yaml" && ext != ".yml") {
			return nil
		}
		r, err := loadFile(fsys, p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			return nil
		}
		rs = append(rs, r)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	slices.SortFunc(rs, func(a, b *Rule) int { return strings.Compare(a.Path, b.Path) })
	errs = append(errs, checkUnique(rs)...)
	if len(errs) > 0 {
		return nil, fmt.Errorf("rules: %w", errors.Join(errs...))
	}
	return rs, nil
}

func loadFile(fsys fs.FS, p string) (*Rule, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	r, err := Parse(data)
	if err != nil {
		return nil, err
	}
	r.Path = p
	return r, nil
}

// Parse reads and validates one rule. Unknown keys, a second YAML document and
// oversized input are errors.
func Parse(data []byte) (*Rule, error) {
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("file is larger than %d bytes", maxFileBytes)
	}
	r := &Rule{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(r); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file is empty")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("only one rule per file is allowed")
	}
	r.Name = strings.TrimSpace(r.Name)
	r.Description = strings.TrimSpace(r.Description)
	if err := expandCatalogs(&r.Match, 0); err != nil {
		return nil, err
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

// expandCatalogs replaces catalog names by their members, in place. Explicit
// values of the same node are kept.
func expandCatalogs(e *Expr, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("match: nested deeper than %d levels", maxDepth)
	}
	for i := range e.All {
		if err := expandCatalogs(&e.All[i], depth+1); err != nil {
			return err
		}
	}
	for i := range e.Any {
		if err := expandCatalogs(&e.Any[i], depth+1); err != nil {
			return err
		}
	}
	if e.Not != nil {
		if err := expandCatalogs(e.Not, depth+1); err != nil {
			return err
		}
	}
	if e.Catalog == "" {
		return nil
	}
	members, err := catalogList(catalog.Default(), e.Catalog)
	if err != nil {
		return err
	}
	all := append(slices.Clone(e.Values), members...)
	slices.Sort(all)
	e.Values = slices.Compact(all)
	return nil
}

// catalogList resolves a name such as "tools.discovery". The result is a copy:
// rules must not alias the shared catalog.
func catalogList(c *catalog.Catalog, name string) ([]string, error) {
	var list []string
	switch name {
	case "tools.*":
		list = c.AllTools()
	case "shells":
		list = c.Shells
	case "services":
		list = c.Services
	case "llm_domains":
		list = c.LLMDomains
	case "coding_agents":
		list = c.CodingAgents
	case "dual_use":
		list = c.DualUse
	default:
		if class, ok := strings.CutPrefix(name, "tools."); ok {
			list = c.Tools[class]
		}
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("match: unknown catalog list %q", name)
	}
	return slices.Clone(list), nil
}

func checkUnique(rs []*Rule) []error {
	var errs []error
	ids, names := map[string]string{}, map[string]string{}
	for _, r := range rs {
		if other, dup := ids[r.ID]; dup {
			errs = append(errs, fmt.Errorf("%s: id %s is already used by %s", r.Path, r.ID, other))
		}
		ids[r.ID] = r.Path
		key := strings.ToLower(r.Name)
		if other, dup := names[key]; dup {
			errs = append(errs, fmt.Errorf("%s: name %q is already used by %s", r.Path, r.Name, other))
		}
		names[key] = r.Path
	}
	return errs
}
