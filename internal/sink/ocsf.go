package sink

import (
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// OCSFVersion is the schema version that OCSF produces.
const OCSFVersion = "1.10.0"

var ocsfSeverity = map[verdict.Severity]struct {
	id   int
	name string
}{
	verdict.Informational: {1, "Informational"},
	verdict.Low:           {2, "Low"},
	verdict.Medium:        {3, "Medium"},
	verdict.High:          {4, "High"},
	verdict.Critical:      {5, "Critical"},
}

// OCSF converts a verdict into an OCSF Detection Finding (class_uid 2004).
// https://schema.ocsf.io/1.10.0/classes/detection_finding
//
// The finding uid is the verdict ID, so later revisions are updates of the same
// finding. Parts of a verdict without a place in the schema go to "unmapped".
func OCSF(v verdict.Verdict) map[string]any {
	activity, activityName := 1, "Create"
	if v.Revision > 1 {
		activity, activityName = 2, "Update"
	}
	out := map[string]any{
		"class_uid": 2004, "class_name": "Detection Finding",
		"category_uid": 2, "category_name": "Findings",
		"activity_id": activity, "activity_name": activityName,
		"type_uid": 200400 + activity, "type_name": "Detection Finding: " + activityName,
		"time":        emitted(v).UnixMilli(),
		"severity_id": 0, "severity": "Unknown",
		"status_id": 1, "status": "New",
		"risk_score":   v.Score,
		"metadata":     ocsfMetadata(v),
		"finding_info": ocsfFindingInfo(v),
		"unmapped":     ocsfUnmapped(v),
	}
	put(out, "message", v.Summary)
	if s, ok := ocsfSeverity[v.Severity]; ok {
		out["severity_id"], out["severity"] = s.id, s.name
	}
	putTime(out, "start_time", v.FirstSeen)
	putTime(out, "end_time", v.LastSeen)
	if d := ocsfDevice(v); d != nil {
		out["device"] = d
	}
	if v.Cloud != nil && v.Cloud.Provider != "" {
		cloud := map[string]any{"provider": cloudName(v.Cloud.Provider)}
		put(cloud, "region", v.Cloud.Region)
		if v.Cloud.Account != "" {
			cloud["account"] = map[string]any{"uid": v.Cloud.Account}
		}
		out["cloud"] = cloud
	}
	if e := ocsfEvidences(v); len(e) > 0 {
		out["evidences"] = e
	}
	if o := ocsfObservables(v); len(o) > 0 {
		out["observables"] = o
	}
	return out
}

func putTime(m map[string]any, key string, t time.Time) {
	if !t.IsZero() {
		m[key] = t.UnixMilli()
	}
}

func cloudName(provider string) string {
	switch strings.ToLower(provider) {
	case "aws":
		return "AWS"
	case "gcp":
		return "GCP"
	case "azure":
		return "Azure"
	}
	return provider
}

func ocsfMetadata(v verdict.Verdict) map[string]any {
	product := map[string]any{"name": "Syscadence", "vendor_name": "Syscadence"}
	put(product, "version", v.Version)
	out := map[string]any{"version": OCSFVersion, "product": product, "uid": revisionKey(v)}
	// The profiles add "device" and "cloud" to the class.
	var profiles []string
	if ocsfDevice(v) != nil {
		profiles = append(profiles, "host")
	}
	if v.Cloud != nil && v.Cloud.Provider != "" {
		profiles = append(profiles, "cloud")
	}
	if len(profiles) > 0 {
		out["profiles"] = profiles
	}
	return out
}

func ocsfFindingInfo(v verdict.Verdict) map[string]any {
	out := map[string]any{
		"uid":           said(v.ID, said(v.SessionID, "unknown")),
		"modified_time": emitted(v).UnixMilli(),
		"analytic": map[string]any{
			"uid": "syscadence/" + string(v.Class), "name": "Session score",
			"type_id": 2, "type": "Behavioral",
		},
	}
	put(out, "title", v.Title)
	put(out, "desc", v.Summary)
	if v.Class != "" {
		out["types"] = []string{string(v.Class)}
	}
	putTime(out, "created_time", v.FirstSeen)
	putTime(out, "first_seen_time", v.FirstSeen)
	putTime(out, "last_seen_time", v.LastSeen)
	if len(v.Sensors) > 0 {
		out["data_sources"] = v.Sensors
	}
	var attacks []any
	for _, id := range v.Attack {
		// A sub-technique has an object of its own in the schema.
		if parent, _, sub := strings.Cut(id, "."); sub {
			attacks = append(attacks, map[string]any{
				"technique": map[string]any{"uid": parent}, "sub_technique": map[string]any{"uid": id},
			})
		} else if id != "" {
			attacks = append(attacks, map[string]any{"technique": map[string]any{"uid": id}})
		}
	}
	if len(attacks) > 0 {
		out["attacks"] = attacks
	}
	return out
}

// ocsfDevice describes the watched host, or nil when nothing identifies it.
func ocsfDevice(v verdict.Verdict) map[string]any {
	ip := validIP(v.Host.IP)
	if v.Host.Name == "" && v.Host.ID == "" && ip == "" {
		return nil
	}
	out := map[string]any{"type_id": 0, "type": "Unknown"}
	switch v.HostRole {
	case "server", "ci":
		out["type_id"], out["type"] = 1, "Server"
	}
	put(out, "hostname", v.Host.Name)
	put(out, "uid", v.Host.ID)
	put(out, "ip", ip)
	switch v.Host.OS {
	case "linux":
		out["os"] = map[string]any{"type_id": 200, "type": "Linux", "name": "Linux"}
	case "windows":
		out["os"] = map[string]any{"type_id": 100, "type": "Windows", "name": "Windows"}
	}
	return out
}

func ocsfEvidences(v verdict.Verdict) []any {
	host := map[string]any{}
	if v.Root != nil {
		host["process"] = ocsfProcess(v.Root)
	}
	if v.Framework != nil && v.Framework.Name != "" {
		host["ai_agent"] = map[string]any{"name": v.Framework.Name}
	}
	if v.Cloud != nil {
		if ip := validIP(v.Cloud.SourceIP); ip != "" {
			host["src_endpoint"] = map[string]any{"ip": ip}
		}
		if user := ocsfCloudUser(v.Cloud); user != nil {
			host["actor"] = map[string]any{"user": user}
		}
	}
	if len(host) == 0 {
		return nil
	}
	if c := ocsfContainer(v.Container); c != nil {
		host["container"] = c
	}
	return []any{host}
}

// ocsfCloudUser describes who used the credential. A user needs a name or a uid,
// so the credential stands in for a principal that is not known.
func ocsfCloudUser(c *event.Cloud) map[string]any {
	user := map[string]any{}
	put(user, "name", c.Principal)
	if c.Credential != "" {
		user["programmatic_credentials"] = []any{map[string]any{"uid": c.Credential}}
		if c.Principal == "" {
			user["uid"] = c.Credential
		}
	}
	if len(user) == 0 {
		return nil
	}
	return user
}

func ocsfContainer(c *event.Container) map[string]any {
	if c == nil || c.ID == "" && c.Name == "" {
		return nil
	}
	out := map[string]any{}
	put(out, "uid", c.ID)
	put(out, "name", c.Name)
	// An image needs a unique ID in the schema. Without a digest there is none,
	// and the name is found under "unmapped" only.
	if name, digest, ok := strings.Cut(c.Image, "@"); ok && digest != "" {
		out["image"] = map[string]any{"name": name, "uid": digest}
	}
	return out
}

func ocsfProcess(p *event.Process) map[string]any {
	out := map[string]any{"pid": p.PID}
	put(out, "name", p.Name())
	put(out, "cmd_line", p.CommandLine())
	put(out, "path", p.Exe)
	put(out, "working_directory", p.Cwd)
	putTime(out, "created_time", p.Start)
	if p.User != "" {
		out["user"] = map[string]any{"name": p.User}
	}
	if p.PPID != 0 {
		out["parent_process"] = map[string]any{"pid": p.PPID}
	}
	return out
}

func ocsfObservables(v verdict.Verdict) []any {
	var out []any
	add := func(name string, id int, kind, value string) {
		if value != "" {
			out = append(out, map[string]any{"name": name, "type_id": id, "type": kind, "value": value})
		}
	}
	add("device.hostname", 1, "Hostname", v.Host.Name)
	add("device.ip", 2, "IP Address", validIP(v.Host.IP))
	if v.Cloud != nil {
		add("evidences[].src_endpoint.ip", 2, "IP Address", validIP(v.Cloud.SourceIP))
		add("evidences[].actor.user.name", 4, "User Name", v.Cloud.Principal)
	}
	if v.Root != nil {
		add("evidences[].process.name", 9, "Process Name", v.Root.Name())
	}
	return out
}

func ocsfUnmapped(v verdict.Verdict) map[string]any {
	out := map[string]any{
		"schema": v.Schema, "event_kind": v.EventKind,
		"class": v.Class, "session_id": v.SessionID, "revision": v.Revision,
		"agent_score": v.AgentScore, "offensive_score": v.OffensiveScore,
		"signals": v.Signals, "metrics": v.Metrics,
	}
	put(out, "host_role", v.HostRole)
	if v.Container != nil {
		put(out, "container_image", v.Container.Image)
	}
	if v.Framework != nil {
		out["framework"] = v.Framework
	}
	return out
}
