package sink

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

func roundTrip(t *testing.T, v any) map[string]any {
	t.Helper()
	data, err := marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOCSF(t *testing.T) {
	for name, v := range map[string]verdict.Verdict{"host": hostVerdict("h", 1), "cloud": cloudVerdict("c"), "empty": {}} {
		o := roundTrip(t, OCSF(v))
		for _, k := range []string{"activity_id", "category_uid", "class_uid", "type_uid", "time", "severity_id", "metadata", "finding_info"} {
			if _, ok := o[k]; !ok {
				t.Errorf("%s: required attribute %s is missing", name, k)
			}
		}
		info, ok := o["finding_info"].(map[string]any)
		if !ok || info["uid"] == nil || info["uid"] == "" {
			t.Errorf("%s: finding_info.uid is required", name)
		}
		if o["type_uid"] != o["class_uid"].(float64)*100+o["activity_id"].(float64) {
			t.Errorf("%s: type_uid %v", name, o["type_uid"])
		}
	}
	first, second := roundTrip(t, OCSF(hostVerdict("h", 1))), roundTrip(t, OCSF(hostVerdict("h", 2)))
	if first["type_uid"] != 200401.0 || second["type_uid"] != 200402.0 || first["severity_id"] != 4.0 || first["time"] != float64(testTime.UnixMilli()) {
		t.Errorf("first %v %v, second %v", first["type_uid"], first["severity_id"], second["type_uid"])
	}
	// The schema requires an ID for an image, and a tag is not one.
	pinned := hostVerdict("h", 1)
	pinned.Container.Image = "example.com/web@sha256:abc"
	for image, v := range map[string]verdict.Verdict{"": hostVerdict("h", 1), "sha256:abc": pinned} {
		container := OCSF(v)["evidences"].([]any)[0].(map[string]any)["container"].(map[string]any)
		got, _ := container["image"].(map[string]any)
		if uid, _ := got["uid"].(string); uid != image || (got != nil) != (image != "") {
			t.Errorf("image %v, want uid %q", got, image)
		}
	}
	cloud := roundTrip(t, OCSF(cloudVerdict("c")))
	if _, ok := cloud["cloud"]; !ok {
		t.Error("the cloud profile needs a cloud object")
	}
	if _, ok := cloud["device"]; ok {
		t.Error("a cloud session has no device")
	}
}

func TestOCSFSink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ocsf.jsonl")
	s, err := FromConfig(Config{Type: "ocsf", File: path})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(t.Context(), []verdict.Verdict{hostVerdict("h", 1)}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var o map[string]any
	if err := json.Unmarshal(data, &o); err != nil || o["class_uid"] != 2004.0 {
		t.Errorf("%v %v", o["class_uid"], err)
	}
	// SYSCADENCE_OCSF_SAMPLES names a folder for samples that can be checked
	// against the schema server.
	if dir := os.Getenv("SYSCADENCE_OCSF_SAMPLES"); dir != "" {
		for name, v := range map[string]verdict.Verdict{"host": hostVerdict("h", 2), "cloud": cloudVerdict("c")} {
			data, err := marshal(OCSF(v))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name+".json"), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
