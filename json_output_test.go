package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode"
)

func jsonSampleReport() report {
	return report{Format: "mesedi.chain-export.v2", ProjectID: "p1", Verdict: "INCOMPLETE",
		LogEntries: []LogEntryCheck{
			{Seq: 1, LogIndex: "100", Status: StatusVerified, Integrated: time.Date(2026, 11, 30, 13, 41, 0, 0, time.UTC),
				TimeChecked: true, PublishedAfter: 41 * time.Minute, Method: MethodOfflineProof},
			{Seq: 2, LogIndex: "101", Status: StatusVerified, TimeChecked: true,
				PublishedAfter: 3*time.Hour + 41*time.Minute, LateBy: 3*time.Hour + 41*time.Minute, TooLate: true},
			{Seq: 3, Status: StatusUnverifiable, Detail: "offline"},
		}}
}

// keys returns every object key in a JSON document.
func keys(t *testing.T, raw []byte) []string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var out []string
	var walk func(any)
	walk = func(x any) {
		switch y := x.(type) {
		case map[string]any:
			for k, val := range y {
				out = append(out, k)
				walk(val)
			}
		case []any:
			for _, val := range y {
				walk(val)
			}
		}
	}
	walk(v)
	return out
}

// The default shape names itself, uses one naming style throughout and
// gives durations in seconds (the outside review's round 4, N8).
func TestTheDefaultJSONIsVersionedAndConsistent(t *testing.T) {
	raw, err := reportJSON(jsonSampleReport(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys(t, raw) {
		if strings.IndexFunc(k, unicode.IsUpper) >= 0 {
			t.Errorf("key %q is not lower-case", k)
		}
	}
	var v struct {
		JSONFormat string `json:"json_format"`
		LogEntries []struct {
			Seq                   uint64   `json:"seq"`
			PublishedAfterSeconds *float64 `json:"published_after_seconds"`
			LateBySeconds         *float64 `json:"late_by_seconds"`
			TooLate               bool     `json:"too_late"`
			IntegratedAt          *string  `json:"integrated_at"`
		} `json:"log_entries"`
		Verdict string `json:"verdict"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.JSONFormat != JSONFormatV2 || v.Verdict != "INCOMPLETE" || len(v.LogEntries) != 3 {
		t.Fatalf("%+v", v)
	}
	if e := v.LogEntries[0]; e.PublishedAfterSeconds == nil || *e.PublishedAfterSeconds != 2460 || e.LateBySeconds != nil || e.IntegratedAt == nil || *e.IntegratedAt != "2026-11-30T13:41:00Z" {
		t.Errorf("entry 1: %+v", e)
	}
	if e := v.LogEntries[1]; e.LateBySeconds == nil || *e.LateBySeconds != 13260 || !e.TooLate {
		t.Errorf("entry 2: %+v", e)
	}
	if e := v.LogEntries[2]; e.PublishedAfterSeconds != nil || e.IntegratedAt != nil {
		t.Errorf("an unchecked entry carries a time: %+v", e)
	}
}

// The kept original shape is exactly the old field names and
// nanoseconds, now pinned so a code rename cannot move them.
func TestTheOriginalJSONShapeIsKept(t *testing.T) {
	raw, err := reportJSON(jsonSampleReport(), "v1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "json_format") {
		t.Error("v1 gained the v2 version field")
	}
	var v struct {
		LogEntries []map[string]any `json:"log_entries"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	want := []string{"Seq", "LogIndex", "Status", "Signer", "Detail", "Integrated", "LateBy", "PublishedAfter", "TooLate", "TimeChecked", "Method", "ProofNote"}
	for _, k := range want {
		if _, ok := v.LogEntries[1][k]; !ok {
			t.Errorf("v1 entry lacks %s: %v", k, v.LogEntries[1])
		}
	}
	if v.LogEntries[1]["LateBy"] != float64(13260*time.Second) {
		t.Errorf("v1 LateBy %v, want nanoseconds", v.LogEntries[1]["LateBy"])
	}
	if _, err := reportJSON(jsonSampleReport(), "v3"); err == nil {
		t.Error("an unknown shape was accepted")
	}
}
