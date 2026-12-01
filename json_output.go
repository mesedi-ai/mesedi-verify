package main

// The --json output. Two shapes:
//
//   - v2, the default from 30 November 2026: every name lower-case with
//     underscores, durations in seconds, and json_format naming the
//     shape, so a program can tell the shapes apart and detect a later
//     change instead of misreading it.
//   - v1, with --json-format v1: the original shape, in which each log
//     entry used the program's own field names (LogIndex, LateBy) and
//     durations in nanoseconds. Its names are pinned on LogEntryCheck so
//     they no longer move when the code is renamed.
//
// The outside review's round 4, finding N8.

import (
	"encoding/json"
	"fmt"
	"time"
)

// JSONFormatV2 names the default --json shape.
const JSONFormatV2 = "mesedi-verify.report.v2"

// logEntryJSON is one log entry in the v2 shape.
type logEntryJSON struct {
	Seq                   uint64     `json:"seq"`
	LogIndex              string     `json:"log_index"`
	Status                string     `json:"status"`
	Signer                string     `json:"signer,omitempty"`
	Detail                string     `json:"detail,omitempty"`
	IntegratedAt          *time.Time `json:"integrated_at,omitempty"`
	TimeChecked           bool       `json:"time_checked"`
	PublishedAfterSeconds *float64   `json:"published_after_seconds,omitempty"`
	LateBySeconds         *float64   `json:"late_by_seconds,omitempty"`
	TooLate               bool       `json:"too_late"`
	Method                string     `json:"method,omitempty"`
	ProofNote             string     `json:"proof_note,omitempty"`
}

// reportV2 is the report with its log entries in the v2 shape. The
// outer log_entries field takes the place of the embedded one.
type reportV2 struct {
	JSONFormat string `json:"json_format"`
	report
	LogEntries []logEntryJSON `json:"log_entries,omitempty"`
}

func secondsOf(d time.Duration) float64 { return d.Seconds() }

func toLogEntryJSON(c LogEntryCheck) logEntryJSON {
	out := logEntryJSON{Seq: c.Seq, LogIndex: c.LogIndex, Status: c.Status, Signer: c.Signer, Detail: c.Detail,
		TimeChecked: c.TimeChecked, TooLate: c.TooLate, Method: c.Method, ProofNote: c.ProofNote}
	if !c.Integrated.IsZero() {
		t := c.Integrated.UTC()
		out.IntegratedAt = &t
	}
	if c.TimeChecked {
		s := secondsOf(c.PublishedAfter)
		out.PublishedAfterSeconds = &s
	}
	if c.LateBy > 0 {
		s := secondsOf(c.LateBy)
		out.LateBySeconds = &s
	}
	return out
}

// reportJSON renders the report in the shape asked for: "v2" (the
// default) or "v1".
func reportJSON(rep report, format string) ([]byte, error) {
	switch format {
	case "", "v2":
		v := reportV2{JSONFormat: JSONFormatV2, report: rep}
		for _, c := range rep.LogEntries {
			v.LogEntries = append(v.LogEntries, toLogEntryJSON(c))
		}
		return json.MarshalIndent(v, "", "  ")
	case "v1":
		return json.MarshalIndent(rep, "", "  ")
	default:
		return nil, fmt.Errorf("--json-format must be v1 or v2, not %q", format)
	}
}
