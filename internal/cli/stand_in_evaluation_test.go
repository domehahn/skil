package cli

import (
	"path/filepath"
	"testing"

	"github.com/domehahn/skil/internal/evidence"
)

// An evaluation labelled harness_adapter=stand-in (or unlabelled, or of an unknown adapter) never makes the evaluation check executed; only the
// test-only flag lets one through.
func TestStandInEvaluationsDoNotCount(t *testing.T) {
	p := newPipe(t, true)
	out := filepath.Join(p.dir, "standin.json")
	for name, adapter := range map[string]any{"stand-in": "stand-in", "unknown adapter": "adp-harness", "unlabelled": ""} {
		ve := p.signVE(func(m map[string]any) { m["harness_adapter"] = adapter })
		if code, errOut := p.buildWith(out, ve, p.veKeys); code != ExitOK {
			t.Fatalf("%s: %s", name, errOut)
		}
		if ev := readEvidence(t, out); checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeFailed || ev.Complete {
			t.Fatalf("%s counted as an evaluation: %+v", name, ev.Checks)
		}
	}
	ve := p.signVE(func(m map[string]any) { m["harness_adapter"] = "stand-in" })
	if code, errOut := p.buildWith(out, ve, p.veKeys, "--allow-stand-in-evaluation"); code != ExitOK {
		t.Fatal(errOut)
	}
	if ev := readEvidence(t, out); checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeExecuted {
		t.Fatalf("test-only override ignored: %+v", ev.Checks)
	}
}
