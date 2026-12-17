package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/evidence/vetest"
)

func evaluationDetail(ev evidence.SecurityEvidenceV1) string {
	for _, c := range ev.Checks {
		if c.ID == evidence.CheckEvaluation {
			return c.Detail
		}
	}
	return ""
}

// By default `evidence build` produces production evidence: an adp-harness evaluation with a provider model counts, a purely scripted one fails the
// evaluation check (complete=false) unless the non-production --allow-scripted-evaluation is given.
func TestEvidenceBuildRefusesScriptedOnlyByDefault(t *testing.T) {
	p := newPipe(t, true)
	out := filepath.Join(p.dir, "adp.json")
	if code, errOut := p.buildWith(out, p.veFile, p.veKeys); code != ExitOK {
		t.Fatal(errOut)
	}
	if ev := readEvidence(t, out); checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeExecuted || !ev.Complete {
		t.Fatalf("adp-harness with a provider model refused: %+v", ev.Checks)
	}
	scripted := p.signVE(vetest.Scripted)
	if code, errOut := p.buildWith(out, scripted, p.veKeys); code != ExitOK {
		t.Fatal(errOut)
	}
	ev := readEvidence(t, out)
	if checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeFailed || ev.Complete || !strings.Contains(evaluationDetail(ev), "purely scripted evaluation") {
		t.Fatalf("a purely scripted evaluation counted for production evidence: %+v", ev.Checks)
	}
	if code, errOut := p.buildWith(out, scripted, p.veKeys, "--allow-scripted-evaluation"); code != ExitOK {
		t.Fatal(errOut)
	}
	if ev := readEvidence(t, out); checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeExecuted || !ev.Complete {
		t.Fatalf("non-production override ignored: %+v", ev.Checks)
	}
	// the non-production switch admits a scripted evaluation, never a stand-in
	standIn := p.signVE(func(m map[string]any) { vetest.Scripted(m); m["harness_adapter"] = "stand-in" })
	if code, errOut := p.buildWith(out, standIn, p.veKeys, "--allow-scripted-evaluation"); code != ExitOK {
		t.Fatal(errOut)
	}
	if ev := readEvidence(t, out); checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeFailed {
		t.Fatalf("--allow-scripted-evaluation let a stand-in through: %+v", ev.Checks)
	}
}

// adp-harness without a real provider model never counts.
func TestEvidenceBuildRefusesADPHarnessWithoutProviderModel(t *testing.T) {
	p := newPipe(t, true)
	out := filepath.Join(p.dir, "adp.json")
	ve := p.signVE(func(m map[string]any) { m["model_mode"] = "scripted" })
	for _, extra := range [][]string{nil, {"--allow-scripted-evaluation"}} {
		if code, errOut := p.buildWith(out, ve, p.veKeys, extra...); code != ExitOK {
			t.Fatal(errOut)
		}
		if ev := readEvidence(t, out); checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeFailed || ev.Complete {
			t.Fatalf("adp-harness without a provider model counted (%v): %+v", extra, ev.Checks)
		}
	}
}

// --allow-scripted-evaluation, like the other evaluation switches, needs --verified-evaluation.
func TestAllowScriptedEvaluationNeedsAVerifiedEvaluation(t *testing.T) {
	p := newPipe(t, false)
	out := filepath.Join(p.dir, "u.json")
	if code, errOut := p.buildWith(out, "", "", "--allow-scripted-evaluation"); code == ExitOK || !strings.Contains(errOut, "--allow-scripted-evaluation only make sense with --verified-evaluation") {
		t.Fatalf("%d %s", code, errOut)
	}
}
