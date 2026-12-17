package evidence

import (
	"strings"
	"testing"

	"github.com/domehahn/skil/internal/evidence/vetest"
)

// productionInputs is the configuration production evidence is built with (the CLI default and the hardened signing service).
func productionInputs(mutate func(map[string]any)) PipelineInputs {
	in := completeInputs()
	in.RequireNativeEvaluation, in.RejectStandInEvaluation, in.RejectScriptedOnlyEvaluation = true, true, true
	in.Evaluation = openVE(mutate)
	return in
}

func evaluationCheck(t *testing.T, in PipelineInputs) CheckV1 {
	t.Helper()
	for _, c := range EvaluateChecks(in) {
		if c.ID == CheckEvaluation {
			return c
		}
	}
	t.Fatal("no evaluation check")
	return CheckV1{}
}

// Production evidence accepts the ADP agent harness with a real provider model over the agent-driver bridge: evaluation executed, complete.
func TestProductionEvidenceAcceptsADPHarnessWithProviderModel(t *testing.T) {
	in := productionInputs(nil)
	if c := evaluationCheck(t, in); c.Outcome != OutcomeExecuted || !strings.Contains(c.Detail, "harness_adapter=adp-harness model_mode=provider") {
		t.Fatalf("%+v", c)
	}
	if ev, err := BuildPipelineEvidence(in); err != nil || !ev.Complete {
		t.Fatalf("adp-harness production evidence: %v complete=%v", err, ev != nil && ev.Complete)
	}
}

// Purely scripted no longer feeds production evidence: skeval-scripted fails the check with its own detail, whatever its model mode, and the evidence
// is not complete. Outside production (RejectScriptedOnlyEvaluation unset, --allow-scripted-evaluation) it still counts.
func TestProductionEvidenceRefusesScriptedOnlyEvaluation(t *testing.T) {
	for _, mode := range []string{"scripted", "provider"} {
		in := productionInputs(func(m map[string]any) { vetest.Scripted(m); m["model_mode"] = mode })
		c := evaluationCheck(t, in)
		if c.Outcome != OutcomeFailed || !strings.Contains(c.Detail, "purely scripted evaluation") || !strings.Contains(c.Detail, `"adp-harness"`) {
			t.Fatalf("scripted (%s) in production evidence: %+v", mode, c)
		}
		if ev, err := BuildPipelineEvidence(in); err != nil || ev.Complete {
			t.Fatalf("scripted (%s) production evidence is complete: %v", mode, err)
		}
		in.RejectScriptedOnlyEvaluation = false
		if c := evaluationCheck(t, in); c.Outcome != OutcomeExecuted {
			t.Fatalf("scripted (%s) outside production: %+v", mode, c)
		}
	}
}

// adp-harness counts only with a real provider model; a stand-in stays refused; the scripted-only rule never lets a stand-in through.
func TestADPHarnessWithoutProviderModelAndStandInsAreRefused(t *testing.T) {
	for _, mode := range []string{"scripted", "", "stub"} {
		c := evaluationCheck(t, productionInputs(func(m map[string]any) { m["model_mode"] = mode }))
		if c.Outcome != OutcomeFailed || !strings.Contains(c.Detail, "did not use a real provider model") {
			t.Errorf("adp-harness, model_mode %q: %+v", mode, c)
		}
	}
	for _, adapter := range []string{"stand-in", "", "adp-harness-v2"} {
		in := productionInputs(func(m map[string]any) { vetest.Scripted(m); m["harness_adapter"] = adapter })
		if c := evaluationCheck(t, in); c.Outcome != OutcomeFailed || !strings.Contains(c.Detail, "a stand-in never feeds evidence") {
			t.Errorf("adapter %q: %+v", adapter, c)
		}
		in.RejectScriptedOnlyEvaluation = false // the non-production switch does not admit stand-ins either
		if c := evaluationCheck(t, in); c.Outcome != OutcomeFailed {
			t.Errorf("adapter %q outside production: %+v", adapter, c)
		}
	}
}

// Each adapter has exactly one native bridge: adp-harness over skrun's native mode, or a scripted evaluation over the agent-driver bridge, fails.
func TestNativeBridgeIsPerAdapter(t *testing.T) {
	if c := evaluationCheck(t, productionInputs(func(m map[string]any) { m["isolation_bridge"] = NativeEvaluationBridge })); c.Outcome != OutcomeFailed || !strings.Contains(c.Detail, "native evaluation mode required") {
		t.Errorf("adp-harness over skrun-evaluation-mode: %+v", c)
	}
	in := productionInputs(func(m map[string]any) { vetest.Scripted(m); m["isolation_bridge"] = ADPHarnessBridge })
	in.RejectScriptedOnlyEvaluation = false
	if c := evaluationCheck(t, in); c.Outcome != OutcomeFailed || !strings.Contains(c.Detail, "native evaluation mode required") {
		t.Errorf("scripted over adp-harness-driver: %+v", c)
	}
}

// The adapter does not relax anything: a failed or incomplete adp-harness evaluation is not executed.
func TestADPHarnessOutcomeStillDecides(t *testing.T) {
	if c := evaluationCheck(t, productionInputs(func(m map[string]any) { m["passed"] = false })); c.Outcome != OutcomeFailed {
		t.Errorf("failed: %+v", c)
	}
	if c := evaluationCheck(t, productionInputs(func(m map[string]any) { m["coverage_sufficient"], m["passed"] = false, false })); c.Outcome != OutcomeSkipped {
		t.Errorf("incomplete: %+v", c)
	}
}
