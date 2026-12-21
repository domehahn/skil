package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/evidence/vetest"
	"github.com/domehahn/skil/internal/signing"
)

func (p *pipe) buildWith(out string, ve, keys string, extra ...string) (int, string) {
	args := []string{"evidence", "build", p.pkg, "--runner-id", "ci-runner-1", "--output", out,
		"--osv", "--osv-offline", "--osv-cache", p.osvCache, "--yara-builtin",
		"--trusted-keys", p.authorKeys, "--package-signature", p.sigFile, "--provenance", p.provFile}
	if ve != "" {
		args = append(args, "--verified-evaluation", ve)
	}
	if keys != "" {
		args = append(args, "--evaluation-verifier-keys", keys)
	}
	code, _, errOut := runCLI(p.t, append(args, extra...)...)
	return code, errOut
}

func mustRefuse(t *testing.T, p *pipe, ve, keys, want string, extra ...string) {
	t.Helper()
	out := filepath.Join(p.dir, "refused.json")
	_ = os.Remove(out)
	code, errOut := p.buildWith(out, ve, keys, extra...)
	if code == ExitOK || !strings.Contains(errOut, want) {
		t.Fatalf("expected a refusal containing %q, got exit %d: %s", want, code, errOut)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("evidence was written despite the refusal")
	}
}

// What the evaluation check does with each kind of Verified Evaluation (EVALUATION_RECORD.md section 6, rule 3), through the real CLI.
func TestVerifiedEvaluationOutcomesThroughTheCLI(t *testing.T) {
	for name, c := range map[string]struct {
		mutate   func(map[string]any)
		outcome  string
		complete bool
	}{
		"positive":            {nil, evidence.OutcomeExecuted, true},
		"complete and failed": {func(m map[string]any) { m["passed"] = false }, evidence.OutcomeFailed, false},
		"not all required cases executed": {func(m map[string]any) {
			m["executed_all_required"], m["passed"] = false, false
			m["counts"] = map[string]any{"required": 6, "executed": 3, "passed": 3, "failed": 0, "skipped": 3, "errors": 0}
		}, evidence.OutcomeSkipped, false},
		"coverage insufficient": {func(m map[string]any) { m["coverage_sufficient"], m["passed"] = false, false }, evidence.OutcomeSkipped, false},
	} {
		p := newPipe(t, false)
		ve := p.signVE(c.mutate)
		out := filepath.Join(p.dir, "u.json")
		if code, errOut := p.buildWith(out, ve, p.veKeys); code != ExitOK {
			t.Fatalf("%s: %d %s", name, code, errOut)
		}
		ev := readEvidence(t, out)
		if got := checkOutcome(ev, evidence.CheckEvaluation); got != c.outcome || ev.Complete != c.complete {
			t.Errorf("%s: evaluation=%s complete=%v, want %s / %v", name, got, ev.Complete, c.outcome, c.complete)
		}
		for _, ch := range ev.Checks {
			if ch.ID == evidence.CheckEvaluation && (!strings.Contains(ch.Detail, "record_digest=sha256:") || !strings.Contains(ch.Detail, "isolation_bridge=adp-harness-driver") || !strings.Contains(ch.Detail, "harness_adapter=adp-harness model_mode=provider")) {
				t.Errorf("%s: audit fields missing from the check detail: %q", name, ch.Detail)
			}
		}
	}
}

func TestVerifiedEvaluationRefusals(t *testing.T) {
	p := newPipe(t, false)
	otherKey := filepath.Join(p.dir, "other.pem")
	_, _ = mustKey(t, otherKey)
	otherPriv, _ := signing.LoadPrivateKey(otherKey)
	write := func(name string, b []byte) string {
		f := filepath.Join(p.dir, name)
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	good := func() map[string]any { return vetest.Positive("sha256:"+p.pkgDigest, p.treeDigest, time.Now()) }

	// foreign signer: a perfectly valid evaluation signed by a key the operator did not configure as evaluation-verifier
	mustRefuse(t, p, write("foreign.json", vetest.Sign(otherPriv, good())), p.veKeys, "not a trusted evaluation-verifier key")
	// the AUTHOR key (or any non-verifier key) is not a verifier either
	authorPriv, _ := signing.LoadPrivateKey(p.authorKey)
	mustRefuse(t, p, write("author.json", vetest.Sign(authorPriv, good())), p.veKeys, "not a trusted evaluation-verifier key")
	// unsigned
	mustRefuse(t, p, write("unsigned.json", []byte(`{"payloadType":"`+vetest.PayloadType+`","payload":"e30=","signatures":[]}`)), p.veKeys, "exactly one signature")
	// a raw JSON verified evaluation without an envelope
	raw := write("raw.json", []byte(`{"schema_version":"skeval.verified-evaluation/v1","passed":true}`))
	mustRefuse(t, p, raw, p.veKeys, "not a DSSE envelope")
	// the Evaluation Record (or authorization) payload type
	priv, _ := signing.LoadPrivateKey(p.veKey)
	for _, pt := range []string{"application/vnd.skeval.evaluation-record.v1+json", "application/vnd.skeval.evaluation-authorization.v1+json"} {
		b := []byte(`{"schema_version":"skeval.verified-evaluation/v1"}`)
		mustRefuse(t, p, write("wrongtype.json", vetest.SignRaw(priv, pt, b)), p.veKeys, "payloadType")
	}
	// tampered after signing
	env := string(vetest.Sign(priv, func() map[string]any { m := good(); m["passed"] = false; return m }()))
	tampered := strings.Replace(env, `"payload":"`, `"payload":"A`, 1) // corrupts the base64 payload
	mustRefuse(t, p, write("tampered.json", []byte(tampered)), p.veKeys, "")
	// wrong package / tree digest
	mustRefuse(t, p, write("otherpkg.json", vetest.Sign(priv, func() map[string]any {
		m := good()
		m["subject"].(map[string]any)["package_digest"] = "sha256:" + strings.Repeat("a", 64)
		return m
	}())), p.veKeys, "about package")
	mustRefuse(t, p, write("othertree.json", vetest.Sign(priv, func() map[string]any {
		m := good()
		s := m["subject"].(map[string]any)
		s["tree_digest"], s["artifact_digest"] = "sha256:"+strings.Repeat("b", 64), "sha256:"+strings.Repeat("b", 64)
		return m
	}())), p.veKeys, "about tree")
	// the keys file is mandatory, and may not contain an author key
	mustRefuse(t, p, write("ok.json", vetest.Sign(priv, good())), "", "--evaluation-verifier-keys")
	both := filepath.Join(p.dir, "both-keys.json")
	writeKeys(t, both, map[string]string{p.authorID: p.authorPub})
	mustRefuse(t, p, write("ok2.json", vetest.Sign(priv, good())), both, "also an author key")
	// verifier flags without a verified evaluation
	mustRefuse(t, p, "", p.veKeys, "only make sense with --verified-evaluation")
	// skil's own eval-result is not evaluation evidence any more
	er := write("eval-result.json", []byte(`{}`))
	mustRefuse(t, p, "", "", "--eval-result is refused", "--eval-result", er)
}

func TestOnlyNativeEvaluationModeCountsByDefault(t *testing.T) {
	p := newPipe(t, true) // the default test evaluation ran in skrun's native evaluation mode
	out := filepath.Join(p.dir, "u.json")
	if code, errOut := p.buildWith(out, p.veFile, p.veKeys); code != ExitOK {
		t.Fatal(errOut)
	}
	if ev := readEvidence(t, out); checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeExecuted || !ev.Complete {
		t.Fatalf("native evaluation refused: %+v", ev.Checks)
	}
	interim := p.signVE(func(m map[string]any) { m["isolation_bridge"] = "skrun-production-envelope" })
	if code, errOut := p.buildWith(out, interim, p.veKeys); code != ExitOK {
		t.Fatal(errOut)
	}
	if ev := readEvidence(t, out); checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeFailed || ev.Complete {
		t.Fatalf("an evaluation that did not run in native mode counted: %+v", ev.Checks)
	}
	if code, errOut := p.buildWith(out, interim, p.veKeys, "--allow-non-native-evaluation"); code != ExitOK {
		t.Fatal(errOut)
	}
	if ev := readEvidence(t, out); checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeExecuted {
		t.Fatalf("test-only override ignored: %+v", ev.Checks)
	}
}

// One key, one role: the evaluation-verifier key cannot also sign the evidence.
func TestVerifierKeyCannotSignEvidence(t *testing.T) {
	p := newPipe(t, true)
	out := filepath.Join(p.dir, "emitted.json")
	args := p.buildArgs(out)
	args[1] = "emit"
	code, _, errOut := runCLI(t, append(args, "--signing-key", p.veKey)...)
	if code == ExitOK || !strings.Contains(errOut, "evaluation-verifier key") {
		t.Fatalf("emit with the verifier key: code=%d err=%s", code, errOut)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("an envelope was written despite the refusal")
	}
}

// The full chain through the real CLI: a positive Verified Evaluation yields complete=true evidence that `evidence verify --require-complete` accepts.
func TestEmitWithPositiveVerifiedEvaluationIsCompleteAndVerifies(t *testing.T) {
	p := newPipe(t, true)
	out := filepath.Join(p.dir, "emitted.json")
	args := p.buildArgs(out)
	args[1] = "emit"
	mustOK(t, append(args, "--signing-key", p.evKey)...)
	mustOK(t, "evidence", "verify", out, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--require-complete", "--require-tree-digest")
	// the same package with an evaluation that failed is signed but never complete
	failed := p.signVE(func(m map[string]any) { m["passed"] = false })
	args = p.buildArgs(out)
	args[1] = "emit"
	args = append(args, "--signing-key", p.evKey)
	for i, a := range args {
		if a == "--verified-evaluation" {
			args[i+1] = failed
		}
	}
	mustOK(t, args...)
	if code, _, _ := runCLI(t, "evidence", "verify", out, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--require-complete"); code != ExitGateFail {
		t.Fatalf("evidence with a failed evaluation passed --require-complete: %d", code)
	}
}
