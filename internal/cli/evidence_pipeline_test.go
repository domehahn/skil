package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skil/internal/artifact"
	"github.com/domehahn/skil/internal/eval"
	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/signing"
	"github.com/domehahn/skil/pkg/skil"
	"gopkg.in/yaml.v3"
)

// ciRuntime is a stand-in agent runtime with a non-mock id. It exercises the real eval engine (eval.Run) so the
// resulting EvalResult is structurally real, but it is NOT an isolated production runtime: see docs.
type ciRuntime struct{ eval.MockRuntime }

func (ciRuntime) ID() string { return "ci-stub-runtime" }

type pipe struct {
	t          *testing.T
	dir        string
	pkg        string
	pkgDigest  string
	authorKey  string
	authorID   string
	authorPub  string
	evKey      string
	evID       string
	evPub      string
	authorKeys string // trusted author keys file
	signerKeys string // trusted evidence signer keys file
	sigFile    string
	provFile   string
	evalFile   string
	osvCache   string
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run(context.Background(), args)
	return code, out.String(), errOut.String()
}

func mustOK(t *testing.T, args ...string) string {
	t.Helper()
	code, out, errOut := runCLI(t, args...)
	if code != ExitOK {
		t.Fatalf("skil %v: exit %d\nstderr: %s", args, code, errOut)
	}
	return out
}

func writeKeys(t *testing.T, path string, m map[string]string) {
	t.Helper()
	b, _ := json.Marshal(m)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// newPipe builds a real package of the clean-skill fixture with skil itself, signs package + provenance with an AUTHOR key,
// and prepares a distinct evidence-signing key.
func newPipe(t *testing.T, withEval bool) *pipe {
	t.Helper()
	p := &pipe{t: t, dir: t.TempDir()}
	p.pkg = filepath.Join(p.dir, "skill.tgz")
	out := mustOK(t, "package", "build", fixture(t, "clean-skill"), "--output", p.pkg)
	var built map[string]string
	_ = json.Unmarshal([]byte(out), &built)
	p.pkgDigest = built["package_sha256"]

	p.authorKey = filepath.Join(p.dir, "author.pem")
	p.authorID, p.authorPub = mustKey(t, p.authorKey)
	p.evKey = filepath.Join(p.dir, "evidence.pem")
	p.evID, p.evPub = mustKey(t, p.evKey)
	p.authorKeys = filepath.Join(p.dir, "author-keys.json")
	writeKeys(t, p.authorKeys, map[string]string{p.authorID: p.authorPub})
	p.signerKeys = filepath.Join(p.dir, "signer-keys.json")
	writeKeys(t, p.signerKeys, map[string]string{p.evID: p.evPub})

	p.sigFile = filepath.Join(p.dir, "package-signature.json")
	mustOK(t, "package", "sign", p.pkg, "--signing-key", p.authorKey, "--output", p.sigFile)
	p.provFile = filepath.Join(p.dir, "provenance.json")
	mustOK(t, "provenance", "create", p.pkg, "--repository", "https://example.test/repo", "--commit", "0123456789abcdef",
		"--builder", "ci-builder", "--signing-key", p.authorKey, "--output", p.provFile)
	p.osvCache = filepath.Join(p.dir, "osv.json")
	_ = os.WriteFile(p.osvCache, []byte("{}"), 0o600)

	if withEval {
		art, err := artifact.Load(p.pkg, artifact.Options{})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(fixture(t, "example"), "eval.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var spec skil.EvalSpec
		if err := yaml.Unmarshal(raw, &spec); err != nil {
			t.Fatal(err)
		}
		res := eval.Run(context.Background(), ciRuntime{}, spec, art, 1)
		for i := range res.Runs {
			if res.Runs[i].Violations == nil {
				res.Runs[i].Violations = []string{}
			}
		}
		p.evalFile = filepath.Join(p.dir, "eval-result.json")
		b, _ := json.Marshal(res)
		_ = os.WriteFile(p.evalFile, b, 0o600)
	}
	return p
}

func mustKey(t *testing.T, path string) (string, string) {
	t.Helper()
	id, pub, err := signing.GeneratePrivateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	return id, pub
}

func (p *pipe) buildArgs(out string, extra ...string) []string {
	args := []string{"evidence", "build", p.pkg, "--runner-id", "ci-runner-1", "--output", out,
		"--osv", "--osv-offline", "--osv-cache", p.osvCache, "--yara-builtin",
		"--trusted-keys", p.authorKeys, "--package-signature", p.sigFile, "--provenance", p.provFile}
	if p.evalFile != "" {
		args = append(args, "--eval-result", p.evalFile)
	}
	return append(args, extra...)
}

func readEvidence(t *testing.T, path string) evidence.SecurityEvidenceV1 {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ev evidence.SecurityEvidenceV1
	if err := json.Unmarshal(b, &ev); err != nil {
		t.Fatal(err)
	}
	return ev
}

func checkOutcome(ev evidence.SecurityEvidenceV1, id string) string {
	for _, c := range ev.Checks {
		if c.ID == id {
			return c.Outcome
		}
	}
	return "absent"
}

func TestEvidencePipelineCompleteEndToEnd(t *testing.T) {
	p := newPipe(t, true)
	unsigned := filepath.Join(p.dir, "unsigned.json")
	scanOut := filepath.Join(p.dir, "scan.json")
	mustOK(t, p.buildArgs(unsigned, "--scan-output", scanOut)...)
	ev := readEvidence(t, unsigned)
	for _, c := range ev.Checks {
		if c.Outcome != evidence.OutcomeExecuted {
			t.Fatalf("check %s = %s (%s)", c.ID, c.Outcome, c.Detail)
		}
	}
	if !ev.Complete {
		t.Fatal("all required checks executed but complete=false")
	}
	if ev.Subject.Digest != "sha256:"+p.pkgDigest {
		t.Fatalf("subject %s != package digest %s", ev.Subject.Digest, p.pkgDigest)
	}
	for _, format := range []string{"dsse", "in-toto"} {
		signed := filepath.Join(p.dir, "evidence-"+format+".json")
		mustOK(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--format", format, "--output", signed)
		out := mustOK(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg,
			"--scan-result", scanOut, "--require-complete")
		if !strings.Contains(out, `"complete": true`) || !strings.Contains(out, p.evID) {
			t.Fatalf("verify output: %s", out)
		}
	}
	// emit = build + sign in one process
	emitted := filepath.Join(p.dir, "emitted.json")
	args := p.buildArgs(emitted)
	args[1] = "emit"
	mustOK(t, append(args, "--signing-key", p.evKey)...)
	mustOK(t, "evidence", "verify", emitted, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--require-complete")
}

func TestEvidencePipelineMissingEvalIsNotRunNeverPassed(t *testing.T) {
	p := newPipe(t, false)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	ev := readEvidence(t, unsigned)
	if got := checkOutcome(ev, evidence.CheckEvaluation); got != evidence.OutcomeSkipped {
		t.Fatalf("evaluation outcome = %s, want skipped", got)
	}
	if ev.Complete {
		t.Fatal("complete=true without an evaluation")
	}
	signed := filepath.Join(p.dir, "s.json")
	mustOK(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--output", signed)
	code, _, _ := runCLI(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--require-complete")
	if code != ExitGateFail {
		t.Fatalf("--require-complete on incomplete evidence exit %d, want %d", code, ExitGateFail)
	}
}

func TestEvidencePipelineDefaultFlagsAreIncomplete(t *testing.T) {
	p := newPipe(t, true)
	unsigned := filepath.Join(p.dir, "u.json")
	// no --osv/--yara-builtin: vulnerability and malware checks were not requested
	mustOK(t, "evidence", "build", p.pkg, "--runner-id", "r", "--output", unsigned, "--trusted-keys", p.authorKeys,
		"--package-signature", p.sigFile, "--provenance", p.provFile, "--eval-result", p.evalFile)
	ev := readEvidence(t, unsigned)
	if ev.Complete || checkOutcome(ev, evidence.CheckVulnerability) != evidence.OutcomeSkipped || checkOutcome(ev, evidence.CheckMalware) != evidence.OutcomeSkipped {
		t.Fatalf("expected incomplete with skipped vulnerability/malware checks, got complete=%v %+v", ev.Complete, ev.Checks)
	}
}

func TestEvidencePipelineMockEvalRejected(t *testing.T) {
	p := newPipe(t, true)
	var res skil.EvalResult
	b, _ := os.ReadFile(p.evalFile)
	_ = json.Unmarshal(b, &res)
	res.Runtime = "mock"
	b, _ = json.Marshal(res)
	_ = os.WriteFile(p.evalFile, b, 0o600)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	ev := readEvidence(t, unsigned)
	if checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeFailed || ev.Complete {
		t.Fatalf("mock evaluation must fail the check: %+v", ev.Checks)
	}
}

func TestEvidencePipelineEvalForOtherPackageRejected(t *testing.T) {
	p := newPipe(t, true)
	var res skil.EvalResult
	b, _ := os.ReadFile(p.evalFile)
	_ = json.Unmarshal(b, &res)
	res.ArtifactDigest = strings.Repeat("a", 64)
	b, _ = json.Marshal(res)
	_ = os.WriteFile(p.evalFile, b, 0o600)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	if ev := readEvidence(t, unsigned); checkOutcome(ev, evidence.CheckEvaluation) != evidence.OutcomeFailed || ev.Complete {
		t.Fatalf("eval bound to another digest must fail: %+v", ev.Checks)
	}
}

func TestEvidencePipelineSignerIsPackageAuthorRefused(t *testing.T) {
	p := newPipe(t, true)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	out := filepath.Join(p.dir, "s.json")
	code, _, errOut := runCLI(t, "evidence", "sign", unsigned, "--signing-key", p.authorKey, "--output", out)
	if code == ExitOK || !strings.Contains(errOut, "separation of duties") {
		t.Fatalf("author key signed its own evidence: code=%d err=%s", code, errOut)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("an envelope was written despite the refusal")
	}
	// emit refuses too
	args := p.buildArgs(out)
	args[1] = "emit"
	if code, _, errOut := runCLI(t, append(args, "--signing-key", p.authorKey)...); code == ExitOK || !strings.Contains(errOut, "separation of duties") {
		t.Fatalf("emit with the author key: code=%d err=%s", code, errOut)
	}
}

func TestEvidencePipelineSignerIsProvenanceSignerOnlyRefused(t *testing.T) {
	// Package signed by the author, provenance signed by a builder key; the evidence key equals the BUILDER key.
	p := newPipe(t, true)
	builderKey := filepath.Join(p.dir, "builder.pem")
	bid, bpub := mustKey(t, builderKey)
	mustOK(t, "provenance", "create", p.pkg, "--repository", "https://example.test/repo", "--commit", "0123456789abcdef",
		"--builder", "ci-builder", "--signing-key", builderKey, "--output", p.provFile)
	writeKeys(t, p.authorKeys, map[string]string{p.authorID: p.authorPub, bid: bpub})
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	code, _, errOut := runCLI(t, "evidence", "sign", unsigned, "--signing-key", builderKey, "--output", filepath.Join(p.dir, "s.json"))
	if code == ExitOK || !strings.Contains(errOut, "separation of duties") {
		t.Fatalf("provenance signer signed evidence: code=%d err=%s", code, errOut)
	}
}

func TestEvidencePipelineRelabelledAuthorKeyStillRefused(t *testing.T) {
	// The author labels their key with an arbitrary --key-id; the canonical fingerprint is still recorded.
	p := newPipe(t, true)
	mustOK(t, "package", "sign", p.pkg, "--signing-key", p.authorKey, "--key-id", "release-key", "--output", p.sigFile)
	mustOK(t, "provenance", "create", p.pkg, "--repository", "https://example.test/repo", "--commit", "0123456789abcdef",
		"--builder", "ci-builder", "--signing-key", p.authorKey, "--key-id", "release-key", "--output", p.provFile)
	writeKeys(t, p.authorKeys, map[string]string{"release-key": p.authorPub})
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	code, _, errOut := runCLI(t, "evidence", "sign", unsigned, "--signing-key", p.authorKey, "--output", filepath.Join(p.dir, "s.json"))
	if code == ExitOK || !strings.Contains(errOut, "separation of duties") {
		t.Fatalf("relabelled author key signed evidence: code=%d err=%s", code, errOut)
	}
}

func TestEvidencePipelineNoAuthorIdentityRefusesToSign(t *testing.T) {
	p := newPipe(t, true)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, "evidence", "build", p.pkg, "--runner-id", "r", "--output", unsigned)
	code, _, errOut := runCLI(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--output", filepath.Join(p.dir, "s.json"))
	if code == ExitOK || !strings.Contains(errOut, "separation of duties") {
		t.Fatalf("signed without any author identity: code=%d err=%s", code, errOut)
	}
	// An operator can state the author out of band.
	mustOK(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--author-key-id", p.authorID, "--output", filepath.Join(p.dir, "s.json"))
	if code, _, _ := runCLI(t, "evidence", "sign", unsigned, "--signing-key", p.authorKey, "--author-key-id", p.authorID, "--output", filepath.Join(p.dir, "s2.json")); code == ExitOK {
		t.Fatal("out-of-band author id ignored")
	}
}

func TestEvidencePipelineBadAuthorSignatureFailsChecks(t *testing.T) {
	p := newPipe(t, true)
	// untrusted author key: not in --trusted-keys
	writeKeys(t, p.authorKeys, map[string]string{})
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	ev := readEvidence(t, unsigned)
	if checkOutcome(ev, evidence.CheckPackageSignature) != evidence.OutcomeFailed || checkOutcome(ev, evidence.CheckProvenance) != evidence.OutcomeFailed || ev.Complete {
		t.Fatalf("unverifiable author artifacts must fail their checks: %+v", ev.Checks)
	}
}

func TestEvidencePipelineSignatureFromDifferentPackageFails(t *testing.T) {
	p := newPipe(t, true)
	other := filepath.Join(p.dir, "other.tgz")
	mustOK(t, "package", "build", fixture(t, "goal-boundary-containment"), "--output", other)
	mustOK(t, "package", "sign", other, "--signing-key", p.authorKey, "--output", p.sigFile)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	ev := readEvidence(t, unsigned)
	if checkOutcome(ev, evidence.CheckPackageSignature) != evidence.OutcomeFailed || ev.Complete {
		t.Fatalf("signature for another package must fail: %+v", ev.Checks)
	}
}

func TestEvidencePipelineProvenanceForDifferentPackageFails(t *testing.T) {
	p := newPipe(t, true)
	other := filepath.Join(p.dir, "other.tgz")
	mustOK(t, "package", "build", fixture(t, "goal-boundary-containment"), "--output", other)
	mustOK(t, "provenance", "create", other, "--repository", "https://example.test/repo", "--commit", "0123456789abcdef",
		"--builder", "ci-builder", "--signing-key", p.authorKey, "--output", p.provFile)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	ev := readEvidence(t, unsigned)
	if checkOutcome(ev, evidence.CheckProvenance) != evidence.OutcomeFailed || ev.Complete {
		t.Fatalf("provenance for another package must fail: %+v", ev.Checks)
	}
}

func signedFixture(t *testing.T) (*pipe, string, string) {
	t.Helper()
	p := newPipe(t, true)
	unsigned := filepath.Join(p.dir, "u.json")
	scanOut := filepath.Join(p.dir, "scan.json")
	mustOK(t, p.buildArgs(unsigned, "--scan-output", scanOut)...)
	signed := filepath.Join(p.dir, "s.json")
	mustOK(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--output", signed)
	return p, signed, scanOut
}

func TestEvidenceVerifyTamperedEnvelopeRejected(t *testing.T) {
	p, signed, _ := signedFixture(t)
	var env evidence.SignedEvidenceV1
	b, _ := os.ReadFile(signed)
	_ = json.Unmarshal(b, &env)
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	tampered := strings.Replace(string(raw), `"critical_count":0`, `"critical_count":7`, 1)
	if tampered == string(raw) {
		t.Fatal("tamper target not found")
	}
	env.Payload = base64.StdEncoding.EncodeToString([]byte(tampered))
	out := filepath.Join(p.dir, "t.json")
	b, _ = json.Marshal(env)
	_ = os.WriteFile(out, b, 0o600)
	if code, _, errOut := runCLI(t, "evidence", "verify", out, "--trusted-keys", p.signerKeys, "--package", p.pkg); code != ExitGateFail || !strings.Contains(errOut, "signature") {
		t.Fatalf("tampered payload accepted: code=%d err=%s", code, errOut)
	}
}

func TestEvidenceVerifyTamperedScanResultRejected(t *testing.T) {
	p, signed, scanOut := signedFixture(t)
	b, _ := os.ReadFile(scanOut)
	b = bytes.Replace(b, []byte(`"status": "PASS"`), []byte(`"status": "FAIL"`), 1)
	b = append(b, ' ')
	_ = os.WriteFile(scanOut, b, 0o600)
	if code, _, errOut := runCLI(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--scan-result", scanOut); code != ExitGateFail || !strings.Contains(errOut, "scan result") {
		t.Fatalf("tampered scan result accepted: code=%d err=%s", code, errOut)
	}
}

func TestEvidenceVerifyWrongSubjectDigestRejected(t *testing.T) {
	p, signed, _ := signedFixture(t)
	wrong := "sha256:" + strings.Repeat("0", 64)
	if code, _, errOut := runCLI(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--subject-digest", wrong); code != ExitGateFail || !strings.Contains(errOut, "does not match expected artifact digest") {
		t.Fatalf("wrong subject accepted: code=%d err=%s", code, errOut)
	}
	other := filepath.Join(p.dir, "other.tgz")
	mustOK(t, "package", "build", fixture(t, "goal-boundary-containment"), "--output", other)
	if code, _, _ := runCLI(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", other); code != ExitGateFail {
		t.Fatal("evidence verified against a different package")
	}
}

func TestEvidenceVerifyExpiredRejected(t *testing.T) {
	p, signed, _ := signedFixture(t)
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	if code, _, errOut := runCLI(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--at", future); code != ExitGateFail || !strings.Contains(errOut, "expired") {
		t.Fatalf("expired evidence accepted: code=%d err=%s", code, errOut)
	}
}

func TestEvidenceVerifyUntrustedSignerRejected(t *testing.T) {
	p, signed, _ := signedFixture(t)
	if code, _, _ := runCLI(t, "evidence", "verify", signed, "--trusted-keys", p.authorKeys, "--package", p.pkg); code != ExitGateFail {
		t.Fatal("evidence accepted from a key that is not a trusted evidence signer")
	}
}

func TestEvidenceRefusesDirectoryAndRemoteSubjects(t *testing.T) {
	p := newPipe(t, false)
	if code, _, _ := runCLI(t, "evidence", "build", fixture(t, "clean-skill"), "--runner-id", "r", "--output", filepath.Join(p.dir, "x.json")); code == ExitOK {
		t.Fatal("directory accepted: the subject must be the package digest")
	}
	if code, _, _ := runCLI(t, "evidence", "build", "https://example.test/skill.tgz", "--runner-id", "r", "--output", filepath.Join(p.dir, "x.json")); code == ExitOK {
		t.Fatal("remote source accepted")
	}
	if code, _, _ := runCLI(t, "evidence", "build", p.pkg, "--output", filepath.Join(p.dir, "x.json")); code == ExitOK {
		t.Fatal("missing runner id accepted")
	}
}

func TestEvidenceSignRefusesNonCanonicalKeyFile(t *testing.T) {
	// A signer's key id is always derived from the public key; there is no --key-id on the evidence signing path.
	p := newPipe(t, true)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	code, _, _ := runCLI(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--key-id", "alias", "--output", filepath.Join(p.dir, "s.json"))
	if code == ExitOK {
		t.Fatal("--key-id is not accepted by evidence sign")
	}
}

func TestEvidenceLegacySARIFSignStillRoutes(t *testing.T) {
	code, _, errOut := runCLI(t, "evidence", "sign", "x", "--sarif", "/nonexistent.sarif", "--signing-key", "/nonexistent")
	if code == ExitOK || strings.Contains(errOut, "unsigned evidence") {
		t.Fatalf("legacy path not selected: %d %s", code, errOut)
	}
}

func TestKeygenIsDevOnlyAndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.pem")
	code, _, errOut := runCLI(t, "keygen", "--output", path)
	if code != ExitOK || !strings.Contains(errOut, "DEVELOPMENT/TEST") {
		t.Fatalf("keygen: %d %s", code, errOut)
	}
	if code, _, _ := runCLI(t, "keygen", "--output", path); code == ExitOK {
		t.Fatal("keygen overwrote an existing key")
	}
	k, err := signing.LoadPrivateKey(path)
	if err != nil || len(k) != ed25519.PrivateKeySize {
		t.Fatalf("generated key unusable: %v", err)
	}
}
