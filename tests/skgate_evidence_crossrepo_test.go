package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skil/internal/artifact"
	"github.com/domehahn/skil/internal/cli"
	"github.com/domehahn/skil/internal/evidence/vetest"
	"github.com/domehahn/skil/internal/signing"
)

// Cross-repository integration test. The independent oracle for the DSSE/PAE/Ed25519 envelope and for every derived
// assurance fact is the REAL skgate binary (branch fix/adp-e07-evidence-identity-contract), built from a sibling
// checkout. Nothing from skgate is imported. Set SKIL_SKGATE_DIR to the checkout; otherwise the sibling ../skgate-wt
// is tried. The test is skipped, with an explicit message, if no checkout that implements the signed-evidence
// contract is found.

func findSkgate(t *testing.T) string {
	t.Helper()
	cands := []string{os.Getenv("SKIL_SKGATE_DIR"), "../../skgate-wt"}
	for _, c := range cands {
		if c == "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(c, "internal", "admission", "evidence.go"))
		if err == nil && strings.Contains(string(b), "SecurityEvidencePayloadType") {
			abs, _ := filepath.Abs(c)
			return abs
		}
	}
	t.Skip("SKIPPED: no skgate checkout implementing the signed-evidence contract (branch fix/adp-e07-evidence-identity-contract) found; set SKIL_SKGATE_DIR")
	return ""
}

func runSkil(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := cli.New(&out, &errOut).Run(context.Background(), args); code != cli.ExitOK {
		t.Fatalf("skil %v: exit %d: %s", args, code, errOut.String())
	}
	return out.String()
}

type skgateDecision struct {
	Decision       string `json:"decision"`
	EvidenceSource string `json:"evidence_source"`
	Reasons        []struct {
		Code string `json:"code"`
	} `json:"reasons"`
}

func (d skgateDecision) has(code string) bool {
	for _, r := range d.Reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

func TestSkgateConsumesPipelineEvidence(t *testing.T) {
	skgateDir := findSkgate(t)
	work := t.TempDir()
	bin := filepath.Join(work, "skgate")
	build := exec.Command("go", "build", "-o", bin, "./cmd/skgate")
	build.Dir = skgateDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("SKIPPED: cannot build skgate in %s: %v\n%s", skgateDir, err, out)
	}

	// A real skill package, built by skil. Derived from the clean-skill fixture by declaring no filesystem read, so
	// that the scan verdict is CLEAR (the fixture itself yields a LOW over-declaration finding and REVIEW).
	src := filepath.Join(work, "skill")
	if err := copyDir(filepath.Join("fixtures", "clean-skill"), src); err != nil {
		t.Fatal(err)
	}
	y, _ := os.ReadFile(filepath.Join(src, "skil.yaml"))
	y2 := strings.Replace(string(y), `read: ["**/*.md"]`, `read: []`, 1)
	if y2 == string(y) {
		t.Fatal("fixture changed: cannot derive the CLEAR variant")
	}
	_ = os.WriteFile(filepath.Join(src, "skil.yaml"), []byte(y2), 0o644)
	sums := ""
	for _, f := range []string{"CHANGELOG.md", "SKILL.md", "VERSION", "skil.yaml"} {
		b, _ := os.ReadFile(filepath.Join(src, f))
		sums += sha(b) + "  " + f + "\n"
	}
	_ = os.WriteFile(filepath.Join(src, "checksums.txt"), []byte(sums), 0o644)

	pkg := filepath.Join(work, "skill.tgz")
	var built map[string]string
	_ = json.Unmarshal([]byte(runSkil(t, "package", "build", src, "--output", pkg)), &built)
	pkgDigest := "sha256:" + built["package_sha256"]

	authorKey, evKey := filepath.Join(work, "author.pem"), filepath.Join(work, "evidence.pem")
	authorID, authorPub, _ := signing.GeneratePrivateKey(authorKey)
	evID, evPub, _ := signing.GeneratePrivateKey(evKey)
	authorKeys := filepath.Join(work, "author-keys.json")
	b, _ := json.Marshal(map[string]string{authorID: authorPub})
	_ = os.WriteFile(authorKeys, b, 0o600)
	sigFile, provFile := filepath.Join(work, "sig.json"), filepath.Join(work, "prov.json")
	runSkil(t, "package", "sign", pkg, "--signing-key", authorKey, "--output", sigFile)
	runSkil(t, "provenance", "create", pkg, "--repository", "https://example.test/r", "--commit", "0123456789abcdef", "--builder", "ci", "--signing-key", authorKey, "--output", provFile)
	osv := filepath.Join(work, "osv.json")
	_ = os.WriteFile(osv, []byte("{}"), 0o600)

	// skeval's Verified Evaluation is the only source of the evaluation check. skil never calls skeval; the signed record is a file produced by
	// the independent verifier (here: the test, holding a verifier key that is distinct from the author and evidence keys).
	tree, err := artifact.TreeDigest(pkg)
	if err != nil {
		t.Fatal(err)
	}
	vKey := filepath.Join(work, "verifier.pem")
	vID, vPub, _ := signing.GeneratePrivateKey(vKey)
	vPriv, _ := signing.LoadPrivateKey(vKey)
	vKeys := filepath.Join(work, "verifier-keys.json")
	b, _ = json.Marshal(map[string]string{vID: vPub})
	_ = os.WriteFile(vKeys, b, 0o600)
	writeVE := func(name string, priv ed25519.PrivateKey, mutate func(map[string]any)) string {
		ve := vetest.Positive(pkgDigest, tree, time.Now())
		if mutate != nil {
			mutate(ve)
		}
		f := filepath.Join(work, name)
		_ = os.WriteFile(f, vetest.Sign(priv, ve), 0o600)
		return f
	}
	veFile := writeVE("ve.json", vPriv, nil)

	emit := func(name, format string, withEval bool) string {
		out := filepath.Join(work, name)
		args := []string{"evidence", "emit", pkg, "--runner-id", "ci-runner", "--output", out, "--format", format, "--signing-key", evKey,
			"--osv", "--osv-offline", "--osv-cache", osv, "--yara-builtin", "--trusted-keys", authorKeys, "--package-signature", sigFile, "--provenance", provFile}
		if withEval {
			args = append(args, "--verified-evaluation", veFile, "--evaluation-verifier-keys", vKeys)
		}
		runSkil(t, args...)
		return out
	}

	pub, _ := base64.StdEncoding.DecodeString(evPub)
	der, _ := x509.MarshalPKIXPublicKey(ed25519Pub(pub))
	trustedKey := map[string]string{"id": evID, "algorithm": "ed25519", "public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	if pol, err := os.ReadFile(filepath.Join(skgateDir, "internal", "policy", "policy.go")); err == nil && strings.Contains(string(pol), "evidence-provider") {
		trustedKey["purpose"] = "evidence-provider" // newer skgate: keys carry a purpose
	}
	keys := []map[string]string{trustedKey}
	requireEval := false
	if src, err := os.ReadFile(filepath.Join(skgateDir, "internal", "crypto", "attestation", "attestation.go")); err == nil && strings.Contains(string(src), "evaluation-verifier") {
		vder, _ := x509.MarshalPKIXPublicKey(ed25519Pub(mustB64(vPub)))
		keys = append(keys, map[string]string{"id": vID, "algorithm": "ed25519", "purpose": "evaluation-verifier", "public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: vder}))})
		requireEval = true // newer skgate: a signed Verified Evaluation is a precondition of ALLOW
	}
	policy := map[string]any{
		"schema_version": "1.0.0", "name": "production", "environments": []string{"production"},
		"assurance":    map[string]any{"provider": "skil", "minimum_version": "0.1.0", "maximum_age": "168h", "require_complete": true, "require_evaluation": requireEval},
		"signatures":   map[string]any{"required": false, "trusted_identities": []string{}, "trusted_keys": keys},
		"capabilities": map[string]any{"deny": []string{"arbitrary_shell"}, "approval_required": []string{"filesystem_write"}},
		"provenance":   map[string]any{"required": false},
		"risk":         map[string]any{"maximum": "medium"},
		"runtime":      map[string]any{"allowed_commands": []string{"git"}, "allowed_secrets": []string{}, "allow_workspace_write": false, "allow_network": false, "timeout_seconds": 120, "max_output_bytes": 1048576},
	}
	polFile := filepath.Join(work, "policy.json")
	b, _ = json.Marshal(policy)
	_ = os.WriteFile(polFile, b, 0o600)

	evaluate := func(envFile, subject string, veFiles ...string) skgateDecision {
		eb, _ := os.ReadFile(envFile)
		evd := map[string]any{"subject_digest": subject, "security_evidence": json.RawMessage(eb)}
		if len(veFiles) == 1 {
			if vb, err := os.ReadFile(veFiles[0]); err == nil {
				evd["verified_evaluation"] = json.RawMessage(vb)
			}
		} else if requireEval {
			// skgate demands the evaluation: the request carries the one skil consumed
			vb, _ := os.ReadFile(veFile)
			evd["verified_evaluation"] = json.RawMessage(vb)
		}
		req := map[string]any{
			"subject":     map[string]string{"name": "safe-reviewer", "version": "1.0.0", "digest": subject},
			"environment": "production",
			"evidence":    evd,
		}
		rb, _ := json.Marshal(req)
		reqFile := filepath.Join(work, "req.json")
		_ = os.WriteFile(reqFile, rb, 0o600)
		cmd := exec.Command(bin, "evaluate", "--policy", polFile, "--input", reqFile, "--data-dir", filepath.Join(work, "data"))
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		_ = cmd.Run() // a DENY may be a non-zero exit; the decision JSON is the oracle
		var d skgateDecision
		if err := json.Unmarshal(out.Bytes(), &d); err != nil {
			t.Fatalf("skgate output not a decision: %v\nstdout=%s\nstderr=%s", err, out.String(), errb.String())
		}
		return d
	}

	// 1. complete evidence: skgate verifies the DSSE signature and derives complete=true, passed=true -> ALLOW.
	complete := emit("complete.json", "dsse", true)
	d := evaluate(complete, pkgDigest)
	if d.Decision != "ALLOW" || d.EvidenceSource != "signed" || d.has("SKGATE-ASSURANCE-INCOMPLETE") {
		t.Fatalf("complete pipeline evidence not accepted by skgate: %+v", d)
	}

	// 2. a required check not run (evaluation) -> complete=false, signed -> skgate denies as incomplete.
	incomplete := emit("incomplete.json", "dsse", false)
	d = evaluate(incomplete, pkgDigest)
	if d.Decision == "ALLOW" || !d.has("SKGATE-ASSURANCE-INCOMPLETE") {
		t.Fatalf("incomplete evidence must be denied as incomplete: %+v", d)
	}

	// 3. another artifact digest.
	d = evaluate(complete, "sha256:"+strings.Repeat("0", 64))
	if d.Decision == "ALLOW" || !d.has("SKGATE-EVIDENCE-SUBJECT-MISMATCH") {
		t.Fatalf("subject mismatch not denied: %+v", d)
	}

	// 4. tampered payload.
	var env map[string]any
	eb, _ := os.ReadFile(complete)
	_ = json.Unmarshal(eb, &env)
	payload, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
	env["payload"] = base64.StdEncoding.EncodeToString(bytes.Replace(payload, []byte(`"complete":true`), []byte(`"complete":false`), 1))
	tampered := filepath.Join(work, "tampered.json")
	b, _ = json.Marshal(env)
	_ = os.WriteFile(tampered, b, 0o600)
	d = evaluate(tampered, pkgDigest)
	if d.Decision == "ALLOW" || !d.has("SKGATE-EVIDENCE-SIGNATURE-INVALID") {
		t.Fatalf("tampered envelope not rejected: %+v", d)
	}

	// 5. the in-toto flavour is a different payloadType; skgate (which only knows the skil payloadType) must refuse it.
	intoto := emit("intoto.json", "in-toto", true)
	d = evaluate(intoto, pkgDigest)
	if d.Decision == "ALLOW" {
		t.Fatalf("skgate accepted an in-toto-typed envelope: %+v", d)
	}

	// 5b. skgate derives the evaluation check itself from the same Verified Evaluation skil consumed.
	if requireEval {
		d = evaluate(complete, pkgDigest)
		if d.Decision != "ALLOW" {
			t.Fatalf("skgate refused complete evidence with the verified evaluation skil consumed: %+v", d)
		}
		// missing evaluation: DENY although the evidence says complete=true
		noEval := evaluate(complete, pkgDigest, filepath.Join(work, "does-not-exist.json"))
		if noEval.Decision == "ALLOW" {
			t.Fatalf("skgate allowed without a verified evaluation: %+v", noEval)
		}
		// foreign signer (a valid evaluation signed by the author key is not an evaluation-verifier signature)
		authorPriv, _ := signing.LoadPrivateKey(authorKey)
		d = evaluate(complete, pkgDigest, writeVE("ve-foreign.json", authorPriv, nil))
		if d.Decision == "ALLOW" || !d.has("SKGATE-EVALUATION-SIGNATURE-INVALID") {
			t.Fatalf("foreign-signed evaluation not refused: %+v", d)
		}
		// complete and negative
		d = evaluate(complete, pkgDigest, writeVE("ve-failed.json", vPriv, func(m map[string]any) { m["passed"] = false }))
		if d.Decision == "ALLOW" || !d.has("SKGATE-EVALUATION-FAILED") {
			t.Fatalf("failed evaluation not refused: %+v", d)
		}
		// another tree digest
		d = evaluate(complete, pkgDigest, writeVE("ve-tree.json", vPriv, func(m map[string]any) {
			sub := m["subject"].(map[string]any)
			sub["tree_digest"], sub["artifact_digest"] = "sha256:"+strings.Repeat("9", 64), "sha256:"+strings.Repeat("9", 64)
		}))
		if d.Decision == "ALLOW" || !d.has("SKGATE-EVALUATION-SUBJECT-MISMATCH") {
			t.Fatalf("evaluation of another tree not refused: %+v", d)
		}
	}

	// 6. skil's own verifier agrees on the same envelope.
	signerKeys := filepath.Join(work, "signer.json")
	b, _ = json.Marshal(map[string]string{evID: evPub})
	_ = os.WriteFile(signerKeys, b, 0o600)
	runSkil(t, "evidence", "verify", complete, "--trusted-keys", signerKeys, "--package", pkg, "--require-complete")
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func mustB64(s string) []byte { b, _ := base64.StdEncoding.DecodeString(s); return b }

func ed25519Pub(b []byte) ed25519.PublicKey { return ed25519.PublicKey(b) }

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
}
