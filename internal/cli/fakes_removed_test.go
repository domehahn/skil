package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skil/internal/signing"
	"github.com/domehahn/skil/pkg/skil"
)

// Every former fake signing path fails closed (WP10): no placeholder signature, no "hardware" label on a software key, no placeholder
// session binding, no ZK "proof" that verifies a hand-written file.

func runFakeCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run(context.Background(), args)
	return code, out.String(), errOut.String()
}

func TestAttestHardwareSignerFailsClosed(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key.pem")
	if _, _, err := signing.GeneratePrivateKey(key); err != nil {
		t.Fatal(err)
	}
	for _, signer := range []string{"pkcs11", "yubikey", "hsm", "anything"} {
		for _, withKey := range []bool{false, true} {
			out := filepath.Join(dir, signer+".json")
			args := []string{"attest", fixture(t, "clean-skill"), "--signer", signer, "--slot", "2", "--output", out}
			if withKey {
				args = append(args, "--signing-key", key)
			}
			code, stdout, stderr := runFakeCLI(args...)
			if code != ExitInput {
				t.Fatalf("--signer %s (key %v): want ExitInput, got %d", signer, withKey, code)
			}
			if !strings.Contains(stderr, "not implemented") {
				t.Fatalf("--signer %s: no explanation: %s", signer, stderr)
			}
			if strings.Contains(stdout+stderr, "hardware_hsm_signature") {
				t.Fatalf("--signer %s: placeholder signature emitted", signer)
			}
			if _, err := os.Stat(out); err == nil {
				t.Fatalf("--signer %s: an attestation was written", signer)
			}
		}
	}
}

func TestAttestFileSignerStillSigns(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key.pem")
	keyID, pub, err := signing.GeneratePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "att.json")
	if code, _, stderr := runFakeCLI("attest", fixture(t, "clean-skill"), "--signer", "file", "--signing-key", key, "--output", out); code != ExitOK {
		t.Fatalf("file signer: %d %s", code, stderr)
	}
	var att skil.Attestation
	data, _ := os.ReadFile(out)
	if err := json.Unmarshal(data, &att); err != nil {
		t.Fatal(err)
	}
	if err := signing.VerifyAttestation(att, map[string]string{keyID: pub}); err != nil {
		t.Fatalf("file-signed attestation does not verify: %v", err)
	}
}

func TestAttestSessionBoundRequiresARealSessionContext(t *testing.T) {
	dir := t.TempDir()
	if code, _, stderr := runFakeCLI("attest", fixture(t, "clean-skill"), "--session-bound"); code != ExitInput || !strings.Contains(stderr, "--session-context") {
		t.Fatalf("--session-bound without a context: %d %s", code, stderr)
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"system_prompt":""}`), 0o600)
	if code, _, _ := runFakeCLI("attest", fixture(t, "clean-skill"), "--session-bound", "--session-context", bad); code != ExitInput {
		t.Fatalf("empty session context accepted: %d", code)
	}
	ctxFile := filepath.Join(dir, "session.json")
	ctx := signing.SessionContextOptions{SystemPrompt: "You review pull requests.", Temperature: 0.1, Seed: 9, SessionMemory: "ticket 42"}
	b, _ := json.Marshal(ctx)
	_ = os.WriteFile(ctxFile, b, 0o600)
	code, stdout, stderr := runFakeCLI("attest", fixture(t, "clean-skill"), "--session-bound", "--session-context", ctxFile)
	if code != ExitOK {
		t.Fatalf("real session context refused: %d %s", code, stderr)
	}
	var att skil.Attestation
	if err := json.Unmarshal([]byte(stdout), &att); err != nil {
		t.Fatal(err)
	}
	want := signing.SessionDigest(ctx)
	found := false
	for _, e := range att.Evidence {
		if e.Type == "session_bound_digest" {
			found = e.PayloadDigest == want
		}
	}
	if !found {
		t.Fatalf("the attestation is not bound to the supplied session (%s)", want)
	}
	placeholder := signing.SessionDigest(signing.SessionContextOptions{SystemPrompt: "Canonical Agent System Prompt", Temperature: 0.2, Seed: 42, SessionMemory: "Session State Memory Digest"})
	if strings.Contains(stdout, placeholder) {
		t.Fatal("the former placeholder session was bound")
	}
}

func TestZKVerifyRefusesAForgedCommitment(t *testing.T) {
	p := filepath.Join(t.TempDir(), "forged.json")
	_ = os.WriteFile(p, []byte(`{"version":1,"artifact_digest":"x","control_commitment":"zk:commit:sha256:00","timestamp":"2026-01-01T00:00:00Z","is_proved":true}`), 0o600)
	if code, _, stderr := runFakeCLI("zk", "verify", p); code != ExitGateFail || !strings.Contains(stderr, "NOT VERIFIED") {
		t.Fatalf("forged ZK commitment: %d %s", code, stderr)
	}
}
