package signing

import (
	"os"
	"testing"

	"github.com/domehahn/skil/pkg/skil"
)

func TestBindSessionDigestAddsEvidenceToAttestation(t *testing.T) {
	attestation := &skil.Attestation{
		Subject: skil.Subject{Name: "test-skill", SHA256: "sha256:1111111111111111111111111111111111111111111111111111111111111111"},
	}

	opts := SessionContextOptions{
		SystemPrompt:  "You are a helpful coding assistant.",
		Temperature:   0.2,
		Seed:          42,
		SessionMemory: "User asked to refactor auth system.",
	}

	digest := BindSessionDigest(attestation, opts)
	if digest == "" {
		t.Fatalf("expected non-empty session digest")
	}

	if len(attestation.Evidence) == 0 {
		t.Fatalf("expected evidence to be appended to attestation")
	}

	lastEv := attestation.Evidence[len(attestation.Evidence)-1]
	if lastEv.PayloadDigest != digest {
		t.Fatalf("expected evidence payload digest to match session digest")
	}
}

func TestBindSessionDigestRefusesEmptyOrPlaceholderlessContext(t *testing.T) {
	att := &skil.Attestation{Subject: skil.Subject{Name: "s", SHA256: "sha256:11"}}
	if d := BindSessionDigest(att, SessionContextOptions{}); d != "" || len(att.Evidence) != 0 {
		t.Fatalf("an empty session context was bound: %q %v", d, att.Evidence)
	}
	if d := BindSessionDigest(att, SessionContextOptions{SystemPrompt: "p", Temperature: -1}); d != "" {
		t.Fatalf("a negative temperature was bound: %q", d)
	}
}

func TestSessionDigestFramingIsUnambiguous(t *testing.T) {
	a := SessionDigest(SessionContextOptions{SystemPrompt: "ab", SessionMemory: "c"})
	b := SessionDigest(SessionContextOptions{SystemPrompt: "a", SessionMemory: "bc"})
	if a == b {
		t.Fatal("moving bytes between fields must change the session digest")
	}
}

func TestLoadSessionContextIsStrict(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := LoadSessionContext(write("ok.json", `{"system_prompt":"You review code.","temperature":0.2,"seed":7,"session_memory":"m"}`)); err != nil {
		t.Fatalf("valid context refused: %v", err)
	}
	for name, body := range map[string]string{
		"unknown.json":  `{"system_prompt":"p","extra":1}`,
		"empty.json":    `{"system_prompt":"  "}`,
		"trailing.json": `{"system_prompt":"p"} {}`,
	} {
		if _, err := LoadSessionContext(write(name, body)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, err := LoadSessionContext(dir + "/missing.json"); err == nil {
		t.Fatal("missing file accepted")
	}
}
