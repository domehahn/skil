package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvidenceVerifyHonoursRevocations(t *testing.T) {
	p := newPipe(t, true)
	unsigned, signed := filepath.Join(p.dir, "u.json"), filepath.Join(p.dir, "s.json")
	mustOK(t, p.buildArgs(unsigned)...)
	mustOK(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--output", signed)
	ev := readEvidence(t, unsigned)
	verify := func(rev string) (int, string) {
		f := filepath.Join(p.dir, "rev.json")
		_ = os.WriteFile(f, []byte(rev), 0o600)
		code, _, errOut := runCLI(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--require-complete", "--revocations", f)
		return code, errOut
	}
	if code, e := verify(`{}`); code != ExitOK {
		t.Fatalf("empty list: %d %s", code, e)
	}
	for name, rev := range map[string]string{
		"key":           `{"keys":["` + p.evID + `"]}`,
		"subject":       `{"subjects":["` + ev.Subject.Digest + `"]}`,
		"evidence":      `{"evidence":["` + ev.EvidenceDigest + `"]}`,
		"skill version": `{"skills":["` + ev.Subject.Name + "@" + ev.Subject.Version + `"]}`,
	} {
		if code, e := verify(rev); code != ExitGateFail || !strings.Contains(e, "revoked") {
			t.Errorf("%s: %d %s", name, code, e)
		}
	}
	// a malformed list is an input error, never "nothing revoked"
	if code, _ := verify(`{"keyz":[]}`); code == ExitOK {
		t.Error("a malformed revocation list was ignored")
	}
}

func TestEvidenceVerifyRevocationStateMustBeKnownAndFresh(t *testing.T) {
	p := newPipe(t, true)
	unsigned, signed := filepath.Join(p.dir, "u.json"), filepath.Join(p.dir, "s.json")
	mustOK(t, p.buildArgs(unsigned)...)
	mustOK(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--output", signed)
	base := []string{"evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg}
	if code, _, e := runCLI(t, append(base, "--require-revocations")...); code == ExitOK || !strings.Contains(e, "unknown") {
		t.Fatalf("--require-revocations without a list: %d %s", code, e)
	}
	if code, _, _ := runCLI(t, append(base, "--revocations", filepath.Join(p.dir, "missing.json"))...); code == ExitOK {
		t.Fatal("a missing revocation list was treated as empty")
	}
	write := func(name, body string) string {
		f := filepath.Join(p.dir, name)
		_ = os.WriteFile(f, []byte(body), 0o600)
		return f
	}
	now := time.Now().UTC()
	stale := write("stale.json", `{"updated_at":"`+now.Add(-72*time.Hour).Format(time.RFC3339)+`"}`)
	undated := write("undated.json", `{}`)
	fresh := write("fresh.json", `{"updated_at":"`+now.Add(-time.Minute).Format(time.RFC3339)+`"}`)
	for name, f := range map[string]string{"stale": stale, "undated": undated} {
		if code, _, e := runCLI(t, append(base, "--require-revocations", "--revocations", f, "--revocations-max-age", "24h")...); code != ExitGateFail || !strings.Contains(e, "stale") {
			t.Errorf("%s list: %d %s", name, code, e)
		}
	}
	if code, _, e := runCLI(t, append(base, "--require-revocations", "--revocations", fresh, "--revocations-max-age", "24h")...); code != ExitOK {
		t.Fatalf("fresh list refused: %d %s", code, e)
	}
}

func TestRevokeCheckFailsClosed(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "rev.json")
	digest := "sha256:" + strings.Repeat("3", 64)
	if code, _, e := runCLI(t, "revoke", "check", "--registry", reg, digest); code != ExitGateFail || !strings.Contains(e, "UNKNOWN") {
		t.Fatalf("missing registry: %d %s", code, e)
	}
	if code, _, e := runCLI(t, "revoke", "check", "--registry", reg, "--production", digest); code != ExitInput {
		t.Fatalf("--production without --max-age: %d %s", code, e)
	}
	mustOK(t, "revoke", "init", "--registry", reg)
	if code, _, _ := runCLI(t, "revoke", "init", "--registry", reg); code != ExitInput {
		t.Fatal("revoke init overwrote an existing registry")
	}
	mustOK(t, "revoke", "check", "--registry", reg, "--production", "--max-age", "1h", digest)
	_ = os.WriteFile(reg, []byte(`{"version":1,"revoked":[],"updated_at":"2020-01-01T00:00:00Z"}`), 0o600)
	if code, _, e := runCLI(t, "revoke", "check", "--registry", reg, "--production", "--max-age", "1h", digest); code != ExitGateFail || !strings.Contains(e, "stale") {
		t.Fatalf("stale registry: %d %s", code, e)
	}
	_ = os.WriteFile(reg, []byte(`{"version":1,"revoked":[]`), 0o600)
	if code, _, _ := runCLI(t, "revoke", "check", "--registry", reg, digest); code == ExitOK {
		t.Fatal("malformed registry treated as empty")
	}
}
