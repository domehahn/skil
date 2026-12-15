package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
