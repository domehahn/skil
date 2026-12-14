package cli

import (
	"crypto/ed25519"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/evidence/tss"
	"github.com/domehahn/skil/internal/signing"
)

func TestEvidenceSignViaTrustedSigningService(t *testing.T) {
	p := newPipe(t, true)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	runnerKey := filepath.Join(p.dir, "runner.pem")
	mustKey(t, runnerKey)
	runnerPriv, _ := signing.LoadPrivateKey(runnerKey)
	signer, err := evidence.NewFileSigner(p.evKey)
	if err != nil {
		t.Fatal(err)
	}
	svc := &tss.Service{Signer: signer, Runners: map[string]ed25519.PublicKey{"ci-runner-1": runnerPriv.Public().(ed25519.PublicKey)}}
	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()

	signed := filepath.Join(p.dir, "svc.json")
	mustOK(t, "evidence", "sign", unsigned, "--signing-service", srv.URL, "--runner-key", runnerKey, "--trusted-keys", p.signerKeys, "--output", signed)
	mustOK(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--require-complete")

	// a runner the service does not know is refused and nothing is written
	otherKey := filepath.Join(p.dir, "other-runner.pem")
	mustKey(t, otherKey)
	out2 := filepath.Join(p.dir, "svc2.json")
	if code, _, _ := runCLI(t, "evidence", "sign", unsigned, "--signing-service", srv.URL, "--runner-key", otherKey, "--trusted-keys", p.signerKeys, "--output", out2); code == ExitOK {
		t.Fatal("service signed for a runner key it does not know")
	}
	if _, err := os.Stat(out2); err == nil {
		t.Fatal("output written after refusal")
	}
	// plain http to a non-loopback host is refused client-side
	if code, _, errOut := runCLI(t, "evidence", "sign", unsigned, "--signing-service", "http://signing.example.test", "--runner-key", runnerKey, "--trusted-keys", p.signerKeys, "--output", out2); code == ExitOK || !strings.Contains(errOut, "https") {
		t.Fatalf("plain http to a remote host accepted: %d %s", code, errOut)
	}
	// a signing service that holds the author key refuses (separation of duties)
	authorSigner, _ := evidence.NewFileSigner(p.authorKey)
	bad := httptest.NewServer((&tss.Service{Signer: authorSigner, Runners: svc.Runners}).Handler())
	defer bad.Close()
	if code, _, _ := runCLI(t, "evidence", "sign", unsigned, "--signing-service", bad.URL, "--runner-key", runnerKey, "--trusted-keys", p.signerKeys, "--output", out2); code == ExitOK {
		t.Fatal("a signing service holding the author key signed")
	}
}
