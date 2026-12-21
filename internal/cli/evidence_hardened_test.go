package cli

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/evidence/tss"
	"github.com/domehahn/skil/internal/signing"
)

func pemCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, dns []string, usage x509.ExtKeyUsage, serial int64) (tls.Certificate, []byte, []byte) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, DNSNames: dns, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

// The real `skil evidence build` output goes through the real hardened service over mutual TLS and comes back signed; complete=true survives only because
// the service re-derived it from the scan result, the verified evaluation, the package signature and the provenance.
func TestHardenedSigningServiceThroughTheCLI(t *testing.T) {
	p := newPipe(t, true)
	unsigned, scanOut := filepath.Join(p.dir, "u.json"), filepath.Join(p.dir, "scan.json")
	mustOK(t, p.buildArgs(unsigned, "--scan-output", scanOut)...)

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(p.dir, "ca.pem")
	_ = os.WriteFile(caFile, caPEM, 0o600)
	_, sc, sk := pemCert(t, ca, caKey, "tss", []string{"localhost", "127.0.0.1"}, x509.ExtKeyUsageServerAuth, 2)
	_, cc, ck := pemCert(t, ca, caKey, "ci-runner-1", []string{"ci.example"}, x509.ExtKeyUsageClientAuth, 3)
	for n, b := range map[string][]byte{"server.crt": sc, "server.key": sk, "client.crt": cc, "client.key": ck} {
		_ = os.WriteFile(filepath.Join(p.dir, n), b, 0o600)
	}

	runnerKey := filepath.Join(p.dir, "runner.pem")
	rid, rpub := mustKey(t, runnerKey)
	registry := tss.Registry{Runners: []tss.RunnerEntry{{RunnerID: "ci-runner-1", KeyID: rid, PublicKey: rpub, Purposes: []string{tss.PurposeSignEvidence}, Versions: []string{"1.0.0"}, Workloads: []string{"ci.example"}}}}
	rb, _ := json.Marshal(registry)
	reg, err := tss.ParseRegistry(rb)
	if err != nil {
		t.Fatal(err)
	}
	revFile := filepath.Join(p.dir, "rev.json")
	_ = os.WriteFile(revFile, []byte(`{}`), 0o600)
	signer, _ := evidence.NewFileSigner(p.evKey)
	vkeys, _ := loadTrustedKeys(p.veKeys)
	akeys, _ := loadTrustedKeys(p.authorKeys)
	svc := &tss.Service{Signer: signer, Hard: &tss.Hardened{Registry: reg, Revocations: revFile, Replay: tss.FileReplay{Dir: filepath.Join(p.dir, "replay")}, Audit: &tss.AuditLog{Path: filepath.Join(p.dir, "audit.jsonl")},
		VerifierKeys: vkeys, AuthorKeys: akeys, RequirePeer: true}}
	cfg, err := tss.ServerTLS(filepath.Join(p.dir, "server.crt"), filepath.Join(p.dir, "server.key"), caFile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(svc.Handler())
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	args := func(out string, extra ...string) []string {
		a := []string{"evidence", "sign", unsigned, "--hardened", "--signing-service", url, "--runner-key", runnerKey, "--trusted-keys", p.signerKeys, "--scan-result", scanOut,
			"--verified-evaluation", p.veFile, "--package-signature", p.sigFile, "--provenance", p.provFile, "--runner-version", "1.0.0", "--workload-id", "ci.example", "--run-id", "run-1",
			"--tls-cert", filepath.Join(p.dir, "client.crt"), "--tls-key", filepath.Join(p.dir, "client.key"), "--server-ca", caFile, "--contract-present", "--output", out}
		return append(a, extra...)
	}
	signed := filepath.Join(p.dir, "hardened.json")
	if code, _, errOut := runCLI(t, args(signed)...); code != ExitOK {
		t.Fatalf("hardened sign: %d %s", code, errOut)
	}
	mustOK(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--require-complete", "--require-tree-digest")
	if n, err := tss.VerifyAuditLog(filepath.Join(p.dir, "audit.jsonl")); err != nil || n != 2 {
		t.Fatalf("audit: %d %v", n, err)
	}
	// replay: the very same request cannot be sent twice (a fresh nonce is drawn, so tamper with the persistent store instead: spend every proof of the file store)
	// a runner that lies: evidence claiming complete although its verified evaluation was left out of the inputs
	out2 := filepath.Join(p.dir, "lie.json")
	lie := args(out2)
	for i, a := range lie {
		if a == "--verified-evaluation" {
			lie = append(lie[:i], lie[i+2:]...)
			break
		}
	}
	if code, _, _ := runCLI(t, lie...); code == ExitOK {
		t.Fatal("the service signed complete evidence without the verified evaluation it was derived from")
	}
	if _, err := os.Stat(out2); err == nil {
		t.Fatal("an envelope was written after the refusal")
	}
	// a registered version/workload mismatch
	if code, _, _ := runCLI(t, args(filepath.Join(p.dir, "w.json"), "--runner-version", "0.0.1")...); code == ExitOK {
		t.Fatal("an unregistered runner version was signed")
	}
	// plain-http / missing hardened flags are refused client-side
	if code, _, errOut := runCLI(t, "evidence", "sign", unsigned, "--hardened", "--signing-service", "https://localhost:1", "--runner-key", runnerKey, "--trusted-keys", p.signerKeys, "--output", out2); code == ExitOK || !strings.Contains(errOut, "--hardened requires") {
		t.Fatalf("incomplete hardened flags accepted: %d %s", code, errOut)
	}
	_ = ed25519.PublicKey{}
	_ = base64.StdEncoding
	_ = signing.KeyID
}

// The reference mode refuses to be mistaken for the hardened one: `tss serve --hardened` needs every piece.
func TestHardenedServeFailsClosedWithoutItsPieces(t *testing.T) {
	code, _, errOut := runCLI(t, "evidence", "tss", "serve", "--hardened", "--registry", "r.json")
	if code == ExitOK || !strings.Contains(errOut, "required in hardened mode") {
		t.Fatalf("started with a partial configuration: %d %s", code, errOut)
	}
}
