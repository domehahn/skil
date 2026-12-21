package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/evidence/tss"
	"github.com/domehahn/skil/internal/signing"
)

// tssServeHardened is `skil evidence tss serve --hardened ...`: the production mode of the Trusted Signing Service (internal/evidence/tss/hardened.go).
// Everything is required; a missing piece refuses to start (fail closed). The signing key is either a key file (development) or a custody service.
func (a *App) tssServeHardened(args []string) int {
	fs := newFlags("evidence tss serve --hardened", a.Err)
	_ = fs.Bool("hardened", true, "hardened mode")
	registry := fs.String("registry", "", "runner registry JSON (purpose-bound keys with validity windows, versions and workloads)")
	revocations := fs.String("revocations", "", "revocation list JSON, re-read on every request")
	revocationsMaxAge := fs.Duration("revocations-max-age", 0, "refuse to sign while the revocation list's updated_at is missing or older than this (0: no freshness bound)")
	replayDir := fs.String("replay-dir", "", "persistent replay store directory")
	auditLog := fs.String("audit-log", "", "hash-chained audit log file")
	certFile := fs.String("tls-cert", "", "server certificate (PEM)")
	keyFile := fs.String("tls-key", "", "server private key (PEM)")
	clientCA := fs.String("client-ca", "", "CA that issues runner client certificates (CN = runner id, first DNS SAN = workload)")
	verifierKeys := fs.String("evaluation-verifier-keys", "", "JSON {key_id: base64 public key} of the trusted skeval evaluation-verifier keys")
	authorKeys := fs.String("author-keys", "", "JSON {key_id: base64 public key} of the trusted package/provenance author keys")
	signingKey := fs.String("signing-key", "", "evidence-signing key file (development); production uses --custody-addr")
	custodyAddr := fs.String("custody-addr", "", "OpenBao/Vault-transit style key custody service (https)")
	custodyKey := fs.String("custody-key", "", "transit key name")
	custodyTokenFile := fs.String("custody-token-file", "", "file holding the custody token")
	listen := fs.String("listen", "127.0.0.1:8443", "listen address")
	if code := parse(fs, args, 0); code != ExitOK {
		return code
	}
	for n, v := range map[string]string{"registry": *registry, "revocations": *revocations, "replay-dir": *replayDir, "audit-log": *auditLog, "tls-cert": *certFile, "tls-key": *keyFile,
		"client-ca": *clientCA, "evaluation-verifier-keys": *verifierKeys, "author-keys": *authorKeys} {
		if v == "" {
			return a.inputError(fmt.Errorf("--%s is required in hardened mode", n))
		}
	}
	var signer evidence.PAESigner
	switch {
	case (*signingKey == "") == (*custodyAddr == ""):
		return a.inputError(errors.New("exactly one of --signing-key (development) or --custody-addr (production) is required"))
	case *signingKey != "":
		fsig, err := evidence.NewFileSigner(*signingKey)
		if err != nil {
			return a.inputError(err)
		}
		signer = fsig
	default:
		tok, err := os.ReadFile(*custodyTokenFile)
		if err != nil || *custodyKey == "" {
			return a.inputError(errors.New("--custody-key and --custody-token-file are required with --custody-addr"))
		}
		ts, err := tss.NewTransitSigner(*custodyAddr, *custodyKey, strings.TrimSpace(string(tok)), nil)
		if err != nil {
			return a.inputError(err)
		}
		signer = ts
	}
	rb, err := os.ReadFile(*registry)
	if err != nil {
		return a.inputError(err)
	}
	reg, err := tss.ParseRegistry(rb)
	if err != nil {
		return a.inputError(err)
	}
	if _, err := tss.LoadRevocations(*revocations); err != nil {
		return a.inputError(err)
	}
	vk, err := loadTrustedKeys(*verifierKeys)
	if err != nil || len(vk) == 0 {
		return a.inputError(errors.New("--evaluation-verifier-keys with at least one key is required"))
	}
	ak, err := loadTrustedKeys(*authorKeys)
	if err != nil || len(ak) == 0 {
		return a.inputError(errors.New("--author-keys with at least one key is required"))
	}
	if _, ok := vk[signer.KeyID()]; ok {
		return a.inputError(errors.New("the evidence-signing key is also listed as an evaluation-verifier key: one key, one role"))
	}
	if _, ok := ak[signer.KeyID()]; ok {
		return a.inputError(errors.New("the evidence-signing key is also listed as an author key: one key, one role"))
	}
	tlsCfg, err := tss.ServerTLS(*certFile, *keyFile, *clientCA)
	if err != nil {
		return a.inputError(err)
	}
	svc := &tss.Service{Signer: signer, Hard: &tss.Hardened{Registry: reg, Revocations: *revocations, RevocationsMaxAge: *revocationsMaxAge, Replay: tss.FileReplay{Dir: *replayDir, Retention: time.Hour},
		Audit: &tss.AuditLog{Path: *auditLog}, VerifierKeys: vk, AuthorKeys: ak, RequirePeer: true}}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return a.inputError(err)
	}
	fmt.Fprintf(a.Err, "Trusted Signing Service (hardened: mTLS, registry, revocations, persistent replay, audit) listening on %s, signer %s\n", ln.Addr(), signer.KeyID())
	srv := &http.Server{Handler: svc.Handler(), TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
	if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return a.internalError(err)
	}
	return ExitOK
}

// signHardened is the runner side of `evidence sign --hardened`.
func (a *App) signHardened(fs *flag.FlagSet, ev *evidence.SecurityEvidenceV1, service, runnerKey, trustedKeys, format, output string, h hardenedFlags) int {
	if runnerKey == "" || trustedKeys == "" || ev.Pipeline == nil || h.scan == "" || h.version == "" || h.workload == "" || h.runID == "" || h.cert == "" || h.key == "" || h.serverCA == "" {
		return a.inputError(errors.New("--hardened requires --runner-key, --trusted-keys, --scan-result, --runner-version, --workload-id, --run-id, --tls-cert, --tls-key and --server-ca"))
	}
	if !strings.HasPrefix(service, "https://") {
		return a.inputError(errors.New("--signing-service must be https for the hardened service (mutual TLS)"))
	}
	priv, err := signing.LoadPrivateKey(runnerKey)
	if err != nil {
		return a.inputError(err)
	}
	read := func(p string) []byte {
		if p == "" {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			err = rerr
		}
		return b
	}
	in := tss.Inputs{ScanResult: read(h.scan), VerifiedEvaluation: read(h.ve), PackageSignature: read(h.sig), Provenance: read(h.prov), ContractPresent: h.contract}
	if err != nil {
		return a.inputError(err)
	}
	cert, err := tls.LoadX509KeyPair(h.cert, h.key)
	if err != nil {
		return a.inputError(err)
	}
	caPEM, err := os.ReadFile(h.serverCA)
	if err != nil {
		return a.inputError(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return a.inputError(errors.New("--server-ca holds no certificate"))
	}
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, RootCAs: pool}}}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return a.internalError(err)
	}
	body, _ := json.Marshal(ev)
	proof := tss.NewProofV2(ed25519.PrivateKey(priv), ev.Pipeline.RunnerID, h.version, h.workload, h.runID, body, ev.Subject.Digest, format, in, time.Now(), hex.EncodeToString(nonce))
	env, err := tss.RequestV2(client, strings.TrimRight(service, "/")+"/v2/sign", tss.SignRequestV2{Evidence: body, Format: format, Proof: proof, Inputs: in})
	if err != nil {
		return a.inputError(err)
	}
	keys, err := loadTrustedKeys(trustedKeys)
	if err != nil {
		return a.inputError(err)
	}
	if _, err := evidence.VerifyPipelineEnvelope(env, keys, ev.Subject.Digest, time.Now()); err != nil {
		return a.inputError(fmt.Errorf("signing service response rejected: %w", err))
	}
	return a.writeEvidenceJSON(output, env)
}

type hardenedFlags struct {
	scan, ve, sig, prov, version, workload, runID, cert, key, serverCA string
	contract                                                           bool
}
