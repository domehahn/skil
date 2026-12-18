package tss

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/evidence/vetest"
	"github.com/domehahn/skil/internal/signing"
	"github.com/domehahn/skil/pkg/skil"
)

const hTree = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

type hEnv struct {
	t          *testing.T
	svc        *Service
	runnerKey  ed25519.PrivateKey
	authorPriv ed25519.PrivateKey
	authorID   string
	veKey      ed25519.PrivateKey
	dir        string
	now        time.Time
	entry      RunnerEntry
}

func newH(t *testing.T) *hEnv {
	t.Helper()
	sPub, sPriv, _ := ed25519.GenerateKey(rand.Reader)
	rPub, rPriv, _ := ed25519.GenerateKey(rand.Reader)
	aPub, aPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, vPriv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	e := &hEnv{t: t, runnerKey: rPriv, authorPriv: aPriv, authorID: signing.KeyID(aPub), veKey: vPriv, dir: dir, now: t0}
	e.entry = RunnerEntry{RunnerID: "runner-1", KeyID: signing.KeyID(rPub), PublicKey: base64.StdEncoding.EncodeToString(rPub), Purposes: []string{PurposeSignEvidence},
		Versions: []string{"1.0.0"}, Workloads: []string{"ci.example"}}
	reg := &Registry{Runners: []RunnerEntry{e.entry}}
	rb, _ := json.Marshal(reg)
	registry, err := ParseRegistry(rb)
	if err != nil {
		t.Fatal(err)
	}
	revFile := filepath.Join(dir, "revocations.json")
	_ = os.WriteFile(revFile, []byte(`{}`), 0o600)
	e.svc = &Service{Signer: evidence.NewKeySigner(sPriv), Now: func() time.Time { return e.now }, Hard: &Hardened{
		Registry: registry, Revocations: revFile, Replay: FileReplay{Dir: filepath.Join(dir, "replay"), Retention: time.Hour}, Audit: &AuditLog{Path: filepath.Join(dir, "audit.jsonl")},
		VerifierKeys: vetest.KeyMap(vPriv.Public().(ed25519.PublicKey)), AuthorKeys: map[string]string{e.authorID: base64.StdEncoding.EncodeToString(aPub)}, RequirePeer: true}}
	_ = sPub
	return e
}

func scanResult() skil.ScanResult {
	cov := map[string]skil.CoverageState{}
	for _, d := range []string{"dependency", "dependency-trust", "vulnerability", "malware", "tool-capability"} {
		cov[d] = skil.CoverageCompleted
	}
	return skil.ScanResult{Artifact: skil.Artifact{Name: "x", PackageDigest: pkgHex, Digest: "m"}, Status: skil.StatusPass, Verdict: skil.VerdictClear, Coverage: cov, Scanners: []string{"skil"},
		Completeness: skil.InspectionSummary{Total: 4, Applicable: 3, Completed: 3, Completeness: 1}, Closure: &skil.AssuranceClosure{Complete: true, Verified: true, State: skil.AssuranceSafe}}
}

// request builds a fully consistent hardened request; mutate bends one input AFTER the evidence was derived (a lying runner), mutateInputs before.
type hReq struct {
	req SignRequestV2
	ev  *evidence.SecurityEvidenceV1
}

func (e *hEnv) build(t *testing.T, mutInputs func(*evidence.PipelineInputs, *Inputs), mutEvidence func(*evidence.SecurityEvidenceV1)) hReq {
	t.Helper()
	scan := scanResult()
	scanRaw, _ := json.Marshal(scan)
	ve := vetest.Positive("sha256:"+pkgHex, hTree, e.now)
	veRaw := vetest.Sign(e.veKey, ve)
	opened, err := evidence.OpenVerifiedEvaluation(veRaw, vetest.KeyMap(e.veKey.Public().(ed25519.PublicKey)), e.now)
	if err != nil {
		t.Fatal(err)
	}
	st := skil.PackageStatement{Version: 1, Name: "x", VersionName: "1.0.0", PackageSHA256: pkgHex, ContentManifestSHA256: pkgHex, Timestamp: e.now}
	if err := signing.SignPackageStatement(&st, e.authorPriv, e.authorID); err != nil {
		t.Fatal(err)
	}
	prov, err := signing.CreateProvenance("x", pkgHex, "https://example.test/r", "0123456789abcdef", "ci", e.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.SignProvenance(&prov, e.authorPriv, e.authorID); err != nil {
		t.Fatal(err)
	}
	stRaw, _ := json.Marshal(st)
	provRaw, _ := json.Marshal(prov)
	keys := e.svc.Hard.AuthorKeys
	in := Inputs{ScanResult: scanRaw, VerifiedEvaluation: veRaw, PackageSignature: stRaw, Provenance: provRaw, ContractPresent: true}
	pi := evidence.PipelineInputs{Scan: scan, ContractPresent: true, Verification: evidence.VerificationSummaryV1{DeclaredVsObservedMatch: true, Mismatches: []string{}}, RunnerID: "runner-1",
		ScanResultDigest: sha(scanRaw), ArtifactName: "x", ArtifactVersion: "1.0.0", Now: e.now, TreeDigest: hTree, Evaluation: opened, RequireNativeEvaluation: true,
		PackageSig: evidence.VerifyPackageSignature(&st, pkgHex, keys), Provenance: evidence.VerifyProvenanceProof(&prov, pkgHex, keys)}
	if mutInputs != nil {
		mutInputs(&pi, &in)
	}
	ev, err := evidence.BuildPipelineEvidence(pi)
	if err != nil {
		t.Fatal(err)
	}
	if mutEvidence != nil {
		mutEvidence(ev)
	}
	raw, _ := json.Marshal(ev)
	proof := NewProofV2(e.runnerKey, "runner-1", "1.0.0", "ci.example", "run-1", raw, ev.Subject.Digest, "dsse", in, e.now, "0123456789abcdef-"+time.Now().Format("150405.000000000"))
	return hReq{SignRequestV2{Evidence: raw, Format: "dsse", Proof: proof, Inputs: in}, ev}
}

var peer = &Peer{RunnerID: "runner-1", Workload: "ci.example"}

func TestHardenedSignsEvidenceItCanRederive(t *testing.T) {
	e := newH(t)
	r := e.build(t, nil, nil)
	if !r.ev.Complete {
		t.Fatalf("fixture is not complete: %+v", r.ev.Checks)
	}
	env, err := e.svc.SignHardened(r.req, peer)
	if err != nil {
		t.Fatal(err)
	}
	if env.PayloadType != evidence.PayloadTypeV1 {
		t.Fatal("wrong payload type")
	}
	n, err := VerifyAuditLog(e.svc.Hard.Audit.Path)
	if err != nil || n != 2 {
		t.Fatalf("audit chain: %d entries, %v (want sign-intent + signed)", n, err)
	}
	b, _ := os.ReadFile(e.svc.Hard.Audit.Path)
	if !strings.Contains(string(b), `"event":"sign-intent"`) || !strings.Contains(string(b), `"event":"signed"`) || !strings.Contains(string(b), "unverified") {
		t.Fatalf("audit log lacks intent/result/unverified:\n%s", b)
	}
}

// Whatever a lying runner changes in the evidence, the service re-derives it from the inputs and refuses.
func TestHardenedRefusesClaimsItCannotVerify(t *testing.T) {
	for name, c := range map[string]struct {
		in  func(*evidence.PipelineInputs, *Inputs)
		ev  func(*evidence.SecurityEvidenceV1)
		sub string
	}{
		"complete forged to true after a skipped evaluation": {in: func(p *evidence.PipelineInputs, i *Inputs) { p.Evaluation = nil; i.VerifiedEvaluation = nil },
			ev: func(e *evidence.SecurityEvidenceV1) {
				e.Complete = true
				for i := range e.Checks {
					e.Checks[i].Outcome = evidence.OutcomeExecuted
				}
			}, sub: "cannot be verified"},
		"evaluation claimed executed without a verified evaluation": {in: func(p *evidence.PipelineInputs, i *Inputs) { i.VerifiedEvaluation = nil },
			ev: func(e *evidence.SecurityEvidenceV1) {}, sub: "cannot be verified"},
		"a check outcome rewritten": {ev: func(e *evidence.SecurityEvidenceV1) { e.Checks[1].Outcome = evidence.OutcomeSkipped }, sub: "cannot be verified"},
		"a finding removed": {ev: func(e *evidence.SecurityEvidenceV1) {
			e.Findings = append(e.Findings, evidence.FindingV1{RuleID: "x", Severity: "low"})
		}, sub: ""},
		"scan result swapped": {in: func(p *evidence.PipelineInputs, i *Inputs) {
			i.ScanResult = append(i.ScanResult[:len(i.ScanResult)-1], []byte(` `+"}")...)
		}, sub: ""},
		"package signature not given":  {in: func(p *evidence.PipelineInputs, i *Inputs) { i.PackageSignature = nil }, sub: "cannot be verified"},
		"provenance not given":         {in: func(p *evidence.PipelineInputs, i *Inputs) { i.Provenance = nil }, sub: "cannot be verified"},
		"extra capability in evidence": {ev: func(e *evidence.SecurityEvidenceV1) { e.Capabilities = append(e.Capabilities, "shell") }, sub: ""},
	} {
		e := newH(t)
		r := e.build(t, c.in, c.ev)
		if _, err := e.svc.SignHardened(r.req, peer); err == nil || (c.sub != "" && !strings.Contains(err.Error(), c.sub)) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestHardenedRefusesBadVerifiedEvaluationsAndForeignAuthors(t *testing.T) {
	e := newH(t)
	// verified evaluation signed by a key the service does not trust as evaluation-verifier
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	r := e.build(t, nil, nil)
	r.req.Inputs.VerifiedEvaluation = vetest.Sign(other, vetest.Positive("sha256:"+pkgHex, hTree, e.now))
	r.req.Proof = NewProofV2(e.runnerKey, "runner-1", "1.0.0", "ci.example", "run-1", r.req.Evidence, r.ev.Subject.Digest, "dsse", r.req.Inputs, e.now, "nonce-0123456789abcdef-1")
	if _, err := e.svc.SignHardened(r.req, peer); err == nil || !strings.Contains(err.Error(), "verified evaluation refused") {
		t.Fatalf("foreign verifier: %v", err)
	}
	// package signature by an author key the service does not know
	e2 := newH(t)
	e2.svc.Hard.AuthorKeys = map[string]string{"sha256:" + strings.Repeat("0", 64): base64.StdEncoding.EncodeToString(make([]byte, 32))}
	r2 := e2.build(t, nil, nil)
	if _, err := e2.svc.SignHardened(r2.req, peer); err == nil {
		t.Fatal("signed although the package signature does not verify under the service's author keys")
	}
}

func TestHardenedIdentityRegistryAndProof(t *testing.T) {
	type c struct {
		name string
		mut  func(*hEnv, *hReq, **Peer)
		want string
	}
	re := func(r *hReq, e *hEnv, mut func(*ProofV2)) {
		p := r.req.Proof
		mut(&p)
		// re-sign with the real key so ONLY the registry rule under test fires
		r.req.Proof = NewProofV2(e.runnerKey, p.RunnerID, p.RunnerVersion, p.WorkloadID, p.RunID, r.req.Evidence, r.ev.Subject.Digest, "dsse", r.req.Inputs, e.now, p.Nonce)
	}
	for _, tc := range []c{
		{"no mTLS identity", func(e *hEnv, r *hReq, p **Peer) { *p = nil }, "mTLS identity"},
		{"mTLS runner differs", func(e *hEnv, r *hReq, p **Peer) { *p = &Peer{RunnerID: "runner-2", Workload: "ci.example"} }, "mTLS identity"},
		{"mTLS workload differs", func(e *hEnv, r *hReq, p **Peer) { *p = &Peer{RunnerID: "runner-1", Workload: "evil.example"} }, "mTLS identity"},
		{"unknown runner", func(e *hEnv, r *hReq, p **Peer) {
			re(r, e, func(x *ProofV2) { x.RunnerID = "runner-9" })
			*p = &Peer{RunnerID: "runner-9", Workload: "ci.example"}
		}, "unknown runner key"},
		{"unregistered runner version", func(e *hEnv, r *hReq, p **Peer) { re(r, e, func(x *ProofV2) { x.RunnerVersion = "9.9.9" }) }, "version or workload"},
		{"unregistered workload", func(e *hEnv, r *hReq, p **Peer) {
			re(r, e, func(x *ProofV2) { x.WorkloadID = "other.example" })
			*p = &Peer{RunnerID: "runner-1", Workload: "other.example"}
		}, "version or workload"},
		{"revoked key (registry)", func(e *hEnv, r *hReq, p **Peer) { e.svc.Hard.Registry.Runners[0].Revoked = true }, "revoked or outside"},
		{"expired key", func(e *hEnv, r *hReq, p **Peer) {
			e.svc.Hard.Registry.Runners[0].NotAfter = e.now.Add(-time.Hour).Format(time.RFC3339)
		}, "revoked or outside"},
		{"key not yet valid", func(e *hEnv, r *hReq, p **Peer) {
			e.svc.Hard.Registry.Runners[0].NotBefore = e.now.Add(time.Hour).Format(time.RFC3339)
		}, "revoked or outside"},
		{"wrong purpose", func(e *hEnv, r *hReq, p **Peer) { e.svc.Hard.Registry.Runners[0].Purposes = nil }, "no sign-evidence purpose"},
		{"stale proof", func(e *hEnv, r *hReq, p **Peer) { e.now = e.now.Add(time.Hour) }, "stale"},
		{"proof signed by another key", func(e *hEnv, r *hReq, p **Peer) {
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			r.req.Proof = NewProofV2(k, "runner-1", "1.0.0", "ci.example", "run-1", r.req.Evidence, r.ev.Subject.Digest, "dsse", r.req.Inputs, e.now, "nonce-0123456789abcdef-2")
			r.req.Proof.KeyID = e.entry.KeyID
		}, "does not verify"},
		{"inputs changed after the proof", func(e *hEnv, r *hReq, p **Peer) { r.req.Inputs.ContractPresent = false }, "does not verify"},
		{"evidence changed after the proof", func(e *hEnv, r *hReq, p **Peer) { r.req.Evidence = append([]byte(" "), r.req.Evidence...) }, "does not verify"},
	} {
		e := newH(t)
		r := e.build(t, nil, nil)
		pr := peer
		tc.mut(e, &r, &pr)
		if _, err := e.svc.SignHardened(r.req, pr); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want containing %q", tc.name, err, tc.want)
		}
	}
}

func TestHardenedRevocationIsEffectiveAtTheNextRequest(t *testing.T) {
	for name, rev := range map[string]func(r hReq, e *hEnv) string{
		"key":     func(r hReq, e *hEnv) string { return `{"keys":["` + e.entry.KeyID + `"]}` },
		"subject": func(r hReq, e *hEnv) string { return `{"subjects":["` + r.ev.Subject.Digest + `"]}` },
		"evidence": func(r hReq, e *hEnv) string {
			return `{"evidence":["` + sha(r.req.Evidence) + `"]}`
		},
		"skill version": func(r hReq, e *hEnv) string { return `{"skills":["x@1.0.0"]}` },
	} {
		e := newH(t)
		r := e.build(t, nil, nil)
		_ = os.WriteFile(e.svc.Hard.Revocations, []byte(rev(r, e)), 0o600)
		if _, err := e.svc.SignHardened(r.req, peer); err == nil || !strings.Contains(err.Error(), "revoked") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a missing or malformed revocation list refuses everything
	e := newH(t)
	r := e.build(t, nil, nil)
	_ = os.Remove(e.svc.Hard.Revocations)
	if _, err := e.svc.SignHardened(r.req, peer); err == nil {
		t.Fatal("signed without a revocation list")
	}
	_ = os.WriteFile(e.svc.Hard.Revocations, []byte(`{"keyz":[]}`), 0o600)
	if _, err := e.svc.SignHardened(r.req, peer); err == nil {
		t.Fatal("signed with a malformed revocation list")
	}
}

func TestHardenedReplayProtectionSurvivesARestart(t *testing.T) {
	e := newH(t)
	r := e.build(t, nil, nil)
	if _, err := e.svc.SignHardened(r.req, peer); err != nil {
		t.Fatal(err)
	}
	// the "restarted" service: a new Service and a new replay handle on the same directory
	e.svc.Hard.Replay = FileReplay{Dir: filepath.Join(e.dir, "replay"), Retention: time.Hour}
	if _, err := e.svc.SignHardened(r.req, peer); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("replay after a restart: %v", err)
	}
	// a replay store that fails refuses (fail closed)
	e2 := newH(t)
	e2.svc.Hard.Replay = FileReplay{Dir: "/proc/nonexistent/x"}
	if _, err := e2.svc.SignHardened(e2.build(t, nil, nil).req, peer); err == nil {
		t.Fatal("signed although the replay store is unavailable")
	}
}

func TestHardenedFailsClosedWhenAuditCannotBeWritten(t *testing.T) {
	e := newH(t)
	e.svc.Hard.Audit = &AuditLog{Path: "/proc/nonexistent/audit.jsonl"}
	if _, err := e.svc.SignHardened(e.build(t, nil, nil).req, peer); err == nil || !strings.Contains(err.Error(), "audit") {
		t.Fatalf("signed without an audit trail: %v", err)
	}
}

func TestHardenedRefusesIncompleteConfiguration(t *testing.T) {
	for name, mut := range map[string]func(*Hardened){
		"no registry": func(h *Hardened) { h.Registry = nil }, "no replay": func(h *Hardened) { h.Replay = nil }, "no audit": func(h *Hardened) { h.Audit = nil },
		"no revocations": func(h *Hardened) { h.Revocations = "" }, "no verifier keys": func(h *Hardened) { h.VerifierKeys = nil }, "no author keys": func(h *Hardened) { h.AuthorKeys = nil },
	} {
		e := newH(t)
		r := e.build(t, nil, nil)
		mut(e.svc.Hard)
		if _, err := e.svc.SignHardened(r.req, peer); err == nil || !strings.Contains(err.Error(), "not fully configured") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAuditChainDetectsTampering(t *testing.T) {
	a := &AuditLog{Path: filepath.Join(t.TempDir(), "a.jsonl")}
	for i := 0; i < 3; i++ {
		if err := a.Append(AuditEntry{Event: "signed", RunnerID: "r"}, t0); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := VerifyAuditLog(a.Path); err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
	b, _ := os.ReadFile(a.Path)
	_ = os.WriteFile(a.Path, bytes.Replace(b, []byte(`"runner_id":"r"`), []byte(`"runner_id":"x"`), 1), 0o600)
	if _, err := VerifyAuditLog(a.Path); err == nil {
		t.Fatal("an edited audit log verified")
	}
}

func TestRegistryParsing(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	ok := RunnerEntry{RunnerID: "r", KeyID: signing.KeyID(pub), PublicKey: base64.StdEncoding.EncodeToString(pub), Purposes: []string{PurposeSignEvidence}, Versions: []string{"1"}, Workloads: []string{"w"}}
	enc := func(e RunnerEntry) []byte { b, _ := json.Marshal(Registry{Runners: []RunnerEntry{e}}); return b }
	if _, err := ParseRegistry(enc(ok)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*RunnerEntry){"key id not the fingerprint": func(e *RunnerEntry) { e.KeyID = "sha256:" + strings.Repeat("0", 64) },
		"unknown purpose": func(e *RunnerEntry) { e.Purposes = []string{"sign-anything"} }, "bad date": func(e *RunnerEntry) { e.NotAfter = "tomorrow" },
		"short key": func(e *RunnerEntry) { e.PublicKey = "AAAA" }}
	for name, m := range bad {
		e := ok
		m(&e)
		if _, err := ParseRegistry(enc(e)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseRegistry([]byte(`{"runners":[],"extra":1}`)); err == nil {
		t.Error("unknown member accepted")
	}
}

// Key rotation: two registered keys of one runner with disjoint windows; each signs only inside its own.
func TestKeyRotation(t *testing.T) {
	e := newH(t)
	oldKey := e.runnerKey
	_, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	newPub := newPriv.Public().(ed25519.PublicKey)
	e.svc.Hard.Registry.Runners[0].NotAfter = e.now.Add(-time.Minute).Format(time.RFC3339) // the old key ended a minute ago
	e.svc.Hard.Registry.Runners = append(e.svc.Hard.Registry.Runners, RunnerEntry{RunnerID: "runner-1", KeyID: signing.KeyID(newPub), PublicKey: base64.StdEncoding.EncodeToString(newPub),
		Purposes: []string{PurposeSignEvidence}, Versions: []string{"1.0.0"}, Workloads: []string{"ci.example"}, NotBefore: e.now.Add(-time.Hour).Format(time.RFC3339)})
	r := e.build(t, nil, nil) // signed by the old key
	if _, err := e.svc.SignHardened(r.req, peer); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("the retired key signed: %v", err)
	}
	e.runnerKey = newPriv
	r = e.build(t, nil, nil)
	if _, err := e.svc.SignHardened(r.req, peer); err != nil {
		t.Fatalf("the new key: %v", err)
	}
	_ = oldKey
}

// Key custody: the private key is not in this process; the transit signer verifies what the custody service returns.
func TestTransitSignerCustody(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tampered := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "tok" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/keys/evidence"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "ed25519", "latest_version": 1, "keys": map[string]any{"1": map[string]string{"public_key": base64.StdEncoding.EncodeToString(pub)}}}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/sign/evidence"):
			var in struct{ Input string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			msg, _ := base64.StdEncoding.DecodeString(in.Input)
			sig := ed25519.Sign(priv, msg)
			if tampered {
				sig[0] ^= 1
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig)}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ts, err := NewTransitSigner(srv.URL, "evidence", "tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ts.KeyID() != signing.KeyID(pub) {
		t.Fatal("key id is not the fingerprint of the custody key")
	}
	// the evidence it signs verifies like any other
	e := newH(t)
	e.svc.Signer = ts
	if _, err := e.svc.SignHardened(e.build(t, nil, nil).req, peer); err != nil {
		t.Fatalf("signing through custody: %v", err)
	}
	tampered = true
	if _, err := e.svc.SignHardened(e.build(t, nil, nil).req, peer); err == nil {
		t.Fatal("a signature the custody service corrupted was accepted")
	}
	if _, err := NewTransitSigner(srv.URL, "evidence", "wrong", nil); err == nil {
		t.Fatal("a wrong token was accepted")
	}
	if _, err := NewTransitSigner("http://custody.example.test", "evidence", "tok", nil); err == nil {
		t.Fatal("plain http to a remote custody service was accepted")
	}
}

func TestV1ProofIsRefusedInHardenedMode(t *testing.T) {
	e := newH(t)
	srv := httptest.NewServer(e.svc.Handler())
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/v1/sign", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("the unauthenticated v1 endpoint answered %d in hardened mode", resp.StatusCode)
	}
	// the v2 endpoint without a client certificate (plain test server) has no peer identity and refuses
	r := e.build(t, nil, nil)
	body, _ := json.Marshal(r.req)
	resp, err = http.Post(srv.URL+"/v2/sign", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("v2 without an mTLS identity answered %d", resp.StatusCode)
	}
}

func TestRevocationsFreshness(t *testing.T) {
	now := time.Now()
	if err := (&Revocations{}).CheckFresh(0, now); err != nil {
		t.Fatalf("no bound configured: %v", err)
	}
	for name, r := range map[string]*Revocations{
		"undated": {},
		"stale":   {UpdatedAt: now.Add(-2 * time.Hour)},
		"future":  {UpdatedAt: now.Add(time.Hour)},
	} {
		if err := r.CheckFresh(time.Hour, now); !errors.Is(err, ErrRevocationsStale) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (&Revocations{UpdatedAt: now.Add(-time.Minute)}).CheckFresh(time.Hour, now); err != nil {
		t.Errorf("fresh: %v", err)
	}
}

func TestHardenedRefusesToSignOnAStaleRevocationList(t *testing.T) {
	e := newH(t)
	e.svc.Hard.RevocationsMaxAge = time.Hour
	r := e.build(t, nil, nil)
	_ = os.WriteFile(e.svc.Hard.Revocations, []byte(`{}`), 0o600) // undated
	if _, err := e.svc.SignHardened(r.req, peer); !errors.Is(err, ErrRevocationsStale) {
		t.Fatalf("undated list: %v", err)
	}
	r = e.build(t, nil, nil)
	_ = os.WriteFile(e.svc.Hard.Revocations, []byte(`{"updated_at":"`+e.now.Add(-2*time.Hour).UTC().Format(time.RFC3339)+`"}`), 0o600)
	if _, err := e.svc.SignHardened(r.req, peer); !errors.Is(err, ErrRevocationsStale) {
		t.Fatalf("stale list: %v", err)
	}
	r = e.build(t, nil, nil)
	_ = os.WriteFile(e.svc.Hard.Revocations, []byte(`{"updated_at":"`+e.now.Add(-time.Minute).UTC().Format(time.RFC3339)+`"}`), 0o600)
	if _, err := e.svc.SignHardened(r.req, peer); err != nil {
		t.Fatalf("fresh list refused: %v", err)
	}
}
