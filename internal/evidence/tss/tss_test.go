package tss

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/evidence/vetest"
	"github.com/domehahn/skil/internal/signing"
	"github.com/domehahn/skil/pkg/skil"
)

var t0 = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

const pkgHex = "266c5fc96389d79f5c62fac404fa6043c0c152cbff1f7561297470873dadbdad"

type env struct {
	svc        *Service
	runnerKey  ed25519.PrivateKey
	signerPub  string
	signerID   string
	authorKey  *evidence.FileSigner
	evidenceFn func(author ...string) ([]byte, string)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	sPub, sPriv, _ := ed25519.GenerateKey(rand.Reader)
	rPub, rPriv, _ := ed25519.GenerateKey(rand.Reader)
	signer := evidence.NewKeySigner(sPriv)
	e := &env{runnerKey: rPriv, signerID: signing.KeyID(sPub), signerPub: base64.StdEncoding.EncodeToString(sPub)}
	e.svc = &Service{Signer: signer, Runners: map[string]ed25519.PublicKey{"runner-1": rPub}, Now: func() time.Time { return t0 }}
	e.evidenceFn = func(author ...string) ([]byte, string) {
		cov := map[string]skil.CoverageState{}
		for _, d := range []string{"dependency", "dependency-trust", "vulnerability", "malware", "tool-capability"} {
			cov[d] = skil.CoverageCompleted
		}
		proof := evidence.AuthorProof{Supplied: true, Verified: true, BoundToDigest: true, KeyIDs: author, PayloadDigest: "sha256:" + strings.Repeat("1", 64)}
		ev, err := evidence.BuildPipelineEvidence(evidence.PipelineInputs{
			Scan: skil.ScanResult{Artifact: skil.Artifact{Name: "x", PackageDigest: pkgHex}, Coverage: cov,
				Completeness: skil.InspectionSummary{Total: 2, Applicable: 2, Completed: 2, Completeness: 1},
				Closure:      &skil.AssuranceClosure{Complete: true, Verified: true, State: skil.AssuranceSafe}},
			ContractPresent: true, RunnerID: "runner-1", Now: t0, PackageSig: proof, Provenance: proof,
			TreeDigest: "sha256:" + strings.Repeat("c", 64), Evaluation: openVE(),
		})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(ev)
		return b, ev.Subject.Digest
	}
	return e
}

func (e *env) request(raw []byte, subject, format, nonce string, at time.Time) SignRequest {
	return SignRequest{Evidence: raw, Format: format, Proof: NewProof("runner-1", e.runnerKey, raw, subject, format, at, nonce)}
}

const nonceA = "0123456789abcdef0123456789abcdef"

func TestServiceSignsValidatedEvidence(t *testing.T) {
	e := newEnv(t)
	raw, subject := e.evidenceFn("author-key")
	envl, err := e.svc.Sign(e.request(raw, subject, "dsse", nonceA, t0))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := evidence.VerifyPipelineEnvelope(envl, map[string]string{e.signerID: e.signerPub}, subject, t0)
	if err != nil || !ev.Complete || ev.Pipeline.SignerKeyID != e.signerID {
		t.Fatalf("verify: %v %+v", err, ev)
	}
}

func TestServiceRefusals(t *testing.T) {
	e := newEnv(t)
	raw, subject := e.evidenceFn("author-key")
	good := e.request(raw, subject, "dsse", nonceA, t0)

	cases := map[string]func() SignRequest{
		"unknown runner": func() SignRequest { r := good; r.Proof.RunnerID = "intruder"; return r },
		"stale proof": func() SignRequest {
			return e.request(raw, subject, "dsse", "1123456789abcdef0123456789abcdef", t0.Add(-time.Hour))
		},
		"future proof": func() SignRequest {
			return e.request(raw, subject, "dsse", "2123456789abcdef0123456789abcdef", t0.Add(time.Hour))
		},
		"short nonce": func() SignRequest { return e.request(raw, subject, "dsse", "abc", t0) },
		"evidence changed after proof": func() SignRequest {
			r := good
			r.Evidence = []byte(strings.Replace(string(raw), `"critical_count":0`, `"critical_count":0 `, 1))
			return r
		},
		"format changed after proof": func() SignRequest { r := good; r.Format = "in-toto"; return r },
		"proof by a different key": func() SignRequest {
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			return SignRequest{Evidence: raw, Format: "dsse", Proof: NewProof("runner-1", other, raw, subject, "dsse", t0, "3123456789abcdef0123456789abcdef")}
		},
		"runner id mismatch inside evidence": func() SignRequest {
			var ev evidence.SecurityEvidenceV1
			_ = json.Unmarshal(raw, &ev)
			ev.Pipeline.RunnerID = "someone-else"
			b, _ := json.Marshal(ev)
			return e.request(b, subject, "dsse", "4123456789abcdef0123456789abcdef", t0)
		},
		"complete forged": func() SignRequest {
			var ev evidence.SecurityEvidenceV1
			_ = json.Unmarshal(raw, &ev)
			ev.Checks[6].Outcome = evidence.OutcomeSkipped // evaluation not run, complete stays true
			b, _ := json.Marshal(ev)
			return e.request(b, subject, "dsse", "5123456789abcdef0123456789abcdef", t0)
		},
		"expired evidence": func() SignRequest {
			var ev evidence.SecurityEvidenceV1
			_ = json.Unmarshal(raw, &ev)
			ev.ExpiresAt = t0.Add(-time.Second)
			ev.IssuedAt = t0.Add(-time.Hour)
			ev.EvidenceDigest = ev.ComputeEvidenceDigest()
			b, _ := json.Marshal(ev)
			return e.request(b, subject, "dsse", "6123456789abcdef0123456789abcdef", t0)
		},
	}
	for name, mk := range cases {
		if _, err := e.svc.Sign(mk()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// control after all refusals: the good request still works exactly once
	if _, err := e.svc.Sign(good); err != nil {
		t.Fatalf("good request: %v", err)
	}
	if _, err := e.svc.Sign(good); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("replay accepted: %v", err)
	}
}

func TestServiceRefusesWhenEvidenceSignerIsTheAuthor(t *testing.T) {
	e := newEnv(t)
	raw, subject := e.evidenceFn(e.signerID) // the author signed the package with the service's own key id
	if _, err := e.svc.Sign(e.request(raw, subject, "dsse", nonceA, t0)); err == nil || !strings.Contains(err.Error(), "separation of duties") {
		t.Fatalf("author == service signer accepted: %v", err)
	}
	raw, subject = e.evidenceFn()
	if _, err := e.svc.Sign(e.request(raw, subject, "dsse", "7123456789abcdef0123456789abcdef", t0)); err == nil {
		t.Fatal("evidence without author identity signed")
	}
}

func TestHTTPInterface(t *testing.T) {
	e := newEnv(t)
	srv := httptest.NewServer(e.svc.Handler())
	defer srv.Close()
	raw, subject := e.evidenceFn("author-key")
	envl, err := Request(srv.Client(), srv.URL+"/v1/sign", e.request(raw, subject, "in-toto", nonceA, t0))
	if err != nil {
		t.Fatal(err)
	}
	if envl.PayloadType != evidence.PayloadTypeInToto {
		t.Fatalf("payload type %s", envl.PayloadType)
	}
	if _, err := Request(srv.Client(), srv.URL+"/v1/sign", e.request(raw, subject, "in-toto", nonceA, t0)); err == nil {
		t.Fatal("replay over HTTP accepted")
	}
	resp, _ := http.Get(srv.URL + "/v1/sign")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", resp.StatusCode)
	}
	resp, _ = http.Post(srv.URL+"/v1/sign", "application/json", strings.NewReader(`{"evidence":{},"unknown":1}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown member: %d", resp.StatusCode)
	}
}

var veKey = func() ed25519.PrivateKey { _, k, _ := ed25519.GenerateKey(rand.Reader); return k }()

func openVE() *evidence.OpenedVerifiedEvaluation {
	ve := vetest.Positive("sha256:"+pkgHex, "sha256:"+strings.Repeat("c", 64), t0)
	o, err := evidence.OpenVerifiedEvaluation(vetest.Sign(veKey, ve), vetest.KeyMap(veKey.Public().(ed25519.PublicKey)), t0)
	if err != nil {
		panic(err)
	}
	return o
}
