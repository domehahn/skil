package tss

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/evidence/vetest"
)

// Every input the service re-derives from is bound to the evidence it signs: the exact scan result, the package it is about, the evaluation's package and
// tree, the proving runner, and the freshness and entropy of the proof.
func TestHardenedBindsEveryInputToTheEvidence(t *testing.T) {
	type tc struct {
		name string
		run  func(e *hEnv) (hReq, *Peer)
		want string
	}
	for _, c := range []tc{
		{"scan result bytes are not the ones the evidence records", func(e *hEnv) (hReq, *Peer) {
			return e.build(t, func(p *evidence.PipelineInputs, i *Inputs) {
				i.ScanResult = append(append([]byte{}, i.ScanResult...), ' ')
			}, nil), peer
		}, "scan result is not the one the evidence records"},
		{"scan result is about another package", func(e *hEnv) (hReq, *Peer) {
			return e.build(t, func(p *evidence.PipelineInputs, i *Inputs) {
				s := scanResult()
				s.Artifact.PackageDigest = strings.Repeat("9", 64)
				raw, _ := json.Marshal(s)
				i.ScanResult = raw
				p.ScanResultDigest = sha(raw) // the digest matches the bytes, only the package is wrong
			}, nil), peer
		}, "another package"},
		{"verified evaluation of another tree", func(e *hEnv) (hReq, *Peer) {
			return e.build(t, func(p *evidence.PipelineInputs, i *Inputs) {
				i.VerifiedEvaluation = vetest.Sign(e.veKey, vetest.Positive("sha256:"+pkgHex, "sha256:"+strings.Repeat("9", 64), e.now))
			}, nil), peer
		}, "verified evaluation refused"},
		{"a stand-in evaluation presented as an executed one", func(e *hEnv) (hReq, *Peer) {
			return e.build(t, func(p *evidence.PipelineInputs, i *Inputs) {
				ve := vetest.Positive("sha256:"+pkgHex, hTree, e.now)
				vetest.Scripted(ve) // a stand-in runs commands in skrun's native mode, like the scripted harness
				ve["harness_adapter"] = "stand-in"
				raw := vetest.Sign(e.veKey, ve)
				opened, err := evidence.OpenVerifiedEvaluation(raw, vetest.KeyMap(e.veKey.Public().(ed25519.PublicKey)), e.now)
				if err != nil {
					t.Fatal(err)
				}
				i.VerifiedEvaluation, p.Evaluation = raw, opened
			}, nil), peer
		}, "cannot be verified"},
		{"a purely scripted evaluation presented as an executed one", func(e *hEnv) (hReq, *Peer) {
			return e.build(t, func(p *evidence.PipelineInputs, i *Inputs) {
				ve := vetest.Positive("sha256:"+pkgHex, hTree, e.now)
				vetest.Scripted(ve) // production evidence never rests on a purely scripted evaluation
				raw := vetest.Sign(e.veKey, ve)
				opened, err := evidence.OpenVerifiedEvaluation(raw, vetest.KeyMap(e.veKey.Public().(ed25519.PublicKey)), e.now)
				if err != nil {
					t.Fatal(err)
				}
				i.VerifiedEvaluation, p.Evaluation = raw, opened
			}, nil), peer
		}, "cannot be verified"},
		{"evidence names another runner than the proving one", func(e *hEnv) (hReq, *Peer) {
			return e.build(t, nil, func(ev *evidence.SecurityEvidenceV1) { ev.Pipeline.RunnerID = "runner-2" }), peer
		}, "does not match the proving runner"},
		{"proof from the future", func(e *hEnv) (hReq, *Peer) {
			r := e.build(t, nil, nil)
			e.now = e.now.Add(-time.Hour) // the service's clock is an hour BEHIND the proof's issued_at
			return r, peer
		}, "stale or from the future"},
		{"proof with a short nonce", func(e *hEnv) (hReq, *Peer) {
			r := e.build(t, nil, nil)
			p := r.req.Proof
			r.req.Proof = NewProofV2(e.runnerKey, p.RunnerID, p.RunnerVersion, p.WorkloadID, p.RunID, r.req.Evidence, r.ev.Subject.Digest, "dsse", r.req.Inputs, e.now, "short")
			return r, peer
		}, "lacks nonce"},
	} {
		e := newH(t)
		r, pr := c.run(e)
		if _, err := e.svc.SignHardened(r.req, pr); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", c.name, err, c.want)
		}
	}
}
