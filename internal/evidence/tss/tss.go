// Package tss is a REFERENCE implementation of the Trusted Signing Service interface described in
// docs/EVIDENCE_PIPELINE.md. It is not hardened: no TLS, no rate limiting, no HSM/KMS, in-memory replay cache.
//
// The service holds the evidence-signing key. A pipeline runner submits unsigned pipeline evidence together
// with a run proof (a signature, made with the runner's own registered key, over the evidence digest). The
// service re-validates the evidence itself (complete is re-derived from the checks, severity counts re-derived
// from the findings, separation of duties against the recorded author keys, expiry) and only then signs.
package tss

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/signing"
)

const (
	ProofPayloadType = "application/vnd.skil.pipeline-run-proof.v1+json"
	MaxRequestBytes  = 4 << 20
	DefaultSkew      = 5 * time.Minute
)

// RunProof is the runner's proof of the pipeline run.
type RunProof struct {
	RunnerID  string    `json:"runner_id"`
	IssuedAt  time.Time `json:"issued_at"`
	Nonce     string    `json:"nonce"`
	Signature string    `json:"signature"` // base64 Ed25519 over DSSE PAE(ProofPayloadType, proofStatement)
}

type proofStatement struct {
	EvidenceDigest string `json:"evidence_digest"` // sha256 of the exact evidence bytes submitted
	SubjectDigest  string `json:"subject_digest"`
	RunnerID       string `json:"runner_id"`
	Format         string `json:"format"`
	IssuedAt       string `json:"issued_at"`
	Nonce          string `json:"nonce"`
}

type SignRequest struct {
	Evidence json.RawMessage `json:"evidence"`
	Format   string          `json:"format"`
	Proof    RunProof        `json:"proof"`
}

func statementBytes(evidenceBytes []byte, subject, runner, format string, issued time.Time, nonce string) []byte {
	sum := sha256.Sum256(evidenceBytes)
	b, _ := signing.CanonicalJSON(proofStatement{EvidenceDigest: "sha256:" + hex.EncodeToString(sum[:]), SubjectDigest: subject,
		RunnerID: runner, Format: format, IssuedAt: issued.UTC().Format(time.RFC3339), Nonce: nonce})
	return b
}

// NewProof is used by the runner side to create the run proof for exact evidence bytes.
func NewProof(runnerID string, key ed25519.PrivateKey, evidenceBytes []byte, subject, format string, now time.Time, nonce string) RunProof {
	now = now.UTC().Truncate(time.Second)
	st := statementBytes(evidenceBytes, subject, runnerID, format, now, nonce)
	sig := ed25519.Sign(key, signing.DSSEPAE(ProofPayloadType, st))
	return RunProof{RunnerID: runnerID, IssuedAt: now, Nonce: nonce, Signature: base64.StdEncoding.EncodeToString(sig)}
}

// Service signs validated evidence on behalf of the Trusted Signing Service operator.
type Service struct {
	Signer evidence.PAESigner
	// Runners maps runner id to the runner's public key. Only these runners may request signatures.
	Runners map[string]ed25519.PublicKey
	Now     func() time.Time
	Skew    time.Duration
	// Hard switches the service to hardened mode (hardened.go): /v2/sign only, the legacy /v1/sign is refused.
	Hard *Hardened

	mu   sync.Mutex
	seen map[string]time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Sign validates the request and returns the signed envelope.
func (s *Service) Sign(req SignRequest) (*evidence.SignedEvidenceV1, error) {
	if s.Signer == nil || len(s.Runners) == 0 {
		return nil, errors.New("service not configured")
	}
	pub, ok := s.Runners[req.Proof.RunnerID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("unknown runner")
	}
	skew := s.Skew
	if skew == 0 {
		skew = DefaultSkew
	}
	now := s.now()
	if d := now.Sub(req.Proof.IssuedAt); d > skew || d < -skew {
		return nil, errors.New("run proof is stale or from the future")
	}
	if len(req.Proof.Nonce) < 16 {
		return nil, errors.New("run proof nonce too short")
	}
	var ev evidence.SecurityEvidenceV1
	if err := json.Unmarshal(req.Evidence, &ev); err != nil {
		return nil, fmt.Errorf("evidence is not valid JSON: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(req.Proof.Signature)
	if err != nil {
		return nil, errors.New("run proof signature is not base64")
	}
	st := statementBytes(req.Evidence, ev.Subject.Digest, req.Proof.RunnerID, req.Format, req.Proof.IssuedAt, req.Proof.Nonce)
	if !ed25519.Verify(pub, signing.DSSEPAE(ProofPayloadType, st), sig) {
		return nil, errors.New("run proof does not verify for this exact evidence")
	}
	if ev.Pipeline == nil || ev.Pipeline.RunnerID != req.Proof.RunnerID {
		return nil, errors.New("evidence runner_id does not match the proving runner")
	}
	s.mu.Lock()
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	for n, t := range s.seen {
		if now.Sub(t) > 2*skew {
			delete(s.seen, n)
		}
	}
	key := req.Proof.RunnerID + "/" + req.Proof.Nonce
	if _, dup := s.seen[key]; dup {
		s.mu.Unlock()
		return nil, errors.New("run proof replayed")
	}
	s.seen[key] = now
	s.mu.Unlock()
	// Seal re-derives everything from the evidence itself; nothing the runner states is trusted beyond the checks.
	return evidence.Seal(&ev, s.Signer, req.Format, now)
}

// Handler exposes POST /v1/sign.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/sign", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 3*MaxRequestBytes))
		if err != nil {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		var req SignRequestV2
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		env, err := s.SignHardened(req, PeerFromState(r.TLS))
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(env)
	})
	mux.HandleFunc("/v1/sign", func(w http.ResponseWriter, r *http.Request) {
		if s.Hard != nil {
			http.Error(w, "the unauthenticated v1 proof is refused in hardened mode: use /v2/sign", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBytes))
		if err != nil {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		var req SignRequest
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		env, err := s.Sign(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(env)
	})
	return mux
}

// Request is the client side: it submits evidence with a run proof and returns the envelope.
func Request(client *http.Client, url string, req SignRequest) (*evidence.SignedEvidenceV1, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxRequestBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("signing service refused: %s: %s", resp.Status, bytes.TrimSpace(data))
	}
	var env evidence.SignedEvidenceV1
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}
	return &env, nil
}

// RequestV2 is the client side of the hardened endpoint (client is expected to carry the mTLS client certificate).
func RequestV2(client *http.Client, url string, req SignRequestV2) (*evidence.SignedEvidenceV1, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxRequestBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("signing service refused: %s: %s", resp.Status, bytes.TrimSpace(data))
	}
	var env evidence.SignedEvidenceV1
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}
	return &env, nil
}
