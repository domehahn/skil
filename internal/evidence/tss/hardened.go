package tss

// Hardened mode of the Trusted Signing Service (docs/EVIDENCE_PIPELINE.md, "Trusted Signing Service").
//
// The signer signs nothing it cannot verify. A runner does not just ask "sign these bytes": it submits the INPUTS the evidence was derived from (the scan
// result, skeval's Verified Evaluation, the package signature and the provenance) and the service re-derives the complete evidence from them with the
// same code that built it and refuses unless the result is byte-identical to what it is asked to sign. What it cannot verify is named in the audit
// record (`unverified`) and in docs: whether the scan result itself is honest (the runner is trusted for that, bound by its registered key, version and
// workload), whether a skill contract exists, and the declared-vs-observed verification summary.
//
// Everything else fails closed: no registry, no replay store, no audit log, no mTLS identity, an unknown/revoked/expired key, a wrong purpose, runner
// version or workload, a revoked key/subject/evidence/skill version, a replayed proof, or an audit log that cannot be written is a refusal.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/signing"
	"github.com/domehahn/skil/pkg/skil"
)

const (
	// ProofPayloadTypeV2 is the payload type of the hardened run proof; it never verifies as the v1 proof.
	ProofPayloadTypeV2 = "application/vnd.skil.pipeline-run-proof.v2+json"
	// PurposeSignEvidence is the only purpose a registry entry may carry for this service.
	PurposeSignEvidence = "sign-evidence"
)

// RunnerEntry is one registered runner key.
type RunnerEntry struct {
	RunnerID  string   `json:"runner_id"`
	KeyID     string   `json:"key_id"`     // sha256:<hex> fingerprint of the key
	PublicKey string   `json:"public_key"` // base64 raw Ed25519
	Purposes  []string `json:"purposes"`   // must contain "sign-evidence"
	NotBefore string   `json:"not_before,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	Revoked   bool     `json:"revoked,omitempty"`
	// Versions are the runner versions (pipeline.scanner_version is NOT it: the runner states its own version in the proof) this key may sign for;
	// Workloads are the workload identities (mTLS client certificate) allowed to use it. Both are required: an empty list allows nothing.
	Versions  []string `json:"versions"`
	Workloads []string `json:"workloads"`
}

// Registry is the purpose-bound runner key registry. Rotation: several entries with one runner id and different key ids and validity windows.
type Registry struct {
	Runners []RunnerEntry `json:"runners"`
}

// ParseRegistry reads a registry strictly (unknown members refused, every key checked).
func ParseRegistry(b []byte) (*Registry, error) {
	var r Registry
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	if len(r.Runners) == 0 {
		return nil, errors.New("registry has no runner")
	}
	seen := map[string]bool{}
	for i, e := range r.Runners {
		pub, err := base64.StdEncoding.DecodeString(e.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("registry[%d]: public_key is not a raw Ed25519 key", i)
		}
		if signing.KeyID(pub) != e.KeyID {
			return nil, fmt.Errorf("registry[%d]: key_id %q is not the fingerprint of its key", i, e.KeyID)
		}
		if e.RunnerID == "" || seen[e.RunnerID+"/"+e.KeyID] {
			return nil, fmt.Errorf("registry[%d]: runner id missing or key listed twice", i)
		}
		seen[e.RunnerID+"/"+e.KeyID] = true
		for _, f := range []string{e.NotBefore, e.NotAfter} {
			if f != "" {
				if _, err := time.Parse(time.RFC3339, f); err != nil {
					return nil, fmt.Errorf("registry[%d]: %q is not RFC 3339", i, f)
				}
			}
		}
		for _, p := range e.Purposes {
			if p != PurposeSignEvidence {
				return nil, fmt.Errorf("registry[%d]: unknown purpose %q", i, p)
			}
		}
	}
	return &r, nil
}

func (e RunnerEntry) activeAt(t time.Time) bool {
	if e.Revoked {
		return false
	}
	if e.NotBefore != "" {
		if nb, _ := time.Parse(time.RFC3339, e.NotBefore); t.Before(nb) {
			return false
		}
	}
	if e.NotAfter != "" {
		if na, _ := time.Parse(time.RFC3339, e.NotAfter); t.After(na) {
			return false
		}
	}
	return true
}

func (r *Registry) find(runnerID, keyID string) (RunnerEntry, bool) {
	for _, e := range r.Runners {
		if e.RunnerID == runnerID && e.KeyID == keyID {
			return e, true
		}
	}
	return RunnerEntry{}, false
}

// Revocations is the operator's revocation list. It is re-read on every signature: a revocation is effective at the next request.
type Revocations struct {
	Keys     []string `json:"keys"`     // runner key ids
	Subjects []string `json:"subjects"` // package digests
	Evidence []string `json:"evidence"` // evidence digests
	Skills   []string `json:"skills"`   // "name@version"
	// UpdatedAt is when the publisher last wrote (or confirmed) the list. Optional; required when a freshness bound is configured.
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

// ErrRevocationsStale is returned when a freshness bound is configured and the list is older, undated or dated in the future.
var ErrRevocationsStale = errors.New("revocation list is stale: revocation state is unknown")

// CheckFresh fails closed when maxAge > 0 and the list's updated_at is missing, in the future or older than maxAge.
func (r *Revocations) CheckFresh(maxAge time.Duration, now time.Time) error {
	if maxAge <= 0 {
		return nil
	}
	switch {
	case r.UpdatedAt.IsZero():
		return fmt.Errorf("%w: it carries no updated_at", ErrRevocationsStale)
	case r.UpdatedAt.After(now.Add(DefaultSkew)):
		return fmt.Errorf("%w: updated_at lies in the future", ErrRevocationsStale)
	case now.Sub(r.UpdatedAt) > maxAge:
		return fmt.Errorf("%w: updated %s ago, at most %s allowed", ErrRevocationsStale, now.Sub(r.UpdatedAt).Round(time.Second), maxAge)
	}
	return nil
}

// LoadRevocations reads the list strictly; a missing or unreadable file is an error (fail closed), an empty list is `{}`.
func LoadRevocations(path string) (*Revocations, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("revocation list: %w", err)
	}
	var r Revocations
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("revocation list: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("revocation list: trailing data")
	}
	return &r, nil
}

// ReplayStore remembers spent proofs persistently.
type ReplayStore interface {
	// Spend records the proof key and reports whether it was already spent. An error means "unknown": the caller refuses.
	Spend(key string, now time.Time) (already bool, err error)
}

// FileReplay is a crash-safe, restart-safe, multi-process-safe replay store: one file per proof, exclusive create. Entries older than Retention are
// removed (a proof is valid for the skew window only, so Retention must be at least twice it).
type FileReplay struct {
	Dir       string
	Retention time.Duration
}

func (f FileReplay) Spend(key string, now time.Time) (bool, error) {
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return false, err
	}
	sum := sha256.Sum256([]byte(key))
	name := filepath.Join(f.Dir, hex.EncodeToString(sum[:]))
	fh, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return true, nil
		}
		return false, err
	}
	_, _ = fh.WriteString(now.UTC().Format(time.RFC3339) + "\n")
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		return false, err
	}
	if err := fh.Close(); err != nil {
		return false, err
	}
	if f.Retention > 0 {
		if ents, err := os.ReadDir(f.Dir); err == nil && len(ents) > 256 {
			for _, e := range ents {
				if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > f.Retention {
					_ = os.Remove(filepath.Join(f.Dir, e.Name()))
				}
			}
		}
	}
	return false, nil
}

// AuditEntry is one line of the hash-chained audit log.
type AuditEntry struct {
	Time          string   `json:"time"`
	Event         string   `json:"event"` // sign-intent, signed, refused
	RunnerID      string   `json:"runner_id,omitempty"`
	KeyID         string   `json:"key_id,omitempty"`
	RunnerVersion string   `json:"runner_version,omitempty"`
	Workload      string   `json:"workload,omitempty"`
	RunID         string   `json:"run_id,omitempty"`
	Subject       string   `json:"subject,omitempty"`
	EvidenceSHA   string   `json:"evidence_sha256,omitempty"`
	Complete      *bool    `json:"complete,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	Unverified    []string `json:"unverified,omitempty"`
	Prev          string   `json:"prev"`
	Hash          string   `json:"hash"`
}

// AuditLog is an append-only, fsynced, hash-chained JSON lines file.
type AuditLog struct {
	Path string
	mu   sync.Mutex
	last string
	init bool
}

func (a *AuditLog) load() error {
	if a.init {
		return nil
	}
	b, err := os.ReadFile(a.Path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	a.last = strings.Repeat("0", 64)
	if lines := bytes.Split(bytes.TrimSpace(b), []byte("\n")); len(lines) > 0 && len(lines[0]) > 0 {
		var e AuditEntry
		if err := json.Unmarshal(lines[len(lines)-1], &e); err != nil || e.Hash == "" {
			return errors.New("audit log is corrupt")
		}
		a.last = e.Hash
	}
	a.init = true
	return nil
}

// Append writes the entry; an error means the action must not proceed.
func (a *AuditLog) Append(e AuditEntry, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.load(); err != nil {
		return err
	}
	e.Time, e.Prev, e.Hash = now.UTC().Format(time.RFC3339), a.last, ""
	raw, _ := json.Marshal(e)
	sum := sha256.Sum256(append([]byte(a.last), raw...))
	e.Hash = hex.EncodeToString(sum[:])
	line, _ := json.Marshal(e)
	f, err := os.OpenFile(a.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	a.last = e.Hash
	return nil
}

// VerifyAuditLog checks the hash chain of a log file.
func VerifyAuditLog(path string) (entries int, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	prev := strings.Repeat("0", 64)
	for i, ln := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(ln) == 0 {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal(ln, &e); err != nil {
			return i, fmt.Errorf("line %d: %w", i+1, err)
		}
		h := e.Hash
		e.Hash = ""
		raw, _ := json.Marshal(e)
		sum := sha256.Sum256(append([]byte(prev), raw...))
		if e.Prev != prev || hex.EncodeToString(sum[:]) != h {
			return i, fmt.Errorf("line %d: the hash chain is broken", i+1)
		}
		prev = h
		entries = i + 1
	}
	return entries, nil
}

// Hardened is the configuration of the production mode.
type Hardened struct {
	Registry    *Registry
	Revocations string // path of the revocation list (re-read per request)
	// RevocationsMaxAge > 0 refuses to sign while the list's updated_at is missing or older than this (stale revocation state is unknown state).
	RevocationsMaxAge time.Duration
	Replay            ReplayStore
	Audit             *AuditLog
	// VerifierKeys are the trusted skeval evaluation-verifier keys and AuthorKeys the trusted package/provenance author keys (key id -> base64 public key).
	VerifierKeys map[string]string
	AuthorKeys   map[string]string
	// RequirePeer demands an mTLS identity: the client certificate's CN is the runner id and its first DNS SAN the workload id.
	RequirePeer bool
}

// Peer is the identity the transport authenticated.
type Peer struct{ RunnerID, Workload string }

// ProofV2 is the hardened run proof: it additionally binds the registered key, the runner version, the workload, the run and the digest of every input
// the service re-derives the evidence from.
type ProofV2 struct {
	RunnerID      string `json:"runner_id"`
	KeyID         string `json:"key_id"`
	RunnerVersion string `json:"runner_version"`
	WorkloadID    string `json:"workload_id"`
	RunID         string `json:"run_id"`
	IssuedAt      string `json:"issued_at"`
	Nonce         string `json:"nonce"`
	Signature     string `json:"signature"`
}

// Inputs are the artifacts the evidence is re-derived from. Each is bound by digest in the proof statement.
type Inputs struct {
	ScanResult         []byte `json:"scan_result"`
	VerifiedEvaluation []byte `json:"verified_evaluation,omitempty"`
	PackageSignature   []byte `json:"package_signature,omitempty"`
	Provenance         []byte `json:"provenance,omitempty"`
	// Claimed, unverifiable inputs of the derivation (named in the audit record).
	ContractPresent bool `json:"contract_present"`
}

type statementV2 struct {
	EvidenceDigest string `json:"evidence_digest"`
	SubjectDigest  string `json:"subject_digest"`
	RunnerID       string `json:"runner_id"`
	KeyID          string `json:"key_id"`
	RunnerVersion  string `json:"runner_version"`
	WorkloadID     string `json:"workload_id"`
	RunID          string `json:"run_id"`
	Format         string `json:"format"`
	IssuedAt       string `json:"issued_at"`
	Nonce          string `json:"nonce"`
	ScanSHA        string `json:"scan_result_sha256"`
	EvalSHA        string `json:"verified_evaluation_sha256,omitempty"`
	SigSHA         string `json:"package_signature_sha256,omitempty"`
	ProvSHA        string `json:"provenance_sha256,omitempty"`
	Contract       bool   `json:"contract_present"`
}

func sha(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func stmtV2(evidenceBytes []byte, subject, format string, p ProofV2, in Inputs) []byte {
	b, _ := signing.CanonicalJSON(statementV2{EvidenceDigest: sha(evidenceBytes), SubjectDigest: subject, RunnerID: p.RunnerID, KeyID: p.KeyID, RunnerVersion: p.RunnerVersion,
		WorkloadID: p.WorkloadID, RunID: p.RunID, Format: format, IssuedAt: p.IssuedAt, Nonce: p.Nonce, ScanSHA: sha(in.ScanResult), EvalSHA: sha(in.VerifiedEvaluation),
		SigSHA: sha(in.PackageSignature), ProvSHA: sha(in.Provenance), Contract: in.ContractPresent})
	return b
}

// NewProofV2 creates the proof on the runner side.
func NewProofV2(key ed25519.PrivateKey, runnerID, runnerVersion, workload, runID string, evidenceBytes []byte, subject, format string, in Inputs, now time.Time, nonce string) ProofV2 {
	p := ProofV2{RunnerID: runnerID, KeyID: signing.KeyID(key.Public().(ed25519.PublicKey)), RunnerVersion: runnerVersion, WorkloadID: workload, RunID: runID,
		IssuedAt: now.UTC().Truncate(time.Second).Format(time.RFC3339), Nonce: nonce}
	sig := ed25519.Sign(key, signing.DSSEPAE(ProofPayloadTypeV2, stmtV2(evidenceBytes, subject, format, p, in)))
	p.Signature = base64.StdEncoding.EncodeToString(sig)
	return p
}

// SignRequestV2 is the hardened request.
type SignRequestV2 struct {
	Evidence json.RawMessage `json:"evidence"`
	Format   string          `json:"format"`
	Proof    ProofV2         `json:"proof"`
	Inputs   Inputs          `json:"inputs"`
}

// SignHardened validates and signs. Every refusal is audited (best effort); the intent and the result of a signature are audited and a failing audit
// log refuses the signature.
func (s *Service) SignHardened(req SignRequestV2, peer *Peer) (env *evidence.SignedEvidenceV1, err error) {
	h := s.Hard
	if h == nil || s.Signer == nil || h.Registry == nil || h.Replay == nil || h.Audit == nil || h.Revocations == "" || len(h.VerifierKeys) == 0 || len(h.AuthorKeys) == 0 {
		return nil, errors.New("hardened mode is not fully configured (registry, replay store, audit log, revocation list, verifier keys and author keys are all required)")
	}
	now := s.now()
	entry := AuditEntry{RunnerID: req.Proof.RunnerID, KeyID: req.Proof.KeyID, RunnerVersion: req.Proof.RunnerVersion, Workload: req.Proof.WorkloadID, RunID: req.Proof.RunID,
		EvidenceSHA: sha(req.Evidence)}
	defer func() {
		if err != nil {
			e := entry
			e.Event, e.Reason = "refused", err.Error()
			_ = h.Audit.Append(e, now) // best effort: a refusal needs no audit to be safe
		}
	}()
	// 1. who: transport identity, then the registered key
	if h.RequirePeer {
		if peer == nil || peer.RunnerID != req.Proof.RunnerID || peer.Workload == "" || peer.Workload != req.Proof.WorkloadID {
			return nil, errors.New("the mTLS identity does not match the runner id and workload of the proof")
		}
	}
	re, ok := h.Registry.find(req.Proof.RunnerID, req.Proof.KeyID)
	if !ok {
		return nil, errors.New("unknown runner key")
	}
	if !re.activeAt(now) {
		return nil, errors.New("the runner key is revoked or outside its validity window")
	}
	if !slices.Contains(re.Purposes, PurposeSignEvidence) {
		return nil, errors.New("the runner key has no sign-evidence purpose")
	}
	if !slices.Contains(re.Versions, req.Proof.RunnerVersion) || !slices.Contains(re.Workloads, req.Proof.WorkloadID) {
		return nil, errors.New("this runner version or workload is not registered for the key")
	}
	pub, _ := base64.StdEncoding.DecodeString(re.PublicKey)
	// 2. the proof
	issued, perr := time.Parse(time.RFC3339, req.Proof.IssuedAt)
	skew := s.Skew
	if skew == 0 {
		skew = DefaultSkew
	}
	if perr != nil || now.Sub(issued) > skew || issued.Sub(now) > skew {
		return nil, errors.New("run proof is stale or from the future")
	}
	if len(req.Proof.Nonce) < 16 || req.Proof.RunID == "" || req.Proof.RunnerVersion == "" {
		return nil, errors.New("run proof lacks nonce, run id or runner version")
	}
	var ev evidence.SecurityEvidenceV1
	if err := json.Unmarshal(req.Evidence, &ev); err != nil {
		return nil, fmt.Errorf("evidence is not valid JSON: %w", err)
	}
	sig, derr := base64.StdEncoding.DecodeString(req.Proof.Signature)
	if derr != nil || !ed25519.Verify(pub, signing.DSSEPAE(ProofPayloadTypeV2, stmtV2(req.Evidence, ev.Subject.Digest, req.Format, req.Proof, req.Inputs)), sig) {
		return nil, errors.New("run proof does not verify for this exact evidence and these exact inputs")
	}
	entry.Subject = ev.Subject.Digest
	if ev.Pipeline == nil || ev.Pipeline.RunnerID != req.Proof.RunnerID {
		return nil, errors.New("evidence runner_id does not match the proving runner")
	}
	// 3. revocation, effective now
	rev, rerr := LoadRevocations(h.Revocations)
	if rerr != nil {
		return nil, rerr
	}
	if err := rev.CheckFresh(h.RevocationsMaxAge, now); err != nil {
		return nil, err
	}
	evSum := sha(req.Evidence)
	switch {
	case slices.Contains(rev.Keys, req.Proof.KeyID):
		return nil, errors.New("the runner key is revoked")
	case slices.Contains(rev.Subjects, ev.Subject.Digest):
		return nil, errors.New("the package digest is revoked")
	case slices.Contains(rev.Evidence, evSum) || slices.Contains(rev.Evidence, ev.EvidenceDigest):
		return nil, errors.New("this evidence is revoked")
	case ev.Subject.Name != "" && slices.Contains(rev.Skills, ev.Subject.Name+"@"+ev.Subject.Version):
		return nil, errors.New("this skill version is revoked")
	}
	// 4. replay, persistent
	if already, err := h.Replay.Spend(req.Proof.RunnerID+"/"+req.Proof.KeyID+"/"+req.Proof.Nonce, now); err != nil {
		return nil, fmt.Errorf("replay store unavailable: %w", err)
	} else if already {
		return nil, errors.New("run proof replayed")
	}
	// 5. never sign a claim that cannot be verified: re-derive the complete evidence from the inputs and require equality
	unverified, err := s.rederive(h, &ev, req)
	if err != nil {
		return nil, err
	}
	entry.Complete = &ev.Complete
	entry.Unverified = unverified
	// 6. audit before signing; a log that cannot be written refuses the signature
	intent := entry
	intent.Event = "sign-intent"
	if err := h.Audit.Append(intent, now); err != nil {
		return nil, fmt.Errorf("audit log unavailable: %w", err)
	}
	signed, err := evidence.Seal(&ev, s.Signer, req.Format, now)
	if err != nil {
		return nil, err
	}
	done := entry
	done.Event = "signed"
	if err := h.Audit.Append(done, now); err != nil {
		return nil, fmt.Errorf("audit log unavailable: %w", err)
	}
	return signed, nil
}

// rederive rebuilds the unsigned evidence from verified inputs and compares it with the submitted evidence. It returns the list of inputs the service
// had to take on the runner's word.
func (s *Service) rederive(h *Hardened, ev *evidence.SecurityEvidenceV1, req SignRequestV2) ([]string, error) {
	in := req.Inputs
	var scan skil.ScanResult
	dec := json.NewDecoder(bytes.NewReader(in.ScanResult))
	if len(in.ScanResult) == 0 || dec.Decode(&scan) != nil {
		return nil, errors.New("the scan result is missing or unreadable")
	}
	if sha(in.ScanResult) != ev.Pipeline.ScanResultDigest {
		return nil, errors.New("the scan result is not the one the evidence records (pipeline.scan_result_digest)")
	}
	if "sha256:"+scan.Artifact.PackageDigest != ev.Subject.Digest {
		return nil, errors.New("the scan result is about another package than the evidence subject")
	}
	pkgHex := strings.TrimPrefix(ev.Subject.Digest, "sha256:")
	// The artifact kind (subject.artifact_type) is the runner's reading of the package contract, like contract_present: the service does not see
	// the package. It signs only the two types the pipeline issues; anything else is not re-derivable and refused.
	if ev.Subject.ArtifactType != skil.ArtifactTypeSkillPackage && ev.Subject.ArtifactType != skil.ArtifactTypeHookPackage {
		return nil, fmt.Errorf("the evidence subject has artifact type %q: only skill-package and hook-package evidence is signed", ev.Subject.ArtifactType)
	}
	pi := evidence.PipelineInputs{ArtifactType: ev.Subject.ArtifactType, Scan: scan, ContractPresent: in.ContractPresent, Verification: ev.Verification, RunnerID: req.Proof.RunnerID,
		ScanResultDigest: sha(in.ScanResult), ArtifactName: ev.Subject.Name, ArtifactVersion: ev.Subject.Version, Now: ev.IssuedAt, TTL: ev.ExpiresAt.Sub(ev.IssuedAt),
		TreeDigest: ev.Subject.TreeDigest, Declaration: ev.Skill, RequireNativeEvaluation: true, RejectStandInEvaluation: true, RejectScriptedOnlyEvaluation: true}
	if len(in.VerifiedEvaluation) > 0 {
		opened, err := evidence.OpenVerifiedEvaluation(in.VerifiedEvaluation, h.VerifierKeys, s.now())
		if err != nil {
			return nil, fmt.Errorf("verified evaluation refused: %w", err)
		}
		if err := opened.BindTo(ev.Subject.Digest, ev.Subject.TreeDigest); err != nil {
			return nil, fmt.Errorf("verified evaluation refused: %w", err)
		}
		pi.Evaluation = opened
	}
	if len(in.PackageSignature) > 0 {
		var st skil.PackageStatement
		if err := json.Unmarshal(in.PackageSignature, &st); err != nil {
			return nil, errors.New("package signature unreadable")
		}
		pi.PackageSig = evidence.VerifyPackageSignature(&st, pkgHex, h.AuthorKeys)
	}
	if len(in.Provenance) > 0 {
		var pv skil.Provenance
		if err := json.Unmarshal(in.Provenance, &pv); err != nil {
			return nil, errors.New("provenance unreadable")
		}
		pi.Provenance = evidence.VerifyProvenanceProof(&pv, pkgHex, h.AuthorKeys)
	}
	want, err := evidence.BuildPipelineEvidence(pi)
	if err != nil {
		return nil, fmt.Errorf("cannot re-derive the evidence: %w", err)
	}
	a, _ := json.Marshal(want)
	got := *ev
	if got.Pipeline != nil {
		pl := *got.Pipeline
		pl.SignerKeyID = ""
		got.Pipeline = &pl
	}
	b, _ := json.Marshal(got)
	if !bytes.Equal(a, b) {
		return nil, errors.New("the evidence is not what its inputs derive: a claim in it cannot be verified (complete, a check outcome, a finding or a count differs from the re-derivation)")
	}
	return []string{"scan_result: authenticity (bound to the registered runner key, version and workload only)", "contract_present: claimed by the runner", "artifact kind (subject.artifact_type): claimed by the runner from the package contract", "verification: declared-vs-observed summary claimed by the runner", "skill declaration: claimed by the runner (its declared_in files are bound to the re-derived sbom digests)"}, nil
}

// PeerFromRequest extracts the mTLS identity.
func PeerFromState(cs *tls.ConnectionState) *Peer {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return nil
	}
	c := cs.PeerCertificates[0]
	p := &Peer{RunnerID: c.Subject.CommonName}
	if len(c.DNSNames) > 0 {
		p.Workload = c.DNSNames[0]
	}
	return p
}

// ServerTLS builds the mTLS configuration: TLS 1.3, client certificates required and verified against the client CA.
func ServerTLS(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("client CA file holds no certificate")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, nil
}
