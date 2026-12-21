package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/domehahn/skil/internal/signing"
	"github.com/domehahn/skil/pkg/skil"
)

const (
	// PayloadTypeInToto is the DSSE payload type of an in-toto Statement.
	PayloadTypeInToto = "application/vnd.in-toto+json"
	// InTotoStatementType is the in-toto Statement v1 type URI.
	InTotoStatementType = "https://in-toto.io/Statement/v1"
	// PredicateTypeV1 identifies SecurityEvidenceV1 as an in-toto predicate.
	PredicateTypeV1 = "https://skil.dev/security-evidence/v1"

	FormatDSSE   = "dsse"    // payloadType application/vnd.skil.security-evidence.v1+json (skgate, SkillForge)
	FormatInToto = "in-toto" // in-toto Statement v1 wrapped in DSSE

	maxEnvelopeSize = 4 << 20
)

// PAESigner signs a DSSE pre-authentication encoding. Implementations: a key file (FileSigner) or a remote
// Trusted Signing Service (internal/evidence/tss).
type PAESigner interface {
	KeyID() string
	PublicKey() ed25519.PublicKey
	SignPAE(payloadType string, payload []byte) ([]byte, error)
}

// FileSigner signs with a PKCS#8 PEM Ed25519 key supplied by the operator.
type FileSigner struct{ priv ed25519.PrivateKey }

func NewFileSigner(path string) (*FileSigner, error) {
	priv, err := signing.LoadPrivateKey(path)
	if err != nil {
		return nil, err
	}
	return &FileSigner{priv: priv}, nil
}

func NewKeySigner(priv ed25519.PrivateKey) *FileSigner { return &FileSigner{priv: priv} }

func (f *FileSigner) PublicKey() ed25519.PublicKey { return f.priv.Public().(ed25519.PublicKey) }
func (f *FileSigner) KeyID() string                { return signing.KeyID(f.PublicKey()) }
func (f *FileSigner) SignPAE(payloadType string, payload []byte) ([]byte, error) {
	return ed25519.Sign(f.priv, signing.DSSEPAE(payloadType, payload)), nil
}

type inTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type inTotoStatement struct {
	Type          string              `json:"_type"`
	Subject       []inTotoSubject     `json:"subject"`
	PredicateType string              `json:"predicateType"`
	Predicate     *SecurityEvidenceV1 `json:"predicate"`
}

// PrepareForSigning validates the evidence and binds the signer identity into it. It refuses when the signer
// is an author-side key, when the key id is not the canonical fingerprint of the public key, or when the
// evidence is internally inconsistent or already expired. The returned copy is what gets signed.
func PrepareForSigning(ev *SecurityEvidenceV1, keyID string, pub ed25519.PublicKey, now time.Time) (*SecurityEvidenceV1, error) {
	if ev == nil || ev.Pipeline == nil {
		return nil, errors.New("pipeline evidence required")
	}
	if keyID != signing.KeyID(pub) {
		return nil, fmt.Errorf("signer key id %q is not the canonical fingerprint of its public key", keyID)
	}
	if err := ValidatePipelineEvidence(ev, now, false); err != nil {
		return nil, err
	}
	if err := CheckSeparation(keyID, ev.AuthorKeyIDs()); err != nil {
		return nil, err
	}
	if ev.Pipeline.EvaluationVerifierKeyID != "" && ev.Pipeline.EvaluationVerifierKeyID == keyID {
		return nil, fmt.Errorf("separation of duties violated: evidence signer %s is the evaluation-verifier key", keyID)
	}
	cp := *ev
	pl := *ev.Pipeline
	pl.SignerKeyID = keyID
	cp.Pipeline = &pl
	return &cp, nil
}

// MarshalStatement serialises the evidence into the DSSE payload bytes of the requested format.
func MarshalStatement(ev *SecurityEvidenceV1, format string) (payloadType string, payload []byte, err error) {
	switch format {
	case FormatDSSE, "":
		payload, err = json.Marshal(ev)
		return PayloadTypeV1, payload, err
	case FormatInToto:
		hexDigest := strings.TrimPrefix(ev.Subject.Digest, "sha256:")
		name := ev.Subject.Name
		if name == "" {
			name = ev.Subject.Digest
		}
		payload, err = json.Marshal(inTotoStatement{Type: InTotoStatementType,
			Subject: []inTotoSubject{{Name: name, Digest: map[string]string{"sha256": hexDigest}}}, PredicateType: PredicateTypeV1, Predicate: ev})
		return PayloadTypeInToto, payload, err
	}
	return "", nil, fmt.Errorf("unknown evidence format %q (dsse or in-toto)", format)
}

// Seal prepares, serialises and signs the evidence.
func Seal(ev *SecurityEvidenceV1, signer PAESigner, format string, now time.Time) (*SignedEvidenceV1, error) {
	cp, err := PrepareForSigning(ev, signer.KeyID(), signer.PublicKey(), now)
	if err != nil {
		return nil, err
	}
	pt, payload, err := MarshalStatement(cp, format)
	if err != nil {
		return nil, err
	}
	sig, err := signer.SignPAE(pt, payload)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if !ed25519.Verify(signer.PublicKey(), signing.DSSEPAE(pt, payload), sig) {
		return nil, errors.New("signer returned a signature that does not verify under its public key")
	}
	return &SignedEvidenceV1{PayloadType: pt, Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []skil.DSSESignature{{KeyID: signer.KeyID(), Sig: base64.StdEncoding.EncodeToString(sig)}}}, nil
}

// VerifyPipelineEnvelope verifies the DSSE signature against trustedKeys (key id -> base64 raw public key; the
// id must be the canonical fingerprint of the key), unwraps in-toto statements, and validates the evidence.
// expectSubject (sha256:<hex>) is mandatory: evidence is only meaningful for one exact artifact digest.
func VerifyPipelineEnvelope(env *SignedEvidenceV1, trusted map[string]string, expectSubject string, now time.Time) (*SecurityEvidenceV1, error) {
	if env == nil || len(env.Signatures) == 0 {
		return nil, errors.New("missing signatures in evidence envelope")
	}
	if !digestRE.MatchString(expectSubject) {
		return nil, errors.New("an expected subject digest (sha256:<hex>) is required")
	}
	if env.PayloadType != PayloadTypeV1 && env.PayloadType != PayloadTypeInToto {
		return nil, fmt.Errorf("unsupported payloadType %q", env.PayloadType)
	}
	if len(env.Payload) > maxEnvelopeSize {
		return nil, errors.New("envelope too large")
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 payload: %w", err)
	}
	pae := signing.DSSEPAE(env.PayloadType, payload)
	signerID := ""
	for _, s := range env.Signatures {
		pubB64, ok := trusted[s.KeyID]
		if !ok {
			continue
		}
		pub, err := base64.StdEncoding.DecodeString(pubB64)
		if err != nil || len(pub) != ed25519.PublicKeySize || signing.KeyID(pub) != s.KeyID {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err == nil && ed25519.Verify(pub, pae, sig) {
			signerID = s.KeyID
			break
		}
	}
	if signerID == "" {
		return nil, errors.New("DSSE signature verification failed: no valid signature from a trusted key")
	}
	var ev SecurityEvidenceV1
	if env.PayloadType == PayloadTypeInToto {
		st := inTotoStatement{Predicate: &ev}
		if err := json.Unmarshal(payload, &st); err != nil {
			return nil, fmt.Errorf("unmarshal in-toto statement: %w", err)
		}
		if st.Type != InTotoStatementType || st.PredicateType != PredicateTypeV1 {
			return nil, errors.New("unsupported in-toto statement or predicate type")
		}
		if len(st.Subject) != 1 || st.Subject[0].Digest["sha256"] != strings.TrimPrefix(ev.Subject.Digest, "sha256:") {
			return nil, errors.New("in-toto subject does not match the evidence subject")
		}
	} else if err := json.Unmarshal(payload, &ev); err != nil {
		return nil, fmt.Errorf("unmarshal evidence payload: %w", err)
	}
	if ev.Subject.Digest != expectSubject {
		return nil, fmt.Errorf("evidence subject %s does not match expected artifact digest %s", ev.Subject.Digest, expectSubject)
	}
	if err := ValidatePipelineEvidence(&ev, now, true); err != nil {
		return nil, err
	}
	if ev.Pipeline.SignerKeyID != signerID {
		return nil, errors.New("recorded signer key id differs from the key that signed the envelope")
	}
	return &ev, nil
}
