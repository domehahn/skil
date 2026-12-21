package evidence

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
	"regexp"
	"time"

	"github.com/domehahn/skil/internal/signing"
)

// The evaluation check of the evidence pipeline consumes ONE input: skeval's Verified Evaluation (skeval docs/EVALUATION_RECORD.md section 6),
// a DSSE envelope of payload type VerifiedEvaluationPayloadType signed by an evaluation-verifier key the OPERATOR configured. A skil eval-result,
// an Evaluation Record or any claim of the runner never feeds the check: a result is only as good as the independent verifier that recomputed it.
const (
	VerifiedEvaluationPayloadType = "application/vnd.skeval.verified-evaluation.v1+json"
	verifiedEvaluationSchema      = "skeval.verified-evaluation/v1"
	// NativeEvaluationBridge is the isolation bridge value of skrun's native evaluation mode; "skrun-production-envelope" is the interim bridge. It is
	// the native bridge of every command (skeval-scripted, stand-in) evaluation.
	NativeEvaluationBridge = "skrun-evaluation-mode"
	// ADPHarnessBridge is the bridge of an adp-harness evaluation (skeval record.BridgeADPHarness): its agent cases are executed by the pinned agent
	// driver, not through skrun. It is the native bridge of an adp-harness evaluation and of nothing else.
	ADPHarnessBridge = "adp-harness-driver"

	// Harness adapters (skeval record Model.Adapter, repeated as harness_adapter).
	//
	// ADPHarnessAdapter is the adapter production evidence rests on: the cases were executed by the ADP agent harness with a REAL model
	// (model_mode ProviderModelMode, metered by the skeval runner). It counts only with model_mode "provider".
	ADPHarnessAdapter = "adp-harness"
	// ScriptedHarnessAdapter is skeval's deterministic tool-call harness around the skill's real code in the real sandbox. No agent or model decides
	// anything, so a purely scripted evaluation does not feed production evidence (PipelineInputs.RejectScriptedOnlyEvaluation); it remains a valid,
	// non-stand-in adapter outside production. "stand-in" (a test double, a fake agent) and anything else, including a missing label, fail the
	// evaluation check (PipelineInputs.RejectStandInEvaluation).
	ScriptedHarnessAdapter = "skeval-scripted"
	// ProviderModelMode is the model_mode of an evaluation with a real, runner-metered provider model.
	ProviderModelMode = "provider"

	maxVerifiedEvaluationSize = 1 << 20
	verifiedClockSkew         = 5 * time.Minute
)

// VerifiedEvaluationV1 mirrors skeval's record.VerifiedEvaluation. Unknown and duplicate members are refused.
type VerifiedEvaluationV1 struct {
	SchemaVersion string `json:"schema_version"`
	Subject       struct {
		ArtifactDigest string `json:"artifact_digest"`
		PackageDigest  string `json:"package_digest"`
		TreeDigest     string `json:"tree_digest"`
	} `json:"subject"`
	RecordDigest        string `json:"record_digest"`
	SpecDigest          string `json:"spec_digest"`
	SuiteDigest         string `json:"suite_digest"`
	AuthorizationID     string `json:"authorization_id"`
	AuthorizationDigest string `json:"authorization_digest"`
	TaskID              string `json:"task_id"`
	RunID               string `json:"run_id"`
	RunnerKeyID         string `json:"runner_key_id"`
	RunnerIdentity      string `json:"runner_identity"`
	RunnerVersion       string `json:"runner_version"`
	RunnerDigest        string `json:"runner_digest"`
	HarnessDigest       string `json:"harness_digest"`
	IsolationBackend    string `json:"isolation_backend"`
	IsolationBridge     string `json:"isolation_bridge"`
	PolicyDigest        string `json:"policy_digest"`
	VerifierPolicy      string `json:"verifier_policy_digest"`
	ModelMode           string `json:"model_mode"`
	HarnessAdapter      string `json:"harness_adapter"`
	// DriverDigest is the record's pinned agent driver digest (sha256:<hex>), "" when the record names no driver. skeval always emits it.
	DriverDigest string `json:"driver_digest"`
	// ModelBinding summarizes the per-call provider attestations skeval's verifier checked; absent when the record has none.
	ModelBinding *VerifiedModelBindingV1 `json:"model_binding,omitempty"`
	Counts       struct {
		Required int `json:"required"`
		Executed int `json:"executed"`
		Passed   int `json:"passed"`
		Failed   int `json:"failed"`
		Skipped  int `json:"skipped"`
		Errors   int `json:"errors"`
	} `json:"counts"`
	CoverageSufficient  bool   `json:"coverage_sufficient"`
	ExecutedAllRequired bool   `json:"executed_all_required"`
	Passed              bool   `json:"passed"`
	ObservationsDigest  string `json:"observations_digest"`
	ResultsDigest       string `json:"results_digest"`
	VerifiedAt          string `json:"verified_at"`
	ExpiresAt           string `json:"expires_at"`
	VerifierKeyID       string `json:"verifier_key_id"`
}

// ModelCallBindingKind is the only model_binding kind: every model call was attested by the ADP provider service.
const ModelCallBindingKind = "adp-model-call"

// VerifiedModelBindingV1 mirrors skeval's record.VerifiedModelBinding (skgate admission.ModelBinding). Whether the provider configuration and
// attestation keys are authorized is skgate's policy decision; skil records the binding and refuses one skeval's verifier cannot have produced.
type VerifiedModelBindingV1 struct {
	Kind               string   `json:"kind"`
	Provider           string   `json:"provider"`
	Host               string   `json:"host"`
	Project            string   `json:"project"`
	ModelRef           string   `json:"model_ref"`
	Model              string   `json:"model"`
	RegistryDigest     string   `json:"registry_digest"`
	Calls              int      `json:"calls"`
	AttestationKeyIDs  []string `json:"attestation_key_ids"`
	AttestationsDigest string   `json:"attestations_digest"`
}

var hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (b *VerifiedModelBindingV1) validate() error {
	switch {
	case b.Kind != ModelCallBindingKind:
		return fmt.Errorf("model_binding.kind must be %q, it is %q", ModelCallBindingKind, b.Kind)
	case b.Calls < 0:
		return errors.New("model_binding.calls must not be negative")
	case !hex64RE.MatchString(b.RegistryDigest):
		return errors.New("model_binding.registry_digest must be 64 lowercase hex")
	case !digestRE.MatchString(b.AttestationsDigest):
		return errors.New("model_binding.attestations_digest must be sha256:<64 hex>")
	}
	for i, id := range b.AttestationKeyIDs {
		if !digestRE.MatchString(id) {
			return fmt.Errorf("model_binding.attestation_key_ids[%d] is not a key id sha256:<64 hex>", i)
		}
		if i > 0 && b.AttestationKeyIDs[i-1] >= id {
			return errors.New("model_binding.attestation_key_ids must be sorted and unique")
		}
	}
	return nil
}

// OpenedVerifiedEvaluation is a Verified Evaluation whose signature, payload type, structure and validity window were checked.
type OpenedVerifiedEvaluation struct {
	V *VerifiedEvaluationV1
	// PayloadDigest is sha256 of the signed payload bytes.
	PayloadDigest string
	// VerifierKeyID is the canonical key id (fingerprint) of the evaluation-verifier key that signed it.
	VerifierKeyID string
}

// OpenVerifiedEvaluation refuses everything that is not a well-formed Verified Evaluation signed by one of the trusted evaluation-verifier keys
// (key id -> base64 raw Ed25519 public key; the id must be the canonical fingerprint of the key). The payload type is checked before anything is
// parsed, exactly one signature must verify, and the signing key must equal the payload's verifier_key_id.
func OpenVerifiedEvaluation(data []byte, trustedVerifierKeys map[string]string, now time.Time) (*OpenedVerifiedEvaluation, error) {
	if len(trustedVerifierKeys) == 0 {
		return nil, errors.New("no trusted evaluation-verifier key is configured")
	}
	if len(data) > maxVerifiedEvaluationSize {
		return nil, errors.New("verified evaluation too large")
	}
	if err := rejectDuplicateMembers(data); err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}
	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("not a DSSE envelope: %w", err)
	}
	if env.PayloadType != VerifiedEvaluationPayloadType {
		return nil, fmt.Errorf("payloadType %q is not a skeval Verified Evaluation (%s): an evaluation record, authorization or any other object is refused", env.PayloadType, VerifiedEvaluationPayloadType)
	}
	if len(env.Signatures) != 1 {
		return nil, errors.New("a Verified Evaluation carries exactly one signature (the independent verifier's)")
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, errors.New("payload is not canonical base64")
	}
	s := env.Signatures[0]
	pubB64, ok := trustedVerifierKeys[s.KeyID]
	if !ok {
		return nil, fmt.Errorf("the signer %q is not a trusted evaluation-verifier key: a record signed by anyone else (runner, evidence signer, author, unknown) is refused", s.KeyID)
	}
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize || signing.KeyID(pub) != s.KeyID {
		return nil, fmt.Errorf("trusted verifier key %q is not the raw Ed25519 key its id is the fingerprint of", s.KeyID)
	}
	sig, err := base64.StdEncoding.DecodeString(s.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, signing.DSSEPAE(env.PayloadType, payload), sig) {
		return nil, errors.New("signature of the verified evaluation does not verify")
	}
	if err := rejectDuplicateMembers(payload); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	var v VerifiedEvaluationV1
	pd := json.NewDecoder(bytes.NewReader(payload))
	pd.DisallowUnknownFields()
	if err := pd.Decode(&v); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	if _, err := pd.Token(); err != io.EOF {
		return nil, errors.New("payload: trailing data")
	}
	if v.SchemaVersion != verifiedEvaluationSchema {
		return nil, fmt.Errorf("unsupported verified evaluation schema %q", v.SchemaVersion)
	}
	if v.VerifierKeyID != s.KeyID {
		return nil, errors.New("verifier_key_id in the payload is not the key that signed it")
	}
	for name, d := range map[string]string{"subject.package_digest": v.Subject.PackageDigest, "subject.tree_digest": v.Subject.TreeDigest, "subject.artifact_digest": v.Subject.ArtifactDigest, "record_digest": v.RecordDigest, "spec_digest": v.SpecDigest} {
		if !digestRE.MatchString(d) {
			return nil, fmt.Errorf("%s %q is not sha256:<64 hex>", name, d)
		}
	}
	if v.Subject.ArtifactDigest != v.Subject.TreeDigest {
		return nil, errors.New("subject.artifact_digest must be the tree digest")
	}
	if v.AuthorizationID == "" {
		return nil, errors.New("authorization_id is required")
	}
	if v.DriverDigest != "" && !digestRE.MatchString(v.DriverDigest) {
		return nil, fmt.Errorf("driver_digest %q is not sha256:<64 hex> or empty", v.DriverDigest)
	}
	if v.ModelBinding != nil {
		if v.ModelMode != ProviderModelMode {
			return nil, errors.New("model_binding is present although model_mode is not provider")
		}
		if err := v.ModelBinding.validate(); err != nil {
			return nil, err
		}
	}
	verifiedAt, e1 := time.Parse(time.RFC3339, v.VerifiedAt)
	expires, e2 := time.Parse(time.RFC3339, v.ExpiresAt)
	if e1 != nil || e2 != nil || verifiedAt.After(now.Add(verifiedClockSkew)) || !expires.After(verifiedAt) {
		return nil, errors.New("verified_at/expires_at are missing, malformed or inconsistent")
	}
	if !now.Before(expires) {
		return nil, fmt.Errorf("verified evaluation expired at %s", expires.UTC().Format(time.RFC3339))
	}
	// A contradiction inside the signed flags is a refusal, never a pass.
	if v.Passed && !v.ExecutedAllRequired {
		return nil, errors.New("passed=true although executed_all_required=false")
	}
	if v.ExecutedAllRequired && (v.Counts.Required <= 0 || v.Counts.Executed < v.Counts.Required) {
		return nil, errors.New("executed_all_required=true contradicts the counts (no required case, or fewer executed than required)")
	}
	sum := sha256.Sum256(payload)
	return &OpenedVerifiedEvaluation{V: &v, PayloadDigest: "sha256:" + hex.EncodeToString(sum[:]), VerifierKeyID: s.KeyID}, nil
}

// BindTo checks that the evaluation is about exactly this package and exactly this unpacked tree (the evidence subject). A mismatch is a refusal.
func (o *OpenedVerifiedEvaluation) BindTo(packageDigest, treeDigest string) error {
	if o.V.Subject.PackageDigest != packageDigest {
		return fmt.Errorf("the verified evaluation is about package %s, not %s", o.V.Subject.PackageDigest, packageDigest)
	}
	if treeDigest == "" || o.V.Subject.TreeDigest != treeDigest {
		return fmt.Errorf("the verified evaluation is about tree %s, not the evidence subject's tree %q", o.V.Subject.TreeDigest, treeDigest)
	}
	return nil
}

// Outcome maps the verified flags to the `evaluation` check (EVALUATION_RECORD.md section 6, rule 3):
//
//	executed_all_required && coverage_sufficient && passed -> executed
//	not executed_all_required, or coverage insufficient     -> skipped (incomplete)
//	complete but passed=false                                -> failed (complete and negative, never positive)
func (v *VerifiedEvaluationV1) Outcome() string {
	switch {
	case !v.ExecutedAllRequired || !v.CoverageSufficient:
		return OutcomeSkipped
	case !v.Passed:
		return OutcomeFailed
	default:
		return OutcomeExecuted
	}
}

// Detail keeps the audit fields of rule 4 in the check detail.
func (v *VerifiedEvaluationV1) Detail() string {
	d := fmt.Sprintf("record_digest=%s spec_digest=%s authorization_id=%s runner_digest=%s isolation_backend=%s isolation_bridge=%s harness_adapter=%s model_mode=%s required=%d executed=%d passed=%d failed=%d coverage_sufficient=%v",
		v.RecordDigest, v.SpecDigest, v.AuthorizationID, v.RunnerDigest, v.IsolationBackend, v.IsolationBridge, v.HarnessAdapter, v.ModelMode, v.Counts.Required, v.Counts.Executed, v.Counts.Passed, v.Counts.Failed, v.CoverageSufficient)
	// Appended only when present, so the detail of an evaluation without them is unchanged.
	if v.DriverDigest != "" {
		d += " driver_digest=" + v.DriverDigest
	}
	if b := v.ModelBinding; b != nil {
		d += fmt.Sprintf(" model_binding=%s/%s/%s calls=%d attestations_digest=%s", b.Provider, b.Host, b.Model, b.Calls, b.AttestationsDigest)
	}
	return d
}

// NativeBridge is the bridge an evaluation of this adapter must name to count as native: the agent-driver bridge for adp-harness, skrun's native
// evaluation mode for every other adapter.
func (v *VerifiedEvaluationV1) NativeBridge() string {
	if v.HarnessAdapter == ADPHarnessAdapter {
		return ADPHarnessBridge
	}
	return NativeEvaluationBridge
}

// rejectDuplicateMembers fails on a JSON object with a repeated member name at any depth.
func rejectDuplicateMembers(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := walkJSON(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func walkJSON(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := k.(string)
			if seen[name] {
				return fmt.Errorf("duplicate member %q", name)
			}
			seen[name] = true
			if err := walkJSON(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkJSON(dec); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token()
	return err
}
