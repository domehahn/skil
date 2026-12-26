package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/domehahn/skil/pkg/skil"
)

// Evidence pipeline profile. SecurityEvidenceV1 keeps schema_version "1.0" and the
// skgate/SkillForge-visible fields unchanged; the pipeline adds optional members
// (checks, pipeline, findings, dependencies, evaluation) that older consumers ignore
// but that are covered by the DSSE signature.
const (
	ProfilePipelineV1 = "skil.evidence-pipeline/v1"
	// RequiredChecksPolicyVersion identifies the fixed baseline set below. Changing the set
	// requires a new version string and a reviewed code change; it is never read from input.
	RequiredChecksPolicyVersion = "skil.required-checks/v1"

	MaxEvidenceLifetime = 90 * 24 * time.Hour
	DefaultTTL          = 24 * time.Hour
)

// Check outcomes. Only OutcomeExecuted counts towards completeness.
const (
	OutcomeExecuted = "executed" // ran to completion and met its completeness criteria
	OutcomeSkipped  = "skipped"  // not run, not requested, or its input is missing
	OutcomeFailed   = "failed"   // ran (or was supplied) but did not meet its completeness criteria
)

// Baseline required check identifiers.
const (
	CheckStaticScan       = "static-scan"
	CheckDependency       = "dependency-analysis"
	CheckVulnerability    = "vulnerability-lookup"
	CheckMalware          = "malware-signatures"
	CheckCapability       = "capability-analysis"
	CheckClosure          = "assurance-closure"
	CheckEvaluation       = "evaluation"
	CheckPackageSignature = "package-signature"
	CheckProvenance       = "provenance"
)

// BaselineRequiredChecks is the fixed set every complete evidence must contain, each executed.
var BaselineRequiredChecks = []string{
	CheckStaticScan, CheckDependency, CheckVulnerability, CheckMalware, CheckCapability,
	CheckClosure, CheckEvaluation, CheckPackageSignature, CheckProvenance,
}

type CheckV1 struct {
	ID           string `json:"id"`
	Required     bool   `json:"required"`
	Outcome      string `json:"outcome"`
	Detail       string `json:"detail,omitempty"`
	Tool         string `json:"tool"`
	ToolVersion  string `json:"tool_version"`
	ResultDigest string `json:"result_digest,omitempty"`
}

type FindingV1 struct {
	RuleID     string `json:"rule_id"`
	Severity   string `json:"severity"`
	File       string `json:"file,omitempty"`
	Suppressed bool   `json:"suppressed,omitempty"`
}

type DependencyV1 struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version,omitempty"`
}

type EvaluationV1 struct {
	Runtime        string `json:"runtime"`
	Status         string `json:"status"`
	EvalSpecDigest string `json:"eval_spec_digest,omitempty"`
	ResultDigest   string `json:"result_digest,omitempty"`
}

type ProvenanceRefV1 struct {
	Digest       string   `json:"digest"` // sha256 of the DSSE payload bytes
	BuilderID    string   `json:"builder_id,omitempty"`
	SignerKeyIDs []string `json:"signer_key_ids"`
}

type PipelineV1 struct {
	Profile             string           `json:"profile"`
	RunnerID            string           `json:"runner_id"`
	ScannerVersion      string           `json:"scanner_version"`
	Scanners            []string         `json:"scanners"`
	PolicyVersion       string           `json:"policy_version"`
	PolicyDigest        string           `json:"policy_digest"`
	ScanResultDigest    string           `json:"scan_result_digest"`
	InfoCount           int              `json:"info_count"`
	SuppressedCount     int              `json:"suppressed_count"`
	PackageSignerKeyIDs []string         `json:"package_signer_key_ids"`
	Provenance          *ProvenanceRefV1 `json:"provenance,omitempty"`
	// SignerKeyID is the evidence-signing key. It is filled in when the evidence is sealed.
	SignerKeyID string `json:"signer_key_id,omitempty"`
	// EvaluationVerifierKeyID is the skeval evaluation-verifier key whose Verified Evaluation fed the `evaluation` check. The evidence signer must
	// not be that key (one key, one role).
	EvaluationVerifierKeyID string `json:"evaluation_verifier_key_id,omitempty"`
}

// AuthorProof is the outcome of verifying one author-side artifact (package signature or provenance).
type AuthorProof struct {
	Supplied      bool
	Verified      bool
	BoundToDigest bool
	KeyIDs        []string
	BuilderID     string
	PayloadDigest string
	// SourceRepository and SourceCommit are the provenance's external parameters; set only when a trusted signature verified.
	SourceRepository string
	SourceCommit     string
	Detail           string
}

// PipelineInputs is everything the evidence builder consumes. All of it is produced by the
// independent runner (never by the artifact author).
type PipelineInputs struct {
	Scan            skil.ScanResult
	ContractPresent bool
	Verification    VerificationSummaryV1
	// Evaluation is skeval's Verified Evaluation, already opened (signature by a trusted evaluation-verifier key, structure, validity) and bound to
	// the package and tree digest by the caller. It is the ONLY source of the `evaluation` check: skil's own eval-result is not.
	Evaluation *OpenedVerifiedEvaluation
	// RequireNativeEvaluation fails the check when the evaluation ran through the interim bridge instead of skrun's native evaluation mode.
	RequireNativeEvaluation bool
	// RejectStandInEvaluation fails the check when the evaluation was driven by neither the ADP agent harness with a real provider model
	// (adp-harness, model_mode provider) nor the scripted harness (a stand-in, an unlabelled or unknown adapter, or adp-harness without a provider model).
	RejectStandInEvaluation bool
	// RejectScriptedOnlyEvaluation marks production evidence: it fails the check when the evaluation is purely scripted (harness adapter
	// skeval-scripted). Production evidence rests on adp-harness with a real provider model. The CLI sets it unless --allow-scripted-evaluation
	// (non-production) is given; the hardened signing service always sets it.
	RejectScriptedOnlyEvaluation bool
	PackageSig                   AuthorProof
	Provenance                   AuthorProof
	RunnerID                     string
	ScanResultDigest             string
	// TreeDigest, when set, is recorded as subject.tree_digest (the signed archive-to-tree mapping, S-18).
	TreeDigest string
	// Declaration, when set, is recorded as the signed `skill` member (DeriveDeclaration). The `sbom` member is always derived.
	Declaration     *SkillDeclarationV1
	ArtifactName    string
	ArtifactVersion string
	// ArtifactType is the signed subject.artifact_type: "skill-package" (the default when empty) or "hook-package" for a package whose
	// contract declares `kind: hook`. Nothing else is accepted: the admission (skgate) derives the artifact kind from it.
	ArtifactType string
	Now          time.Time
	TTL          time.Duration
}

func cov(scan skil.ScanResult, domain string) skil.CoverageState {
	if scan.Coverage == nil {
		return ""
	}
	return scan.Coverage[domain]
}

func covOutcome(scan skil.ScanResult, domains ...string) (string, string) {
	for _, d := range domains {
		switch cov(scan, d) {
		case skil.CoverageCompleted:
			continue
		case skil.CoverageDegraded:
			return OutcomeFailed, d + " analysis degraded"
		case "":
			return OutcomeSkipped, d + " analysis absent from scan result"
		default:
			return OutcomeSkipped, fmt.Sprintf("%s analysis %s", d, cov(scan, d))
		}
	}
	return OutcomeExecuted, ""
}

func authorOutcome(p AuthorProof) (string, string) {
	switch {
	case !p.Supplied:
		return OutcomeSkipped, "not supplied"
	case !p.Verified:
		return OutcomeFailed, "signature did not verify: " + p.Detail
	case !p.BoundToDigest:
		return OutcomeFailed, "not bound to the package digest"
	}
	return OutcomeExecuted, ""
}

// EvaluateChecks computes the real outcome of every baseline required check from the inputs.
func EvaluateChecks(in PipelineInputs) []CheckV1 {
	scan := in.Scan
	tv := skil.Version
	mk := func(id, outcome, detail string) CheckV1 {
		return CheckV1{ID: id, Required: true, Outcome: outcome, Detail: detail, Tool: "skil", ToolVersion: tv}
	}
	var checks []CheckV1

	// static-scan: every applicable inspection work item completed, nothing skipped/failed, no budget cut-off.
	sc := mk(CheckStaticScan, OutcomeExecuted, "")
	switch c := scan.Completeness; {
	case c.Applicable == 0 || c.Total == 0:
		sc.Outcome, sc.Detail = OutcomeFailed, "no applicable inspection work items"
	case c.Skipped > 0 || c.Failed > 0 || c.Completed != c.Applicable || c.Completeness < 1:
		sc.Outcome, sc.Detail = OutcomeFailed, fmt.Sprintf("inspection incomplete: %d/%d completed, %d skipped, %d failed", c.Completed, c.Applicable, c.Skipped, c.Failed)
	case len(scan.Budget.Exceeded) > 0:
		sc.Outcome, sc.Detail = OutcomeFailed, "analysis budget exceeded"
	}
	sc.ResultDigest = in.ScanResultDigest
	checks = append(checks, sc)

	dep := mk(CheckDependency, "", "")
	dep.Outcome, dep.Detail = covOutcome(scan, "dependency", "dependency-trust")
	checks = append(checks, dep)

	vul := mk(CheckVulnerability, "", "")
	vul.Tool = "osv.dev"
	vul.Outcome, vul.Detail = covOutcome(scan, "vulnerability")
	checks = append(checks, vul)

	mal := mk(CheckMalware, "", "")
	mal.Outcome, mal.Detail = covOutcome(scan, "malware")
	checks = append(checks, mal)

	capc := mk(CheckCapability, "", "")
	capc.Outcome, capc.Detail = covOutcome(scan, "tool-capability")
	if capc.Outcome == OutcomeExecuted && !in.ContractPresent {
		capc.Outcome, capc.Detail = OutcomeSkipped, "no skill contract: declared-vs-observed verification did not run"
	}
	checks = append(checks, capc)

	cl := mk(CheckClosure, OutcomeExecuted, "")
	switch c := scan.Closure; {
	case c == nil:
		cl.Outcome, cl.Detail = OutcomeSkipped, "no assurance closure"
	case !c.Complete || !c.Verified:
		cl.Outcome, cl.Detail = OutcomeFailed, "closure incomplete or unverified"
	case c.State != skil.AssuranceSafe && c.State != skil.AssuranceUnsafe:
		cl.Outcome, cl.Detail = OutcomeFailed, "closure state is "+string(c.State)
	}
	checks = append(checks, cl)

	ev := mk(CheckEvaluation, OutcomeExecuted, "")
	ev.Tool = "skeval"
	subject := scan.Artifact.SubjectDigest()
	switch o := in.Evaluation; {
	case o == nil:
		ev.Outcome, ev.Detail = OutcomeSkipped, "no skeval Verified Evaluation supplied (--verified-evaluation): a skil eval-result is not evaluation evidence"
	case o.BindTo("sha256:"+subject, in.TreeDigest) != nil:
		// The CLI refuses before it gets here; this is the defence for library callers.
		ev.Outcome, ev.Detail = OutcomeFailed, "the verified evaluation is bound to another package or tree digest"
	case in.RequireNativeEvaluation && o.V.IsolationBridge != o.V.NativeBridge():
		ev.Outcome, ev.Detail = OutcomeFailed, fmt.Sprintf("native evaluation mode required, the evaluation (harness adapter %q) used bridge %q instead of %q; %s", o.V.HarnessAdapter, o.V.IsolationBridge, o.V.NativeBridge(), o.V.Detail())
	case in.RejectStandInEvaluation && o.V.HarnessAdapter != ADPHarnessAdapter && o.V.HarnessAdapter != ScriptedHarnessAdapter:
		ev.Outcome, ev.Detail = OutcomeFailed, fmt.Sprintf("the evaluation used harness adapter %q, a stand-in never feeds evidence (only %q with a provider model, or %q outside production); %s", o.V.HarnessAdapter, ADPHarnessAdapter, ScriptedHarnessAdapter, o.V.Detail())
	case in.RejectStandInEvaluation && o.V.HarnessAdapter == ADPHarnessAdapter && o.V.ModelMode != ProviderModelMode:
		ev.Outcome, ev.Detail = OutcomeFailed, fmt.Sprintf("the adp-harness evaluation did not use a real provider model (model_mode %q, required %q); %s", o.V.ModelMode, ProviderModelMode, o.V.Detail())
	case in.RejectScriptedOnlyEvaluation && o.V.HarnessAdapter == ScriptedHarnessAdapter:
		ev.Outcome, ev.Detail = OutcomeFailed, fmt.Sprintf("purely scripted evaluation (harness adapter %q): production evidence requires an evaluation by the ADP agent harness with a real model (%q, model_mode %q); %s", ScriptedHarnessAdapter, ADPHarnessAdapter, ProviderModelMode, o.V.Detail())
	default:
		ev.Outcome, ev.Detail = o.V.Outcome(), o.V.Detail()
	}
	if o := in.Evaluation; o != nil {
		ev.ToolVersion, ev.ResultDigest = o.V.RunnerVersion, o.V.RecordDigest
	}
	checks = append(checks, ev)

	ps := mk(CheckPackageSignature, "", "")
	ps.Outcome, ps.Detail = authorOutcome(in.PackageSig)
	ps.ResultDigest = in.PackageSig.PayloadDigest
	checks = append(checks, ps)

	pv := mk(CheckProvenance, "", "")
	pv.Outcome, pv.Detail = authorOutcome(in.Provenance)
	pv.ResultDigest = in.Provenance.PayloadDigest
	checks = append(checks, pv)
	return checks
}

// DeriveComplete is the only source of the complete flag of pipeline evidence: every baseline
// check must be present exactly once, marked required, and executed; any additional check that is
// marked required must be executed too. Anything else (missing, duplicate, skipped, failed,
// unknown outcome) yields false.
func DeriveComplete(checks []CheckV1) bool {
	seen := map[string]int{}
	for _, c := range checks {
		seen[c.ID]++
		if seen[c.ID] > 1 {
			return false
		}
		if c.Required && c.Outcome != OutcomeExecuted {
			return false
		}
	}
	for _, id := range BaselineRequiredChecks {
		found := false
		for _, c := range checks {
			if c.ID == id {
				found = c.Required && c.Outcome == OutcomeExecuted
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// PolicyDigest is the digest of the fixed required-check set.
func PolicyDigest() string {
	ids := append([]string{RequiredChecksPolicyVersion}, BaselineRequiredChecks...)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func uniqueSorted(in []string) []string {
	set := map[string]bool{}
	for _, s := range in {
		if s != "" {
			set[s] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// BuildPipelineEvidence assembles unsigned pipeline evidence. complete is derived from the checks only.
func BuildPipelineEvidence(in PipelineInputs) (*SecurityEvidenceV1, error) {
	if in.Scan.Artifact.PackageDigest == "" {
		return nil, errors.New("pipeline evidence requires a packaged artifact (.tgz or .zip): the subject is the package digest")
	}
	if in.RunnerID == "" {
		return nil, errors.New("runner id is required")
	}
	ttl := in.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl <= 0 || ttl > MaxEvidenceLifetime {
		return nil, fmt.Errorf("evidence lifetime must be within (0, %s]", MaxEvidenceLifetime)
	}
	now := in.Now.UTC().Truncate(time.Second)
	checks := EvaluateChecks(in)

	artifactType := in.ArtifactType
	switch artifactType {
	case "":
		artifactType = skil.ArtifactTypeSkillPackage
	case skil.ArtifactTypeSkillPackage, skil.ArtifactTypeHookPackage:
	default:
		return nil, fmt.Errorf("pipeline evidence is issued for a skill-package or a hook-package, not for artifact type %q", in.ArtifactType)
	}
	base := NewSecurityEvidenceV1(in.Scan.Artifact.SubjectDigest(), artifactType, in.ArtifactName, in.ArtifactVersion, in.Scan, nil)
	ev := base
	if in.TreeDigest != "" {
		if !digestRE.MatchString(in.TreeDigest) {
			return nil, fmt.Errorf("malformed tree digest %q", in.TreeDigest)
		}
		ev.Subject.TreeDigest = in.TreeDigest
	}
	ev.Complete = DeriveComplete(checks)
	ev.IssuedAt = now
	ev.ExpiresAt = now.Add(ttl)
	ev.Verification = in.Verification
	if ev.Verification.Mismatches == nil {
		ev.Verification.Mismatches = []string{}
	}
	ev.Capabilities = uniqueSorted(ev.Capabilities)
	ev.Checks = checks
	for _, f := range in.Scan.Findings {
		ev.Findings = append(ev.Findings, FindingV1{RuleID: f.RuleID, Severity: string(f.Severity), File: f.Location.File, Suppressed: f.Suppressed})
	}
	for _, d := range in.Scan.Dependencies {
		ev.Dependencies = append(ev.Dependencies, DependencyV1{Ecosystem: d.Ecosystem, Package: d.Package, Version: d.Version})
	}
	if o := in.Evaluation; o != nil {
		status := "PASS"
		switch o.V.Outcome() {
		case OutcomeSkipped:
			status = "INCOMPLETE"
		case OutcomeFailed:
			status = "FAIL"
		}
		ev.Evaluation = &EvaluationV1{Runtime: o.V.IsolationBackend, Status: status, EvalSpecDigest: o.V.SpecDigest, ResultDigest: o.V.RecordDigest}
	}
	info, suppressed := 0, 0
	for _, f := range in.Scan.Findings {
		if f.Suppressed {
			suppressed++
		} else if f.Severity == skil.SeverityInfo {
			info++
		}
	}
	p := &PipelineV1{
		Profile: ProfilePipelineV1, RunnerID: in.RunnerID, ScannerVersion: skil.Version,
		Scanners: uniqueSorted(in.Scan.Scanners), PolicyVersion: RequiredChecksPolicyVersion, PolicyDigest: PolicyDigest(),
		ScanResultDigest: in.ScanResultDigest, InfoCount: info, SuppressedCount: suppressed,
		PackageSignerKeyIDs: uniqueSorted(in.PackageSig.KeyIDs),
	}
	if in.Provenance.Supplied && in.Provenance.Verified {
		p.Provenance = &ProvenanceRefV1{Digest: in.Provenance.PayloadDigest, BuilderID: in.Provenance.BuilderID, SignerKeyIDs: uniqueSorted(in.Provenance.KeyIDs)}
	}
	if in.Evaluation != nil {
		p.EvaluationVerifierKeyID = in.Evaluation.VerifierKeyID
	}
	ev.Pipeline = p
	if in.Declaration != nil {
		if in.Declaration.Schema != SkillDeclarationSchemaV1 {
			return nil, fmt.Errorf("unsupported skill declaration schema %q", in.Declaration.Schema)
		}
		ev.Skill = normalizeDeclaration(in.Declaration)
	}
	license := ""
	if ev.Skill != nil {
		license = ev.Skill.License
	}
	bom, err := BuildSkillBOM(in.Scan, ev.Subject.TreeDigest, license, in.Provenance)
	if err != nil {
		return nil, err
	}
	ev.SBOM = bom
	if err := validateCompleteness(ev); err != nil {
		return nil, err
	}
	ev.EvidenceDigest = ev.ComputeEvidenceDigest()
	return ev, nil
}

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// AuthorKeyIDs returns every author-side signer key id recorded in the evidence.
func (e *SecurityEvidenceV1) AuthorKeyIDs() []string {
	if e.Pipeline == nil {
		return nil
	}
	ids := append([]string{}, e.Pipeline.PackageSignerKeyIDs...)
	if e.Pipeline.Provenance != nil {
		ids = append(ids, e.Pipeline.Provenance.SignerKeyIDs...)
	}
	return uniqueSorted(ids)
}

// CheckSeparation enforces separation of duties: the evidence signer must not be a key that signed the
// package or its provenance. It fails closed when no author identity is recorded.
func CheckSeparation(signerKeyID string, authorKeyIDs []string) error {
	if signerKeyID == "" {
		return errors.New("evidence signer key id is empty")
	}
	if len(authorKeyIDs) == 0 {
		return errors.New("no package or provenance signer is recorded: separation of duties cannot be established, refusing to sign")
	}
	for _, a := range authorKeyIDs {
		if a == signerKeyID {
			return fmt.Errorf("separation of duties violated: evidence signer %s is the key that signed the package/provenance", signerKeyID)
		}
	}
	return nil
}

// ValidatePipelineEvidence checks the structure and internal consistency of pipeline evidence. It does not
// check signatures; callers do that first. A zero now skips only the time checks; sealed=false is for evidence not yet signed.
func ValidatePipelineEvidence(e *SecurityEvidenceV1, now time.Time, sealed bool) error {
	if e == nil {
		return errors.New("evidence is nil")
	}
	if e.SchemaVersion != SchemaVersionV1 {
		return fmt.Errorf("unsupported evidence schema_version %q", e.SchemaVersion)
	}
	if e.Provider != EvidenceProvider {
		return fmt.Errorf("unsupported evidence provider %q", e.Provider)
	}
	if e.Pipeline == nil || e.Pipeline.Profile != ProfilePipelineV1 {
		return errors.New("unsupported evidence profile: not a skil evidence-pipeline v1 statement")
	}
	if e.Pipeline.PolicyVersion != RequiredChecksPolicyVersion || e.Pipeline.PolicyDigest != PolicyDigest() {
		return errors.New("unknown required-checks policy version")
	}
	if !digestRE.MatchString(e.Subject.Digest) {
		return fmt.Errorf("malformed subject digest %q", e.Subject.Digest)
	}
	if e.Subject.TreeDigest != "" && !digestRE.MatchString(e.Subject.TreeDigest) {
		return fmt.Errorf("malformed subject tree digest %q", e.Subject.TreeDigest)
	}
	if e.ComputeEvidenceDigest() != e.EvidenceDigest {
		return errors.New("evidence_digest does not match the evidence content")
	}
	if e.IssuedAt.IsZero() || e.ExpiresAt.IsZero() || !e.ExpiresAt.After(e.IssuedAt) || e.ExpiresAt.Sub(e.IssuedAt) > MaxEvidenceLifetime {
		return errors.New("invalid validity window")
	}
	if !now.IsZero() {
		if e.IssuedAt.After(now.Add(5 * time.Minute)) {
			return errors.New("evidence issued_at lies in the future")
		}
		if !now.Before(e.ExpiresAt) {
			return fmt.Errorf("evidence expired at %s", e.ExpiresAt.UTC().Format(time.RFC3339))
		}
	}
	if len(e.Checks) == 0 {
		return errors.New("evidence carries no check results")
	}
	for _, c := range e.Checks {
		switch c.Outcome {
		case OutcomeExecuted, OutcomeSkipped, OutcomeFailed:
		default:
			return fmt.Errorf("check %q has unknown outcome %q", c.ID, c.Outcome)
		}
	}
	if err := validateCompleteness(e); err != nil {
		return err
	}
	if want := DeriveComplete(e.Checks); e.Complete != want {
		return fmt.Errorf("complete=%v is inconsistent with the check results (derived %v)", e.Complete, want)
	}
	// Severity counts must be reproducible from the listed findings.
	var crit, high, med, low int
	for _, f := range e.Findings {
		if f.Suppressed {
			continue
		}
		switch skil.Severity(f.Severity) {
		case skil.SeverityCritical:
			crit++
		case skil.SeverityHigh:
			high++
		case skil.SeverityMedium:
			med++
		case skil.SeverityLow:
			low++
		}
	}
	if crit != e.Scan.CriticalCount || high != e.Scan.HighCount || med != e.Scan.MediumCount || low != e.Scan.LowCount {
		return errors.New("scan severity counts do not match the listed findings")
	}
	if !sealed {
		if len(e.AuthorKeyIDs()) == 0 {
			return errors.New("no package or provenance signer is recorded: separation of duties cannot be established")
		}
		return nil
	}
	if e.Pipeline.SignerKeyID == "" {
		return errors.New("evidence records no signer key id")
	}
	return CheckSeparation(e.Pipeline.SignerKeyID, e.AuthorKeyIDs())
}
