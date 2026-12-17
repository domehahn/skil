package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skil/internal/evidence/vetest"
	"github.com/domehahn/skil/internal/signing"
	"github.com/domehahn/skil/pkg/skil"
)

var t0 = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

const pkgHex = "266c5fc96389d79f5c62fac404fa6043c0c152cbff1f7561297470873dadbdad"

func completeScan() skil.ScanResult {
	cov := map[string]skil.CoverageState{}
	for _, d := range []string{"dependency", "dependency-trust", "vulnerability", "malware", "tool-capability"} {
		cov[d] = skil.CoverageCompleted
	}
	return skil.ScanResult{
		Artifact: skil.Artifact{Name: "x", PackageDigest: pkgHex, Digest: "m"}, Status: skil.StatusPass, Verdict: skil.VerdictClear,
		Coverage: cov, Scanners: []string{"skil"},
		Completeness: skil.InspectionSummary{Total: 4, Applicable: 3, Completed: 3, Completeness: 1},
		Closure:      &skil.AssuranceClosure{Complete: true, Verified: true, State: skil.AssuranceSafe},
	}
}

func okProof(ids ...string) AuthorProof {
	return AuthorProof{Supplied: true, Verified: true, BoundToDigest: true, KeyIDs: ids, PayloadDigest: "sha256:" + strings.Repeat("1", 64)}
}

const treeHex = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

var veKey = func() ed25519.PrivateKey { _, k, _ := ed25519.GenerateKey(rand.Reader); return k }()

// openVE signs and opens a Verified Evaluation of the test package (optionally bent by mutate); it panics on a refusal so tests that expect one
// use openVEErr.
func openVE(mutate func(map[string]any)) *OpenedVerifiedEvaluation {
	o, err := openVEErr(mutate)
	if err != nil {
		panic(err)
	}
	return o
}

func openVEErr(mutate func(map[string]any)) (*OpenedVerifiedEvaluation, error) {
	ve := vetest.Positive("sha256:"+pkgHex, treeHex, t0)
	if mutate != nil {
		mutate(ve)
	}
	return OpenVerifiedEvaluation(vetest.Sign(veKey, ve), vetest.KeyMap(veKey.Public().(ed25519.PublicKey)), t0)
}

func completeInputs() PipelineInputs {
	scan := completeScan()
	return PipelineInputs{
		Scan: scan, ContractPresent: true, RunnerID: "runner-1", Now: t0, ScanResultDigest: "sha256:" + strings.Repeat("2", 64),
		Evaluation: openVE(nil), TreeDigest: treeHex, RequireNativeEvaluation: true,
		PackageSig: okProof("author-1"), Provenance: okProof("author-1", "builder-1"),
		Verification: VerificationSummaryV1{DeclaredVsObservedMatch: true, Mismatches: []string{}},
	}
}

func outcomes(in PipelineInputs) map[string]string {
	m := map[string]string{}
	for _, c := range EvaluateChecks(in) {
		m[c.ID] = c.Outcome
	}
	return m
}

func TestCompleteOnlyWhenEveryRequiredCheckExecuted(t *testing.T) {
	ev, err := BuildPipelineEvidence(completeInputs())
	if err != nil {
		t.Fatal(err)
	}
	if !ev.Complete {
		t.Fatalf("expected complete: %+v", ev.Checks)
	}
	// Every baseline check, forced to skipped / failed / missing / not-required, must flip complete to false.
	for _, id := range BaselineRequiredChecks {
		for _, mutate := range []string{OutcomeSkipped, OutcomeFailed, "missing", "not-required", "unknown", "duplicate"} {
			var checks []CheckV1
			for _, c := range ev.Checks {
				if c.ID != id {
					checks = append(checks, c)
					continue
				}
				switch mutate {
				case "missing":
					continue
				case "not-required":
					c.Required = false
				case "duplicate":
					checks = append(checks, c)
				case "unknown":
					c.Outcome = "passed"
				default:
					c.Outcome = mutate
				}
				checks = append(checks, c)
			}
			if DeriveComplete(checks) {
				t.Errorf("complete derived true with %s=%s", id, mutate)
			}
		}
	}
	if DeriveComplete(nil) {
		t.Error("no checks must not be complete")
	}
	// an extra required check that did not run also blocks completeness
	extra := append(append([]CheckV1{}, ev.Checks...), CheckV1{ID: "x-extra", Required: true, Outcome: OutcomeSkipped})
	if DeriveComplete(extra) {
		t.Error("extra required skipped check ignored")
	}
}

func TestEachCheckOutcomeFromInputs(t *testing.T) {
	cases := []struct {
		name   string
		mut    func(*PipelineInputs)
		id     string
		expect string
	}{
		{"inspection partial", func(in *PipelineInputs) { in.Scan.Completeness.Completeness = 0.5; in.Scan.Completeness.Completed = 1 }, CheckStaticScan, OutcomeFailed},
		{"inspection skipped item", func(in *PipelineInputs) { in.Scan.Completeness.Skipped = 1 }, CheckStaticScan, OutcomeFailed},
		{"no inspection items", func(in *PipelineInputs) { in.Scan.Completeness = skil.InspectionSummary{} }, CheckStaticScan, OutcomeFailed},
		{"budget exceeded", func(in *PipelineInputs) { in.Scan.Budget.Exceeded = []string{"bytes"} }, CheckStaticScan, OutcomeFailed},
		{"dependency not run", func(in *PipelineInputs) { in.Scan.Coverage["dependency"] = skil.CoverageNotRun }, CheckDependency, OutcomeSkipped},
		{"dependency degraded", func(in *PipelineInputs) { in.Scan.Coverage["dependency-trust"] = skil.CoverageDegraded }, CheckDependency, OutcomeFailed},
		{"vuln not requested", func(in *PipelineInputs) { in.Scan.Coverage["vulnerability"] = skil.CoverageNotRequested }, CheckVulnerability, OutcomeSkipped},
		{"vuln absent", func(in *PipelineInputs) { delete(in.Scan.Coverage, "vulnerability") }, CheckVulnerability, OutcomeSkipped},
		{"malware not requested", func(in *PipelineInputs) { in.Scan.Coverage["malware"] = skil.CoverageNotRequested }, CheckMalware, OutcomeSkipped},
		{"capability degraded", func(in *PipelineInputs) { in.Scan.Coverage["tool-capability"] = skil.CoverageDegraded }, CheckCapability, OutcomeFailed},
		{"no contract", func(in *PipelineInputs) { in.ContractPresent = false }, CheckCapability, OutcomeSkipped},
		{"closure missing", func(in *PipelineInputs) { in.Scan.Closure = nil }, CheckClosure, OutcomeSkipped},
		{"closure incomplete", func(in *PipelineInputs) { in.Scan.Closure.Complete = false }, CheckClosure, OutcomeFailed},
		{"closure unverified", func(in *PipelineInputs) { in.Scan.Closure.Verified = false }, CheckClosure, OutcomeFailed},
		{"closure unknown", func(in *PipelineInputs) { in.Scan.Closure.State = skil.AssuranceUnknown }, CheckClosure, OutcomeFailed},
		{"eval missing", func(in *PipelineInputs) { in.Evaluation = nil }, CheckEvaluation, OutcomeSkipped},
		{"eval not all required executed", func(in *PipelineInputs) {
			in.Evaluation = openVE(func(m map[string]any) {
				m["executed_all_required"], m["passed"] = false, false
				m["counts"] = map[string]any{"required": 6, "executed": 4, "passed": 4, "failed": 0, "skipped": 2, "errors": 0}
			})
		}, CheckEvaluation, OutcomeSkipped},
		{"eval coverage insufficient", func(in *PipelineInputs) {
			in.Evaluation = openVE(func(m map[string]any) { m["coverage_sufficient"], m["passed"] = false, false })
		}, CheckEvaluation, OutcomeSkipped},
		{"eval complete and failed", func(in *PipelineInputs) { in.Evaluation = openVE(func(m map[string]any) { m["passed"] = false }) }, CheckEvaluation, OutcomeFailed},
		{"eval other package", func(in *PipelineInputs) {
			in.Evaluation = openVE(func(m map[string]any) {
				m["subject"].(map[string]any)["package_digest"] = "sha256:" + strings.Repeat("f", 64)
			})
		}, CheckEvaluation, OutcomeFailed},
		{"eval other tree", func(in *PipelineInputs) { in.TreeDigest = "sha256:" + strings.Repeat("e", 64) }, CheckEvaluation, OutcomeFailed},
		{"eval no tree digest in the evidence", func(in *PipelineInputs) { in.TreeDigest = "" }, CheckEvaluation, OutcomeFailed},
		{"eval from a bridge that is not skrun's native evaluation mode", func(in *PipelineInputs) {
			in.Evaluation = openVE(func(m map[string]any) { m["isolation_bridge"] = "skrun-production-envelope" })
		}, CheckEvaluation, OutcomeFailed},
		{"package sig missing", func(in *PipelineInputs) { in.PackageSig = AuthorProof{} }, CheckPackageSignature, OutcomeSkipped},
		{"package sig unverified", func(in *PipelineInputs) { in.PackageSig.Verified = false }, CheckPackageSignature, OutcomeFailed},
		{"package sig unbound", func(in *PipelineInputs) { in.PackageSig.BoundToDigest = false }, CheckPackageSignature, OutcomeFailed},
		{"provenance missing", func(in *PipelineInputs) { in.Provenance = AuthorProof{} }, CheckProvenance, OutcomeSkipped},
		{"provenance unbound", func(in *PipelineInputs) { in.Provenance.BoundToDigest = false }, CheckProvenance, OutcomeFailed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := completeInputs()
			c.mut(&in)
			if got := outcomes(in)[c.id]; got != c.expect {
				t.Fatalf("%s = %s, want %s", c.id, got, c.expect)
			}
			ev, err := BuildPipelineEvidence(in)
			if err != nil {
				t.Fatal(err)
			}
			if ev.Complete {
				t.Fatal("complete=true although a required check did not execute")
			}
		})
	}
}

func TestBuildRequiresPackageAndRunner(t *testing.T) {
	in := completeInputs()
	in.Scan.Artifact.PackageDigest = ""
	if _, err := BuildPipelineEvidence(in); err == nil {
		t.Error("directory scan accepted")
	}
	in = completeInputs()
	in.RunnerID = ""
	if _, err := BuildPipelineEvidence(in); err == nil {
		t.Error("no runner id accepted")
	}
	in = completeInputs()
	in.TTL = 91 * 24 * time.Hour
	if _, err := BuildPipelineEvidence(in); err == nil {
		t.Error("over-long lifetime accepted")
	}
}

func newKey(t *testing.T) (*FileSigner, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return NewKeySigner(priv), signing.KeyID(pub), base64.StdEncoding.EncodeToString(pub)
}

func TestSealVerifyRoundTripAndSeparation(t *testing.T) {
	signer, id, pub := newKey(t)
	ev, _ := BuildPipelineEvidence(completeInputs())
	for _, format := range []string{FormatDSSE, FormatInToto} {
		env, err := Seal(ev, signer, format, t0)
		if err != nil {
			t.Fatal(format, err)
		}
		got, err := VerifyPipelineEnvelope(env, map[string]string{id: pub}, ev.Subject.Digest, t0.Add(time.Hour))
		if err != nil {
			t.Fatal(format, err)
		}
		if !got.Complete || got.Pipeline.SignerKeyID != id {
			t.Fatalf("%s: %+v", format, got.Pipeline)
		}
	}
	// signer == package signer / provenance signer
	for _, authors := range [][]string{{id}, {"a", id}} {
		in := completeInputs()
		in.PackageSig = okProof(authors...)
		e2, _ := BuildPipelineEvidence(in)
		if _, err := Seal(e2, signer, FormatDSSE, t0); err == nil || !strings.Contains(err.Error(), "separation of duties") {
			t.Fatalf("package signer == evidence signer accepted: %v", err)
		}
	}
	in := completeInputs()
	in.Provenance = okProof(id)
	e3, _ := BuildPipelineEvidence(in)
	if _, err := Seal(e3, signer, FormatDSSE, t0); err == nil || !strings.Contains(err.Error(), "separation of duties") {
		t.Fatalf("provenance signer == evidence signer accepted: %v", err)
	}
	// no author identity at all
	in = completeInputs()
	in.PackageSig, in.Provenance = AuthorProof{}, AuthorProof{}
	e4, _ := BuildPipelineEvidence(in)
	if _, err := Seal(e4, signer, FormatDSSE, t0); err == nil {
		t.Fatal("evidence without any author identity was signed")
	}
	if _, err := Seal(ev, signer, "xml", t0); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestPrepareRefusesNonCanonicalKeyID(t *testing.T) {
	_, _, _ = newKey(t)
	ev, _ := BuildPipelineEvidence(completeInputs())
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := PrepareForSigning(ev, "release-key", pub, t0); err == nil {
		t.Fatal("alias key id accepted")
	}
}

// signRaw signs arbitrary payload bytes with the real DSSE PAE, bypassing Seal's validation, to exercise the verifier.
func signRaw(t *testing.T, signer *FileSigner, payloadType string, payload []byte) *SignedEvidenceV1 {
	t.Helper()
	sig, _ := signer.SignPAE(payloadType, payload)
	return &SignedEvidenceV1{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []skil.DSSESignature{{KeyID: signer.KeyID(), Sig: base64.StdEncoding.EncodeToString(sig)}}}
}

func sealedMutated(t *testing.T, mutate func(*SecurityEvidenceV1)) (*SignedEvidenceV1, map[string]string, string) {
	t.Helper()
	signer, id, pub := newKey(t)
	ev, _ := BuildPipelineEvidence(completeInputs())
	cp, err := PrepareForSigning(ev, id, signer.PublicKey(), t0)
	if err != nil {
		t.Fatal(err)
	}
	mutate(cp)
	b, _ := json.Marshal(cp)
	return signRaw(t, signer, PayloadTypeV1, b), map[string]string{id: pub}, cp.Subject.Digest
}

func TestVerifyRejectsValidlySignedButInvalidStatements(t *testing.T) {
	recompute := func(e *SecurityEvidenceV1) { e.EvidenceDigest = e.ComputeEvidenceDigest() }
	cases := map[string]struct {
		mut  func(*SecurityEvidenceV1)
		want string
	}{
		"unsupported schema version":  {func(e *SecurityEvidenceV1) { e.SchemaVersion = "2.0"; recompute(e) }, "schema_version"},
		"unsupported provider":        {func(e *SecurityEvidenceV1) { e.Provider = "other"; recompute(e) }, "provider"},
		"unsupported profile":         {func(e *SecurityEvidenceV1) { e.Pipeline.Profile = "skil.evidence-pipeline/v9" }, "profile"},
		"legacy evidence no pipeline": {func(e *SecurityEvidenceV1) { e.Pipeline = nil }, "profile"},
		"unknown policy version":      {func(e *SecurityEvidenceV1) { e.Pipeline.PolicyVersion = "v0" }, "policy"},
		"complete forged":             {func(e *SecurityEvidenceV1) { e.Checks[6].Outcome = OutcomeSkipped }, "inconsistent"},
		"check removed":               {func(e *SecurityEvidenceV1) { e.Checks = e.Checks[:8] }, "inconsistent"},
		"counts forged":               {func(e *SecurityEvidenceV1) { e.Scan.CriticalCount = 3; recompute(e) }, "severity counts"},
		"digest forged":               {func(e *SecurityEvidenceV1) { e.EvidenceDigest = "sha256:" + strings.Repeat("0", 64) }, "evidence_digest"},
		"malformed subject":           {func(e *SecurityEvidenceV1) { e.Subject.Digest = "abc"; recompute(e) }, "subject"},
		"no expiry":                   {func(e *SecurityEvidenceV1) { e.ExpiresAt = time.Time{} }, "validity"},
		"lifetime too long":           {func(e *SecurityEvidenceV1) { e.ExpiresAt = e.IssuedAt.Add(100 * 24 * time.Hour) }, "validity"},
		"no signer recorded":          {func(e *SecurityEvidenceV1) { e.Pipeline.SignerKeyID = "" }, "signer"},
		"signer is author": {func(e *SecurityEvidenceV1) {
			e.Pipeline.PackageSignerKeyIDs = append(e.Pipeline.PackageSignerKeyIDs, e.Pipeline.SignerKeyID)
		}, "separation"},
		"signer differs from signature": {func(e *SecurityEvidenceV1) { e.Pipeline.SignerKeyID = "sha256:other" }, "differs"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			env, keys, subject := sealedMutated(t, c.mut)
			_, err := VerifyPipelineEnvelope(env, keys, subject, t0.Add(time.Minute))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
	// control: unmodified statement verifies
	env, keys, subject := sealedMutated(t, func(*SecurityEvidenceV1) {})
	if _, err := VerifyPipelineEnvelope(env, keys, subject, t0.Add(time.Minute)); err != nil {
		t.Fatalf("control failed: %v", err)
	}
}

func TestVerifyRejectsWrongSubjectExpiredAndFuture(t *testing.T) {
	env, keys, subject := sealedMutated(t, func(*SecurityEvidenceV1) {})
	if _, err := VerifyPipelineEnvelope(env, keys, "sha256:"+strings.Repeat("9", 64), t0.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "does not match expected") {
		t.Errorf("wrong subject: %v", err)
	}
	if _, err := VerifyPipelineEnvelope(env, keys, "", t0); err == nil {
		t.Error("empty expected subject accepted")
	}
	if _, err := VerifyPipelineEnvelope(env, keys, subject, t0.Add(25*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired: %v", err)
	}
	if _, err := VerifyPipelineEnvelope(env, keys, subject, t0.Add(-time.Hour)); err == nil || !strings.Contains(err.Error(), "future") {
		t.Errorf("future: %v", err)
	}
}

func TestVerifyRejectsBadSignaturesAndTypes(t *testing.T) {
	env, keys, subject := sealedMutated(t, func(*SecurityEvidenceV1) {})
	now := t0.Add(time.Minute)
	bad := *env
	bad.PayloadType = "application/json"
	if _, err := VerifyPipelineEnvelope(&bad, keys, subject, now); err == nil {
		t.Error("foreign payloadType accepted")
	}
	bad = *env
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	bad.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"complete":true`, `"complete":false`, 1)))
	if _, err := VerifyPipelineEnvelope(&bad, keys, subject, now); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("tampered payload: %v", err)
	}
	if _, err := VerifyPipelineEnvelope(env, map[string]string{}, subject, now); err == nil {
		t.Error("untrusted key accepted")
	}
	// trusted map entry whose id is not the key's fingerprint is ignored
	for _, pub := range keys {
		if _, err := VerifyPipelineEnvelope(env, map[string]string{env.Signatures[0].KeyID: pub, "x": pub}, subject, now); err != nil {
			t.Errorf("control: %v", err)
		}
		if _, err := VerifyPipelineEnvelope(&SignedEvidenceV1{PayloadType: env.PayloadType, Payload: env.Payload,
			Signatures: []skil.DSSESignature{{KeyID: "alias", Sig: env.Signatures[0].Sig}}}, map[string]string{"alias": pub}, subject, now); err == nil {
			t.Error("alias key id accepted")
		}
	}
	if _, err := VerifyPipelineEnvelope(&SignedEvidenceV1{PayloadType: PayloadTypeV1, Payload: env.Payload}, keys, subject, now); err == nil {
		t.Error("unsigned envelope accepted")
	}
}

func TestVerifyRejectsAliasedSignerIdentity(t *testing.T) {
	// A statement that records an alias as its signer and is signed by the key behind that alias must not verify: evidence
	// signer ids are always the fingerprint of the public key, so separation checks cannot be dodged with a label.
	signer, id, pub := newKey(t)
	ev, _ := BuildPipelineEvidence(completeInputs())
	cp, err := PrepareForSigning(ev, id, signer.PublicKey(), t0)
	if err != nil {
		t.Fatal(err)
	}
	cp.Pipeline.SignerKeyID = "release-key"
	b, _ := json.Marshal(cp)
	sig, _ := signer.SignPAE(PayloadTypeV1, b)
	env := &SignedEvidenceV1{PayloadType: PayloadTypeV1, Payload: base64.StdEncoding.EncodeToString(b),
		Signatures: []skil.DSSESignature{{KeyID: "release-key", Sig: base64.StdEncoding.EncodeToString(sig)}}}
	if _, err := VerifyPipelineEnvelope(env, map[string]string{"release-key": pub}, cp.Subject.Digest, t0.Add(time.Minute)); err == nil {
		t.Fatal("aliased signer id accepted")
	}
}

func TestInTotoStatementShape(t *testing.T) {
	signer, _, _ := newKey(t)
	ev, _ := BuildPipelineEvidence(completeInputs())
	env, err := Seal(ev, signer, FormatInToto, t0)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	var st map[string]any
	_ = json.Unmarshal(raw, &st)
	if env.PayloadType != "application/vnd.in-toto+json" || st["_type"] != "https://in-toto.io/Statement/v1" || st["predicateType"] != PredicateTypeV1 {
		t.Fatalf("not an in-toto v1 statement: %v %v", env.PayloadType, st)
	}
	subs := st["subject"].([]any)
	if len(subs) != 1 || subs[0].(map[string]any)["digest"].(map[string]any)["sha256"] != pkgHex {
		t.Fatalf("subject: %v", subs)
	}
}

// The one way to complete=true: a positive Verified Evaluation (and every other check executed). Each way of weakening it, and the native-mode
// requirement, is covered by TestEachCheckOutcomeFromInputs.
func TestPositiveVerifiedEvaluationIsTheOnlyPathToComplete(t *testing.T) {
	in := completeInputs()
	ev, err := BuildPipelineEvidence(in)
	if err != nil || !ev.Complete {
		t.Fatalf("positive evaluation: complete=%v err=%v", ev != nil && ev.Complete, err)
	}
	if ev.Pipeline.EvaluationVerifierKeyID != in.Evaluation.VerifierKeyID || ev.Evaluation == nil || ev.Evaluation.Status != "PASS" {
		t.Fatalf("evaluation summary: %+v pipeline=%+v", ev.Evaluation, ev.Pipeline)
	}
	for _, c := range ev.Checks {
		if c.ID == CheckEvaluation && (c.Tool != "skeval" || c.ResultDigest != in.Evaluation.V.RecordDigest || !strings.Contains(c.Detail, "authorization_id=ea-test-1")) {
			t.Fatalf("evaluation check does not carry the audit fields: %+v", c)
		}
	}
	// native mode required and satisfied: the agent-driver bridge for adp-harness, skrun's native evaluation mode for a scripted evaluation
	in.RequireNativeEvaluation = true
	in.Evaluation = openVE(func(m map[string]any) { m["isolation_bridge"] = ADPHarnessBridge })
	if ev, err := BuildPipelineEvidence(in); err != nil || !ev.Complete {
		t.Fatalf("adp-harness native bridge: %v %v", err, ev)
	}
	in.Evaluation = openVE(vetest.Scripted)
	if ev, err := BuildPipelineEvidence(in); err != nil || !ev.Complete {
		t.Fatalf("scripted native bridge (non-production): %v %v", err, ev)
	}
	// without the evaluation there is no complete=true, whatever else holds
	in = completeInputs()
	in.Evaluation = nil
	if ev, _ := BuildPipelineEvidence(in); ev.Complete {
		t.Fatal("complete=true without an evaluation")
	}
}

func TestOpenVerifiedEvaluationRefusals(t *testing.T) {
	trust := vetest.KeyMap(veKey.Public().(ed25519.PublicKey))
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	good := func() map[string]any { return vetest.Positive("sha256:"+pkgHex, treeHex, t0) }
	payload := func(m map[string]any) []byte { b, _ := json.Marshal(m); return b }
	tamper := func() []byte {
		env := vetest.Sign(veKey, func() map[string]any { m := good(); m["passed"] = false; return m }())
		var e map[string]any
		_ = json.Unmarshal(env, &e)
		b, _ := base64.StdEncoding.DecodeString(e["payload"].(string))
		e["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(b), `"passed":false`, `"passed":true`, 1)))
		out, _ := json.Marshal(e)
		return out
	}()
	dup := vetest.SignRaw(veKey, vetest.PayloadType, []byte(strings.Replace(string(payload(good())), `"passed":true`, `"passed":true,"passed":false`, 1)))
	for name, c := range map[string]struct {
		env  []byte
		keys map[string]string
		want string
	}{
		"foreign signer":      {vetest.Sign(other, good()), trust, "not a trusted evaluation-verifier key"},
		"unsigned":            {[]byte(`{"payloadType":"` + vetest.PayloadType + `","payload":"e30=","signatures":[]}`), trust, "exactly one signature"},
		"no trusted keys":     {vetest.Sign(veKey, good()), nil, "no trusted evaluation-verifier key"},
		"record payload type": {vetest.SignRaw(veKey, "application/vnd.skeval.evaluation-record.v1+json", payload(good())), trust, "payloadType"},
		"authorization type":  {vetest.SignRaw(veKey, "application/vnd.skeval.evaluation-authorization.v1+json", payload(good())), trust, "payloadType"},
		"evidence type":       {vetest.SignRaw(veKey, "application/vnd.skil.security-evidence.v1+json", payload(good())), trust, "payloadType"},
		"tampered payload":    {tamper, trust, "does not verify"},
		"duplicate member":    {dup, trust, "duplicate member"},
		"unknown member":      {vetest.Sign(veKey, func() map[string]any { m := good(); m["grants_admission"] = true; return m }()), trust, "unknown field"},
		"verifier_key_id lies": {vetest.Sign(veKey, func() map[string]any {
			m := good()
			m["verifier_key_id"] = "sha256:" + strings.Repeat("d", 64)
			return m
		}()), trust, "verifier_key_id"},
		"expired": {vetest.Sign(veKey, func() map[string]any {
			m := good()
			m["verified_at"], m["expires_at"] = t0.Add(-3*time.Hour).Format(time.RFC3339), t0.Add(-time.Hour).Format(time.RFC3339)
			return m
		}()), trust, "expired"},
		"wrong schema":          {vetest.Sign(veKey, func() map[string]any { m := good(); m["schema_version"] = "skeval.verified-evaluation/v2"; return m }()), trust, "schema"},
		"passed but incomplete": {vetest.Sign(veKey, func() map[string]any { m := good(); m["executed_all_required"] = false; return m }()), trust, "passed=true although"},
		"complete without cases": {vetest.Sign(veKey, func() map[string]any {
			m := good()
			m["counts"] = map[string]any{"required": 0, "executed": 0}
			return m
		}()), trust, "contradicts the counts"},
		"malformed digest": {vetest.Sign(veKey, func() map[string]any { m := good(); m["record_digest"] = "sha256:abc"; return m }()), trust, "record_digest"},
	} {
		if _, err := OpenVerifiedEvaluation(c.env, c.keys, t0); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", name, err, c.want)
		}
	}
	// a key registered under the id of ANOTHER key: the signature verifies under its material, but its id is not the fingerprint of that material
	bpub, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	claimed := signing.KeyID(veKey.Public().(ed25519.PublicKey))
	spoof := map[string]string{claimed: base64.StdEncoding.EncodeToString(bpub)}
	pl := good()
	pl["verifier_key_id"] = claimed
	if _, err := OpenVerifiedEvaluation(vetest.SignAs(bpriv, claimed, vetest.PayloadType, payload(pl)), spoof, t0); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Errorf("a trusted key whose id is not the fingerprint of its material was accepted: %v", err)
	}
	// a trusted key whose id is not the fingerprint of its material
	bad := map[string]string{"sha256:" + strings.Repeat("0", 64): base64.StdEncoding.EncodeToString(veKey.Public().(ed25519.PublicKey))}
	if _, err := OpenVerifiedEvaluation(vetest.Sign(veKey, good()), bad, t0); err == nil {
		t.Error("a trusted key under a non-fingerprint id was accepted")
	}
}

func TestBindToRefusesOtherPackageAndTree(t *testing.T) {
	o := openVE(nil)
	if err := o.BindTo("sha256:"+pkgHex, treeHex); err != nil {
		t.Fatal(err)
	}
	if o.BindTo("sha256:"+strings.Repeat("f", 64), treeHex) == nil || o.BindTo("sha256:"+pkgHex, "sha256:"+strings.Repeat("e", 64)) == nil || o.BindTo("sha256:"+pkgHex, "") == nil {
		t.Fatal("BindTo accepted another package or tree digest")
	}
}

func TestSignerMayNotBeTheEvaluationVerifierKey(t *testing.T) {
	in := completeInputs()
	ev, err := BuildPipelineEvidence(in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(ev, NewKeySigner(veKey), FormatDSSE, t0); err == nil || !strings.Contains(err.Error(), "evaluation-verifier key") {
		t.Fatalf("the verifier key sealed evidence: %v", err)
	}
}
