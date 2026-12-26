package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/domehahn/skil/internal/artifact"
	"github.com/domehahn/skil/internal/contracts"
	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/internal/evidence/tss"
	"github.com/domehahn/skil/internal/signing"
	"github.com/domehahn/skil/internal/verification"
	"github.com/domehahn/skil/pkg/skil"
)

const evidenceUsage = `usage:
  skil evidence build <package.tgz> --runner-id ID --output unsigned.json [analysis flags] [--trusted-keys authors.json --package-signature f --provenance f] [--verified-evaluation f --evaluation-verifier-keys keys.json [--allow-non-native-evaluation]]
  skil evidence sign <unsigned.json> (--signing-key key.pem | --signing-service URL --runner-key runner.pem --trusted-keys signer.json) --output evidence.dsse.json [--format dsse|in-toto]
  skil evidence emit <package.tgz> ... (build + sign with --signing-key; development/CI use, see docs/EVIDENCE_PIPELINE.md)
  skil evidence verify <evidence.dsse.json> --trusted-keys signer.json (--package pkg.tgz | --subject-digest sha256:HEX) [--scan-result f] [--require-complete] [--at RFC3339]
  skil evidence tss serve --signing-key key.pem --runner-keys runners.json [--listen 127.0.0.1:8443]   (reference Trusted Signing Service, NOT hardened)
  skil evidence tss serve --hardened --registry r.json --revocations rev.json --replay-dir d --audit-log a.jsonl --tls-cert c --tls-key k --client-ca ca --evaluation-verifier-keys v.json --author-keys a.json (--signing-key k.pem | --custody-addr https://bao --custody-key evidence --custody-token-file t)
  skil evidence sign unsigned.json --hardened --signing-service https://tss --runner-key runner.pem --trusted-keys signer.json --scan-result scan.json --verified-evaluation ve.json --package-signature sig.json --provenance prov.json --runner-version V --workload-id W --run-id R --tls-cert c --tls-key k --server-ca ca --output evidence.dsse.json
  skil evidence sign <skill> --sarif report.sarif --signing-key key.pem   (legacy SARIF bundle signing)`

func (a *App) evidenceRouter(args []string) (int, bool) {
	if len(args) == 0 {
		return 0, false
	}
	switch args[0] {
	case "build":
		return a.evidenceBuild(args[1:]), true
	case "emit":
		return a.evidenceEmit(args[1:]), true
	case "verify":
		return a.evidenceVerify(args[1:]), true
	case "tss":
		return a.evidenceTSS(args[1:]), true
	case "sign":
		for _, s := range args[1:] {
			if s == "--sarif" || s == "-sarif" || strings.HasPrefix(s, "--sarif=") {
				return 0, false // legacy SARIF bundle signing
			}
		}
		return a.evidenceSign(args[1:]), true
	}
	return 0, false
}

func loadTrustedKeys(path string) (map[string]string, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("trusted keys must be a JSON object {key_id: base64 raw Ed25519 public key}: %w", err)
	}
	return m, evidence.ParseTrustedKeys(m)
}

type builtEvidence struct {
	Evidence  *evidence.SecurityEvidenceV1
	ScanBytes []byte
}

type buildFlags struct {
	analysis    analysisFlags
	runnerID    *string
	output      *string
	scanOutput  *string
	expiresIn   *time.Duration
	trustedKeys *string
	packageSig  *string
	provenance  *string
	evalResult  *string
	// verified evaluation (skeval): the only source of the `evaluation` check
	verifiedEval   *string
	verifierKeys   *string
	allowNonNative *bool
	allowStandIn   *bool
	allowScripted  *bool
	// operator assertions recorded in the signed `skill` declaration
	namespace    *string
	allowedRoles *string
}

func (a *App) bindBuildFlags(fs *flag.FlagSet) buildFlags {
	return buildFlags{
		runnerID:       fs.String("runner-id", "", "identity of the independent runner executing the pipeline (required)"),
		output:         fs.String("output", "", "unsigned evidence file"),
		scanOutput:     fs.String("scan-output", "", "write the scan result whose digest is recorded in the evidence"),
		expiresIn:      fs.Duration("expires-in", evidence.DefaultTTL, "evidence validity (max 90 days)"),
		trustedKeys:    fs.String("trusted-keys", "", "JSON {key_id: base64 public key} of AUTHOR keys used to verify the package signature and provenance"),
		packageSig:     fs.String("package-signature", "", "detached package signature (skil package sign)"),
		provenance:     fs.String("provenance", "", "signed DSSE provenance (skil provenance create)"),
		evalResult:     fs.String("eval-result", "", "REFUSED: a skil eval-result is not evaluation evidence; use --verified-evaluation"),
		verifiedEval:   fs.String("verified-evaluation", "", "skeval Verified Evaluation (DSSE application/vnd.skeval.verified-evaluation.v1+json) signed by an evaluation-verifier key"),
		verifierKeys:   fs.String("evaluation-verifier-keys", "", "JSON {key_id: base64 public key} of the trusted evaluation-VERIFIER keys (never runner, author or evidence keys)"),
		allowStandIn:   fs.Bool("allow-stand-in-evaluation", false, "TEST ONLY: accept a verified evaluation labelled harness_adapter=stand-in (by default the evaluation check fails for it)"),
		allowScripted:  fs.Bool("allow-scripted-evaluation", false, "NON-PRODUCTION: accept a purely scripted verified evaluation (harness_adapter=skeval-scripted); by default the evaluation check fails for it because production evidence requires adp-harness with a provider model, and the hardened signing service and skgate in production refuse it"),
		namespace:      fs.String("namespace", "", "registry namespace the skill is published under (operator assertion, signed in skill.namespace)"),
		allowedRoles:   fs.String("allowed-roles", "", "comma-separated agent roles the skill is allowed for (operator assertion, signed in skill.allowed_roles)"),
		allowNonNative: fs.Bool("allow-non-native-evaluation", false, "TEST ONLY: accept a verified evaluation that did not run in skrun native evaluation mode (by default the evaluation check fails for it)"),
	}
}

// buildEvidence runs the required checks on the package and assembles unsigned evidence. The scan runs in this
// process; nothing the artifact author supplies is trusted as a check result.
func (a *App) buildEvidence(ctx context.Context, source string, bf buildFlags) (*builtEvidence, error) {
	if *bf.runnerID == "" {
		return nil, errors.New("--runner-id is required")
	}
	if strings.Contains(source, "://") {
		return nil, errors.New("evidence is built from a local package file only")
	}
	info, err := os.Stat(source)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, errors.New("evidence subject is the package digest: pass a .tgz/.zip built with `skil package build`")
	}
	art, err := artifact.Load(source, artifact.Options{})
	if err != nil {
		return nil, err
	}
	if art.PackageDigest == "" {
		return nil, errors.New("evidence requires a packaged artifact (.tgz or .zip)")
	}
	// The signed archive-to-tree mapping (S-18): skrun binds the digest of the unpacked directory, never the digest of the archive.
	treeDigest, err := artifact.TreeDigest(source)
	if err != nil {
		return nil, fmt.Errorf("tree digest of the unpacked package: %w", err)
	}
	scan, contract, err := a.performScanConfigured(ctx, source, "", bf.analysis)
	if err != nil {
		return nil, err
	}
	if scan.Artifact.PackageDigest != art.PackageDigest {
		return nil, errors.New("package changed while it was being analysed")
	}
	// The artifact kind is signed (subject.artifact_type) and decides what the package may ever be admitted and executed as. It is read from the
	// loaded package and never guessed: an unreadable or ambiguous kind, or a hook without a valid hook contract, yields no evidence at all.
	kind, err := contracts.DeclaredKind(art)
	if err != nil {
		return nil, err
	}
	if kind == skil.KindHook && (contract == nil || contract.ArtifactKind() != skil.KindHook) {
		return nil, errors.New("artifact kind: the package declares a hook but the scan did not load its hook contract")
	}
	if kind != skil.KindHook && contract != nil && contract.ArtifactKind() == skil.KindHook {
		return nil, errors.New("artifact kind: the scanned contract is a hook contract but the package does not declare a hook")
	}
	artifactType, err := contracts.ArtifactTypeOf(kind)
	if err != nil {
		return nil, err
	}
	scanBytes, err := json.MarshalIndent(scan, "", "  ")
	if err != nil {
		return nil, err
	}
	scanSum := sha256.Sum256(scanBytes)
	in := evidence.PipelineInputs{
		ArtifactType: artifactType,
		Scan:         scan, ContractPresent: contract != nil, RunnerID: *bf.runnerID,
		ScanResultDigest: "sha256:" + hex.EncodeToString(scanSum[:]),
		ArtifactName:     art.Name, Now: time.Now(), TTL: *bf.expiresIn, TreeDigest: treeDigest,
		Verification: evidence.VerificationSummaryV1{Mismatches: []string{"no skill contract: declared-vs-observed not verified"}},
	}
	if contract != nil {
		in.ArtifactName, in.ArtifactVersion = contract.Skill.Name, contract.Skill.Version
		res := verification.Verify(*contract, scan.Findings, scan.Observations)
		in.Verification = evidence.VerificationSummaryV1{Mismatches: []string{}}
		for _, m := range res.Mismatches {
			in.Verification.Mismatches = append(in.Verification.Mismatches, fmt.Sprintf("%s: %s", m.Capability, m.Kind))
		}
		in.Verification.DeclaredVsObservedMatch = res.Status != skil.StatusFail && len(res.Mismatches) == 0
	}
	// The signed declaration (license, declared capabilities, harnesses) is read from the same loaded tree the scan ran on.
	declContract, declPath, _ := contracts.Find(art)
	decl, err := evidence.DeriveDeclaration(evidence.DeclarationInputs{Files: art.Files, Contract: declContract, ContractPath: declPath,
		Namespace: *bf.namespace, AllowedRoles: splitNonEmpty(*bf.allowedRoles)})
	if err != nil {
		return nil, fmt.Errorf("skill declaration: %w", err)
	}
	in.Declaration = decl
	if *bf.evalResult != "" {
		return nil, errors.New("--eval-result is refused: a skil eval-result is a runtime's own report and cannot make the evaluation check executed; supply skeval's Verified Evaluation with --verified-evaluation and --evaluation-verifier-keys")
	}
	trusted, err := loadTrustedKeys(*bf.trustedKeys)
	if err != nil {
		return nil, err
	}
	if *bf.verifiedEval != "" {
		verifierKeys, err := loadTrustedKeys(*bf.verifierKeys)
		if err != nil || len(verifierKeys) == 0 {
			return nil, errors.New("--verified-evaluation requires --evaluation-verifier-keys with at least one evaluation-verifier key")
		}
		// One key, one role: a verifier key may be neither an author key (package/provenance) nor listed as one.
		for id := range verifierKeys {
			if _, isAuthor := trusted[id]; isAuthor {
				return nil, fmt.Errorf("separation of duties: evaluation-verifier key %s is also an author key", id)
			}
		}
		raw, err := os.ReadFile(*bf.verifiedEval)
		if err != nil {
			return nil, err
		}
		opened, err := evidence.OpenVerifiedEvaluation(raw, verifierKeys, time.Now())
		if err != nil {
			return nil, fmt.Errorf("--verified-evaluation refused: %w", err)
		}
		if err := opened.BindTo("sha256:"+art.PackageDigest, treeDigest); err != nil {
			return nil, fmt.Errorf("--verified-evaluation refused: %w", err)
		}
		in.Evaluation, in.RequireNativeEvaluation, in.RejectStandInEvaluation = opened, !*bf.allowNonNative, !*bf.allowStandIn
		in.RejectScriptedOnlyEvaluation = !*bf.allowScripted
	} else if *bf.verifierKeys != "" || *bf.allowNonNative || *bf.allowStandIn || *bf.allowScripted {
		return nil, errors.New("--evaluation-verifier-keys, --allow-non-native-evaluation, --allow-stand-in-evaluation and --allow-scripted-evaluation only make sense with --verified-evaluation")
	}
	if *bf.packageSig != "" {
		var st skil.PackageStatement
		if err := readStructured(*bf.packageSig, &st); err != nil {
			return nil, err
		}
		in.PackageSig = evidence.VerifyPackageSignature(&st, art.PackageDigest, trusted)
	}
	if *bf.provenance != "" {
		var pv skil.Provenance
		if err := readStructured(*bf.provenance, &pv, "provenance-v1.schema.json"); err != nil {
			return nil, err
		}
		in.Provenance = evidence.VerifyProvenanceProof(&pv, art.PackageDigest, trusted)
	}
	ev, err := evidence.BuildPipelineEvidence(in)
	if err != nil {
		return nil, err
	}
	if *bf.scanOutput != "" {
		if err := os.WriteFile(*bf.scanOutput, scanBytes, 0o600); err != nil {
			return nil, err
		}
	}
	return &builtEvidence{Evidence: ev, ScanBytes: scanBytes}, nil
}

func (a *App) evidenceBuild(args []string) int {
	fs := newFlags("evidence build", a.Err)
	bf := a.bindBuildFlags(fs)
	bf.analysis = bindAnalysisFlags(fs)
	if code := parse(fs, args, 1); code != ExitOK {
		return code
	}
	if *bf.analysis.listDomains {
		return ExitOK
	}
	built, err := a.buildEvidence(context.Background(), fs.Arg(0), bf)
	if err != nil {
		return a.inputError(err)
	}
	return a.writeEvidenceJSON(*bf.output, built.Evidence)
}

func (a *App) writeEvidenceJSON(path string, v any) int {
	writer, closeFn, err := outputWriter(a.Out, path)
	if err != nil {
		return a.inputError(err)
	}
	defer closeFn()
	return boolCode(writeJSON(writer, v), a)
}

func (a *App) evidenceEmit(args []string) int {
	fs := newFlags("evidence emit", a.Err)
	bf := a.bindBuildFlags(fs)
	bf.analysis = bindAnalysisFlags(fs)
	signingKey := fs.String("signing-key", "", "PKCS#8 PEM Ed25519 evidence-signing key (must not be an author key)")
	format := fs.String("format", evidence.FormatDSSE, "dsse (skgate/SkillForge payloadType) or in-toto")
	if code := parse(fs, args, 1); code != ExitOK {
		return code
	}
	if *signingKey == "" {
		return a.inputError(errors.New("--signing-key is required (use `evidence build` + `evidence sign --signing-service` for the production split)"))
	}
	built, err := a.buildEvidence(context.Background(), fs.Arg(0), bf)
	if err != nil {
		return a.inputError(err)
	}
	signer, err := evidence.NewFileSigner(*signingKey)
	if err != nil {
		return a.inputError(err)
	}
	env, err := evidence.Seal(built.Evidence, signer, *format, time.Now())
	if err != nil {
		return a.inputError(err)
	}
	return a.writeEvidenceJSON(*bf.output, env)
}

func (a *App) evidenceSign(args []string) int {
	fs := newFlags("evidence sign", a.Err)
	signingKey := fs.String("signing-key", "", "PKCS#8 PEM Ed25519 evidence-signing key")
	service := fs.String("signing-service", "", "Trusted Signing Service base URL")
	runnerKey := fs.String("runner-key", "", "runner PEM key used for the run proof (with --signing-service)")
	trustedKeys := fs.String("trusted-keys", "", "signer public key(s) used to verify the service response")
	format := fs.String("format", evidence.FormatDSSE, "dsse or in-toto")
	output := fs.String("output", "", "signed evidence envelope")
	authors := fs.String("author-key-id", "", "comma-separated additional author key ids the signer must differ from")
	hardened := fs.Bool("hardened", false, "use the hardened Trusted Signing Service (mutual TLS, proof bound to the inputs): requires the flags below")
	var hf hardenedFlags
	fs.StringVar(&hf.scan, "scan-result", "", "hardened: the scan result file (build --scan-output) the evidence was derived from")
	fs.StringVar(&hf.ve, "verified-evaluation", "", "hardened: the skeval Verified Evaluation the evaluation check was derived from")
	fs.StringVar(&hf.sig, "package-signature", "", "hardened: the package signature the check was derived from")
	fs.StringVar(&hf.prov, "provenance", "", "hardened: the provenance the check was derived from")
	fs.StringVar(&hf.version, "runner-version", "", "hardened: the version of this runner (must be registered for its key)")
	fs.StringVar(&hf.workload, "workload-id", "", "hardened: this runner's workload identity (the first DNS SAN of its client certificate)")
	fs.StringVar(&hf.runID, "run-id", "", "hardened: the pipeline run id")
	fs.StringVar(&hf.cert, "tls-cert", "", "hardened: client certificate (PEM)")
	fs.StringVar(&hf.key, "tls-key", "", "hardened: client key (PEM)")
	fs.StringVar(&hf.serverCA, "server-ca", "", "hardened: CA of the signing service certificate")
	fs.BoolVar(&hf.contract, "contract-present", false, "hardened: the skill has a skil.yaml contract (a claim the service cannot verify; recorded in its audit log)")
	if code := parse(fs, args, 1); code != ExitOK {
		return code
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return a.inputError(err)
	}
	var ev evidence.SecurityEvidenceV1
	if err := json.Unmarshal(data, &ev); err != nil {
		return a.inputError(fmt.Errorf("unsigned evidence: %w", err))
	}
	if (*signingKey == "") == (*service == "") {
		return a.inputError(errors.New("exactly one of --signing-key or --signing-service is required"))
	}
	if ev.Pipeline != nil {
		ev.Pipeline.PackageSignerKeyIDs = append(ev.Pipeline.PackageSignerKeyIDs, splitNonEmpty(*authors)...)
	}
	if *signingKey != "" {
		signer, err := evidence.NewFileSigner(*signingKey)
		if err != nil {
			return a.inputError(err)
		}
		env, err := evidence.Seal(&ev, signer, *format, time.Now())
		if err != nil {
			return a.inputError(err)
		}
		return a.writeEvidenceJSON(*output, env)
	}
	if *hardened {
		return a.signHardened(fs, &ev, *service, *runnerKey, *trustedKeys, *format, *output, hf)
	}
	if *runnerKey == "" || *trustedKeys == "" || ev.Pipeline == nil {
		return a.inputError(errors.New("--signing-service requires --runner-key and --trusted-keys (the service public key; its response is verified before it is written)"))
	}
	u, err := url.Parse(*service)
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
		return a.inputError(errors.New("--signing-service must be https (plain http only to a loopback address)"))
	}
	priv, err := signing.LoadPrivateKey(*runnerKey)
	if err != nil {
		return a.inputError(err)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return a.internalError(err)
	}
	// The exact bytes submitted are what the proof covers.
	body, _ := json.Marshal(&ev)
	proof := tss.NewProof(ev.Pipeline.RunnerID, priv, body, ev.Subject.Digest, *format, time.Now(), hex.EncodeToString(nonce))
	env, err := tss.Request(&http.Client{Timeout: 30 * time.Second}, strings.TrimRight(*service, "/")+"/v1/sign",
		tss.SignRequest{Evidence: body, Format: *format, Proof: proof})
	if err != nil {
		return a.inputError(err)
	}
	keys, err := loadTrustedKeys(*trustedKeys)
	if err != nil {
		return a.inputError(err)
	}
	if _, err := evidence.VerifyPipelineEnvelope(env, keys, ev.Subject.Digest, time.Now()); err != nil {
		return a.inputError(fmt.Errorf("signing service response rejected: %w", err))
	}
	return a.writeEvidenceJSON(*output, env)
}

func isLoopbackHost(h string) bool { return h == "127.0.0.1" || h == "::1" || h == "localhost" }

func (a *App) evidenceVerify(args []string) int {
	fs := newFlags("evidence verify", a.Err)
	trustedKeys := fs.String("trusted-keys", "", "JSON {key_id: base64 public key} of trusted EVIDENCE signers")
	pkg := fs.String("package", "", "package whose sha256 is the expected subject digest")
	subject := fs.String("subject-digest", "", "expected subject digest sha256:HEX")
	scanResult := fs.String("scan-result", "", "scan result file; its digest must equal pipeline.scan_result_digest")
	requireComplete := fs.Bool("require-complete", false, "exit 1 unless complete=true")
	requireSBOM := fs.Bool("require-sbom", false, "exit 1 unless the evidence carries the signed skill declaration and sbom (with --package, the sbom must list exactly the unpacked package)")
	requireTree := fs.Bool("require-tree-digest", false, "exit 1 unless the evidence carries subject.tree_digest (and, with --package, it matches the unpacked package)")
	at := fs.String("at", "", "verify as of this RFC 3339 time (default now)")
	revocations := fs.String("revocations", "", "revocation list JSON: evidence is INVALID when its signer key, subject digest, evidence digest or skill name@version is listed (a missing or malformed list is an error)")
	revocationsMaxAge := fs.Duration("revocations-max-age", 0, "with --revocations: the list's updated_at must be at most this old (a stale or undated list is an error)")
	requireRevocations := fs.Bool("require-revocations", false, "production: fail unless --revocations is given (no revocation state = unknown state)")
	if code := parse(fs, args, 1); code != ExitOK {
		return code
	}
	keys, err := loadTrustedKeys(*trustedKeys)
	if err != nil || len(keys) == 0 {
		return a.inputError(errors.New("--trusted-keys with at least one key is required"))
	}
	if *requireRevocations && *revocations == "" {
		return a.inputError(errors.New("--require-revocations: no --revocations list given, revocation state is unknown"))
	}
	if *revocationsMaxAge > 0 && *revocations == "" {
		return a.inputError(errors.New("--revocations-max-age only makes sense with --revocations"))
	}
	expect := *subject
	if *pkg != "" {
		art, err := artifact.Load(*pkg, artifact.Options{})
		if err != nil || art.PackageDigest == "" {
			return a.inputError(errors.New("--package must be a readable .tgz/.zip"))
		}
		expect = "sha256:" + art.PackageDigest
	}
	now := time.Now()
	if *at != "" {
		if now, err = time.Parse(time.RFC3339, *at); err != nil {
			return a.inputError(err)
		}
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return a.inputError(err)
	}
	var env evidence.SignedEvidenceV1
	if err := json.Unmarshal(data, &env); err != nil {
		return a.inputError(err)
	}
	ev, err := evidence.VerifyPipelineEnvelope(&env, keys, expect, now)
	if err != nil {
		fmt.Fprintln(a.Err, "evidence INVALID:", err)
		return ExitGateFail
	}
	if *revocations != "" {
		rev, rerr := tss.LoadRevocations(*revocations)
		if rerr != nil {
			return a.inputError(rerr)
		}
		if err := rev.CheckFresh(*revocationsMaxAge, now); err != nil {
			fmt.Fprintln(a.Err, "evidence INVALID: revocation state unknown:", err)
			return ExitGateFail
		}
		switch {
		case ev.Pipeline != nil && slices.Contains(rev.Keys, ev.Pipeline.SignerKeyID):
			fmt.Fprintln(a.Err, "evidence INVALID: the key that signed it is revoked")
			return ExitGateFail
		case slices.Contains(rev.Subjects, ev.Subject.Digest):
			fmt.Fprintln(a.Err, "evidence INVALID: the package digest is revoked")
			return ExitGateFail
		case slices.Contains(rev.Evidence, ev.EvidenceDigest):
			fmt.Fprintln(a.Err, "evidence INVALID: this evidence is revoked")
			return ExitGateFail
		case ev.Subject.Name != "" && slices.Contains(rev.Skills, ev.Subject.Name+"@"+ev.Subject.Version):
			fmt.Fprintln(a.Err, "evidence INVALID: this skill version is revoked")
			return ExitGateFail
		}
	}
	if ev.Subject.TreeDigest != "" && *pkg != "" {
		got, err := artifact.TreeDigest(*pkg)
		if err != nil {
			fmt.Fprintln(a.Err, "evidence INVALID: cannot compute the tree digest of --package:", err)
			return ExitGateFail
		}
		if got != ev.Subject.TreeDigest {
			fmt.Fprintf(a.Err, "evidence INVALID: subject.tree_digest %s is not the tree digest of the package (%s)\n", ev.Subject.TreeDigest, got)
			return ExitGateFail
		}
	}
	if ev.SBOM != nil && *pkg != "" {
		if err := sbomMatchesPackage(ev.SBOM, *pkg); err != nil {
			fmt.Fprintln(a.Err, "evidence INVALID:", err)
			return ExitGateFail
		}
	}
	if *requireSBOM && (ev.SBOM == nil || ev.Skill == nil) {
		fmt.Fprintln(a.Err, "evidence is valid but carries no signed skill declaration and sbom")
		return ExitGateFail
	}
	if *requireTree && ev.Subject.TreeDigest == "" {
		fmt.Fprintln(a.Err, "evidence is valid but carries no subject.tree_digest")
		return ExitGateFail
	}
	if *scanResult != "" {
		raw, err := os.ReadFile(*scanResult)
		if err != nil {
			return a.inputError(err)
		}
		sum := sha256.Sum256(raw)
		if "sha256:"+hex.EncodeToString(sum[:]) != ev.Pipeline.ScanResultDigest {
			fmt.Fprintln(a.Err, "evidence INVALID: scan result does not match the digest recorded in the evidence")
			return ExitGateFail
		}
	}
	report := map[string]any{
		"valid": true, "complete": ev.Complete, "subject": ev.Subject.Digest, "tree_digest": ev.Subject.TreeDigest, "signer_key_id": ev.Pipeline.SignerKeyID,
		"expires_at": ev.ExpiresAt, "scan_status": ev.Scan.Status, "scan_verdict": ev.Scan.Verdict, "checks": ev.Checks,
	}
	if ev.Skill != nil {
		report["skill"] = ev.Skill
	}
	if ev.SBOM != nil {
		report["sbom_digest"], report["sbom_files"], report["upstream"] = ev.SBOM.BOMDigest, len(ev.SBOM.Files), ev.SBOM.Upstream
	}
	if code := boolCode(writeJSON(a.Out, report), a); code != ExitOK {
		return code
	}
	if *requireComplete && !ev.Complete {
		fmt.Fprintln(a.Err, "evidence is valid but complete=false")
		return ExitGateFail
	}
	return ExitOK
}

// sbomMatchesPackage recomputes the file list of the unpacked package and requires the signed sbom to list exactly it.
func sbomMatchesPackage(b *evidence.SkillBOMV1, pkg string) error {
	files, err := artifact.UnpackedFiles(pkg)
	if err != nil {
		return fmt.Errorf("cannot unpack --package for the sbom check: %w", err)
	}
	if len(files) != len(b.Files) {
		return fmt.Errorf("the sbom lists %d files, the package has %d", len(b.Files), len(files))
	}
	want := map[string]evidence.FileRefV1{}
	for _, f := range b.Files {
		want[f.Path] = f
	}
	for _, f := range files {
		sum := sha256.Sum256(f.Data)
		w, ok := want[f.Path]
		if !ok || w.SHA256 != hex.EncodeToString(sum[:]) || w.Executable != f.Executable {
			return fmt.Errorf("the sbom does not list %s of the package as it is", f.Path)
		}
	}
	return nil
}

func (a *App) evidenceTSS(args []string) int {
	if len(args) == 0 || args[0] != "serve" {
		fmt.Fprintln(a.Err, evidenceUsage)
		return ExitInput
	}
	for _, x := range args[1:] {
		if x == "--hardened" || x == "-hardened" {
			return a.tssServeHardened(args[1:])
		}
	}
	fs := newFlags("evidence tss serve", a.Err)
	key := fs.String("signing-key", "", "evidence-signing key (held by the service operator, never by authors or runners)")
	runners := fs.String("runner-keys", "", "JSON {runner_id: base64 public key}")
	listen := fs.String("listen", "127.0.0.1:8443", "listen address (reference service: loopback only unless you add TLS in front)")
	if code := parse(fs, args[1:], 0); code != ExitOK {
		return code
	}
	signer, err := evidence.NewFileSigner(*key)
	if err != nil {
		return a.inputError(err)
	}
	rk, err := loadTrustedKeys(*runners)
	if err != nil || len(rk) == 0 {
		return a.inputError(errors.New("--runner-keys with at least one runner is required"))
	}
	runnerKeys := map[string]ed25519.PublicKey{}
	for id, k := range rk {
		b, _ := base64.StdEncoding.DecodeString(k)
		runnerKeys[id] = ed25519.PublicKey(b)
	}
	svc := &tss.Service{Signer: signer, Runners: runnerKeys}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return a.inputError(err)
	}
	if host, _, _ := net.SplitHostPort(ln.Addr().String()); !isLoopbackHost(host) {
		_ = ln.Close()
		return a.inputError(errors.New("the reference signing service listens on loopback only; put a TLS-terminating proxy in front for anything else"))
	}
	fmt.Fprintf(a.Err, "reference Trusted Signing Service (NOT hardened: use `tss serve --hardened` in production) listening on %s, signer %s\n", ln.Addr(), signer.KeyID())
	srv := &http.Server{Handler: svc.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return a.internalError(err)
	}
	return ExitOK
}

// keygen is a deliberately separate, development/test-only key generator. Production evidence-signing keys are
// created and held by the Trusted Signing Service operator (HSM/KMS), never by the evidence commands.
func (a *App) keygen(args []string) int {
	fmt.Fprintln(a.Err, "skil keygen: DEVELOPMENT/TEST key generation only; production evidence keys belong to the Trusted Signing Service operator")
	return a.key(append([]string{"generate"}, args...))
}
