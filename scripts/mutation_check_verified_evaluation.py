#!/usr/bin/env python3
"""Mutation check for skil's consumption of skeval's Verified Evaluation (evidence build/emit).

Breaks each security-relevant check once, requires that the named test selection fails, restores the file byte for byte.
usage: scripts/mutation_check_verified_evaluation.py
Exit status 0 only if every mutant was killed.
"""
import os
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NO_PG = False

SEL = './internal/evidence ./internal/cli'
TSS = './internal/evidence/tss ./internal/cli'

M = [
    ('open: payload type not checked', 'internal/evidence/verified_evaluation.go', 'if env.PayloadType != VerifiedEvaluationPayloadType {', 'if false {', SEL, False),
    ('open: signature count not enforced', 'internal/evidence/verified_evaluation.go', 'if len(env.Signatures) != 1 {', 'if false {', SEL, False),
    ('open: signer need not be a trusted verifier key', 'internal/evidence/verified_evaluation.go', 'if !ok {\n\t\treturn nil, fmt.Errorf("the signer', 'if false {\n\t\treturn nil, fmt.Errorf("the signer', SEL, False),
    ('open: signature not verified', 'internal/evidence/verified_evaluation.go', '!ed25519.Verify(pub, signing.DSSEPAE(env.PayloadType, payload), sig)', 'false', SEL, False),
    ('open: key id need not be the fingerprint', 'internal/evidence/verified_evaluation.go', '|| signing.KeyID(pub) != s.KeyID {', '|| false {', SEL, False),
    ('open: verifier_key_id not compared', 'internal/evidence/verified_evaluation.go', 'if v.VerifierKeyID != s.KeyID {', 'if false {', SEL, False),
    ('open: expiry not enforced', 'internal/evidence/verified_evaluation.go', 'if !now.Before(expires) {', 'if false {', SEL, False),
    ('open: schema version not checked', 'internal/evidence/verified_evaluation.go', 'if v.SchemaVersion != verifiedEvaluationSchema {', 'if false {', SEL, False),
    ('open: unknown members accepted', 'internal/evidence/verified_evaluation.go', 'pd.DisallowUnknownFields()', '', SEL, False),
    ('open: duplicate members accepted', 'internal/evidence/verified_evaluation.go', 'if seen[name] {', 'if false {', SEL, False),
    ('open: passed without executed_all_required accepted', 'internal/evidence/verified_evaluation.go', 'if v.Passed && !v.ExecutedAllRequired {', 'if false {', SEL, False),
    ('open: counts not cross-checked', 'internal/evidence/verified_evaluation.go', 'v.Counts.Required <= 0 || v.Counts.Executed < v.Counts.Required', 'false', SEL, False),
    ('open: digests not validated', 'internal/evidence/verified_evaluation.go', 'if !digestRE.MatchString(d) {', 'if false {', SEL, False),
    ('bind: package digest not compared', 'internal/evidence/verified_evaluation.go', 'if o.V.Subject.PackageDigest != packageDigest {', 'if false {', SEL, False),
    ('bind: tree digest not compared', 'internal/evidence/verified_evaluation.go', 'if treeDigest == "" || o.V.Subject.TreeDigest != treeDigest {', 'if false {', SEL, False),
    ('outcome: insufficient coverage counts as executed', 'internal/evidence/verified_evaluation.go', 'case !v.ExecutedAllRequired || !v.CoverageSufficient:', 'case !v.ExecutedAllRequired:', SEL, False),
    ('outcome: failed counts as executed', 'internal/evidence/verified_evaluation.go', 'case !v.Passed:', 'case false:', SEL, False),
    ('outcome: incomplete counts as executed', 'internal/evidence/verified_evaluation.go', 'case !v.ExecutedAllRequired || !v.CoverageSufficient:', 'case !v.CoverageSufficient:', SEL, False),
    ('pipeline: evaluation not re-bound to package/tree', 'internal/evidence/pipeline.go', 'case o.BindTo("sha256:"+subject, in.TreeDigest) != nil:', 'case false:', SEL, False),
    ('pipeline: native mode not enforced', 'internal/evidence/pipeline.go', 'case in.RequireNativeEvaluation && o.V.IsolationBridge != NativeEvaluationBridge:', 'case false:', SEL, False),
    ('seal: verifier key may sign evidence', 'internal/evidence/seal.go', 'if ev.Pipeline.EvaluationVerifierKeyID != "" && ev.Pipeline.EvaluationVerifierKeyID == keyID {', 'if false {', SEL, False),
    ('cli: the skil result file is still accepted', 'internal/cli/evidence_pipeline.go', 'if *bf.evalResult != "" {', 'if false {', SEL, False),
    ('cli: verifier key may be an author key', 'internal/cli/evidence_pipeline.go', 'if _, isAuthor := trusted[id]; isAuthor {', 'if false {', SEL, False),
    ('cli: evaluation not bound to the package/tree', 'internal/cli/evidence_pipeline.go', 'if err := opened.BindTo("sha256:"+art.PackageDigest, treeDigest); err != nil {', 'if false {', SEL, False),
    ('cli: verifier flags without an evaluation accepted', 'internal/cli/evidence_pipeline.go', '} else if *bf.verifierKeys != "" || *bf.allowNonNative || *bf.allowStandIn {', '} else if false {', SEL, False),
    # cycle 2: hardened Trusted Signing Service
    ('tss: mTLS identity not bound to the proof', 'internal/evidence/tss/hardened.go', 'if peer == nil || peer.RunnerID != req.Proof.RunnerID || peer.Workload == "" || peer.Workload != req.Proof.WorkloadID {', 'if false {', TSS, False),
    ('tss: unknown runner key accepted', 'internal/evidence/tss/hardened.go', 'if !ok {\n\t\treturn nil, errors.New("unknown runner key")', 'if false {\n\t\treturn nil, errors.New("unknown runner key")', TSS, False),
    ('tss: revoked runner key active', 'internal/evidence/tss/hardened.go', 'if e.Revoked {\n\t\treturn false', 'if false {\n\t\treturn false', TSS, False),
    ('tss: key before not_before accepted', 'internal/evidence/tss/hardened.go', 't.Before(nb) {', 'false {', TSS, False),
    ('tss: key after not_after accepted', 'internal/evidence/tss/hardened.go', 't.After(na) {', 'false {', TSS, False),
    ('tss: purpose not required', 'internal/evidence/tss/hardened.go', 'if !slices.Contains(re.Purposes, PurposeSignEvidence) {', 'if false {', TSS, False),
    ('tss: runner version/workload not registered accepted', 'internal/evidence/tss/hardened.go', 'if !slices.Contains(re.Versions, req.Proof.RunnerVersion) || !slices.Contains(re.Workloads, req.Proof.WorkloadID) {', 'if false {', TSS, False),
    ('tss: stale proof accepted', 'internal/evidence/tss/hardened.go', 'now.Sub(issued) > skew ||', 'false ||', TSS, False),
    ('tss: future proof accepted', 'internal/evidence/tss/hardened.go', '|| issued.Sub(now) > skew {', '|| false {', TSS, False),
    ('tss: short nonce accepted', 'internal/evidence/tss/hardened.go', 'if len(req.Proof.Nonce) < 16 ||', 'if false ||', TSS, False),
    ('tss: proof signature not verified', 'internal/evidence/tss/hardened.go', 'derr != nil || !ed25519.Verify(pub,', 'derr != nil && !ed25519.Verify(pub,', TSS, False),
    ('tss: evidence runner id not bound to the prover', 'internal/evidence/tss/hardened.go', 'ev.Pipeline.RunnerID != req.Proof.RunnerID {', 'false {', TSS, False),
    ('tss: revoked runner key signs', 'internal/evidence/tss/hardened.go', 'case slices.Contains(rev.Keys, req.Proof.KeyID):', 'case false:', TSS, False),
    ('tss: revoked package digest signs', 'internal/evidence/tss/hardened.go', 'case slices.Contains(rev.Subjects, ev.Subject.Digest):', 'case false:', TSS, False),
    ('tss: revoked evidence signs', 'internal/evidence/tss/hardened.go', 'case slices.Contains(rev.Evidence, evSum) || slices.Contains(rev.Evidence, ev.EvidenceDigest):', 'case false:', TSS, False),
    ('tss: revoked skill version signs', 'internal/evidence/tss/hardened.go', 'case ev.Subject.Name != "" && slices.Contains(rev.Skills, ev.Subject.Name+"@"+ev.Subject.Version):', 'case false:', TSS, False),
    ('tss: replayed proof accepted', 'internal/evidence/tss/hardened.go', '} else if already {', '} else if false {', TSS, False),
    ('tss: scan result digest not bound', 'internal/evidence/tss/hardened.go', 'if sha(in.ScanResult) != ev.Pipeline.ScanResultDigest {', 'if false {', TSS, False),
    ('tss: scan result of another package accepted', 'internal/evidence/tss/hardened.go', 'if "sha256:"+scan.Artifact.PackageDigest != ev.Subject.Digest {', 'if false {', TSS, False),
    ('tss: evaluation not re-bound to the package', 'internal/evidence/tss/hardened.go', 'if err := opened.BindTo(ev.Subject.Digest, ev.Subject.TreeDigest); err != nil {', 'if false {', TSS, False),
    # cycle 3: stand-in evaluations
    ('pipeline: a stand-in evaluation counts', 'internal/evidence/pipeline.go', 'case in.RejectStandInEvaluation && o.V.HarnessAdapter != ScriptedHarnessAdapter:', 'case false:', SEL, False),
    ('tss: the hardened service accepts a stand-in evaluation', 'internal/evidence/tss/hardened.go', 'RequireNativeEvaluation: true, RejectStandInEvaluation: true}', 'RequireNativeEvaluation: true, RejectStandInEvaluation: false}', TSS, False),
    ('cli: stand-ins accepted without the test-only flag', 'internal/cli/evidence_pipeline.go', 'opened, !*bf.allowNonNative, !*bf.allowStandIn', 'opened, !*bf.allowNonNative, false', SEL, False),
    ('skil result: null violations (the schema bug)', 'internal/eval/runtime.go', 'violations := append(append([]string{}, taskViolations...), policyViolations...)', 'violations := append(append([]string(nil), taskViolations...), policyViolations...)', SEL, False),
]


def run(sel):
    p = subprocess.run(["go", "test", "-count=1"] + shlex.split(sel), cwd=ROOT, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)[-300:]


def main():
    # a killed run (timeout, coordinator) must still restore the mutated file: SIGTERM/SIGHUP become an exception so the finally blocks run
    import signal
    for sg in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sg, lambda *a: sys.exit(143))
    killed = survived = skipped = 0
    for name, f, old, new, sel, pg in M:
        if os.environ.get('MUT_ONLY') and not any(o in name for o in os.environ['MUT_ONLY'].split('|')):
            continue  # MUT_ONLY=a|b runs only the mutants whose name contains one of the parts
        if pg and NO_PG:
            print(f"SKIP     {name}  (--no-postgres)")
            skipped += 1
            continue
        path = ROOT / f
        orig = path.read_bytes()
        n = orig.decode().count(old)
        if n != 1:
            print(f"BROKEN   {name}: pattern occurs {n} times in {f}")
            survived += 1
            continue
        try:
            path.write_text(orig.decode().replace(old, new))
            rc, tail = run(sel)
        finally:
            path.write_bytes(orig)
        if rc != 0:
            print(f"KILLED   {name}")
            killed += 1
        else:
            print(f"SURVIVED {name}  <-- the tests did not notice")
            survived += 1
    print(f"\nkilled={killed} survived={survived} skipped={skipped}")
    sys.exit(1 if survived else 0)


main()
