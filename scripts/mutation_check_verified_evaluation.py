#!/usr/bin/env python3
"""Mutation check for skil's consumption of skeval's Verified Evaluation (evidence build/emit).

Breaks each security-relevant check once, requires that the named test selection fails, restores the file byte for byte.
usage: scripts/mutation_check_verified_evaluation.py
Exit status 0 only if every mutant was killed.
"""
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NO_PG = False

SEL = './internal/evidence ./internal/cli'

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
    ('cli: verifier flags without an evaluation accepted', 'internal/cli/evidence_pipeline.go', '} else if *bf.verifierKeys != "" || *bf.requireNative {', '} else if false {', SEL, False),
    ('skil result: null violations (the schema bug)', 'internal/eval/runtime.go', 'violations := append(append([]string{}, taskViolations...), policyViolations...)', 'violations := append(append([]string(nil), taskViolations...), policyViolations...)', SEL, False),
]


def run(sel):
    p = subprocess.run(["go", "test", "-count=1"] + shlex.split(sel), cwd=ROOT, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)[-300:]


def main():
    killed = survived = skipped = 0
    for name, f, old, new, sel, pg in M:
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
