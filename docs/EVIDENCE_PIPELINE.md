# Evidence pipeline: signed SecurityEvidenceV1

Resolves skil#130: a real CLI path that runs the required checks on a skill package and emits the DSSE-signed
`SecurityEvidenceV1` that skgate and SkillForge consume.

## Commands

```
skil package build skill/ --output skill.tgz            # author side (unchanged)
skil package sign skill.tgz --signing-key author.pem --output package-signature.json
skil provenance create skill.tgz ... --signing-key author.pem --output provenance.json

# independent runner
skil evidence build skill.tgz --runner-id ci-runner-1 --output unsigned.json \
    --osv --osv-offline --osv-cache osv.json --yara-builtin \
    --trusted-keys author-keys.json --package-signature package-signature.json --provenance provenance.json \
    --eval-result eval-result.json --scan-output scan.json

# Trusted Signing Service (or, for dev/CI, a key file)
skil evidence sign unsigned.json --signing-service https://tss.internal --runner-key runner.pem \
    --trusted-keys signer-keys.json --output evidence.dsse.json         [--format dsse|in-toto]
skil evidence sign unsigned.json --signing-key evidence.pem --output evidence.dsse.json

# consumers / audit
skil evidence verify evidence.dsse.json --trusted-keys signer-keys.json --package skill.tgz \
    [--scan-result scan.json] [--require-complete] [--at RFC3339]
```

`skil evidence emit` is build + sign with a local key in one process (dev/CI). `skil keygen` creates a key for tests
and development only; the evidence commands never generate keys. Key files are PKCS#8 PEM Ed25519; a hardware or KMS
key is reached through the Trusted Signing Service interface (below), not through the evidence commands.
Public keys are given as JSON `{key_id: base64 raw Ed25519 key}`; the id must be the canonical fingerprint
`sha256:<hex of public key>` for evidence signers (aliases are ignored).

The subject is always the SHA-256 of the package (`.tgz`/`.zip`); directories and remote sources are refused. The same statement also
carries `subject.tree_digest`, the digest of the UNPACKED package that skrun executes (see "Tree digest" below).
The legacy `skil evidence sign <skill> --sarif ...` (SARIF bundle signing) is unchanged.

## What the evidence contains

`schema_version` stays `1.0` with every member skgate and SkillForge read (`subject`, `scan` severity counts,
`assurance`, `capabilities`, `complete`, `issued_at`, `expires_at`, `evidence_digest`; the digest algorithm is
unchanged). The pipeline adds members that are covered by the DSSE signature but not by `evidence_digest`:

| member | content |
|---|---|
| `checks[]` | every required check: `id`, `required`, `outcome` (`executed`/`skipped`/`failed`), `detail`, `tool`, `tool_version`, `result_digest` |
| `findings[]`, `dependencies[]` | rule id/severity/file per finding; dependency analysis result; severity counts in `scan` are re-derivable from the list |
| `verification` | real declared-vs-observed result (not a constant) |
| `evaluation` | runtime, status, digests of the supplied evaluation result |
| `pipeline` | `profile` (`skil.evidence-pipeline/v1`), `runner_id`, scanner version and scanner set, required-checks policy version and digest, `scan_result_digest` (sha256 of the scan result file written by `--scan-output`), package-signature signer key ids, provenance reference (payload digest, builder, signer key ids), `signer_key_id` |
| `issued_at`, `expires_at` | default 24h, at most 90 days |

### Tree digest: the signed archive-to-tree mapping (S-18)

The subject digest is the sha256 of the archive. skrun never sees the archive at run time: it binds the digest of the unpacked
DIRECTORY it executes (`DigestDirectory`). Those are different values, so evidence about `skill.tgz` could never authorize a run of
the unpacked skill. `evidence build/emit` therefore records, inside the signed payload,

```
"subject": { "digest": "sha256:<archive>", "tree_digest": "sha256:<unpacked tree>", ... }
```

* `tree_digest` is optional in the schema (`schemas/security-evidence-v1.schema.json`), covered by `evidence_digest` (it is part of
  `subject`) and by the DSSE signature. Only a holder of an evidence-signing key can attest it; the separation-of-duties rules apply
  unchanged, and `evidence verify` rejects it when the signer is not a trusted evidence signer. Evidence without it stays valid (older
  consumers ignore the field); consumers that need to run the package require it (skgate `assurance.require_tree_digest`,
  `skil evidence verify --require-tree-digest`).
* Algorithm (implemented in `internal/artifact/treedigest.go`, identically to skrun `internal/artifact.DigestDirectory`; the two repos
  share no code): over the regular files of the unpacked tree, sorted bytewise by relative slash path, hash
  `"path\0" + path + "\0" + bytes + "\0end\0"` per file with sha256, result `sha256:<hex>`. Directories, modes and timestamps are not
  part of it. The unpacked tree is the archive content with the single packaging directory removed under the same rule `skil` uses
  when it loads an archive (all paths share one top-level directory and `<dir>/SKILL.md` exists). Symlinks, hardlinks, devices,
  absolute or escaping paths and case-colliding names make the package refuse to unpack; they are never skipped.
* Golden vector: `internal/artifact/treedigest_test.go` and skrun `internal/artifact/treedigest_golden_test.go` pin the same file set
  and the digest `sha256:0dc5d8a2...f45c8`, produced by skrun's implementation. If either side changes its framing, one vector fails.
* `skil evidence verify --package skill.tgz` recomputes the tree digest from the archive and refuses evidence whose signed
  `tree_digest` is the tree of another package. An unpacked file that was edited has another tree digest and is refused by skrun at
  the directory binding (and by `skrun exec --package`, which unpacks the archive and compares).

### Required checks and `complete`

The baseline set is fixed in code (`evidence.BaselineRequiredChecks`, policy `skil.required-checks/v1`), never read
from input:

`static-scan`, `dependency-analysis`, `vulnerability-lookup`, `malware-signatures`, `capability-analysis`,
`assurance-closure`, `evaluation`, `package-signature`, `provenance`.

`complete` is derived from the checks and nothing else: every baseline check present exactly once, marked required and
`executed`. Missing, duplicate, skipped, failed, unknown-outcome or not-required entries force `complete=false`. The
verifier and the signing service recompute it and reject a statement whose `complete` disagrees.

* `static-scan`: every applicable inspection item completed, none skipped or failed, no budget cut-off.
* `dependency-analysis`, `vulnerability-lookup`, `malware-signatures`, `capability-analysis`: the analysis domain's
  coverage is `completed`. `not_requested`/`not_run` is `skipped`, `degraded` is `failed`. Without `--osv` and
  `--yara-builtin` (or equivalents) the evidence is therefore honestly incomplete. `capability-analysis` also needs a
  skill contract.
* `assurance-closure`: closure present, complete and verified, state SAFE or UNSAFE (UNKNOWN is `failed`).
* `evaluation`: a skil evaluation result bound to this package digest, from a non-`mock` runtime, behavioral coverage
  completed, status pass. No result supplied is `skipped` (recorded as not run, never as passed).
* `package-signature`, `provenance`: verified against `--trusted-keys` and bound to the package digest.

A scan with findings is still `executed`; findings are reported through `scan.status`/`scan.verdict` and the severity
counts, from which skgate derives `passed` and `risk`.

### skeval

skeval (`pkg/scorer`) scores recorded observations of an agent run against a generated suite; it has no runner and no
CLI that produces observations, so skil cannot call it to obtain results and the pipeline does not depend on it.
Evaluation is a required check that consumes skil's own evaluation result (`skil eval`, or any producer of the
`eval-result-v1` schema) and is recorded as `skipped` when absent. Wiring skeval needs a runner that yields
`scorer.ObservedResponse` values bound to the package digest; that is not done here.

## REVIEW verdicts and how a runner obtains `complete=true` (S-19)

skil reports `scan.verdict` `CLEAR`, `REVIEW` (findings that need a human look: for example a single low finding) or `BLOCK`.
skgate derives `passed` only from `CLEAR`, so by default a `REVIEW` package is `DENY`. A policy with
`assurance.review_requires_approval` turns exactly that case (`PASS`/`WARN` with verdict `REVIEW`, closure not `UNSAFE`) into an approval
case: `REVIEW_REQUIRED` until a signed approval of the capability `accept-review-verdict` exists (approver key, bound to the artifact
digest, environment and policy digest, unexpired, approver is not the requester). `BLOCK`, `FAIL` and an `UNSAFE` closure are never
approvable, and completeness is NOT relaxed: `assurance.require_complete` still applies to the same evidence.

`complete=true` is derived only from the checks (see above). A runner obtains it by executing every required check and recording it:

```
skil evidence build skill.tgz --runner-id ci-runner-1 --output unsigned.json \
    --osv --osv-offline --osv-cache osv.json --yara-builtin \
    --trusted-keys author-keys.json --package-signature package-signature.json --provenance provenance.json \
    --eval-result eval-result.json
```

(`--osv` is vulnerability-lookup, `--yara-builtin` malware-signatures, `--eval-result` the evaluation check.)

Without `--osv`, `--yara-builtin`, a package signature and provenance verified against the author keys, and an evaluation result bound to
this package from a NON-mock runtime with completed behavioral coverage and status pass, the evidence says `complete=false`, honestly.
There is no CLI that runs an evaluation against a real isolated agent runtime yet: `eval-result.json` must come from a runtime adapter
operated by the platform (the tests use a stub runtime with a non-mock id, which is not an isolated production runtime). A deployment
that cannot produce one cannot satisfy `require_complete`, and must not lower it.

## Trust model

| role | who | holds | does |
|---|---|---|---|
| author | skill publisher | author signing key (package signature, provenance) | builds and signs the package; never touches evidence |
| independent runner | CI job operated by the platform, not the author | a runner key (registered at the signing service) | fetches the package by digest, runs `evidence build`, submits the unsigned evidence with a run proof |
| Trusted Signing Service | separate service/team | the evidence-signing key (HSM/KMS in production) | re-validates the evidence and signs |
| verifiers | skgate, SkillForge, `skil evidence verify` | the public evidence-signing key(s) | verify and derive decisions |

Separation of duties is enforced in four places: `evidence build` records the canonical key ids of the package and
provenance signers it verified (both the declared id and the fingerprint of the trusted public key, so relabelling a key
does not hide it); `evidence sign`/`emit` and the signing service refuse to sign when the evidence signer is one of
them, or when no author identity is recorded at all (separation cannot be established); the signing key id is always the
fingerprint of the key; `evidence verify` rejects evidence whose recorded signer is an author key.
`--author-key-id` lets an operator add author ids known out of band.

What consumers verify:

* skgate: DSSE (Ed25519 over the PAE) with payloadType `application/vnd.skil.security-evidence.v1+json` against its
  trusted keys; subject digest equals the requested digest; `expires_at`; then derives passed/complete/risk/capabilities
  from the signed payload only. It does not read `checks`. Use `--format dsse` (the default) for skgate.
* SkillForge: the same envelope against keys registered for the evidence usage, recomputes `evidence_digest`, subject,
  validity window, scan status. It does not read `checks` either.
* `skil evidence verify`: everything above plus `complete` consistent with `checks`, severity counts consistent with
  `findings`, known profile/policy version, separation of duties, optional scan-result digest, subject from `--package`.

`--format in-toto` wraps the same payload as an in-toto Statement v1 (`predicateType`
`https://skil.dev/security-evidence/v1`, subject `{name, digest.sha256}`) under `application/vnd.in-toto+json`, for
generic in-toto tooling. skgate and SkillForge do not accept that payloadType today.

## Trusted Signing Service interface

Reference implementation: `internal/evidence/tss`, `skil evidence tss serve`. **Not hardened**: no TLS, no
authentication beyond the run proof, in-memory replay cache, key in a file, loopback only. Production needs TLS
termination, an HSM/KMS-backed `PAESigner`, audit logging, rate limits and runner key lifecycle.

`POST /v1/sign` with `{"evidence": <unsigned SecurityEvidenceV1 JSON>, "format": "dsse"|"in-toto", "proof": {...}}`.
The proof is `{runner_id, issued_at, nonce, signature}`; the signature is Ed25519 over the DSSE PAE of payloadType
`application/vnd.skil.pipeline-run-proof.v1+json` and a canonical statement
`{evidence_digest (sha256 of the exact bytes sent), subject_digest, runner_id, format, issued_at, nonce}`.
The service signs only if: the runner is registered and the proof verifies for exactly these bytes; the proof is fresh
(5 minutes) and its nonce unused; the evidence names the proving runner; the evidence validates (profile, checks vs
`complete`, findings vs counts, validity window, author identity present); and the signing key is not an author key.
The response is the DSSE envelope; `evidence sign --signing-service` verifies it against `--trusted-keys` before writing.

Limits: the proof shows that a registered runner key produced these exact bytes. It does not prove that the runner ran
honest code; check outcomes are runner assertions (the service re-validates consistency, not execution). Protecting
the runner (hermetic, attested builds) is out of scope here.

## Not covered

* Runner attestation/hermeticity, key rotation and revocation lists, hardware-backed signing, TLS/mTLS.
* skeval integration (see above); a real isolated-runtime evaluation is an input, not something the pipeline runs.
* Trust score (`risk.trust_score` stays 0/`UNVERIFIED`).
* The skgate/SkillForge test generators are not replaced (see the PR description).
