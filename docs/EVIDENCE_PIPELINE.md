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

The subject is always the SHA-256 of the package (`.tgz`/`.zip`); directories and remote sources are refused.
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
