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
    --verified-evaluation verified-evaluation.dsse.json --evaluation-verifier-keys verifier-keys.json --scan-output scan.json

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
  when it loads an archive (all files lie below one top-level directory `P` and `P/SKILL.md`, exact case, is a file). Symlinks,
  hardlinks, devices, absolute or escaping paths and case-colliding names make the package refuse to unpack; they are never skipped.
* Conformance: the archive reader follows skillspec `docs/tree-digest.md` (name cleaning, NFC + lowercase collision key, file/directory
  conflicts, PAX global headers, zip local/central name agreement, encryption and method checks, limits) and reports the §7 refusal
  codes (`artifact.RefusalCode`). `artifact.Load` reads archives through the same reader, so the scanner and the digest can never see
  two different trees. All 86 skillspec vectors are vendored in `internal/artifact/testdata/skillspec/tree-digest.json`, pinned to
  skillspec commit `6713047` and the file's sha256 (see `SOURCE`); `TestSkillspecTreeDigestVectors` runs every one. One vector
  (`tgz-pax-nul`) is refused with `invalid_archive` instead of `unsafe_path` because Go's tar reader rejects the NUL first; the vector
  only requires a refusal.
* Golden vector: `internal/artifact/treedigest_test.go` and skrun `internal/artifact/treedigest_golden_test.go` pin the same file set
  and the digest `sha256:0dc5d8a2...f45c8`, produced by skrun's implementation. If either side changes its framing, one vector fails.
* `skil evidence verify --package skill.tgz` recomputes the tree digest from the archive and refuses evidence whose signed
  `tree_digest` is the tree of another package. An unpacked file that was edited has another tree digest and is refused by skrun at
  the directory binding (and by `skrun exec --package`, which unpacks the archive and compares).

### Skill declaration and SBOM (`skill`, `sbom`)

`evidence build/emit` also signs what the package declares about itself and what it consists of. Both members are covered by the DSSE
signature (not by `evidence_digest`, which stays the v1.0 core so skgate and SkillForge digests do not change), are optional in the schema
(`schemas/security-evidence-v1.schema.json`) and are ignored by consumers that do not read them. Each carries its own `schema`/`format`
string, which is the version of that member; a change that is not backward compatible gets a new string.

| member | content |
|---|---|
| `skill` (`skil.skill-declaration/v1`) | `namespace` and `allowed_roles` (operator assertions: `--namespace`, `--allowed-roles`); `license` (SKILL.md frontmatter `license`, or `license` in `skill.yaml`/`skil.yaml`; two different values are an error) and `license_files` (LICENSE*/COPYING* with sha256); `declared_capabilities` from the skill contract (network and hosts, scripts and commands, secrets, tools, MCP servers, `contract_present`); `allowed_harnesses` (frontmatter `compatibility.agents`); `declared_in` (the files read, with sha256) |
| `sbom` (`skil.skill-bom/v1`) | `package_digest`, `tree_digest`, `files[]` (path, sha256, executable) of the unpacked tree, `dependencies[]`, `license`, `upstream` (source repository and commit, only from VERIFIED provenance bound to the package), `bom_digest` (sha256 of the canonical sbom without `bom_digest`) |

The validator rejects an `sbom` whose `package_digest`/`tree_digest` differ from the subject or whose `bom_digest` does not recompute, and a
`skill` with an invalid namespace, role or license string. `skil evidence verify --require-sbom` fails without both members; with `--package`
the sbom must list exactly the unpacked files of that package (path, sha256 and executable bit). The hardened signing service re-derives both
members from the inputs, so a runner cannot sign a different file list; `namespace` and `allowed_roles` remain operator assertions and are named
as unverified in the audit record.

### Revocation state must be known and fresh

A missing, malformed or stale revocation list is an error, never "not revoked":

* `skil evidence verify --revocations list.json [--revocations-max-age 24h] [--require-revocations]`: with `--require-revocations` no list is
  an error; with `--revocations-max-age` a list without `updated_at` or older than the bound is an error.
* `skil evidence tss serve --hardened --revocations list.json --revocations-max-age 1h`: the service refuses to sign while the list is
  missing, undated or stale (it is re-read per request).
* The local registry (`skil revoke init|digest|check`): `check` on a missing or malformed registry prints `UNKNOWN` and exits non-zero;
  `--production` requires `--max-age`. `skil revoke init` creates the registry; `revoke digest` stamps `updated_at`.

The skgate revocation feed (`pkg/revfeed`) is not consumed by skil yet: operators export it into the list format above.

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
* `evaluation`: derived ONLY from skeval's Verified Evaluation (`--verified-evaluation`, see "skeval" below):
  `executed_all_required && coverage_sufficient && passed` is `executed`; not all required cases executed, or insufficient coverage, is
  `skipped` (incomplete); complete but `passed=false` is `failed` (complete and negative, never positive). Nothing supplied is `skipped`.
  A skil `eval-result` is no longer accepted (`--eval-result` is refused): it is the runtime's own report.
* `package-signature`, `provenance`: verified against `--trusted-keys` and bound to the package digest.

A scan with findings is still `executed`; findings are reported through `scan.status`/`scan.verdict` and the severity
counts, from which skgate derives `passed` and `risk`.

### skeval: the Verified Evaluation (the only source of the `evaluation` check)

skeval runs the skill's evaluation cases in an isolated sandbox, has an independent verifier recompute every assertion and signs the result as a
**Verified Evaluation**: DSSE, payload type `application/vnd.skeval.verified-evaluation.v1+json`, signed by an `evaluation-verifier` key
(skeval `docs/EVALUATION_RECORD.md` section 6). skil does not run skeval; it consumes that one signed file:

```
skil evidence build skill.tgz ... --verified-evaluation verified-evaluation.dsse.json --evaluation-verifier-keys verifier-keys.json \
    [--allow-non-native-evaluation] [--allow-stand-in-evaluation] [--allow-scripted-evaluation]
```

`--evaluation-verifier-keys` is the operator's JSON `{key_id: base64 public key}` of the trusted VERIFIER keys (the id is the fingerprint of the key).
skil refuses (non-zero exit, no evidence written) when: the payload type is anything but the Verified Evaluation (an Evaluation Record, an
Evaluation Authorization, ...); there is not exactly one signature, or it does not verify under a configured verifier key (a record signed by the
runner, an author, an evidence signer or an unknown key, and an unsigned or tampered record are all refused); a member is unknown or duplicated;
`verifier_key_id` is not the signing key; the record is expired; its flags contradict its counts (`passed` without `executed_all_required`, no
required case); `subject.package_digest` is not the package being attested or `subject.tree_digest` is not the tree digest of the evidence subject; or
a configured verifier key is also an author key. The evidence signer may not be the verifier key (`separation of duties`).

The check detail keeps `record_digest`, `spec_digest`, `authorization_id`, `runner_digest`, `isolation_backend`, `isolation_bridge`,
`harness_adapter` and `model_mode` (skeval rule 4); the check `result_digest` is the record digest and `pipeline.evaluation_verifier_key_id` names the
verifier key. `--allow-non-native-evaluation` is TEST ONLY: by default the check FAILS unless the evaluation used the native bridge of its adapter
(`adp-harness-driver` for `adp-harness`, skrun native evaluation mode `skrun-evaluation-mode` for every other adapter).

`complete` is still derived from the checks only: a positive Verified Evaluation makes the `evaluation` check `executed`; it never sets `complete`
by itself and never relaxes another check. skgate re-derives the same check from the same file (`assurance.require_evaluation`).

skil decodes the record exactly as skeval writes it, including `driver_digest` (always emitted by skeval; the digest of the ADP harness
driver, empty for adapters without one) and the optional `model_binding` (`kind` `adp-model-call`, `model_digest`, `calls`,
`binding_digest`; validated with skgate's rules). Unknown members are still refused. `internal/evidence/testdata/skeval/` holds records
produced by skeval's own `record.SignVerified` (see its `SOURCE`), and `TestOpenVerifiedEvaluationAcceptsRealSkevalOutput` opens them.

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
    --verified-evaluation verified-evaluation.dsse.json --evaluation-verifier-keys verifier-keys.json
```

(`--osv` is vulnerability-lookup, `--yara-builtin` malware-signatures, `--verified-evaluation` the evaluation check.)

Without `--osv`, `--yara-builtin`, a package signature and provenance verified against the author keys, and a positive skeval Verified Evaluation
bound to this package and its tree digest and signed by a configured evaluation-verifier key, the evidence says `complete=false`, honestly.
A deployment that cannot run a real evaluation cannot satisfy `require_complete`, and must not lower it.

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

## Hardened Trusted Signing Service

`skil evidence tss serve --hardened ...` (and `evidence sign --hardened ...` on the runner) is the production mode; the plain `tss serve` stays a
loopback reference. Nothing is optional: a missing piece refuses to start.

* **mTLS**: TLS 1.3, client certificates verified against `--client-ca`. The certificate's CN is the runner id and its first DNS SAN the workload id; both must equal the proof's.
* **Purpose-bound registry** (`--registry`): per runner key `{runner_id, key_id (fingerprint), public_key, purposes:["sign-evidence"], not_before, not_after, revoked, versions[], workloads[]}`.
  An unknown, revoked, expired or not-yet-valid key, a missing purpose, an unregistered runner version or workload is refused. **Rotation**: several keys per runner with disjoint windows.
* **Revocation** (`--revocations`, re-read per request, missing/malformed = refuse): runner keys, package digests, evidence digests and `name@version`.
* **Persistent replay protection** (`--replay-dir`): one exclusively created file per proof; survives restarts, safe across processes; a failing store refuses.
* **Audit log** (`--audit-log`): append-only, fsynced, hash-chained JSON lines (`sign-intent`, `signed`, `refused`, with the `unverified` inputs); an unwritable log refuses the signature; `tss.VerifyAuditLog` checks the chain.
* **Key custody** (`--custody-addr/--custody-key/--custody-token-file`): an OpenBao/Vault-transit-style service signs the PAE; the key is never in this process; the signature is verified against the key the service reported; https only (loopback http for tests). `--signing-key` (a file) is for development.
* **The signer signs nothing it cannot verify**: the v2 proof binds the evidence digest, the registered key, runner version, workload, run id and the digest of every input
  (scan result, Verified Evaluation, package signature, provenance). The service **re-derives the complete evidence from those inputs with the same code that built it and requires it to be
  byte-identical** to what it is asked to sign: a forged `complete`, a rewritten check outcome, an extra finding or capability, an evaluation claimed `executed` without a Verified Evaluation
  signed by a configured evaluation-verifier key (native mode, bound to the subject and tree digest), a package signature or provenance that does not verify under the service's author keys
  are all refused. The v1 (unauthenticated) endpoint is refused in this mode.
* **What it still takes on the runner's word** (named in every audit record): that the scan result itself is honest (bound to the registered key, version and workload), `contract_present`
  and the declared-vs-observed `verification` summary.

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

* Runner attestation/hermeticity for the plain (non-hardened) service; hardware-backed signing outside the custody interface
  (`skil attest --signer pkcs11|hsm` is refused, see `docs/attestations.md`).
* Running an evaluation: skil consumes the signed Verified Evaluation, it does not run skeval or an agent runtime.
* Trust score (`risk.trust_score` stays 0/`UNVERIFIED`).
* The skgate/SkillForge test generators are not replaced (see the PR description).

## Harness adapter and stand-ins (cycle 3, ADP-E07-R004, R020)

The record names what stood in for the agent harness (`model.adapter`) and the signed Verified Evaluation repeats it as `harness_adapter`.

* `adp-harness`: the cases were executed by the ADP agent harness (a pinned agent driver) with a REAL model served by the skeval runner through its
  metered loopback endpoint (`model_mode: provider`, bridge `adp-harness-driver`). It is the adapter production evidence rests on. An `adp-harness`
  evaluation whose `model_mode` is not `provider` fails the check ("did not use a real provider model"; overridden only by the test-only
  `--allow-stand-in-evaluation`).
* `skeval-scripted` is skeval's deterministic tool-call harness around the skill's real code in the real sandbox. It is NOT the ADP agent harness: no
  agent or model decides anything, so the evaluation shows how the skill's code behaves under the specified cases, not how an agent that uses the skill
  behaves. **A purely scripted evaluation no longer feeds production evidence**: by default `evidence build` fails the `evaluation` check for it
  ("purely scripted evaluation ... production evidence requires an evaluation by the ADP agent harness with a real model"), so the evidence is not
  complete. `--allow-scripted-evaluation` (NON-PRODUCTION) lets it count, for evidence meant for non-production gates (skgate accepts a scripted
  evaluation outside production and refuses it in production with `SKGATE-EVALUATION-SCRIPTED-ONLY`). The hardened signing service
  (`tss serve --hardened`) always applies the production rule, so evidence built with the switch is refused there (it re-derives a failed check).
* `stand-in` (`skeval eval --stand-in`: a test double or fake agent) is labelled in the record. skil fails the `evaluation` check for it (override
  `--allow-stand-in-evaluation`, test only; the hardened signing service never accepts it) and skgate denies it with `SKGATE-EVALUATION-STAND-IN` unless
  `assurance.stand_in_environments` names the (non-production) environment; `--production` refuses a policy that lists any. An unlabelled or unknown
  adapter is treated like a stand-in.
  `--allow-scripted-evaluation` never admits a stand-in.
* The earlier gap (no adapter for the real ADP agent harness) is closed by skeval's `adp-harness` adapter. Its evaluation authorization must grant
  `model: provider` with a hard budget (skgate `policy.evaluation.provider_model`).
