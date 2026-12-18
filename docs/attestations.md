# Evidence and attestations

Evidence records its type, producer/version, timestamp, payload digest, and
subject artifact digest. Packaged artifacts use the raw archive SHA-256;
directories use their reproducible content-manifest SHA-256. An attestation
summarizes completed analyses, result status, and the native
`CLEAR`/`REVIEW`/`BLOCK` verdict for one exact subject.

The attestation also binds the assurance closure summary and complete graph:
root and closure digests, `SAFE`/`UNSAFE`/`UNKNOWN` state, completeness,
verification, required/unresolved/blocking counts, depth, nodes, edges, and
limitations. It embeds normalized dependency identities and separate digests
of capability observations and dependency evidence. Verification can therefore
name the exact node or edge that changed rather than reporting only a generic
payload mismatch. An incomplete closure remains attested as incomplete; signing
does not promote it to trusted.

Attestation v2 (`schemas/attestation-v2.schema.json`) adds explicit observer,
plan/work/budget, completeness, authorization, behavioral/runtime/LoC, and
model/provider bindings. Its constructor rejects missing required evidence and
any bound-input change invalidates the attestation digest. Model fingerprinting
is optional and never inferred merely to fill a field.

`skil key generate` creates a PKCS#8 Ed25519 private key without overwriting an
existing file and prints the public key plus its fingerprint. `skil attest
--signing-key` signs the canonical attestation envelope. A policy accepts that
signature only when `trusted_signers` maps its key ID to the expected base64
public key; non-empty signature metadata is not sufficient.

External SARIF must declare `properties.skil.subject_digest`. `skil evidence
sign` embeds the SARIF payload and creates a signed envelope binding scanner
identity, artifact digest, timestamp, normalized verdict, coverage, finding
count, and payload digest. Policy counts a passing external scanner only after
payload hashing, verdict evaluation, signature verification, age checks, and
scanner-specific key binding all succeed.

## Signers that are not implemented fail closed

`skil attest` signs only with a real Ed25519 key file (`--signing-key`, `--signer file`). `--signer pkcs11`,
`--signer hsm` and every other value are refused before anything is scanned (exit 2, `hardware signer
unavailable`); earlier versions signed with the software key and labelled the result `hardware.*`. There is
no hardware or session placeholder: `--session-bound` requires `--session-context file.json`
(`{system_prompt, temperature, seed, session_memory}`; non-empty `system_prompt`, finite temperature >= 0) and binds the domain-separated
`skil.session-context/v1` digest of that context into the signed attestation. `skil zk prove` produces a
SHA-256 commitment, not a zero-knowledge proof, and `skil zk verify` always reports that it cannot verify one.

## Attaching an attestation to a published skill version

An attestation file is otherwise just local evidence. `skpm attest
<skill>@<version> --file attestation.json` attaches it to an already-published
skill version as registry metadata (stored by SkillForge independently of
the artifact bytes), and `skpm attestations <skill>@<version>` lists what's
attached — so a consumer pulling that skill can see the evidence without
re-running the scan. skil does not depend on skpm or SkillForge for this;
the signed envelope stays checkable offline either way. See
[docs/toolchain.md](toolchain.md) for the full picture of how skil relates
to skcr, skpm, and SkillForge.
