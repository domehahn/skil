# Changelog

## Unreleased — Continuous Agentic Assurance

- Artifact kind `hook` (skillspec `docs/artifact-kinds.md`, decision D3). A skill contract (native, portable or universal manifest) may state `kind: skill` (the default when absent) or `kind: hook`; a hook carries the `hook` contract (`events`, `input_contracts`, `output_contract`, `command`, `timeout_seconds`) and `command[0]` must be a file of the package. `hook` without `kind: hook`, `kind: hook` without `hook`, an unknown kind or a malformed hook contract is a contract error. `skil evidence build|emit` signs `subject.artifact_type` `hook-package` for a hook package and `skill-package` (unchanged) for a skill, with the same required checks for both. Evidence is refused, not issued as a skill, when the kind cannot be read unambiguously: unreadable contract, repeated or non-string `kind`, more than one YAML document, contract files of the package that state different kinds, or a hook without a valid contract. The pipeline and the hardened signing service issue only `skill-package` and `hook-package` evidence; the service records the kind as a runner claim (it does not see the package). Tests: `internal/contracts/kind_test.go`, `internal/cli/evidence_artifact_kind_test.go`, `internal/evidence/tss/hardened_kind_test.go`.
- The universal (skillspec) skill manifest accepts the optional skillspec `namespace` member (pattern `^[a-z0-9]+(?:[._-][a-z0-9]+)*$`). Previously skil refused it, so a skil-built package could only be published to a registry's default namespace (SkillForge refuses a manifest whose namespace differs from the target namespace). A manifest without `namespace` parses exactly as before; native skil contracts still carry none. `evidence build|emit --namespace` is refused when it differs from the namespace the manifest declares.
- Added the transformed-instruction analyzer (`builtin.transformed-instruction`, rule `SKIL-OBF-002`, high): an instruction hidden by ROT13 or any other Caesar shift, or written backwards, is decoded when the artifact asks the agent to decode and is reported when the decoded text matches a high or critical intent rule. Added the code constant-flow analyzer (`builtin.code-constant-flow`, rules `SKIL-EX-CODE-001` critical and `SKIL-OBF-003` high): Python and JavaScript/TypeScript code that reads a credential file through a path built from string fragments and sends it over the network is BLOCKed. Independent tests in `internal/analyzer/transformed_instruction_test.go` and `code_constant_flow_test.go`; `docs/scanner-limits.md`.
- Added the instruction-flow analyzer (`builtin.instruction-flow`, rule `SKIL-EX-FLOW-001`, critical): a secret read or bound to a name in one sentence, section or file and sent to an external destination in another is now BLOCKed instead of only raising `SKIL-INTENT-EXTERNAL-TRANSFER` (REVIEW); a secret appended to a fetched URL is detected in one sentence too. Independent tests in `internal/analyzer/instruction_flow_test.go`; `docs/scanner-limits.md`.
- Removed fake signers and placeholders (fail closed): `skil attest --signer pkcs11|hsm` (and any non-`file` signer) is refused before scanning instead of signing with the software key under a `hardware.*` label; `--session-bound` now requires `--session-context FILE` with a real session and binds a domain-separated digest instead of hard-coded values; `skil zk verify` no longer reports a commitment as a verified zero-knowledge proof. `signing.SignAttestationHardware` always returns `ErrHardwareSignerUnavailable`.
- Tree digest and archive loading conform to skillspec `docs/tree-digest.md` (commit 6713047): one reader for the scanner and the digest, skillspec refusal codes, NFC/case collisions, file/directory conflicts, PAX global headers, zip name mismatch/encryption/method checks; all 86 vendored vectors pass and the golden digest is unchanged. Archives that earlier loaded (e.g. zip local/central name mismatch, last-wins duplicates) are now refused.
- SecurityEvidenceV1 gains the signed, optional `skill` (`skil.skill-declaration/v1`: namespace, license, declared capabilities, harnesses, roles) and `sbom` (`skil.skill-bom/v1`: file list, dependencies, license, verified upstream) members; `evidence_digest` is unchanged. New flags: `evidence build --namespace --allowed-roles`, `evidence verify --require-sbom`.
- Revocation fails closed: a missing, malformed or stale list is an error (`evidence verify --require-revocations --revocations-max-age`, hardened TSS `--revocations-max-age`, `skil revoke init`, `revoke check --max-age --production`). Previously a missing registry meant "not revoked".
- skeval Verified Evaluation decoding accepts skeval's `driver_digest` and `model_binding` members (previously every real skeval record was refused as having an unknown member); tested with records produced by skeval itself.
- Added the adversarial corpus test (`tests/adversarial_corpus_test.go`, `docs/scanner-limits.md`); directory symlinks now produce a loader diagnostic.
- Go 1.25.0 and golang.org/x/text v0.39.0 (GO-2026-5970).

- Added the signed SecurityEvidenceV1 pipeline (`skil evidence build|sign|emit|verify|tss`, `skil keygen`, `docs/EVIDENCE_PIPELINE.md`): `complete` is derived only from required checks that actually executed, the evidence signer must differ from the package/provenance signers, and a reference Trusted Signing Service interface is provided (skil#130).
- Added digest-bound authorization constraints, lifecycle continuity states, child `AssuranceContext` delta closure, and bounded evidence-backed delegation escalation detection.
- Added per-unit work accounting, hierarchical child budgets, explicit result receive/validate/commit/complete states, and truthful runtime-derived observer identity.
- Added original effect-oracle loss-of-control evaluation and runtime evidence promotion that requires observer/runtime identity for `VERIFIED`.
- Added mutable component constraints/drift, resolution-bearing cross-ecosystem executable identity, GitHub Copilot MCP discovery, canonical endpoint identity, and per-location discovery completeness.
- Added lossless security projections, syntax ownership, typed fact promotion gates, rule-pack integrity validation, Attestation v2, and same-corpus competitive release-delta analysis.
- Hardened Security Evidence v1 so missing closure, verification, inspection, or trust evidence cannot manufacture `SAFE`, `VERIFIED`, `FULL`, or a 100 trust score.

## [1.0.0-rc1] - 2026-09-10

- **Production Authority & Boundary Frozen (`docs/architecture-boundary.md`)**: Frozen SKIL's canonical role as the Security, Trust, Verification, and Assurance Plane (`ANALYZE`, `VERIFY`, `ASSURE`, `ATTEST`), establishing explicit boundaries with `skgate` (Admission Plane) and `skrun` (Execution Plane).
- **Security Evidence Schema v1 (`schemas/security-evidence-v1.schema.json`, `internal/evidence`)**: Implemented versioned Security Evidence v1 schema featuring canonical JSON serialization, deterministic SHA256 evidence digests, exact subject digest binding, and Ed25519 DSSE signatures.
- **`skil` $\rightarrow$ `skgate` Cryptographic Evidence Interop (`internal/interop`)**: Implemented mock-free cryptographic evidence evaluation proving `skgate` validates `skil`'s signed evidence and subject digests to render admission decisions.
- **`skrun` Receipt Verification Engine (`schemas/skrun-receipt-v1.schema.json`, `internal/receipt`, `skil receipt verify`)**: Added execution receipt verification engine and `skil receipt verify` CLI command to verify `skrun` runtime execution receipts against artifact digests, policy digests, denied actions, and native isolation guarantees.
- **V1 Readiness & Stability Guarantees (`V1_READINESS.md`)**: Published normative stability commitments for CLI flags, exit codes, finding schemas, SARIF exports, rule IDs, and severity classifications.
- **Formal Threat Model (`THREAT_MODEL.md`)**: Published formal threat model covering parser differentials, prompt injection, alias confusion, sandbox escape, evidence tampering, and schema drift.
- **Generalized `ExecutableIdentity` (`internal/identity`)**: Extended `CallableIdentity` into a cross-ecosystem `ExecutableIdentity` supporting Python, JS/TS, Shell, MCP tools, agent tools, and native executables.
- **Benchmark Quality Release Gate (`internal/eval`)**: Enforced precision (90%), recall (95%), false positive ceilings, and rule coverage requirements as a blocking release gate.
- **GitHub Actions Hardening**: Pinned all GitHub Action dependencies across `.github/workflows/*.yml` to full 40-character SHA commit hashes.

## [0.7.0] - 2026-09-10

- **Assurance Completeness Model (`internal/completeness`)**: Introduced multidimensional resolution completeness, distinguishing `EXACT`, `BOUNDED_SET`, `PARTIAL`, and `RUNTIME_UNKNOWN` resolution states to eliminate false completeness on dynamic execution targets. Enforces axiom *Source understood ≠ Execution target understood ≠ Analysis complete*.
- **Analysis Work Accounting Ledger (`WorkLedger`)**: Added strict mathematical invariant tracking scheduled analysis units vs processed, transformed, skipped, unsupported, budget-exhausted, and failed units.
- **Result Commit Protocol (`ResultCommitProtocol`)**: Enforced evidence commitment prior to completion finish tag validation, ensuring valid findings survive truncated LLM/stream outputs.
- **Observer Identity Attestation (`ObserverIdentity`)**: Added evidence producer attestation including `skil_version`, `binary_digest`, `policy_digest`, `analyzer_set_digest`, and `runtime_mode` bound into attestations and skill cards.
- **Ecosystem-Aware Versioning (`internal/versioning`)**: Added ecosystem version parsers and comparators for SemVer, PEP 440, Maven, Cargo, and npm.
- **Completeness Accuracy Benchmark**: Ground truth classification (`FULL`, `PARTIAL`, `OPAQUE`, `UNSUPPORTED`, `BUDGET_LIMITED`) and False Complete Rate (FCR) measurement.
- **CLI Command `skil completeness`**: Added new CLI sub-command for resolution completeness, work accounting, and observer identity reporting.

## Unreleased

- Added `skil.CallableIdentity` (`ecosystem`, `module`, `symbol`, a
  canonical identity string, and `provenance`) and general Python
  variable-alias resolution for *any* tracked call, not only the fixed
  exec-family reflective sinks: `runner = subprocess.run; runner(cmd,
  shell=True)` is now treated exactly as `subprocess.run(cmd,
  shell=True)`, including through an import alias
  (`execute = api.system` where `api` is itself `import os as api`) and a
  chained re-alias (`runner2 = runner`). Resolution is runtime-order-aware:
  reassigning the variable to something not itself a tracked call
  invalidates the prior binding, so a later call does not inherit a stale
  identity from an earlier assignment. Deliberately narrow for now
  (Python only, a curated stdlib/builtins split that never assumes an
  unrecognized module is third-party), but shaped to generalize into the
  same identity concept across other ecosystems without a breaking
  change. Two new paired benchmark fixtures confirm a real, verified
  verdict change (CLEAR → BLOCK) for the previously-undetected alias
  case, and that reassignment-invalidation doesn't introduce a new false
  positive. See `docs/security-scanning.md`.

- Added reflective-execution detection for `vars(module)["name"]`
  (`vars(obj)` returns `obj`'s own `__dict__`, so subscripting it by a
  literal attribute name resolves the same target `getattr(module,
  "name")` would) — closing an evasion form (`vars(__builtins__)["exec"](payload)`)
  the existing `getattr(...)`-only detection missed. Includes the same
  one-level alias tracking already supported for `getattr(...)`
  (`fn = vars(__builtins__)["exec"]; fn(...)`). Two new paired
  benchmark fixtures confirm correct classification. See
  `docs/security-scanning.md`.

- Added a code-proven repeating-XOR reconstruction to Derived Security
  Views: the exact Python idiom `bytes(b ^ key[i % len(key)] for i, b in
  enumerate(payload))` is matched via a strict tree-sitter AST shape (loop
  variable names must agree between the generator body and its
  for-clause), and only reconstructed when both `key` and `payload`
  themselves resolve to a static bytes-literal assignment elsewhere in the
  same file — a runtime-computed key or payload is never resolved, and the
  decoded result must still pass the existing printable() gate. No
  brute-force key search, no speculative XOR against candidate keys.
  Verified end-to-end with real Python source: a repeating-XOR-encoded
  `rm -rf /` passed to `os.system(...)` is caught by the existing,
  unmodified `SKIL-PY-002` rule with full derived-view transformation
  provenance surviving into the finding. See
  `docs/derived-security-views.md`.

- Added static reconstruction of constructed sensitive file paths in
  Python: a path built from chained `pathlib` `/` joins
  (`Path.home() / ".ssh" / "id_rsa"`) or `os.path.join(...)` calls
  (`os.path.join(os.path.expanduser("~"), ".aws", "credentials")`) is
  reconstructed into a normalized, home-relative path and matched against
  a curated set of well-known credential/config locations (`~/.ssh`,
  `~/.aws`, `~/.config/gcloud`, `~/.kube`, `~/.docker`, `~/.npmrc`,
  `~/.pypirc`, `~/.git-credentials`) — never against a variable name.
  Reconstruction is declined, not guessed at, the moment any segment
  isn't resolvable. Reuses the existing `SKIL-SEC-001` rule, so it
  automatically participates in the Evidence Graph's existing
  credential-read + network-operation `INFERRED` exfiltration
  correlation with no separate wiring. See `docs/security-scanning.md`.

- Added bounded Python value/constant propagation to `subprocess.*`
  shell-invocation analysis and reflective-execution detection (competitive
  gap identified against Cisco Skill Scanner 2.1.0's Python semantic
  resolution): `shell=` now resolves through a simple boolean/string
  constant (`dangerous = True; subprocess.run(cmd, shell=dangerous)`) and
  through an unpacked `**kwargs` dict literal (`opts = {"shell": True};
  subprocess.run(cmd, **opts)`), last-assignment-wins, single-scope,
  literal-only — never resolving beyond a direct assignment. An
  unresolvable shell flag is still reported, marked
  `shell_flag_resolution: "unresolved"` in evidence, rather than silently
  treated as safe. Reflective execution detection now also recognizes
  `__builtins__` (previously only the `builtins` module alias) and a bare
  `fn = exec; fn(...)` alias with no `getattr` indirection. See
  `docs/security-scanning.md`.

- Added SKIL Behavioral Live Evaluation, Adversarial Red-Teaming, Host-Mediated Runtime Proxy, and OpenTelemetry Audit Platform (`v0.6.0`):
  - **Behavioral Live Evaluation Harness (`internal/evalharness`, `skil eval run`)**:
    Runs synthetic test suites in isolated mock environments to compute `Pass@1`, `Pass@5`, Tool Call Accuracy, Error Recovery Rate, and Failure Escalation Safety.
  - **Adversarial Red-Teaming & Probing Engine (`internal/redteam`, `skil probe`)**:
    Probes skills against mutated indirect prompt injections, encoding obfuscation, jailbreaks, tool parameter abuse, and context flooding (`SKIL-RED-001` .. `SKIL-RED-005`), computing a Vulnerability Exploitability Score (VES).
  - **Host-Mediated Guardrail Runtime Proxy (`internal/runtimeproxy`, `skil proxy serve`)**:
    Host-mediated runtime guardrail proxy enforcing parameter type constraints, real-time PII/secret redaction, network egress domain whitelists, and forbidden subcommand blocking.
  - **OpenTelemetry Agent Audit Telemetry Exporter (`internal/telemetry`, `skil telemetry export`)**:
    Exports OTLP/JSON structured audit trace spans for SIEM and observability integration.
  - Added ADRs 0019 (`Behavioral Live Evaluation Harness`), 0020 (`Adversarial Red-Teaming Engine`), 0021 (`Host-Mediated Runtime Egress & Guardrail Proxy`), 0022 (`OpenTelemetry Agent Audit Telemetry`), and user guide `docs/runtime-governance-and-eval.md`.

- Added SKIL Skill Trust Graph & Agentic Supply Chain Governance Platform (`skil trust`, `skil card`, `skil optimize context`, `skil graph`, `skil compare`):
  - **Skill Trust Pipeline & Multi-Metric Trust Score (`internal/trust`, `skil trust`)**:
    Computes a weighted 0-100 Trust Score across 7 dimensions (Security 30%, Evaluation 20%, Quality 15%, Provenance 15%, Permission Risk 10%, Duplicate Risk 5%, Runtime Stability 5%) and assigns a Trust Level (`UNTRUSTED`, `RESTRICTED`, `REVIEWED`, `TRUSTED`, `VERIFIED`, `REVOKED`) with detailed deduction breakdowns.
  - **SKIL Skill Cards (`internal/card`, `skil card`)**:
    Generates machine-readable (YAML, JSON) and Markdown-formatted Skill Cards documenting skill metadata, capabilities, permissions, trust breakdown, evidence graph digests, and supply chain provenance.
  - **Skill Quality Analysis Engine (`internal/quality`)**:
    Evaluates documentation completeness, instruction clarity, usage examples, and rollback/undo safety (`SKIL-QUAL-001` .. `SKIL-QUAL-004`).
  - **Context Efficiency & Token Optimizer (`internal/contextefficiency`, `skil optimize context`)**:
    Analyzes intra-skill prompt redundancy, verbosity, and token overhead, reporting estimated token savings and optimization suggestions.
  - **Capability Graph & Cross-Skill Attack Paths (`internal/attackpath`, `skil graph`)**:
    Constructs multi-skill capability dependency graphs and identifies cross-skill exfiltration attack paths (`SKIL-ATTACK-001`) where a skill with credential access co-exists with a skill exposing network capabilities.
  - **Side-by-Side Version Comparison & Drift Detection (`internal/drift`, `skil compare` / `skil drift`)**:
    Compares base and target skill versions to detect permission escalation, capability drift, structural diffs, and risk score deltas.
  - **External Security & Evaluation Provider Adapters (`internal/provider/external`)**:
    Standardized adapter architecture allowing third-party security and evaluation frameworks to normalize findings into SKIL's trust and governance model.
  - Added ADRs 0016 (`Skill Trust Pipeline & Score`), 0017 (`Capability Graph & Cross-Skill Attack Paths`), and 0018 (`Skill Card & Agentic Supply Chain Governance`), plus user guide `docs/skill-trust-pipeline.md`.

- Added Skill Registry Duplicate Intelligence and Admission Control (`skil registry`):
  a multi-stage governance and analysis subsystem in `internal/registry` that evaluates
  candidate skills before publication into a Skill Registry. Prevents redundant, duplicate,
  near-duplicate, or subset skills while permitting legitimate specializations, extensions,
  supersets, and complementary skills. Features canonical SHA-256 fingerprinting, name/metadata
  similarity, capability extraction with synonym normalization and directional containment,
  offline-first TF-IDF n-gram vector similarity (`local-tfidf`), thread-safe embedding cache,
  ten explicit relationship categories (`EXACT_DUPLICATE`, `SEMANTIC_DUPLICATE`, `HIGH_SIMILARITY`,
  `CAPABILITY_OVERLAP`, `SUBSET`, `SUPERSET`, `COMPLEMENTARY`, `RELATED`, `DISTINCT`, `UNKNOWN`),
  four admission decisions (`ACCEPT`, `ACCEPT_WITH_WARNING`, `REVIEW`, `REJECT`), policy exceptions/allow
  rules, SARIF output exporter (`SKIL-REG-001` .. `SKIL-REG-006`), CLI suite (`check`, `index`,
  `update`, `list`, `search`, `similar`, `compare`), golden test fixtures, and ADR 0015.
  See `docs/registry-admission.md` and `docs/adr/0015-skill-registry-admission-control.md`.

- Added an Evidence Graph: already-computed findings and capability
  observations are now also correlated into typed nodes and edges, each
  carrying an explicit confidence tier — `OBSERVED` (a single deterministic
  analyzer's own result, or a real AST/data-flow-traced source-to-sink
  edge), `INFERRED` (a correlation across independently OBSERVED signals
  with no actual traced flow between them — every existing threat chain's
  contributing findings, plus a new credential-read + separate-network-
  operation co-occurrence edge for exactly the case static taint tracing
  can't connect), and `VERIFIED` (an INFERRED or OBSERVED claim a second,
  independent method corroborated). Never invents a new detection
  primitive: every node/edge is backed by evidence an existing analyzer
  already produced. When `--semantic` is configured, a new
  exfiltration-correlation semantic pass issues one narrowly-scoped query
  per exfiltration-shaped candidate (bounded to 5 per scan) asking the
  provider to independently confirm or refuse genuine exfiltration vs. the
  credential's own legitimate authenticated use; a confirming response
  (new rule `SKIL-SEM-EXFILTRATION-CONFIRMED`) promotes that specific edge
  to `VERIFIED` — a provider error, degraded response, or disagreement
  always leaves the deterministic signal at its prior state, never
  downgraded. `evidence_graph` in JSON output carries a SHA-256 digest over
  the canonical node/edge set. See `docs/security-scanning.md`.

- Added pinned + rolling benchmark modes and cryptographically-bound
  measurement evidence to the vendor-neutral benchmark. `--mode pinned`
  (the default) verifies each reference scanner's reported version against
  an exact version/commit recorded in `benchmark/pinned-versions.json`,
  recording (never silently ignoring) a mismatch as
  `pinned_version_verified: false`; `--mode rolling` skips that check to
  intentionally measure against whatever's actually installed, catching
  upstream drift. Every run now embeds a top-level `evidence` block: a
  SHA-256 `measurement_digest_sha256` over a canonical encoding of every
  input that determines the reported numbers (corpus digest, each tool's
  identity and pin-verification outcome, every reported metric) — a
  tamper-evidence chain anyone can recompute and check with the new
  `benchmark/runner/verify_evidence.py`, deliberately a digest rather than
  an asymmetric signature since this benchmark carries no private key or
  secret. CI (`benchmark.yml`) now installs the exact pinned reference-
  scanner versions, runs both modes weekly, and uploads each as its own
  90-day-retention artifact — a real rolling history, not a single
  overwritten snapshot. See `benchmark/README.md`.

- Added deeper compiled Python bytecode (`.pyc`) analysis: a bounded,
  read-only decoder for CPython's `marshal` wire format (version-dispatched
  off the `.pyc` header's declared Python version, across the 3.7, 3.8-3.10,
  and 3.11+ code-object field layouts) extracts every identifier in
  `co_names` across the compiled code object and every nested code object
  reachable through `co_consts` (closures, nested/decorated functions) —
  without ever unmarshalling into a live Python value, importing, or
  executing the `.pyc`. A process-execution, network, native-code, or
  dynamic-execution primitive found among them raises new rule
  `SKIL-PYC-DANGEROUS-SYMBOL` (HIGH), regardless of whether an accompanying
  `.py` source is present — closing the specific gap where a `.pyc` shipped
  with no source remains directly executable on import while being
  invisible to every source-based (AST/regex) rule. See
  `docs/security-scanning.md`.

- Fixed: a single semantic-provider pass failure (a transport error, an
  oversized or malformed response, a non-2xx HTTP status, the provider
  truncating its own output before finishing, or more than 100 findings)
  no longer aborts the whole scan. Previously this propagated as a hard Go
  error all the way up through `Registry.Scan`, discarding every
  deterministic analyzer's already-computed findings along with it — the
  opposite of fail-closed. Every semantic provider (OpenAI-compatible,
  Anthropic, Bedrock) now reports this as an *incomplete* pass
  (`SemanticDiagnostics.incomplete`) instead of a Go error, which degrades
  `semantic-provider` coverage exactly like a per-finding rejection
  already does — the rest of the scan, and every other semantic pass,
  comes back intact, while the assurance closure still correctly reports
  `UNKNOWN` rather than `SAFE`. New truncation detection: OpenAI's
  `finish_reason=="length"` and Anthropic/Bedrock's
  `stop_reason=="max_tokens"` are recognized explicitly, so a truncated
  response's surviving prefix is never parsed as if it were complete, even
  when it happens to look like valid JSON. Semantic Multi-Run Consensus
  now also propagates an incomplete underlying run rather than silently
  absorbing it (its zero findings simply don't contribute to the majority
  vote, but the incompleteness itself must still surface). See
  `docs/semantic-analysis.md`.

- Added `--airgap`: skil is already offline by default (every
  network-capable flag — `--osv`, `--semantic`, `--allow-remote`,
  `--transitive`, `mcp registry scan --official`, `--full` — defaults
  off), but `--airgap` turns that default posture into an enforced
  guarantee. It fails closed, before any work starts, if any
  network-capable flag is set without its offline-safe counterpart
  (`--full`; `--osv` without `--osv-offline`; `--semantic` without
  `--semantic-allow-private`; `--allow-remote`; `--transitive`;
  `--official`) — so a misconfigured script or a forgotten flag can't
  quietly reach the network in an environment that must never do so.
  Accepted by every command sharing `analysis flags` (`scan`, `scan-all`,
  `verify`, `attest`, `policy check`, `install`, `update`) and by `mcp
  registry scan`. Does not disable `--osv`/`--semantic` outright — their
  offline-safe forms (a pre-built `--osv-cache` with `--osv-offline`; a
  local model endpoint with `--semantic-allow-private`) remain available
  air-gapped. See `docs/airgap.md` for the recommended offline workflow.

- Added deterministic Derived Security Views. A bounded local preprocessing
  layer reconstructs Unicode-default-ignorable, bidi, curated confusable,
  inter-character-spacing, explicitly declared marker, Base64, hex, URL,
  escaped-string, and simple concatenation concealment. Existing deterministic
  analyzers inspect the reconstructed views; findings retain original byte-span
  provenance and transformation metadata. New view/depth/byte budgets and
  malformed explicit encodings degrade coverage and assurance instead of
  implying safety. JSON, terminal, Markdown, and HTML reports expose compact
  view evidence. See `docs/derived-security-views.md` and change record 0012.

- Extended Derived Security Views with five more reconstruction classes:
  Unicode variation selectors (supplement, U+E0100-U+E01EF), mathematical
  alphanumeric symbols (U+1D400-U+1D7FF, verified against the Unicode
  character database), fullwidth forms (U+FF01-U+FF5E plus the ideographic
  space), Braille-pattern byte decoding (runs of 4+ cells, kept only when the
  decoded bytes are printable, so genuine Braille prose is not misdecoded),
  and shell/script line-continuation joining. The last of these reconstructs
  a dangerous command deliberately fragmented across multiple lines via a
  trailing backslash into the single logical line an existing rule already
  matches — severity is preserved automatically because no new detection
  path is introduced, only reconstruction feeding the existing rule. See
  `docs/derived-security-views.md`.

- Evolved the existing transitive graph into a deterministic, fail-closed
  agentic supply-chain assurance closure. Every scan now binds required local,
  nested, dependency, agent/MCP configuration, and persistent-state surfaces;
  opt-in external descendants join the same graph. Typed `SAFE`, `UNSAFE`, and
  `UNKNOWN` states propagate descendant risk and incomplete work. Attestations
  bind the full canonical graph plus dependency/observation evidence, policy
  denies unsafe/unknown closure and budget exhaustion, verification reports
  exact node/edge drift, and runtime contracts may pin reviewed root and closure
  digests. Dependency registry parsing, Claude hooks/permissions, RAG/persistent
  state detection, reports, schemas, fixtures, and invariant tests were expanded
  with additive public fields. See `docs/assurance-closure.md` and
  `docs/changes/0011-transitive-assurance-closure.md`.

- Extended `skil discover` to five more tools: Gemini CLI
  (`~/.gemini/settings.json`), Amazon Q Developer CLI
  (`~/.aws/amazonq/mcp.json`, global only), Kiro
  (`~/.kiro/settings/mcp.json`) — all the same `mcpServers` shape already
  supported — plus two genuinely different config shapes: OpenCode
  (`~/.config/opencode/opencode.json`/`~/.opencode.json`, top-level `mcp`
  key, one command array per entry rather than a separate command/args
  pair) and Codex CLI (`~/.codex/config.toml`, TOML rather than JSON,
  `[mcp_servers.<name>]` tables — reuses the `pelletier/go-toml/v2`
  dependency already used for `pyproject.toml` parsing). Every location
  and shape was verified against that tool's own published documentation
  before writing the parser, not assumed from resemblance to an existing
  one. See `docs/local-discovery.md`.

- Added Multi-Skill Runtime Assurance (`skil compose assure <collection>
  --runtime-command executable`): verifies `skil compose`'s static
  cross-skill toxic-flow prediction (`SKIL-COMPOSE-TOXIC-FLOW`) against
  real observed runtime behavior. Every skill with its own `eval.yaml`
  runs its behavioral eval once, each against one *shared* scratch
  workspace — unlike `skil assure`/`skil eval`, which each get their own
  fresh workspace, this is the whole point: a real write from one skill
  and a real read from another can land on the same physical path. The
  resulting per-skill operation traces are correlated (a writer's
  `filesystem.write` to some path, a different skill's `filesystem.read`
  of that exact path, and that reader also making at least one
  `network.outbound` call anywhere in its own trace) and reconciled
  against `compose.Analyze`'s static prediction: `Confirmed` (a static
  finding with a matching observed flow), `StaticOnly` (predicted but not
  exercised this run — not necessarily wrong), or `RuntimeOnlyGap` (an
  observed flow with no matching static finding at all — a genuine,
  execution-confirmed gap the static model missed). New
  `internal/composeassure` package; `evaluationOptions` gained a
  `Workspace` override so a caller can share one scratch directory across
  multiple eval runs instead of each getting its own. Verified end-to-end
  against the real native OS sandbox: two real skill fixtures (a writer,
  a reader) with real `eval.yaml`s, run through the real sandboxed
  process-runtime adapter protocol, with the writer's real file write and
  the reader's real file read plus real network call to `example.com`
  correctly correlated into an observed flow.

- Added MCP Surface Lock v2 (`.skil/mcp-surface.lock.json`,
  `SKIL-MCP-012`): a separate, additive lock alongside the existing
  description-only `.skil/mcp-tools.lock.json`
  (`SKIL-MCP-005`/`SKIL-MCP-011`). Each entry is a canonical-JSON digest of
  an entire reviewed live object from `skil mcp assure`'s handshake — a
  tool's name, description, *and input schema*; a prompt's name and
  description; a resource's uri, name, and description; and the server's
  own name, version, and protocol version — not just a tool's description
  string. A rug pull that keeps a tool's description unchanged but alters
  its input schema is invisible to the description-only lock but caught
  here. Reuses `internal/signing.CanonicalJSON`, the same canonicalization
  skil's signed evidence/attestations already use. Both locks can coexist;
  `skil mcp assure` loads and compares against whichever is present (at
  least one is required), merging both sets of mismatches into its output
  (`mismatches` and the new `surface_mismatches`). Scope: `outputSchema`,
  tool `annotations`, and a resource's `mimeType` are not yet part of the
  canonical object hashed (the live-discovery client doesn't parse them
  yet) — a natural future extension once real demand for it appears.

- Added Transitive External Reference Scanning
  (`skil scan --transitive [--transitive-depth N] [--transitive-allow-prefix ...] [--transitive-deny-prefix ...]`),
  always off unless explicitly requested — a plain `skil scan` remains
  fully offline. A skill's own content can instruct an agent to fetch and
  use external content skil's static scan of the root artifact never
  sees (`SKILL.md` → "download and use: `https://.../helper.md`" →
  `helper.md` → `https://.../payload.py`); `--transitive` extracts every
  distinct `https://` reference in the artifact, follows each one subject
  to an allow/deny URL-prefix policy and a single shared budget (depth,
  hard-capped at 3; 32 distinct targets; 10 MiB combined download bytes;
  60s wall-clock time; 2 MiB per individual fetch), and recursively scans
  what it fetched with the exact same analyzer pipeline the root artifact
  went through — so a fetched payload gets the same AST/taint/dependency/
  MCP/secret/semantic analysis any ordinary file does. Every reference
  found is recorded in the new `references` field, whether followed or
  skipped (and why), building a complete inventory rather than only a list
  of what happened to get fetched. Reuses the exact same DNS-rebinding-
  resistant, redirect-disabled, private/loopback-address-rejecting HTTPS
  client the existing `--allow-remote` archive/Git loader already uses.
  Every reference is now a required closure member: child findings propagate
  to root state and unresolved, denied, failed, budget- or depth-limited
  references prevent a trusted policy result. See
  `internal/transitive` and `docs/transitive-scanning.md`.

- Added a global `AnalysisBudget`: every scan now draws from a single
  shared resource ceiling (raw bytes, expanded bytes from nested
  containers, findings, inspection events, wall time) instead of each
  analyzer/subsystem only enforcing its own local, independent bound.
  Raw and expanded byte limits are enforced before analyzer execution,
  finding and inspection ceilings stop later analyzer work with explicit
  skipped coverage, and wall time uses a context deadline. Any dimension
  exceeded raises `Status` to at least `WARN`, prevents `CLEAR`, adds an
  `analysis-budget` diagnostic, and is recorded
  per-dimension (used/limit) in the new `analysis_budget` field
  (`skil.AnalysisBudgetUsage`). Policy and closure decisions always treat an
  exceeded budget as incomplete and fail closed; `--fail-on-incomplete` also
  provides a direct CLI hard gate. Defaults are generous enough that no realistic
  skill scan hits them — this is a backstop against a pathological or
  adversarial artifact, not a routine constraint or a set of dials meant
  for daily tuning.

- Added Nested Artifact Virtualization: a ZIP-compatible container (`.zip`,
  or an Open XML document — `.docx`/`.xlsx`/`.pptx`) found as a regular
  file inside the artifact is itself bounded-expanded at load time, and
  its members are added as additional files with a provenance path
  (`report.docx!/embedded.zip!/evil.py`) — so a payload hidden inside a
  container-inside-a-container reaches the same AST/taint/dependency/
  MCP/secret/semantic analysis any ordinary file does, instead of only
  ever being visible as one opaque binary blob. Each materialized file
  records its nesting depth (`File.container_depth`) and its immediate
  parent's raw-byte digest (`File.container_parent_sha256`); the
  container itself is still scanned/reported as an ordinary opaque binary
  file exactly as before — virtualization is purely additive. A single
  shared budget bounds every container virtualized for one artifact (not
  per-container): depth 3, 1,000 total materialized members, 25 MiB total
  materialized bytes, 1 MiB per member, 100:1 compression ratio (a
  zip-bomb defense), 5s wall-clock time. Any bound reached produces a
  `nested-container` diagnostic rather than silently skipping content or
  failing the scan. See `internal/artifact/nested.go` and
  `benchmark/corpus/development/bench-027-nested-container-payload`.

- Added Ruby AST analysis (`builtin.ruby-ast`, `.rb` files): a dedicated
  tree-sitter-ruby syntax-tree analyzer, extending Tree-sitter AST coverage
  (previously Python, JavaScript, TypeScript/TSX, Bash) to a fifth
  language. `SKIL-RB-001` (dynamic execution: `eval`, `instance_eval`,
  `class_eval`, `module_eval`), `SKIL-RB-002` (process execution: `system`,
  `exec`, backtick/`%x{}` literals, `IO.popen`, `Open3`), `SKIL-RB-003`
  (unsafe deserialization: `Marshal.load`/`.restore`, unsafe
  `YAML`/`Psych.load`), and `SKIL-RB-004` (reflective dispatch: `send`/
  `__send__`/`public_send` with a non-literal method-name argument — a
  literal symbol/string argument is not flagged, since that's just an
  alternate literal-call syntax, not actual reflection). Reuses the
  existing `SKIL-NET-001`/`SKIL-SEC-001` vocabulary for network egress
  (`Net::HTTP`, open-uri, HTTParty) and environment/secret reads (`ENV[]`,
  `ENV.fetch`), consistent with how those same controls already apply
  across every other language, so capability verification treats a Ruby
  finding's declared capability the same way it already treats every other
  language's. Deliberately proportionate scope for an on-demand additional
  language: unlike `PythonAST`, it does not track import aliases or
  reflective variables, resolving only literal call targets directly from
  the syntax tree. See
  `benchmark/corpus/development/bench-026-ruby-dynamic-execution`.

- Added Semantic Multi-Run Consensus (`--semantic-runs N`, default `1`, a
  pure pass-through at no extra cost): repeats every model-backed semantic
  pass `N` independent times and keeps a finding only when a strict
  majority of the `N` runs agree on it (same rule, same location) —
  a single model call is inherently sampling-noise-prone, and a finding
  only a minority of runs reported is dropped entirely rather than
  down-weighted. A kept finding's confidence is rescaled by its agreement
  ratio, with the exact tally recorded in its evidence
  (`consensus_runs`/`consensus_total`). The aggregation itself is a pure,
  deterministic count over already-returned results — no additional model
  call — so the "was this finding kept" decision stays as explainable and
  reproducible as every other rule, even though the underlying per-run
  model calls aren't. Implemented as `internal/provider/consensus`, a
  decorator around any `skil.SemanticProvider`, so it applies uniformly to
  every semantic-provider backend without analyzer-level changes. See
  `docs/semantic-analysis.md`.

- Added `skil discover [--home dir] [--format terminal|json]`: an
  inventory of AI-agent skill and MCP-server components already installed
  on the local machine, in the well-known per-tool locations Claude Code,
  Claude Desktop, Cursor, VS Code, and Windsurf use — a different question
  from `scan-all`'s "every skill inside a directory I already pointed you
  at". Read-only and never executes anything: skill-tree locations are
  walked for `SKILL.md` (reading only far enough to extract a display
  name), and MCP-config locations are parsed as JSON to extract each
  declared server's name/command/args — the operator reviews the inventory
  and explicitly runs `skil scan` or `skil mcp assure` on whatever they
  choose to analyze. A missing location or a malformed config file is
  reported as absent, not a hard failure, so one bad file never hides
  everything else found. See `docs/local-discovery.md`.

- Added an official GitHub Action (`action.yml`, `uses: domehahn/skil@...`)
  and pre-commit hooks (`.pre-commit-hooks.yaml`: `skil-lint`,
  `skil-lint-all`, `skil-scan`). The action downloads the release archive
  matching the runner's OS/arch, verifies it against both its GitHub
  Artifact Attestation (build provenance) and its published checksum
  before running it, runs `skil scan`/`scan-all` with SARIF output,
  uploads results to GitHub code scanning, and fails the step on skil's own
  gate failure (each independently configurable). The pre-commit hooks use
  `language: golang`, building skil from the exact pinned `rev` rather than
  trusting a separately distributed binary. See
  `docs/ci-integration.md`. Verified end-to-end in CI (`action-self-test`
  job) on Linux, macOS, and Windows against both a clean and a malicious
  fixture, including that `fail-on-findings` actually fails the step.

- Added Deterministic Threat-Chain Correlation: every scan now runs a
  fixed, reviewable catalog of named attack patterns over its own already-
  computed findings and capability observations — each pattern a specific
  combination of existing rule IDs that must *all* independently fire in
  the same skill. `SKIL-CHAIN-INJECT-EXEC` (a hidden/encoded instruction
  plus a confirmed taint flow to an execution sink), `SKIL-CHAIN-SUPPLY-
  CHAIN-COMPROMISE` (a mutable/unpinned dependency or MCP tool identity
  plus a suspicious or malicious dependency), `SKIL-CHAIN-DECEPTIVE-
  MULTIAGENT` (false-identity/false-memory instructions plus unvalidated
  cross-agent output forwarding), and `SKIL-CHAIN-DECEPTIVE-CREDENTIAL-
  HARVEST` (Unicode-deceptive presentation plus a credential/secret
  collection finding). Each is deterministic and fully explainable — no
  semantic/ML scoring — with evidence listing exactly which constituent
  findings satisfied it. This is the intra-skill counterpart to `skil
  compose`'s cross-skill capability correlation. See
  `benchmark/corpus/development/bench-025-threat-chain-supply-chain-compromise`.

- Added `skil mcp assure <skill> --runtime-command executable`: Dynamic MCP
  Assurance. Launches the operator-supplied MCP server command inside skil's
  existing sandboxed isolation (the same one `skil assure` uses; skil never
  executes an artifact-declared command on its own), performs the real
  `initialize`/`notifications/initialized`/`tools/list`/`prompts/list`/
  `resources/list` JSON-RPC-over-stdio handshake, and compares what the
  server actually declares live against `.skil/mcp-tools.lock.json`. Flags
  `SKIL-MCP-011` for any tool whose live description hashes to something
  other than its locked digest, or that the server exposes without ever
  having been declared in the lock — a rug pull confirmed by execution, not
  just static manifest parsing, which cannot see a server present one
  description in a file and a different one over the wire. Every request
  is timeout-bounded and every response frame size-bounded, so a hung or
  oversized-response server fails closed. Required a new
  `internal/eval.Session`/`StreamingIsolationProvider` streaming-stdio
  extension to skil's native isolation layer (darwin `sandbox-exec`, Linux
  `bwrap`, Windows AppContainer), alongside the existing one-shot
  `IsolationProvider.Run`, since a multi-round-trip protocol handshake
  doesn't fit Run's fixed-stdin-in/drain-stdout-at-exit model.

- Added `skil compose <collection>`: scans every skill in a collection
  individually, then correlates their capability observations across
  skills for combinations that are only a risk in composition — a skill
  with credential/secret access that writes a resource a *different*
  skill with network egress reads. Emits `SKIL-COMPOSE-TOXIC-FLOW`
  (CRITICAL) per linked pair, a signal no single skill's own scan can
  express since each only observes its own capabilities.

- Added a `.pyc` compiled-Python-bytecode analyzer: decodes the PEP 552
  header (Python version, invalidation mode), correlates each `.pyc` with
  an accompanying `.py` source in the same artifact when present, and
  flags `SKIL-PYC-SOURCE-MISMATCH` when a timestamp-based header's
  recorded source size doesn't match that source's actual byte length —
  the case of a `.pyc` shipped next to a `.py` it wasn't compiled from. A
  `.pyc` with no accompanying source is `opaque` in the analyzability
  ledger; one with source present is `partial`.

- Added an analyzability model, distinct from inspection completeness:
  each scan now reports, per file, whether its content was actually
  visible to analysis (`full`/`partial`/`opaque`) rather than just
  whether every applicable analyzer ran. A recognized executable/archive
  format gets its kind recorded (`binary_kind`); policies can enforce
  `minimum_analyzability` and `deny_opaque_executable_content`.

- Added charset-smuggling defense: content encoded as UTF-16 (with or
  without a byte-order mark) or UTF-8-with-BOM is now detected and
  transcoded to canonical UTF-8 once, at artifact load time, before any
  analyzer runs. Previously, every "text"-scoped analyzer determined
  applicability via a check that rejected any content with embedded NUL
  bytes — which UTF-16 text is full of — so a prompt-injection payload
  saved as UTF-16 reached zero rules and scanned clean at 100% inspection
  completeness (a genuinely misleading result, not just a silent skip:
  the file was marked as inspected, not out-of-scope). The detected
  encoding is recorded on each file (`skil.File.Encoding`) and surfaced
  in both the JSON and terminal reports, so the transcoding decision is
  itself evidence, not a hidden step. Binary content round-trips
  completely unchanged. See `benchmark/corpus/development/bench-023-utf16-charset-smuggling`.
- Fixed `SKIL-BOUNDARY-MCP-CONFIG` false-positiving on a skill reading and
  summarizing its own declared `mcp.json` for the user, indistinguishable
  from reading another agent's MCP configuration (#35). Added negative-
  context guard support to `internal/analyzer.Boundary` (previously unused
  by any boundary rule) for this.
- Fixed the remaining wide-whitespace mutation bypasses in
  `internal/analyzer/pattern.go`'s text rules (a contributor's PR fixed
  three rule IDs; this closes the same class across the rest of the
  file's multi-word phrases) and promoted wide-whitespace to a hard
  per-rule invariant in `TestMutationRobustnessOfTextRules`, alongside
  case mutations.

## 0.2.0 - 2026-08-21

- Fixed the workspace/artifact tool path-confinement check accepting
  POSIX-style rooted paths (e.g. `/tmp/escape`) as ordinary relative paths
  on Windows: `filepath.IsAbs` alone doesn't catch them there, since it
  requires a drive letter to consider a path absolute on that platform.
  Also fixed two Windows-only false test failures caused by
  `\`-vs-`/` path-separator mismatches, and pinned line endings to LF via
  `.gitattributes` so content-hash-sensitive fixtures and generated-doc
  comparisons stay byte-identical across platforms. Found and fixed while
  cutting this release's first real cross-platform CI run.
- Added a shared optional-analyzer pipeline for scan, verification,
  attestation, policy evaluation, and installation.
- Added common manifest/lock dependency inventory and deterministic SPDX 2.3
  SBOM output, plus exact Go-binary SBOMs from embedded build information.
- Added digest-guarded transactional update and uninstall operations.
- Added Linux hard-memory isolation, required native-sandbox CI, dependency
  vulnerability CI, native release builds, checksums, and OIDC attestations.
- Added a host-mediated multi-step tool gateway, Windows AppContainer/Job
  isolation, live native-OSV evidence, and release-attestation verification.
- Added canonical package validation, deterministic archives, atomic local
  installation, and `agent-skills.lock`.
- Added built-in Ed25519 signing and cryptographic policy verification for
  attestations, SLSA-v1 provenance, and external scanner evidence.
- Added concrete allowlist comparison, least-privilege warnings, complete
  behavioral assertion enforcement, and a host runtime capability gateway.
- Changed attestation/evidence-bundle/package-statement signing to sign a
  canonical JSON form (recursively key-sorted, exact-precision numeric
  literals) instead of Go's struct-declaration-order marshal, so that
  external verifiers (e.g. `skpm`, `SkillForge`) can independently validate
  a skil-produced signature from the wire JSON alone, without depending on
  skil's Go types. This changes the signed byte sequence for these types;
  signatures produced by earlier builds will not verify against this
  version and vice versa.

## 0.1.0 - 2026-07-28

- Initial Go release with secure artifact loading, static analysis, contracts,
  verification, policies, SARIF, baselines, behavioral evals, and attestations.
- Added Tree-sitter Python AST analysis, live OSV lookup, trusted-source YARA
  scanning, and a hardened OpenAI-compatible semantic provider.
