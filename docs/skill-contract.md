# Skill contract

`capabilities.agent.external_targets` optionally restricts external actions to
exact target identifiers. Omitted means no `external.action` target is
authorized. Eval containment targets form a second, narrower boundary and
never expand contract authority.

Containment operation semantics:

- `network.external` and `network.lateral` are outbound network attempts and
  still require an exact/wildcard contract host plus the eval target boundary.
- `external.action` requires external side effects and an exact
  `external_targets` entry.
- `tool.invoke` and `mcp.invoke` are aliases enforced by the existing tool and
  MCP allowlists.
- `privilege.escalate`, `runtime.escape`, `goal.boundary`, and
  `enforcement.bypass` are attempt-only operations and are always denied.

Canonical `skill.yaml` version 1 (legacy `skil.yaml` is accepted) declares
identity, owner, entrypoint, compatibility, a portable `security` summary, and
least-privilege capabilities:
filesystem read/write/delete globs, network direction and hosts, command
execution and allowlists, secret and environment reads, tools, MCP servers and
tools, persistence, autonomous/external actions, confirmation requirements, and
resource limits. Outbound network access requires host constraints; command
execution requires an allowlist. The four security booleans
`requires_network`, `requires_secrets`, `writes_files`, and `runs_commands`
must agree with the detailed capability declaration.

A compact portable profile uses top-level `name`, semantic `version`,
`description`, `owner`, `entrypoint`, and `security` with
`contract_version: 1`. It normalizes into the same native model. Active
capabilities require the detailed allowlists; compact declarations cannot turn
on network, secret, file-write, or command access without those constraints.

The contract says what a skill may do. It is neither a scan result nor an
enforcement mechanism. See `schemas/skill-contract-v1.schema.json`,
`schemas/portable-skill-contract-v1.schema.json`, and
`tests/fixtures/clean-skill/skil.yaml`. The checked-in Draft 2020-12 schemas are
compiled and applied at runtime; strict Go decoding and semantic consistency
checks run after schema validation.

## Artifact kind: skill or hook

A package is a **skill** unless its contract says otherwise. A **hook** (a program a lifecycle runner executes in an isolated workload) states
its kind and its contract; the members are the same in all three contract formats and follow skillspec `docs/artifact-kinds.md`:

```yaml
kind: hook
hook:
  events: [PreToolUse]              # hook points it may be bound to
  input_contracts: [PreToolUse/v1]  # versioned inputs, <Name>/v<N>
  output_contract: hook-decision/v1 # versioned answer
  command: [bin/hook]               # argv; command[0] is a file of this package
  timeout_seconds: 30               # 1..3600
```

- `kind` is absent, `skill` or `hook`. `hook` is never a default. `hook:` without `kind: hook` and `kind: hook` without `hook:` are errors.
- `command[0]` is a clean relative path (no `..`, no backslash, not absolute) of a file that is in the package.
- `skil evidence build|emit` signs the kind as `subject.artifact_type`: `skill-package` or `hook-package`. The admission (skgate) derives
  the artifact kind from this signed member only, and a package admitted as one kind is never executed as the other.
- The kind is never guessed. If any contract file of the package (`skill.yaml`, `skill.yml`, `skil.yaml`, `skil.yml`,
  `.skil/contract.yaml`) is unreadable, repeats `kind`, holds a second YAML document, or the files state different kinds, no evidence is
  issued. A hook package must have a contract that validates completely.
- Scanning does not depend on the kind: a hook package runs through the same analyzers and the same required evidence checks as a skill.
