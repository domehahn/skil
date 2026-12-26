package contracts

import (
	"strings"
	"testing"

	"github.com/domehahn/skil/pkg/skil"
)

const universalHook = `name: guard
version: 1.0.0
description: Denies a tool call below a protected path.
entrypoint: SKILL.md
owners: [platform-security]
kind: hook
hook:
  events: [PreToolUse]
  input_contracts: [PreToolUse/v1]
  output_contract: hook-decision/v1
  command: [bin/hook, --strict]
  timeout_seconds: 30
`

const portableSkill = `contract_version: 1
name: reader
version: 1.0.0
description: Reads documentation.
owner: platform
entrypoint: SKILL.md
security: {requires_network: false, requires_secrets: false, writes_files: false, runs_commands: false}
`

func art(files map[string]string) skil.Artifact {
	a := skil.Artifact{}
	for p, d := range files {
		a.Files = append(a.Files, skil.File{Path: p, Data: []byte(d)})
	}
	return a
}

func TestHookContractParsesInEveryFormat(t *testing.T) {
	hookBlock := "kind: hook\nhook:\n  events: [PreToolUse]\n  input_contracts: [PreToolUse/v1]\n  output_contract: hook-decision/v1\n  command: [bin/hook]\n  timeout_seconds: 30\n"
	native := "version: 1\nskill:\n  name: guard\n  description: d\ncapabilities:\n  filesystem: {read: [], write: [], delete: []}\n  network: {inbound: false, outbound: false, hosts: []}\n  commands: {execute: false, allow: []}\n  secrets: {read: [], expose: false}\n  environment: {read: []}\n  tools: {allow: [], deny: []}\n  mcp: {servers: [], tools: []}\n  persistence: false\n  agent: {autonomous_actions: false, external_side_effects: false, confirm_destructive: true, confirm_external: true}\n"
	for name, doc := range map[string]string{"universal": universalHook, "portable": portableSkill + hookBlock, "native": native + hookBlock} {
		c, _, err := ParseWithFormat([]byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.ArtifactKind() != skil.KindHook || c.Hook == nil || c.Hook.Command[0] != "bin/hook" || c.Hook.TimeoutSeconds != 30 {
			t.Fatalf("%s: %+v", name, c)
		}
	}
	// a skill contract is a skill, with or without the explicit member
	for _, doc := range []string{portableSkill, portableSkill + "kind: skill\n"} {
		c, err := Parse([]byte(doc))
		if err != nil || c.ArtifactKind() != skil.KindSkill || c.Hook != nil {
			t.Fatalf("skill contract: %v %+v", err, c)
		}
	}
}

func TestKindConfusionInContractIsRefused(t *testing.T) {
	replace := func(old, new string) string {
		if !strings.Contains(universalHook, old) {
			t.Fatalf("fixture has no %q", old)
		}
		return strings.Replace(universalHook, old, new, 1)
	}
	for name, doc := range map[string]string{
		"hook contract without kind":      replace("kind: hook\n", ""),
		"hook contract with kind skill":   replace("kind: hook\n", "kind: skill\n"),
		"kind hook without contract":      portableSkill + "kind: hook\n",
		"unknown kind":                    portableSkill + "kind: plugin\n",
		"kind in upper case":              portableSkill + "kind: Hook\n",
		"no events":                       replace("events: [PreToolUse]", "events: []"),
		"duplicate event":                 replace("events: [PreToolUse]", "events: [PreToolUse, PreToolUse]"),
		"malformed event":                 replace("events: [PreToolUse]", "events: ['pre tool']"),
		"unversioned input contract":      replace("input_contracts: [PreToolUse/v1]", "input_contracts: [PreToolUse]"),
		"unversioned output contract":     replace("output_contract: hook-decision/v1", "output_contract: hook-decision"),
		"absolute executable":             replace("command: [bin/hook, --strict]", "command: [/bin/sh, -c, id]"),
		"escaping executable":             replace("command: [bin/hook, --strict]", "command: [../outside]"),
		"unclean executable":              replace("command: [bin/hook, --strict]", "command: [bin/../bin/hook]"),
		"backslash executable":            replace("command: [bin/hook, --strict]", `command: ['bin\hook']`),
		"empty command":                   replace("command: [bin/hook, --strict]", "command: []"),
		"timeout zero":                    replace("timeout_seconds: 30", "timeout_seconds: 0"),
		"timeout beyond an hour":          replace("timeout_seconds: 30", "timeout_seconds: 3601"),
		"unknown member in hook contract": replace("  timeout_seconds: 30\n", "  timeout_seconds: 30\n  network: true\n"),
		"missing timeout":                 replace("  timeout_seconds: 30\n", ""),
	} {
		if c, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted as %s", name, c.ArtifactKind())
		}
	}
	// the Go check agrees with the schema for contracts built in code
	for name, c := range map[string]skil.SkillContract{
		"hook without kind": {Hook: &skil.HookContract{}},
		"kind without hook": {Kind: skil.KindHook},
		"unknown":           {Kind: "plugin"},
		"absolute": {Kind: skil.KindHook, Hook: &skil.HookContract{Events: []string{"E"}, InputContracts: []string{"E/v1"}, OutputContract: "o/v1",
			Command: []string{"/bin/sh"}, TimeoutSeconds: 1}},
	} {
		if err := ValidateKind(c); err == nil {
			t.Errorf("ValidateKind %s: accepted", name)
		}
	}
}

func TestDeclaredKind(t *testing.T) {
	hook := map[string]string{"skill.yaml": universalHook, "bin/hook": "#!/bin/sh\n", "SKILL.md": "# guard\n"}
	if k, err := DeclaredKind(art(hook)); err != nil || k != skil.KindHook {
		t.Fatalf("hook package: %q %v", k, err)
	}
	if k, err := DeclaredKind(art(map[string]string{"skill.yaml": portableSkill})); err != nil || k != skil.KindSkill {
		t.Fatalf("skill package: %q %v", k, err)
	}
	if k, err := DeclaredKind(art(map[string]string{"SKILL.md": "# s\n"})); err != nil || k != skil.KindSkill {
		t.Fatalf("package without contract: %q %v", k, err)
	}
	// a skill contract that is otherwise invalid is still unambiguously a skill (the scan reports the contract problem)
	if k, err := DeclaredKind(art(map[string]string{"skill.yaml": "name: x\nlicense: MIT\nunknown_member: 1\n"})); err != nil || k != skil.KindSkill {
		t.Fatalf("invalid skill contract: %q %v", k, err)
	}
	for name, files := range map[string]map[string]string{
		"unknown kind":                         {"skill.yaml": portableSkill + "kind: plugin\n"},
		"kind twice":                           {"skill.yaml": portableSkill + "kind: skill\nkind: hook\n"},
		"unreadable contract":                  {"skill.yaml": "kind: hook\n  bad: [indent\n"},
		"contract is a list":                   {"skill.yaml": "- kind: hook\n"},
		"two documents":                        {"skill.yaml": portableSkill + "---\nkind: hook\n"},
		"kind is not a string":                 {"skill.yaml": portableSkill + "kind: [hook]\n"},
		"hook without contract":                {"skill.yaml": portableSkill + "kind: hook\n"},
		"hook executable not in the package":   {"skill.yaml": universalHook, "SKILL.md": "# guard\n"},
		"two manifests disagree":               {"skill.yaml": portableSkill, "skil.yaml": universalHook, "bin/hook": "x"},
		"two manifests disagree, case variant": {"skill.yaml": portableSkill, ".skil/contract.yaml": universalHook, "bin/hook": "x"},
		"hook in a secondary manifest only":    {"skil.yml": universalHook, "skill.yaml": portableSkill + "kind: skill\n", "bin/hook": "x"},
		"merged kind":                          {"skill.yaml": "base: &b {kind: hook}\n<<: *b\nname: x\n"},
	} {
		if k, err := DeclaredKind(art(files)); err == nil {
			t.Errorf("%s: kind %q without an error", name, k)
		}
	}
}

func TestFindBindsTheHookExecutableToThePackage(t *testing.T) {
	if _, _, err := Find(art(map[string]string{"skill.yaml": universalHook, "bin/hook": "#!/bin/sh\n"})); err != nil {
		t.Fatalf("hook with its executable: %v", err)
	}
	if _, _, err := Find(art(map[string]string{"skill.yaml": universalHook, "bin/other": "#!/bin/sh\n"})); err == nil || !strings.Contains(err.Error(), "not a file of the package") {
		t.Fatalf("hook without its executable: %v", err)
	}
}

func TestArtifactTypeOf(t *testing.T) {
	if v, err := ArtifactTypeOf(skil.KindSkill); err != nil || v != "skill-package" {
		t.Fatal(v, err)
	}
	if v, err := ArtifactTypeOf(skil.KindHook); err != nil || v != "hook-package" {
		t.Fatal(v, err)
	}
	if _, err := ArtifactTypeOf(""); err == nil {
		t.Fatal("empty kind mapped to an artifact type")
	}
}
