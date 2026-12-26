package contracts

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/domehahn/skil/pkg/skil"
	"gopkg.in/yaml.v3"
)

// Artifact kinds (skillspec docs/artifact-kinds.md). A package is a skill unless its contract says `kind: hook`; a hook is never a default and
// never a guess. Everything here fails closed: a contract whose kind cannot be read unambiguously is an error, not a skill.

var (
	hookEventRE    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:[.-][A-Za-z0-9]+)*$`)
	hookContractRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.-]*/v[1-9][0-9]*$`)
)

const (
	maxHookEvents    = 32
	maxHookContracts = 32
	maxHookArgs      = 32
	maxHookTimeout   = 3600
)

// ValidateKind checks the kind of a contract and, for a hook, the hook contract. The JSON Schemas state the same rules; this is the check for
// contracts that are built in code and the single place the rules live in Go.
func ValidateKind(c skil.SkillContract) error {
	switch c.Kind {
	case "", skil.KindSkill:
		if c.Hook != nil {
			return errors.New("hook contract present but kind is not hook: a hook package states `kind: hook`")
		}
		return nil
	case skil.KindHook:
	default:
		return fmt.Errorf("unknown kind %q (want skill or hook)", c.Kind)
	}
	h := c.Hook
	if h == nil {
		return errors.New("kind hook requires the hook contract (hook: events, input_contracts, output_contract, command, timeout_seconds)")
	}
	if err := uniqueMatching("hook.events", h.Events, hookEventRE, maxHookEvents, 64); err != nil {
		return err
	}
	if err := uniqueMatching("hook.input_contracts", h.InputContracts, hookContractRE, maxHookContracts, 96); err != nil {
		return err
	}
	if len(h.OutputContract) > 96 || !hookContractRE.MatchString(h.OutputContract) {
		return fmt.Errorf("hook.output_contract %q must be <Name>/v<N>", h.OutputContract)
	}
	if len(h.Command) == 0 || len(h.Command) > maxHookArgs {
		return fmt.Errorf("hook.command must have 1..%d entries", maxHookArgs)
	}
	for _, a := range h.Command {
		if a == "" || len(a) > 256 || strings.ContainsRune(a, 0) {
			return errors.New("hook.command entries must be non-empty strings of at most 256 bytes")
		}
	}
	if err := validHookExecutablePath(h.Command[0]); err != nil {
		return err
	}
	if h.TimeoutSeconds < 1 || h.TimeoutSeconds > maxHookTimeout {
		return fmt.Errorf("hook.timeout_seconds must be within 1..%d", maxHookTimeout)
	}
	return nil
}

func uniqueMatching(what string, values []string, re *regexp.Regexp, maxItems, maxLen int) error {
	if len(values) == 0 || len(values) > maxItems {
		return fmt.Errorf("%s must have 1..%d entries", what, maxItems)
	}
	seen := map[string]bool{}
	for _, v := range values {
		if len(v) > maxLen || !re.MatchString(v) {
			return fmt.Errorf("%s entry %q is malformed", what, v)
		}
		if seen[v] {
			return fmt.Errorf("%s lists %q twice", what, v)
		}
		seen[v] = true
	}
	return nil
}

// validHookExecutablePath: command[0] is the relative, clean, slash-separated path of a file of the package.
func validHookExecutablePath(p string) error {
	switch {
	case strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "/") || filepath.IsAbs(p) || (len(p) > 1 && p[1] == ':'):
		return fmt.Errorf("hook.command[0] %q must be a relative path inside the package", p)
	case path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../"):
		return fmt.Errorf("hook.command[0] %q must be a clean relative path without `..` or `.` segments", p)
	}
	return nil
}

// ValidateHookFiles checks what a contract alone cannot: the executable a hook names is a file of this very package.
func ValidateHookFiles(c skil.SkillContract, artifact skil.Artifact) error {
	if c.ArtifactKind() != skil.KindHook || c.Hook == nil || len(c.Hook.Command) == 0 {
		return nil
	}
	for _, f := range artifact.Files {
		if filepath.ToSlash(f.Path) == c.Hook.Command[0] {
			return nil
		}
	}
	return fmt.Errorf("hook.command[0] %q is not a file of the package", c.Hook.Command[0])
}

// DeclaredKind returns the artifact kind the package declares, independently of whether its contract is otherwise acceptable. It is what the
// evidence pipeline signs as subject.artifact_type, so it never falls back:
//
//   - no contract file: a skill;
//   - every contract file of the package (skill.yaml, skill.yml, skil.yaml, skil.yml, .skil/contract.yaml, compared case-insensitively) must be
//     readable YAML with a mapping at the top and must state the same kind, whichever file a consumer reads;
//   - `kind` is absent, `skill` or `hook`; anything else is an error;
//   - a hook must have a contract that validates completely (Find), including the executable it names.
func DeclaredKind(artifact skil.Artifact) (string, error) {
	kind, seen := "", ""
	for _, file := range artifact.Files {
		if !isContractName(file.Path) {
			continue
		}
		k, err := kindOfDocument(file.Data)
		if err != nil {
			return "", fmt.Errorf("artifact kind: %s: %w", file.Path, err)
		}
		if seen != "" && k != kind {
			return "", fmt.Errorf("artifact kind: %s declares %s but %s declares %s", seen, kind, file.Path, k)
		}
		kind, seen = k, file.Path
	}
	if seen == "" {
		return skil.KindSkill, nil
	}
	if kind == skil.KindHook {
		contract, p, err := Find(artifact)
		if err != nil {
			return "", fmt.Errorf("artifact kind: a hook package needs a valid contract: %w", err)
		}
		if contract.ArtifactKind() != skil.KindHook {
			return "", fmt.Errorf("artifact kind: %s does not carry the hook contract another manifest of the package declares", p)
		}
	}
	return kind, nil
}

func isContractName(p string) bool {
	for _, name := range names {
		if strings.EqualFold(filepath.ToSlash(p), name) {
			return true
		}
	}
	return false
}

// kindOfDocument reads the top-level `kind` with the YAML parser the contract is parsed with (duplicate keys are a parse error there).
func kindOfDocument(data []byte) (string, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return "", fmt.Errorf("unreadable contract: %w", err)
	}
	var second yaml.Node
	if err := dec.Decode(&second); err == nil {
		return "", errors.New("the contract holds more than one YAML document")
	}
	var shape map[string]yaml.Node
	if err := doc.Decode(&shape); err != nil {
		return "", fmt.Errorf("the contract is not a mapping: %w", err)
	}
	node, ok := shape["kind"]
	if !ok {
		return skil.KindSkill, nil
	}
	if node.Kind != yaml.ScalarNode || (node.Tag != "!!str" && node.Tag != "") {
		return "", errors.New("kind must be a plain string")
	}
	switch node.Value {
	case skil.KindSkill, skil.KindHook:
		return node.Value, nil
	}
	return "", fmt.Errorf("unknown kind %q (want skill or hook)", node.Value)
}

// ArtifactTypeOf is the subject.artifact_type the evidence of a package of this kind is signed with.
func ArtifactTypeOf(kind string) (string, error) {
	switch kind {
	case skil.KindSkill:
		return skil.ArtifactTypeSkillPackage, nil
	case skil.KindHook:
		return skil.ArtifactTypeHookPackage, nil
	}
	return "", fmt.Errorf("unknown artifact kind %q", kind)
}
