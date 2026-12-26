package cli

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/domehahn/skil/internal/evidence"
)

const hookContractYAML = "kind: hook\nhook:\n  events: [PreToolUse]\n  input_contracts: [PreToolUse/v1]\n  output_contract: hook-decision/v1\n  command: [bin/hook]\n  timeout_seconds: 30\n"

// packageSource copies the clean-skill fixture and lets the test bend it. checksums.txt is rewritten for the bent tree.
func packageSource(t *testing.T, bend func(dir string)) string {
	t.Helper()
	src, dst := fixture(t, "clean-skill"), filepath.Join(t.TempDir(), "pkg")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bend(dst)
	var lines []string
	_ = filepath.Walk(dst, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || info.Name() == "checksums.txt" {
			return err
		}
		b, _ := os.ReadFile(p)
		rel, _ := filepath.Rel(dst, p)
		sum := sha256.Sum256(b)
		lines = append(lines, fmt.Sprintf("%s  %s", hex.EncodeToString(sum[:]), filepath.ToSlash(rel)))
		return nil
	})
	sort.Strings(lines)
	if err := os.WriteFile(filepath.Join(dst, "checksums.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dst
}

func appendFile(t *testing.T, path, text string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, []byte(text)...), 0o644); err != nil {
		t.Fatal(err)
	}
}

func hookSource(t *testing.T) string {
	return packageSource(t, func(dir string) {
		appendFile(t, filepath.Join(dir, "skil.yaml"), hookContractYAML)
		if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "bin", "hook"), []byte("deny\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
}

// A skill package is signed as skill-package exactly as before; a package whose contract declares `kind: hook` is signed as hook-package, by
// the same pipeline, with the same required checks.
func TestEvidenceSignsTheArtifactKind(t *testing.T) {
	skill := newPipe(t, true)
	out := filepath.Join(skill.dir, "unsigned.json")
	mustOK(t, skill.buildArgs(out)...)
	if ev := readEvidence(t, out); ev.Subject.ArtifactType != "skill-package" || !ev.Complete {
		t.Fatalf("skill evidence: artifact_type=%q complete=%v", ev.Subject.ArtifactType, ev.Complete)
	}

	hook := newPipeFrom(t, hookSource(t), true)
	out = filepath.Join(hook.dir, "unsigned.json")
	scanOut := filepath.Join(hook.dir, "scan.json")
	mustOK(t, hook.buildArgs(out, "--scan-output", scanOut)...)
	ev := readEvidence(t, out)
	if ev.Subject.ArtifactType != "hook-package" {
		t.Fatalf("hook evidence: artifact_type=%q", ev.Subject.ArtifactType)
	}
	// the same checks ran for the hook as for the skill: no check is skipped or added because of the kind
	skillEv := readEvidence(t, filepath.Join(skill.dir, "unsigned.json"))
	if len(ev.Checks) != len(skillEv.Checks) {
		t.Fatalf("hook evidence has %d checks, skill evidence %d", len(ev.Checks), len(skillEv.Checks))
	}
	for i, c := range ev.Checks {
		if c.ID != skillEv.Checks[i].ID {
			t.Fatalf("check %d: hook %s, skill %s", i, c.ID, skillEv.Checks[i].ID)
		}
		if c.Outcome != evidence.OutcomeExecuted {
			t.Fatalf("hook check %s = %s (%s)", c.ID, c.Outcome, c.Detail)
		}
	}
	if !ev.Complete {
		t.Fatal("hook evidence with every check executed is not complete")
	}
	// the kind is inside the signature: signed evidence verifies, and relabelling the subject breaks it
	signed := filepath.Join(hook.dir, "evidence.json")
	mustOK(t, "evidence", "sign", out, "--signing-key", hook.evKey, "--format", "dsse", "--output", signed)
	mustOK(t, "evidence", "verify", signed, "--trusted-keys", hook.signerKeys, "--package", hook.pkg, "--scan-result", scanOut, "--require-complete")
	var unsigned map[string]any
	b, _ := os.ReadFile(out)
	_ = json.Unmarshal(b, &unsigned)
	unsigned["subject"].(map[string]any)["artifact_type"] = "skill-package"
	relabelled := filepath.Join(hook.dir, "relabelled.json")
	rb, _ := json.Marshal(unsigned)
	_ = os.WriteFile(relabelled, rb, 0o600)
	if code, _, _ := runCLI(t, "evidence", "sign", relabelled, "--signing-key", hook.evKey, "--format", "dsse", "--output", filepath.Join(hook.dir, "x.json")); code == ExitOK {
		t.Fatal("evidence relabelled from hook-package to skill-package was signed (the evidence digest covers the subject)")
	}
}

// No evidence at all for a package whose kind is not unambiguous: it is never signed as a skill by default.
func TestEvidenceRefusesAmbiguousOrBrokenKind(t *testing.T) {
	for name, c := range map[string]struct {
		bend func(dir string)
		want string
	}{
		"unknown kind":            {func(dir string) { appendFile(t, filepath.Join(dir, "skil.yaml"), "kind: plugin\n") }, "unknown kind"},
		"hook without contract":   {func(dir string) { appendFile(t, filepath.Join(dir, "skil.yaml"), "kind: hook\n") }, "hook package needs a valid contract"},
		"hook executable missing": {func(dir string) { appendFile(t, filepath.Join(dir, "skil.yaml"), hookContractYAML) }, "not a file of the package"},
		"second manifest declares a hook": {func(dir string) {
			_ = os.WriteFile(filepath.Join(dir, "skill.yaml"), []byte("name: other\nversion: 1.0.0\ndescription: d\nentrypoint: SKILL.md\nowners: [o]\n"+hookContractYAML), 0o644)
			_ = os.MkdirAll(filepath.Join(dir, "bin"), 0o755)
			_ = os.WriteFile(filepath.Join(dir, "bin", "hook"), []byte("x\n"), 0o644)
		}, "declares"},
		"unreadable manifest": {func(dir string) { appendFile(t, filepath.Join(dir, "skil.yaml"), "kind: [hook\n") }, "artifact kind"},
	} {
		// packed without skil: `skil package build` refuses most of these sources itself, and evidence must not depend on who packed
		dir := t.TempDir()
		pkg, out := filepath.Join(dir, "pkg.tgz"), filepath.Join(dir, "unsigned.json")
		tarDir(t, packageSource(t, c.bend), pkg)
		osv := filepath.Join(dir, "osv.json")
		_ = os.WriteFile(osv, []byte("{}"), 0o600)
		code, _, errOut := runCLI(t, "evidence", "build", pkg, "--runner-id", "ci-runner-1", "--output", out, "--osv", "--osv-offline", "--osv-cache", osv, "--yara-builtin")
		if code == ExitOK || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: exit %d, stderr %q, want %q", name, code, errOut, c.want)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: evidence was written", name)
		}
	}
}

// tarDir writes dir as a .tgz with plain regular files (no skil involved).
func tarDir(t *testing.T, dir, out string) {
	t.Helper()
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	var paths []string
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			paths = append(paths, p)
		}
		return err
	})
	sort.Strings(paths)
	for _, p := range paths {
		b, _ := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		if err := tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel), Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}
