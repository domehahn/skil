package cli

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/schemas"
)

// WP10: the signed evidence carries the skill declaration (namespace, license, declared capabilities, harnesses, roles) and the per-skill BOM
// (file list + digests + verified upstream commit), and `evidence verify --package` checks the BOM against the package.
func TestEvidenceCarriesSignedDeclarationAndSBOM(t *testing.T) {
	p := newPipe(t, true)
	unsigned, signed := filepath.Join(p.dir, "u.json"), filepath.Join(p.dir, "s.json")
	mustOK(t, p.buildArgs(unsigned, "--namespace", "acme", "--allowed-roles", "reviewer,developer")...)
	ev := readEvidence(t, unsigned)
	rawUnsigned, _ := os.ReadFile(unsigned)
	if err := schemas.ValidateYAML("security-evidence-v1.schema.json", rawUnsigned); err != nil {
		t.Fatalf("the evidence does not validate against schemas/security-evidence-v1.schema.json: %v", err)
	}
	if ev.Skill == nil || ev.SBOM == nil {
		t.Fatalf("evidence lacks skill/sbom: %+v %+v", ev.Skill, ev.SBOM)
	}
	if ev.Skill.Namespace != "acme" || strings.Join(ev.Skill.AllowedRoles, ",") != "developer,reviewer" || !ev.Skill.Capabilities.ContractPresent ||
		ev.Skill.Capabilities.Network || ev.Skill.Capabilities.Scripts || ev.Skill.Capabilities.Secrets {
		t.Fatalf("declaration: %+v", ev.Skill)
	}
	if ev.SBOM.PackageDigest != ev.Subject.Digest || ev.SBOM.TreeDigest != p.treeDigest || len(ev.SBOM.Files) == 0 ||
		ev.SBOM.Upstream == nil || ev.SBOM.Upstream.Commit != "0123456789abcdef" || ev.SBOM.Upstream.Repository != "https://example.test/repo" {
		t.Fatalf("sbom: %+v", ev.SBOM)
	}
	mustOK(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--output", signed)
	out := mustOK(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--require-sbom")
	if !strings.Contains(out, ev.SBOM.BOMDigest) || !strings.Contains(out, `"namespace": "acme"`) {
		t.Fatalf("verify output: %s", out)
	}
	// the members are covered by the DSSE signature: editing them breaks the signature
	var env evidence.SignedEvidenceV1
	raw, _ := os.ReadFile(signed)
	_ = json.Unmarshal(raw, &env)
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	env.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), `"namespace":"acme"`, `"namespace":"evil"`, 1)))
	tampered := filepath.Join(p.dir, "t.json")
	b, _ := json.Marshal(env)
	_ = os.WriteFile(tampered, b, 0o600)
	if code, _, _ := runCLI(t, "evidence", "verify", tampered, "--trusted-keys", p.signerKeys, "--package", p.pkg); code == ExitOK {
		t.Fatal("an edited namespace verified")
	}
	// a namespace that is not a namespace is refused at build time
	if code, _, _ := runCLI(t, p.buildArgs(filepath.Join(p.dir, "x.json"), "--namespace", "../../etc")...); code == ExitOK {
		t.Fatal("invalid namespace accepted")
	}
}

func TestEvidenceVerifyChecksTheSBOMAgainstThePackage(t *testing.T) {
	p := newPipe(t, true)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	ev := readEvidence(t, unsigned)
	// a statement whose sbom lists another file set, consistently digested and validly signed (a lying runner): verify --package refuses it
	sb := *ev.SBOM
	sb.Files = append([]evidence.FileRefV1{}, sb.Files...)
	sb.Files[0].SHA256 = strings.Repeat("0", 64)
	sb.BOMDigest = sb.ComputeDigest()
	ev.SBOM = &sb
	ev.Skill = nil
	raw, _ := json.Marshal(&ev)
	lying := filepath.Join(p.dir, "lying.json")
	_ = os.WriteFile(lying, raw, 0o600)
	signed := filepath.Join(p.dir, "lying-signed.json")
	mustOK(t, "evidence", "sign", lying, "--signing-key", p.evKey, "--output", signed)
	if code, _, e := runCLI(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg); code != ExitGateFail || !strings.Contains(e, "sbom") {
		t.Fatalf("sbom of another tree accepted: %d %s", code, e)
	}
	if code, _, e := runCLI(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--subject-digest", ev.Subject.Digest, "--require-sbom"); code != ExitGateFail || !strings.Contains(e, "declaration") {
		t.Fatalf("--require-sbom without a declaration: %d %s", code, e)
	}
}
