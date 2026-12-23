package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/domehahn/skil/internal/analyzer"
	"github.com/domehahn/skil/pkg/skil"
)

// Evidence completeness members of the pipeline profile (WP10). Both are optional members of SecurityEvidenceV1, covered by the DSSE signature
// like checks/findings/pipeline and, like them, not part of ComputeEvidenceDigest (schema_version stays "1.0", so skgate, SkillForge and every
// existing consumer keep working; consumers that ignore unknown members simply do not see them). Each member carries its own version string.
const (
	SkillDeclarationSchemaV1 = "skil.skill-declaration/v1"
	SkillBOMFormatV1         = "skil.skill-bom/v1"
)

// FileRefV1 names one file of the unpacked tree by its path and the sha256 (bare hex) of its raw bytes.
type FileRefV1 struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Executable bool   `json:"executable,omitempty"`
}

// DeclaredCapabilitiesV1 is what the skill DECLARES it needs (skil.yaml contract and SKILL.md frontmatter), not what the scan observed (the
// observed capabilities are the top-level `capabilities`, and verification.declared_vs_observed_match compares the two).
type DeclaredCapabilitiesV1 struct {
	// ContractPresent is false when the package has no skil.yaml/skill.yaml: nothing beyond the frontmatter tool grants is declared then, and
	// network/scripts/secrets are false because nothing was declared, not because anything was verified.
	ContractPresent bool     `json:"contract_present"`
	Network         bool     `json:"network"`
	NetworkHosts    []string `json:"network_hosts"`
	Scripts         bool     `json:"scripts"`
	Commands        []string `json:"commands"`
	Secrets         bool     `json:"secrets"`
	SecretNames     []string `json:"secret_names"`
	Tools           []string `json:"tools"`
	MCPServers      []string `json:"mcp_servers"`
}

// SkillDeclarationV1 is the signed declaration of a skill: what it declares about itself (license, capabilities, harnesses) read from the files
// listed in declared_in, plus the registry facts the runner OPERATOR asserts for this evidence (namespace, allowed roles).
type SkillDeclarationV1 struct {
	Schema string `json:"schema"`
	// Namespace is the registry namespace the operator publishes the skill under (operator assertion, `--namespace`).
	Namespace string `json:"namespace,omitempty"`
	// License is the SPDX expression or license name the skill declares (SKILL.md frontmatter `license`, or `license` in skill.yaml/skil.yaml).
	License      string                 `json:"license,omitempty"`
	LicenseFiles []FileRefV1            `json:"license_files"`
	Capabilities DeclaredCapabilitiesV1 `json:"declared_capabilities"`
	// AllowedHarnesses are the agent harnesses the skill declares compatibility with (contract compatibility.agents).
	AllowedHarnesses []string `json:"allowed_harnesses"`
	// AllowedRoles are the agent roles the operator allows the skill for (operator assertion, `--allowed-roles`).
	AllowedRoles []string `json:"allowed_roles"`
	// DeclaredIn are the files the declaration was read from; each must be a file of the tree (the BOM lists it with the same digest).
	DeclaredIn []FileRefV1 `json:"declared_in"`
}

// UpstreamV1 is the upstream source of the package, taken ONLY from a provenance statement that verified against a trusted author key and is
// bound to the package digest.
type UpstreamV1 struct {
	Repository string `json:"repository"`
	Commit     string `json:"commit"`
	BuilderID  string `json:"builder_id,omitempty"`
}

// SkillBOMV1 is the per-skill bill of materials: every regular file of the unpacked tree with its digest, the declared dependencies, the
// license and the verified upstream commit. bom_digest is sha256 over the canonical JSON of the BOM without bom_digest.
type SkillBOMV1 struct {
	Format        string         `json:"format"`
	PackageDigest string         `json:"package_digest"`
	TreeDigest    string         `json:"tree_digest,omitempty"`
	Files         []FileRefV1    `json:"files"`
	Dependencies  []DependencyV1 `json:"dependencies"`
	License       string         `json:"license,omitempty"`
	Upstream      *UpstreamV1    `json:"upstream,omitempty"`
	BOMDigest     string         `json:"bom_digest"`
}

var (
	namespaceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(/[A-Za-z0-9][A-Za-z0-9._-]{0,127}){0,3}$`)
	roleRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	licenseRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .+()\-:/]{0,255}$`)
	hexSHA256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// DeclarationInputs is everything DeriveDeclaration reads.
type DeclarationInputs struct {
	// Files are the loaded files of the package (top-level tree files; nested-container members are ignored).
	Files []skil.File
	// Contract is the parsed skill contract and ContractPath the file it was parsed from (nil/"" when the package has none).
	Contract     *skil.SkillContract
	ContractPath string
	Namespace    string
	AllowedRoles []string
}

// DeriveDeclaration reads the declaration from the package files and the operator assertions. Conflicting license declarations are an error.
func DeriveDeclaration(in DeclarationInputs) (*SkillDeclarationV1, error) {
	d := &SkillDeclarationV1{Schema: SkillDeclarationSchemaV1, Namespace: in.Namespace, LicenseFiles: []FileRefV1{}, DeclaredIn: []FileRefV1{}}
	if in.Namespace != "" && !namespaceRE.MatchString(in.Namespace) {
		return nil, fmt.Errorf("namespace %q is not a valid registry namespace", in.Namespace)
	}
	// A namespace the skill's own manifest declares (skillspec `namespace`) and the namespace the operator asserts must agree: evidence for one
	// namespace never describes a package that declares another.
	if c := in.Contract; c != nil && c.Skill.Namespace != "" && in.Namespace != "" && c.Skill.Namespace != in.Namespace {
		return nil, fmt.Errorf("namespace %q asserted by the operator differs from the namespace %q the skill manifest declares", in.Namespace, c.Skill.Namespace)
	}
	for _, r := range in.AllowedRoles {
		if !roleRE.MatchString(r) {
			return nil, fmt.Errorf("allowed role %q is not a valid role name", r)
		}
	}
	d.AllowedRoles = uniqueSorted(in.AllowedRoles)
	byPath := map[string]skil.File{}
	for _, f := range in.Files {
		if f.ContainerDepth == 0 {
			byPath[f.Path] = f
		}
	}
	ref := func(f skil.File) FileRefV1 {
		return FileRefV1{Path: f.Path, SHA256: f.SHA256, Executable: f.Executable}
	}
	declaredIn := map[string]FileRefV1{}
	licenses := map[string]string{} // license -> source path
	var tools []string

	if f, ok := byPath["SKILL.md"]; ok {
		declaredIn[f.Path] = ref(f)
		if fm, ok := analyzer.ExtractFrontmatterBytes(f.Path, f.Data); ok {
			if err := analyzer.ValidateYAMLBounds(fm); err != nil {
				return nil, fmt.Errorf("SKILL.md frontmatter: %w", err)
			}
			var meta map[string]any
			if err := yaml.Unmarshal(fm, &meta); err != nil {
				return nil, fmt.Errorf("SKILL.md frontmatter: %w", err)
			}
			if l, ok := meta["license"].(string); ok && strings.TrimSpace(l) != "" {
				licenses[strings.TrimSpace(l)] = f.Path
			}
			for _, key := range []string{"allowed-tools", "allowed_tools", "tools"} {
				switch v := meta[key].(type) {
				case string:
					for _, part := range strings.Split(v, ",") {
						tools = append(tools, strings.TrimSpace(part))
					}
				case []any:
					for _, item := range v {
						if s, ok := item.(string); ok {
							tools = append(tools, strings.TrimSpace(s))
						}
					}
				}
			}
		}
	}
	for _, name := range []string{"skill.yaml", "skill.yml", "skil.yaml", "skil.yml"} {
		f, ok := byPath[name]
		if !ok {
			continue
		}
		var meta map[string]any
		if err := analyzer.ValidateYAMLBounds(f.Data); err == nil && yaml.Unmarshal(f.Data, &meta) == nil {
			if l, ok := meta["license"].(string); ok && strings.TrimSpace(l) != "" {
				licenses[strings.TrimSpace(l)] = f.Path
				declaredIn[f.Path] = ref(f)
			}
		}
	}
	if len(licenses) > 1 {
		var all []string
		for l, p := range licenses {
			all = append(all, fmt.Sprintf("%q (%s)", l, p))
		}
		sort.Strings(all)
		return nil, fmt.Errorf("conflicting license declarations: %s", strings.Join(all, ", "))
	}
	for l := range licenses {
		if !licenseRE.MatchString(l) {
			return nil, fmt.Errorf("declared license %q is not a license expression", l)
		}
		d.License = l
	}
	for p, f := range byPath {
		upper := strings.ToUpper(p)
		if !strings.Contains(p, "/") && (strings.HasPrefix(upper, "LICENSE") || strings.HasPrefix(upper, "LICENCE") || strings.HasPrefix(upper, "COPYING")) {
			d.LicenseFiles = append(d.LicenseFiles, ref(f))
		}
	}
	sort.Slice(d.LicenseFiles, func(i, j int) bool { return d.LicenseFiles[i].Path < d.LicenseFiles[j].Path })

	caps := DeclaredCapabilitiesV1{}
	if c := in.Contract; c != nil {
		caps.ContractPresent = true
		caps.Network = c.Capabilities.Network.Outbound || c.Capabilities.Network.Inbound || len(c.Capabilities.Network.Hosts) > 0
		caps.NetworkHosts = c.Capabilities.Network.Hosts
		caps.Scripts = c.Capabilities.Commands.Execute || len(c.Capabilities.Commands.Allow) > 0
		caps.Commands = c.Capabilities.Commands.Allow
		caps.Secrets = len(c.Capabilities.Secrets.Read) > 0 || c.Capabilities.Secrets.Expose
		caps.SecretNames = c.Capabilities.Secrets.Read
		caps.MCPServers = c.Capabilities.MCP.Servers
		tools = append(tools, c.Capabilities.Tools.Allow...)
		if c.Compatibility != nil {
			d.AllowedHarnesses = c.Compatibility.Agents
		}
		if f, ok := byPath[in.ContractPath]; ok {
			declaredIn[f.Path] = ref(f)
		} else if in.ContractPath != "" {
			return nil, fmt.Errorf("contract %q is not a top-level file of the package", in.ContractPath)
		}
	}
	caps.NetworkHosts, caps.Commands, caps.SecretNames = uniqueSorted(caps.NetworkHosts), uniqueSorted(caps.Commands), uniqueSorted(caps.SecretNames)
	caps.Tools, caps.MCPServers = uniqueSorted(tools), uniqueSorted(caps.MCPServers)
	d.Capabilities = caps
	d.AllowedHarnesses = uniqueSorted(d.AllowedHarnesses)
	for _, r := range declaredIn {
		d.DeclaredIn = append(d.DeclaredIn, r)
	}
	sort.Slice(d.DeclaredIn, func(i, j int) bool { return d.DeclaredIn[i].Path < d.DeclaredIn[j].Path })
	return d, nil
}

// normalizeDeclaration returns a copy with every list sorted, de-duplicated and non-nil, so a declaration round-trips byte-identically.
func normalizeDeclaration(d *SkillDeclarationV1) *SkillDeclarationV1 {
	if d == nil {
		return nil
	}
	c := *d
	c.AllowedRoles, c.AllowedHarnesses = uniqueSorted(c.AllowedRoles), uniqueSorted(c.AllowedHarnesses)
	k := c.Capabilities
	k.NetworkHosts, k.Commands, k.SecretNames, k.Tools, k.MCPServers = uniqueSorted(k.NetworkHosts), uniqueSorted(k.Commands), uniqueSorted(k.SecretNames), uniqueSorted(k.Tools), uniqueSorted(k.MCPServers)
	c.Capabilities = k
	c.LicenseFiles = sortedRefs(c.LicenseFiles)
	c.DeclaredIn = sortedRefs(c.DeclaredIn)
	return &c
}

func sortedRefs(in []FileRefV1) []FileRefV1 {
	out := append([]FileRefV1{}, in...)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// BuildSkillBOM derives the BOM from the scan result (its artifact file list is the unpacked tree; nested-container members are excluded), the
// signed tree digest and the VERIFIED, digest-bound provenance (an unverified provenance contributes no upstream).
func BuildSkillBOM(scan skil.ScanResult, treeDigest, license string, prov AuthorProof) (*SkillBOMV1, error) {
	if scan.Artifact.PackageDigest == "" {
		return nil, errors.New("a BOM needs a packaged artifact")
	}
	b := &SkillBOMV1{Format: SkillBOMFormatV1, PackageDigest: "sha256:" + scan.Artifact.PackageDigest, TreeDigest: treeDigest, License: license,
		Files: []FileRefV1{}, Dependencies: []DependencyV1{}}
	for _, f := range scan.Artifact.Files {
		if f.ContainerDepth != 0 {
			continue
		}
		b.Files = append(b.Files, FileRefV1{Path: f.Path, SHA256: f.SHA256, Executable: f.Executable})
	}
	sort.Slice(b.Files, func(i, j int) bool { return b.Files[i].Path < b.Files[j].Path })
	for i := 1; i < len(b.Files); i++ {
		if b.Files[i].Path == b.Files[i-1].Path {
			return nil, fmt.Errorf("duplicate file %q in the scan result", b.Files[i].Path)
		}
	}
	seen := map[DependencyV1]bool{}
	for _, d := range scan.Dependencies {
		dep := DependencyV1{Ecosystem: d.Ecosystem, Package: d.Package, Version: d.Version}
		if !seen[dep] {
			seen[dep] = true
			b.Dependencies = append(b.Dependencies, dep)
		}
	}
	sort.Slice(b.Dependencies, func(i, j int) bool {
		x, y := b.Dependencies[i], b.Dependencies[j]
		if x.Ecosystem != y.Ecosystem {
			return x.Ecosystem < y.Ecosystem
		}
		if x.Package != y.Package {
			return x.Package < y.Package
		}
		return x.Version < y.Version
	})
	if prov.Supplied && prov.Verified && prov.BoundToDigest && prov.SourceRepository != "" && prov.SourceCommit != "" {
		b.Upstream = &UpstreamV1{Repository: prov.SourceRepository, Commit: prov.SourceCommit, BuilderID: prov.BuilderID}
	}
	b.BOMDigest = b.ComputeDigest()
	return b, nil
}

// ComputeDigest is sha256 over the canonical JSON (sorted keys) of the BOM with bom_digest empty.
func (b *SkillBOMV1) ComputeDigest() string {
	c := *b
	c.BOMDigest = ""
	raw, _ := json.Marshal(c)
	var generic any
	_ = json.Unmarshal(raw, &generic)
	canon, _ := json.Marshal(generic)
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// validateCompleteness checks the declaration and BOM members of evidence (when present) against the subject and against each other.
func validateCompleteness(e *SecurityEvidenceV1) error {
	if b := e.SBOM; b != nil {
		if b.Format != SkillBOMFormatV1 {
			return fmt.Errorf("unsupported sbom format %q", b.Format)
		}
		if b.PackageDigest != e.Subject.Digest || b.TreeDigest != e.Subject.TreeDigest {
			return errors.New("the sbom is about another package or tree than the evidence subject")
		}
		if b.ComputeDigest() != b.BOMDigest {
			return errors.New("sbom bom_digest does not match its content")
		}
		for i, f := range b.Files {
			if f.Path == "" || !hexSHA256RE.MatchString(f.SHA256) || (i > 0 && b.Files[i-1].Path >= f.Path) {
				return errors.New("sbom files must be sorted, unique, with a sha256 each")
			}
		}
	}
	if d := e.Skill; d != nil {
		if d.Schema != SkillDeclarationSchemaV1 {
			return fmt.Errorf("unsupported skill declaration schema %q", d.Schema)
		}
		if d.Namespace != "" && !namespaceRE.MatchString(d.Namespace) {
			return fmt.Errorf("invalid namespace %q", d.Namespace)
		}
		if e.SBOM != nil {
			files := map[string]string{}
			for _, f := range e.SBOM.Files {
				files[f.Path] = f.SHA256
			}
			for _, r := range append(append([]FileRefV1{}, d.DeclaredIn...), d.LicenseFiles...) {
				if files[r.Path] != r.SHA256 {
					return fmt.Errorf("the declaration names %s with a digest the sbom does not list", r.Path)
				}
			}
			if d.License != e.SBOM.License {
				return errors.New("the declaration and the sbom name different licenses")
			}
		}
	}
	return nil
}
