package tss

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/domehahn/skil/internal/evidence"
	"github.com/domehahn/skil/pkg/skil"
)

// The hardened service signs hook-package evidence it can re-derive, keeps the kind in the signed payload, and records that the kind is the
// runner's reading of the package contract.
func TestHardenedSignsHookPackageEvidence(t *testing.T) {
	e := newH(t)
	r := e.build(t, func(p *evidence.PipelineInputs, _ *Inputs) { p.ArtifactType = skil.ArtifactTypeHookPackage }, nil)
	if r.ev.Subject.ArtifactType != skil.ArtifactTypeHookPackage || !r.ev.Complete {
		t.Fatalf("fixture: %q complete=%v", r.ev.Subject.ArtifactType, r.ev.Complete)
	}
	env, err := e.svc.SignHardened(r.req, peer)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var signed evidence.SecurityEvidenceV1
	if err := json.Unmarshal(raw, &signed); err != nil || signed.Subject.ArtifactType != skil.ArtifactTypeHookPackage {
		t.Fatalf("signed subject: %v %q", err, signed.Subject.ArtifactType)
	}
	b, _ := os.ReadFile(e.svc.Hard.Audit.Path)
	if !strings.Contains(string(b), "artifact kind (subject.artifact_type): claimed by the runner") {
		t.Fatalf("the audit log does not name the kind as a runner claim:\n%s", b)
	}
}

// The kind cannot be changed after the evidence was derived, and only the two pipeline types are ever signed.
func TestHardenedRefusesRelabelledOrForeignArtifactTypes(t *testing.T) {
	for name, c := range map[string]struct {
		in  func(*evidence.PipelineInputs, *Inputs)
		ev  func(*evidence.SecurityEvidenceV1)
		sub string
	}{
		"hook evidence relabelled as a skill": {in: func(p *evidence.PipelineInputs, _ *Inputs) { p.ArtifactType = skil.ArtifactTypeHookPackage },
			ev: func(ev *evidence.SecurityEvidenceV1) { ev.Subject.ArtifactType = skil.ArtifactTypeSkillPackage }, sub: "cannot be verified"},
		"skill evidence relabelled as a hook": {ev: func(ev *evidence.SecurityEvidenceV1) { ev.Subject.ArtifactType = skil.ArtifactTypeHookPackage }, sub: "cannot be verified"},
		"mcp-server":                          {ev: func(ev *evidence.SecurityEvidenceV1) { ev.Subject.ArtifactType = "mcp-server" }, sub: "only skill-package and hook-package"},
		"compiled-skill":                      {ev: func(ev *evidence.SecurityEvidenceV1) { ev.Subject.ArtifactType = "compiled-skill" }, sub: "only skill-package and hook-package"},
		"empty":                               {ev: func(ev *evidence.SecurityEvidenceV1) { ev.Subject.ArtifactType = "" }, sub: ""},
	} {
		e := newH(t)
		r := e.build(t, c.in, c.ev)
		if _, err := e.svc.SignHardened(r.req, peer); err == nil || !strings.Contains(err.Error(), c.sub) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestPipelineEvidenceArtifactTypes(t *testing.T) {
	e := newH(t)
	if r := e.build(t, nil, nil); r.ev.Subject.ArtifactType != skil.ArtifactTypeSkillPackage {
		t.Fatalf("default artifact type: %q", r.ev.Subject.ArtifactType)
	}
	scan := scanResult()
	for _, bad := range []string{"mcp-server", "compiled-skill", "hook", "Hook-Package"} {
		if _, err := evidence.BuildPipelineEvidence(evidence.PipelineInputs{Scan: scan, RunnerID: "r", ArtifactType: bad, Now: e.now}); err == nil || !strings.Contains(err.Error(), "skill-package or a hook-package") {
			t.Errorf("artifact type %q: %v", bad, err)
		}
	}
}
