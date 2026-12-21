package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skil/internal/artifact"
	"github.com/domehahn/skil/internal/evidence"
)

// S-18: the evidence records subject.tree_digest, the digest skrun binds, inside the SIGNED payload.

func TestEvidenceRecordsTheTreeDigestOfTheUnpackedPackage(t *testing.T) {
	p := newPipe(t, true)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	ev := readEvidence(t, unsigned)
	want, err := artifact.TreeDigest(p.pkg)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Subject.TreeDigest != want || !strings.HasPrefix(want, "sha256:") {
		t.Fatalf("subject.tree_digest = %q, want %q", ev.Subject.TreeDigest, want)
	}
	if ev.Subject.Digest != "sha256:"+p.pkgDigest || ev.Subject.TreeDigest == ev.Subject.Digest {
		t.Fatalf("archive digest and tree digest must be two different values: %+v", ev.Subject)
	}
	// it is covered by the signature: verify accepts, and the verify output reports it
	signed := filepath.Join(p.dir, "s.json")
	mustOK(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--output", signed)
	out := mustOK(t, "evidence", "verify", signed, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--require-tree-digest")
	if !strings.Contains(out, want) {
		t.Fatalf("verify output lacks the tree digest: %s", out)
	}
}

func TestTreeDigestMappingNegatives(t *testing.T) {
	p := newPipe(t, true)
	unsigned := filepath.Join(p.dir, "u.json")
	mustOK(t, p.buildArgs(unsigned)...)
	good := readEvidence(t, unsigned)

	sealWith := func(name string, mutate func(*evidence.SecurityEvidenceV1)) string {
		ev := good
		mutate(&ev)
		if ev.SBOM != nil { // keep the sbom consistent with the (wrong) subject, so only the mapping is wrong
			sb := *ev.SBOM
			sb.TreeDigest = ev.Subject.TreeDigest
			sb.BOMDigest = sb.ComputeDigest()
			ev.SBOM = &sb
		}
		ev.EvidenceDigest = ev.ComputeEvidenceDigest() // a well-formed statement: only the mapping is wrong
		raw, _ := json.Marshal(&ev)
		in := filepath.Join(p.dir, name+"-unsigned.json")
		_ = os.WriteFile(in, raw, 0o600)
		out := filepath.Join(p.dir, name+"-signed.json")
		mustOK(t, "evidence", "sign", in, "--signing-key", p.evKey, "--output", out)
		return out
	}

	// 1. the (validly signed) tree digest of ANOTHER package: verification against this package fails
	other := filepath.Join(p.dir, "other.tgz")
	var tgzBuf bytes.Buffer
	gz := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "SKILL.md", Typeflag: tar.TypeReg, Mode: 0o644, Size: 8})
	_, _ = tw.Write([]byte("# other\n"))
	_ = tw.Close()
	_ = gz.Close()
	_ = os.WriteFile(other, tgzBuf.Bytes(), 0o644)
	otherTree, err := artifact.TreeDigest(other)
	if err != nil || otherTree == good.Subject.TreeDigest {
		t.Fatalf("fixture: %v %s", err, otherTree)
	}
	wrong := sealWith("wrong-tree", func(e *evidence.SecurityEvidenceV1) { e.Subject.TreeDigest = otherTree })
	code, _, errOut := runCLI(t, "evidence", "verify", wrong, "--trusted-keys", p.signerKeys, "--package", p.pkg)
	if code != ExitGateFail || !strings.Contains(errOut, "tree digest") {
		t.Fatalf("tree digest of another package accepted: %d %s", code, errOut)
	}

	// 2. a missing mapping: --require-tree-digest refuses
	missing := sealWith("no-tree", func(e *evidence.SecurityEvidenceV1) { e.Subject.TreeDigest = "" })
	if code, _, errOut := runCLI(t, "evidence", "verify", missing, "--trusted-keys", p.signerKeys, "--package", p.pkg, "--require-tree-digest"); code != ExitGateFail || !strings.Contains(errOut, "no subject.tree_digest") {
		t.Fatalf("missing tree digest accepted: %d %s", code, errOut)
	}
	if code, _, _ := runCLI(t, "evidence", "verify", missing, "--trusted-keys", p.signerKeys, "--package", p.pkg); code != ExitOK {
		t.Fatal("evidence without a tree digest stays valid unless a tree digest is required (optional field)")
	}

	// 3. a malformed mapping is refused when the evidence is built into a statement
	bad := good
	bad.Subject.TreeDigest = "sha256:zz"
	bad.EvidenceDigest = bad.ComputeEvidenceDigest()
	if err := evidence.ValidatePipelineEvidence(&bad, good.IssuedAt, false); err == nil {
		t.Fatal("malformed tree digest validated")
	}

	// 4. the mapping signed by a key that is not a trusted EVIDENCE signer (an author key) is refused: separation of duties at signing,
	// and signature verification at verify time for any other key
	signedByAuthor := filepath.Join(p.dir, "by-author.json")
	if code, _, _ := runCLI(t, "evidence", "sign", unsigned, "--signing-key", p.authorKey, "--output", signedByAuthor); code == ExitOK {
		t.Fatal("an author key signed the tree digest mapping")
	}
	strangerKey := filepath.Join(p.dir, "stranger.pem")
	mustKey(t, strangerKey)
	byStranger := filepath.Join(p.dir, "by-stranger.json")
	mustOK(t, "evidence", "sign", unsigned, "--signing-key", strangerKey, "--output", byStranger)
	if code, _, errOut := runCLI(t, "evidence", "verify", byStranger, "--trusted-keys", p.signerKeys, "--package", p.pkg); code != ExitGateFail {
		t.Fatalf("mapping signed by an untrusted key verified: %d %s", code, errOut)
	}

	// 5. editing the tree digest inside a signed envelope breaks the signature
	env := filepath.Join(p.dir, "good-signed.json")
	mustOK(t, "evidence", "sign", unsigned, "--signing-key", p.evKey, "--output", env)
	var se evidence.SignedEvidenceV1
	b, _ := os.ReadFile(env)
	_ = json.Unmarshal(b, &se)
	raw, _ := base64.StdEncoding.DecodeString(se.Payload)
	se.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), good.Subject.TreeDigest, otherTree, 1)))
	tampered := filepath.Join(p.dir, "tampered.json")
	tb, _ := json.Marshal(se)
	_ = os.WriteFile(tampered, tb, 0o600)
	if code, _, _ := runCLI(t, "evidence", "verify", tampered, "--trusted-keys", p.signerKeys, "--package", p.pkg); code != ExitGateFail {
		t.Fatal("edited tree digest verified")
	}
}

// An unpacked package whose file was edited no longer has the attested tree digest (what skrun checks when it binds the directory).
func TestEditedUnpackedFileChangesTheTreeDigest(t *testing.T) {
	p := newPipe(t, false)
	want, err := artifact.TreeDigest(p.pkg)
	if err != nil {
		t.Fatal(err)
	}
	files, err := artifact.UnpackedFiles(p.pkg)
	if err != nil {
		t.Fatal(err)
	}
	if got := artifact.DigestFiles(files); got != want {
		t.Fatalf("unpacked tree digest %s != %s", got, want)
	}
	files[0].Data = append(files[0].Data, '!')
	if got := artifact.DigestFiles(files); got == want {
		t.Fatal("an edited file kept the tree digest")
	}
}
