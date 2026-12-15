package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// goldenTree and goldenTreeDigest are the cross-repo vector of S-18. The digest was produced by skrun's DigestDirectory
// (skrun internal/artifact/treedigest_golden_test.go pins the same file set and value). Do not "fix" this constant by running the code: a
// mismatch means the two implementations have diverged and a skil-evidenced package would no longer run in skrun.
var goldenTree = map[string]string{
	"SKILL.md":       "# skill\n",
	"scripts/run.sh": "#!/bin/sh\necho hi\n",
	"a/b/c.txt":      "deep\n",
	"empty.txt":      "",
	"B.md":           "upper",
	"Ünï.txt":        "unicode name",
	"bin.dat":        "\x00\x01\x02\xff\r\n",
}

const goldenTreeDigest = "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8"

func writeTGZ(t *testing.T, dir, name, prefix string, files map[string]string, extra func(*tar.Writer)) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if prefix != "" {
		_ = tw.WriteHeader(&tar.Header{Name: prefix + "/", Typeflag: tar.TypeDir, Mode: 0o755})
	}
	for rel, data := range files {
		p := rel
		if prefix != "" {
			p = prefix + "/" + rel
		}
		if err := tw.WriteHeader(&tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(data))
	}
	if extra != nil {
		extra(tw)
	}
	_ = tw.Close()
	_ = gz.Close()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTreeDigestMatchesSkrunGoldenVector(t *testing.T) {
	dir := t.TempDir()
	flat := writeTGZ(t, dir, "flat.tgz", "", goldenTree, nil)
	rooted := writeTGZ(t, dir, "rooted.tgz", "my-skill", goldenTree, nil)
	for name, p := range map[string]string{"flat": flat, "packaging root removed": rooted} {
		got, err := TreeDigest(p)
		if err != nil || got != goldenTreeDigest {
			t.Errorf("%s: %s %v (want %s)", name, got, err, goldenTreeDigest)
		}
	}
}

func TestTreeDigestZipMatchesToo(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for rel, data := range goldenTree {
		w, _ := zw.Create("pkg/" + rel)
		_, _ = w.Write([]byte(data))
	}
	_ = zw.Close()
	p := filepath.Join(t.TempDir(), "p.zip")
	_ = os.WriteFile(p, buf.Bytes(), 0o644)
	if got, err := TreeDigest(p); err != nil || got != goldenTreeDigest {
		t.Fatalf("%s %v", got, err)
	}
}

func TestTreeDigestDetectsEditsAndOtherPackages(t *testing.T) {
	dir := t.TempDir()
	edited := map[string]string{}
	for k, v := range goldenTree {
		edited[k] = v
	}
	edited["scripts/run.sh"] = "#!/bin/sh\necho pwned\n"
	renamed := map[string]string{}
	for k, v := range goldenTree {
		renamed[k] = v
	}
	renamed["scripts/run2.sh"] = renamed["scripts/run.sh"]
	delete(renamed, "scripts/run.sh")
	added := map[string]string{"extra": "x"}
	for k, v := range goldenTree {
		added[k] = v
	}
	for name, files := range map[string]map[string]string{"edited file": edited, "renamed file": renamed, "added file": added} {
		got, err := TreeDigest(writeTGZ(t, dir, "x.tgz", "", files, nil))
		if err != nil || got == goldenTreeDigest {
			t.Errorf("%s: digest unchanged (%s, %v)", name, got, err)
		}
	}
}

func TestTreeDigestRefusesUnsafeArchives(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]func(*tar.Writer){
		"symlink": func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
		},
		"hardlink": func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "hl", Typeflag: tar.TypeLink, Linkname: "SKILL.md"})
		},
		"device": func(tw *tar.Writer) { _ = tw.WriteHeader(&tar.Header{Name: "dev", Typeflag: tar.TypeChar}) },
		"dotdot": func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "../evil", Typeflag: tar.TypeReg, Size: 1})
			_, _ = tw.Write([]byte("x"))
		},
		"absolute": func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "/etc/evil", Typeflag: tar.TypeReg, Size: 1})
			_, _ = tw.Write([]byte("x"))
		},
		"collision": func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "skill.MD", Typeflag: tar.TypeReg, Size: 1})
			_, _ = tw.Write([]byte("x"))
		},
	}
	for name, extra := range cases {
		if _, err := TreeDigest(writeTGZ(t, dir, "u.tgz", "", map[string]string{"SKILL.md": "x"}, extra)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := TreeDigest(filepath.Join(dir, "x.txt")); err == nil {
		t.Error("non-archive accepted")
	}
	if _, err := TreeDigest(writeTGZ(t, dir, "empty.tgz", "", nil, nil)); err == nil {
		t.Error("empty package accepted")
	}
}

func TestTreeDigestZipRefusesSymlink(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("SKILL.md")
	_, _ = w.Write([]byte("x"))
	h := &zip.FileHeader{Name: "link"}
	h.SetMode(os.ModeSymlink | 0o777)
	lw, _ := zw.CreateHeader(h)
	_, _ = lw.Write([]byte("/etc/passwd"))
	_ = zw.Close()
	p := filepath.Join(t.TempDir(), "s.zip")
	_ = os.WriteFile(p, buf.Bytes(), 0o644)
	if _, err := TreeDigest(p); err == nil {
		t.Fatal("zip symlink accepted")
	}
}
