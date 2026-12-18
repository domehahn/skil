package artifact

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The shared tree-digest vectors of skillspec (docs/tree-digest.md §8), vendored unmodified from skillspec commit 6713047. The file is pinned
// by its sha256: a re-vendored file must update vectorsSHA256 and testdata/skillspec/SOURCE together. Expected values are never "fixed" by
// running this code: a mismatch means skil has split from the chain.
const (
	vectorsFile   = "testdata/skillspec/tree-digest.json"
	vectorsSHA256 = "b6a0ff827805c4dcb8f6cfec53a2b9c9c2ceed95d1ae77a1a3802b4e893e21b3"
	vectorsCount  = 86
)

type vectorFile struct {
	SpecVersion   int            `json:"spec_version"`
	GoldenDigest  string         `json:"golden_digest"`
	DefaultLimits map[string]int `json:"default_limits"`
	Vectors       []struct {
		ID         string         `json:"id"`
		Form       string         `json:"form"`
		ArchiveB64 string         `json:"archive_b64"`
		Limits     map[string]int `json:"limits"`
		Requires   []string       `json:"requires"`
		Tree       []struct {
			Path    string `json:"path"`
			Type    string `json:"type"`
			DataB64 string `json:"data_b64"`
			Target  string `json:"target"`
		} `json:"tree"`
		Expect struct {
			Digest  string `json:"digest"`
			Refusal string `json:"refusal"`
		} `json:"expect"`
	} `json:"vectors"`
}

func vectorLimits(def, over map[string]int) Limits {
	get := func(k string) int {
		if v, ok := over[k]; ok {
			return v
		}
		return def[k]
	}
	return Limits{MaxArchiveBytes: int64(get("max_archive_bytes")), MaxFileBytes: int64(get("max_file_bytes")), MaxTotalBytes: int64(get("max_total_bytes")),
		MaxEntries: get("max_entries"), MaxHeaderBytes: int64(get("max_header_bytes"))}
}

func TestSkillspecTreeDigestVectors(t *testing.T) {
	raw, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != vectorsSHA256 {
		t.Fatalf("%s is not the pinned skillspec 6713047 vector file (sha256 %x)", vectorsFile, sum)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	if vf.SpecVersion != 1 || vf.GoldenDigest != goldenTreeDigest || len(vf.Vectors) != vectorsCount {
		t.Fatalf("unexpected vector file: spec_version=%d golden=%s vectors=%d", vf.SpecVersion, vf.GoldenDigest, len(vf.Vectors))
	}
	ran := 0
	for _, v := range vf.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			limits := vectorLimits(vf.DefaultLimits, v.Limits)
			var got string
			var err error
			switch v.Form {
			case "tgz", "zip":
				data, derr := base64.StdEncoding.DecodeString(v.ArchiveB64)
				if derr != nil {
					t.Fatal(derr)
				}
				p := filepath.Join(t.TempDir(), "package."+v.Form)
				if err := os.WriteFile(p, data, 0o600); err != nil {
					t.Fatal(err)
				}
				got, err = TreeDigestWithLimits(p, limits)
			case "tree":
				root := filepath.Join(t.TempDir(), "tree")
				if err := os.Mkdir(root, 0o755); err != nil {
					t.Fatal(err)
				}
				for _, e := range v.Tree {
					full := filepath.Join(root, filepath.FromSlash(e.Path))
					if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
						t.Fatal(err)
					}
					var cerr error
					switch e.Type {
					case "file":
						data, _ := base64.StdEncoding.DecodeString(e.DataB64)
						cerr = os.WriteFile(full, data, 0o644)
					case "dir":
						cerr = os.MkdirAll(full, 0o755)
					case "symlink":
						cerr = os.Symlink(e.Target, full)
					default:
						t.Fatalf("unknown tree entry type %q", e.Type)
					}
					if cerr != nil {
						if len(v.Requires) > 0 || e.Type == "symlink" {
							t.Skipf("file system cannot hold this vector (%v): %v", v.Requires, cerr)
						}
						t.Fatal(cerr)
					}
				}
				if len(v.Requires) > 0 {
					// A case-insensitive or normalizing file system folds the colliding names into one entry: the vector cannot be built here.
					files := 0
					_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, _ error) error {
						if d != nil && !d.IsDir() {
							files++
						}
						return nil
					})
					want := 0
					for _, e := range v.Tree {
						if e.Type != "dir" {
							want++
						}
					}
					if files != want || (runtime.GOOS == "windows" && contains(v.Requires, "posix_fs")) {
						t.Skipf("file system does not provide %v", v.Requires)
					}
				}
				got, err = DirectoryTreeDigestWithLimits(root, limits)
			default:
				t.Fatalf("unknown form %q", v.Form)
			}
			ran++
			switch {
			case v.Expect.Digest != "":
				if err != nil || got != v.Expect.Digest {
					t.Fatalf("want digest %s, got %q err=%v", v.Expect.Digest, got, err)
				}
			case v.Expect.Refusal != "":
				if err == nil {
					t.Fatalf("want refusal %s, got digest %s", v.Expect.Refusal, got)
				}
				if code := RefusalCode(err); code != v.Expect.Refusal && knownCodeDifference[v.ID] != code {
					t.Errorf("refused as wanted, but with code %q (want %q): %v", code, v.Expect.Refusal, err)
				}
			default:
				t.Fatal("vector has no expectation")
			}
		})
	}
	if ran == 0 {
		t.Fatal("no vector ran")
	}
}

// knownCodeDifference lists vectors that skil refuses (conformance) with another code than the vector suggests (the code is a SHOULD, §7).
var knownCodeDifference = map[string]string{
	// archive/tar rejects a pax "path" record containing NUL as a malformed header before the name reaches the §4.2 check.
	"tgz-pax-nul": RefuseInvalidArchive,
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
