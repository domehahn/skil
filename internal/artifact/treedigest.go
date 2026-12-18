package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// TreeDigest is the tree digest of the UNPACKED package as specified normatively by skillspec docs/tree-digest.md (version 1): the digest
// skrun binds to the directory it executes, skgate signs as artifact_digest and skeval/skwatch/skpm/ADP recompute. skil, skrun and the other
// implementers share no code (skillspec decision D1); each one pins the shared vector file skillspec vectors/tree-digest.json. skil vendors it
// in testdata/skillspec/tree-digest.json (treedigest_vectors_test.go); the S-18 golden vector stays pinned in treedigest_test.go.
//
// Framing (§2), over the regular files of the tree:
//
//	files   = relative slash paths, sorted by their UTF-8 bytes
//	h       = sha256()
//	for each file:  h.write("path\x00" + rel + "\x00");  h.write(file bytes);  h.write("\x00end\x00")
//	digest  = "sha256:" + hex(h)
//
// Directories, modes, owners and timestamps are not part of the digest. From archive members to the tree (§4): a symlink, hard link, device,
// FIFO or any other non-regular member refuses the input (never skipped); member names are validated and cleaned (control characters,
// backslashes, absolute and drive-letter paths, ".." segments anywhere and invalid UTF-8 are refused; empty and "." segments are removed);
// directory members are validated and then ignored; two files whose NFC + simple-lowercase keys are equal, and a path that is both a file and
// a directory, refuse the input; a tree without a regular file is refused. A single packaging directory P is removed when every file lies
// below it and P/SKILL.md (exact case) is one of the files. Exceeding a limit refuses the input; nothing is truncated or skipped.
func TreeDigest(archive string) (string, error) {
	return TreeDigestWithLimits(archive, DefaultLimits())
}

// TreeDigestWithLimits is TreeDigest with explicit policy limits (§6).
func TreeDigestWithLimits(archive string, limits Limits) (string, error) {
	files, err := archiveTree(archive, limits)
	if err != nil {
		return "", err
	}
	return DigestFiles(files), nil
}

// DirectoryTreeDigest is the tree digest of an unpacked tree on disk (§5.3): the root must be a real directory (not a symlink), every entry is
// examined with lstat, a symlink or any other non-regular entry refuses the tree, names follow §4.2/§4.3 and collisions §4.4. The packaging-root
// rule does not apply: a directory on disk already is the unpacked tree.
func DirectoryTreeDigest(root string) (string, error) {
	return DirectoryTreeDigestWithLimits(root, DefaultLimits())
}

// DirectoryTreeDigestWithLimits is DirectoryTreeDigest with explicit policy limits.
func DirectoryTreeDigestWithLimits(root string, limits Limits) (string, error) {
	files, err := directoryTree(root, limits)
	if err != nil {
		return "", err
	}
	return DigestFiles(files), nil
}

// Limits are the policy limits of skillspec docs/tree-digest.md §6. Exceeding one refuses the input (limit_exceeded).
type Limits struct {
	MaxArchiveBytes int64
	MaxFileBytes    int64
	MaxTotalBytes   int64
	// MaxEntries counts every file AND directory member (tar pax/GNU-long-name metadata headers are not counted).
	MaxEntries     int
	MaxHeaderBytes int64
}

// DefaultLimits are skil's (and skrun's) defaults.
func DefaultLimits() Limits {
	return Limits{MaxArchiveBytes: MaxArchiveRaw, MaxFileBytes: MaxFileSize, MaxTotalBytes: MaxTotalSize, MaxEntries: MaxFiles, MaxHeaderBytes: 1 << 20}
}

// Refusal codes of skillspec docs/tree-digest.md §7.
const (
	RefuseInvalidArchive       = "invalid_archive"
	RefuseUnsupportedFormat    = "unsupported_format"
	RefuseNonRegular           = "non_regular"
	RefuseUnsafePath           = "unsafe_path"
	RefuseInvalidNameEncoding  = "invalid_name_encoding"
	RefuseCollision            = "collision"
	RefuseFileDirConflict      = "file_dir_conflict"
	RefuseEmptyTree            = "empty_tree"
	RefuseLimitExceeded        = "limit_exceeded"
	RefusePaxGlobalHeader      = "pax_global_header"
	RefuseZipNameMismatch      = "zip_name_mismatch"
	RefuseZipEncrypted         = "zip_encrypted"
	RefuseZipUnsupportedMethod = "zip_unsupported_method"
)

// RefusalError is a refusal of an input that does not denote a tree. Code is one of the Refuse* codes.
type RefusalError struct {
	Code   string
	Detail string
}

func (e *RefusalError) Error() string {
	if e.Detail == "" {
		return "tree digest refused: " + e.Code
	}
	return "tree digest refused: " + e.Code + ": " + e.Detail
}

func refuse(code, format string, args ...any) error {
	return &RefusalError{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// RefusalCode returns the refusal code of err, or "" when err is not a tree refusal.
func RefusalCode(err error) string {
	var r *RefusalError
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

// RawFile is one regular file of the unpacked tree with its original (untranscoded) bytes.
type RawFile struct {
	Path       string
	Data       []byte
	Executable bool
}

// DigestFiles applies the framing (§2) to an in-memory file set. The paths must already be the final, validated relative slash paths of a tree
// (UnpackedFiles yields such a set); DigestFiles itself validates nothing.
func DigestFiles(files []RawFile) string {
	sorted := append([]RawFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	h := sha256.New()
	for _, f := range sorted {
		_, _ = io.WriteString(h, "path\x00"+f.Path+"\x00")
		_, _ = h.Write(f.Data)
		_, _ = io.WriteString(h, "\x00end\x00")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// UnpackedFiles returns the regular files of the unpacked package (the tree the digest is computed over) with their raw bytes.
func UnpackedFiles(archive string) ([]RawFile, error) { return archiveTree(archive, DefaultLimits()) }

// ----------------------------------------------------------------------------------------------------------------------------- names

// cleanMemberPath is §4.2/§4.3: validate and clean one member name. It returns the cleaned relative slash path ("" only for a directory member
// that names the root).
func cleanMemberPath(name string, directory bool) (string, error) {
	if !utf8.ValidString(name) {
		return "", refuse(RefuseInvalidNameEncoding, "%q", name)
	}
	for _, r := range name {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return "", refuse(RefuseUnsafePath, "control character in %q", name)
		}
	}
	if strings.ContainsRune(name, '\\') {
		return "", refuse(RefuseUnsafePath, "backslash in %q", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", refuse(RefuseUnsafePath, "absolute path %q", name)
	}
	if len(name) >= 2 && name[1] == ':' && ((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z')) {
		return "", refuse(RefuseUnsafePath, "drive-letter path %q", name)
	}
	if !directory && strings.HasSuffix(name, "/") {
		return "", refuse(RefuseUnsafePath, "regular member with a trailing slash %q", name)
	}
	var segments []string
	for _, seg := range strings.Split(name, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			return "", refuse(RefuseUnsafePath, "'..' segment in %q", name)
		}
		segments = append(segments, seg)
	}
	if len(segments) == 0 && !directory {
		return "", refuse(RefuseUnsafePath, "empty path %q", name)
	}
	return strings.Join(segments, "/"), nil
}

// CollisionKey is §4.4: simple-lowercase(NFC(path)). Go's strings.ToLower applies the simple (per code point) lowercase mapping.
func CollisionKey(path string) string { return strings.ToLower(norm.NFC.String(path)) }

// ----------------------------------------------------------------------------------------------------------------------------- tree

type collector struct {
	limits  Limits
	files   []RawFile
	dirs    []string
	total   int64
	entries int
}

func (c *collector) countEntry() error {
	c.entries++
	if c.entries > c.limits.MaxEntries {
		return refuse(RefuseLimitExceeded, "more than %d archive members", c.limits.MaxEntries)
	}
	return nil
}

func (c *collector) checkSize(path string, size int64) error {
	if size < 0 || size > c.limits.MaxFileBytes {
		return refuse(RefuseLimitExceeded, "member too large: %q", path)
	}
	c.total += size
	if c.total > c.limits.MaxTotalBytes {
		return refuse(RefuseLimitExceeded, "total size exceeds %d bytes", c.limits.MaxTotalBytes)
	}
	return nil
}

// finish is §4.4–§4.6 on the collected members.
func (c *collector) finish(stripRoot bool) ([]RawFile, error) {
	if len(c.files) == 0 {
		return nil, refuse(RefuseEmptyTree, "no regular file")
	}
	keys := make(map[string]string, len(c.files))
	for _, f := range c.files {
		k := CollisionKey(f.Path)
		if prior, ok := keys[k]; ok {
			return nil, refuse(RefuseCollision, "%q and %q", prior, f.Path)
		}
		keys[k] = f.Path
	}
	for _, f := range c.files {
		parts := strings.Split(f.Path, "/")
		for i := 1; i < len(parts); i++ {
			if prior, ok := keys[CollisionKey(strings.Join(parts[:i], "/"))]; ok {
				return nil, refuse(RefuseFileDirConflict, "%q is a file and a directory of %q", prior, f.Path)
			}
		}
	}
	for _, d := range c.dirs {
		if d == "" {
			continue
		}
		if prior, ok := keys[CollisionKey(d)]; ok {
			return nil, refuse(RefuseFileDirConflict, "%q is a directory member and the file %q", d, prior)
		}
	}
	if stripRoot {
		return stripPackagingRoot(c.files), nil
	}
	return c.files, nil
}

// stripPackagingRoot is §4.6: one shared top-level directory P is removed when every file lies below it and P/SKILL.md (exact case) is a file.
// Load reads archives through archiveTree, so skil's scan and the tree digest see the same tree.
func stripPackagingRoot(files []RawFile) []RawFile {
	prefix := ""
	hasEntrypoint := false
	for _, f := range files {
		slash := strings.IndexByte(f.Path, '/')
		if slash <= 0 {
			return files
		}
		current := f.Path[:slash]
		if prefix == "" {
			prefix = current
		} else if current != prefix {
			return files
		}
		if f.Path == prefix+"/SKILL.md" {
			hasEntrypoint = true
		}
	}
	if !hasEntrypoint {
		return files
	}
	out := make([]RawFile, len(files))
	for i, f := range files {
		out[i] = RawFile{Path: strings.TrimPrefix(f.Path, prefix+"/"), Data: f.Data, Executable: f.Executable}
	}
	return out
}

// archiveTree reads an archive into its tree (§5): the form is chosen by the case-insensitive suffix, never sniffed.
func archiveTree(path string, limits Limits) ([]RawFile, error) {
	lower := strings.ToLower(path)
	var tgz bool
	switch {
	case strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz"):
		tgz = true
	case strings.HasSuffix(lower, ".zip"):
	default:
		return nil, refuse(RefuseUnsupportedFormat, "tree digest is defined for .tgz/.tar.gz/.zip packages only")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, refuse(RefuseNonRegular, "package is not a regular file")
	}
	if info.Size() > limits.MaxArchiveBytes {
		return nil, refuse(RefuseLimitExceeded, "archive exceeds %d bytes", limits.MaxArchiveBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limits.MaxArchiveBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limits.MaxArchiveBytes {
		return nil, refuse(RefuseLimitExceeded, "archive exceeds %d bytes", limits.MaxArchiveBytes)
	}
	if tgz {
		return tgzTree(data, limits)
	}
	return zipTree(data, limits)
}

// ----------------------------------------------------------------------------------------------------------------------------- tar (§5.1)

func tgzTree(data []byte, limits Limits) ([]RawFile, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data)) // multistream by default
	if err != nil {
		return nil, refuse(RefuseInvalidArchive, "gzip: %v", err)
	}
	tr := tar.NewReader(gz)
	c := &collector{limits: limits}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break // end-of-archive marker, or the stream ends at a header boundary; nothing after it is read
		}
		if err != nil {
			return nil, refuse(RefuseInvalidArchive, "tar: %v", err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			return nil, refuse(RefusePaxGlobalHeader, "pax global header")
		}
		for k := range h.PAXRecords {
			if strings.HasPrefix(k, "GNU.sparse.") {
				return nil, refuse(RefuseNonRegular, "GNU sparse member %q", h.Name)
			}
		}
		if int64(len(h.Name)) > limits.MaxHeaderBytes {
			return nil, refuse(RefuseLimitExceeded, "member name too long")
		}
		// archive/tar already turned an old V7 regular member (typeflag NUL) whose name ends in "/" into a directory and every other NUL member
		// into TypeReg; TypeRegA is checked anyway in case that ever changes.
		switch h.Typeflag {
		case tar.TypeDir:
			if err := c.countEntry(); err != nil {
				return nil, err
			}
			if h.Size != 0 {
				return nil, refuse(RefuseUnsafePath, "directory member with data %q", h.Name)
			}
			d, err := cleanMemberPath(h.Name, true)
			if err != nil {
				return nil, err
			}
			c.dirs = append(c.dirs, d)
			continue
		case tar.TypeReg, tar.TypeRegA: //nolint:staticcheck // TypeRegA is the V7 regular file, accepted by the spec
			if h.Typeflag == tar.TypeRegA && strings.HasSuffix(h.Name, "/") { //nolint:staticcheck
				return nil, refuse(RefuseUnsafePath, "regular member with a trailing slash %q", h.Name)
			}
		default:
			return nil, refuse(RefuseNonRegular, "type %q member %q", h.Typeflag, h.Name)
		}
		if err := c.countEntry(); err != nil {
			return nil, err
		}
		name, err := cleanMemberPath(h.Name, false)
		if err != nil {
			return nil, err
		}
		if err := c.checkSize(name, h.Size); err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if err != nil || int64(len(body)) != h.Size {
			return nil, refuse(RefuseInvalidArchive, "truncated member %q", name)
		}
		c.files = append(c.files, RawFile{Path: name, Data: body, Executable: h.Mode&0o111 != 0})
	}
	return c.finish(true)
}

// ----------------------------------------------------------------------------------------------------------------------------- zip (§5.2)

const (
	zipCreatorFAT   = 0
	zipCreatorUnix  = 3
	zipCreatorNTFS  = 11
	zipCreatorVFAT  = 14
	zipCreatorMacOS = 19
	sIFMT           = 0o170000
	sIFREG          = 0o100000
	sIFDIR          = 0o040000
)

func zipTree(data []byte, limits Limits) ([]RawFile, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) { // insecure names are refused below by §4.2, with the right code
		return nil, refuse(RefuseInvalidArchive, "zip: %v", err)
	}
	if len(zr.File) > limits.MaxEntries {
		return nil, refuse(RefuseLimitExceeded, "more than %d archive members", limits.MaxEntries)
	}
	locals, err := zipLocalNames(data, zr.File)
	if err != nil {
		return nil, err
	}
	c := &collector{limits: limits}
	for i, entry := range zr.File {
		raw := entry.Name
		if entry.Flags&0x800 == 0 {
			for j := 0; j < len(raw); j++ {
				if raw[j] >= 0x80 {
					return nil, refuse(RefuseInvalidNameEncoding, "non-ASCII name without the UTF-8 flag %q", raw)
				}
			}
		}
		if locals[i] != raw {
			return nil, refuse(RefuseZipNameMismatch, "local header name %q, central directory name %q", locals[i], raw)
		}
		if !utf8.ValidString(raw) {
			return nil, refuse(RefuseInvalidNameEncoding, "%q", raw)
		}
		if err := c.countEntry(); err != nil {
			return nil, err
		}
		creator := entry.CreatorVersion >> 8
		unixType, hasUnixType := uint32(0), false
		if creator == zipCreatorUnix || creator == zipCreatorMacOS {
			unixType, hasUnixType = (entry.ExternalAttrs>>16)&sIFMT, true
		}
		dosDir := (creator == zipCreatorFAT || creator == zipCreatorNTFS || creator == zipCreatorVFAT) && entry.ExternalAttrs&0x10 != 0
		if strings.HasSuffix(raw, "/") {
			if (hasUnixType && unixType != 0 && unixType != sIFDIR) || entry.UncompressedSize64 != 0 {
				return nil, refuse(RefuseUnsafePath, "directory member with data or a non-directory type %q", raw)
			}
			d, err := cleanMemberPath(raw, true)
			if err != nil {
				return nil, err
			}
			c.dirs = append(c.dirs, d)
			continue
		}
		if (hasUnixType && unixType != 0 && unixType != sIFREG) || dosDir {
			return nil, refuse(RefuseNonRegular, "%q", raw)
		}
		if entry.Flags&0x1 != 0 {
			return nil, refuse(RefuseZipEncrypted, "%q", raw)
		}
		if entry.Method != zip.Store && entry.Method != zip.Deflate {
			return nil, refuse(RefuseZipUnsupportedMethod, "%q method %d", raw, entry.Method)
		}
		name, err := cleanMemberPath(raw, false)
		if err != nil {
			return nil, err
		}
		if entry.UncompressedSize64 > uint64(limits.MaxFileBytes) {
			return nil, refuse(RefuseLimitExceeded, "member too large: %q", name)
		}
		if err := c.checkSize(name, int64(entry.UncompressedSize64)); err != nil {
			return nil, err
		}
		rc, err := entry.Open()
		if err != nil {
			return nil, refuse(RefuseInvalidArchive, "%q: %v", name, err)
		}
		// Reading to EOF makes archive/zip check the CRC-32 and the size.
		body, readErr := io.ReadAll(io.LimitReader(rc, limits.MaxFileBytes+1))
		_ = rc.Close()
		if readErr != nil || uint64(len(body)) != entry.UncompressedSize64 {
			return nil, refuse(RefuseInvalidArchive, "%q: CRC or size mismatch", name)
		}
		c.files = append(c.files, RawFile{Path: name, Data: body, Executable: entry.Mode()&0o111 != 0})
	}
	return c.finish(true)
}

// zipLocalNames returns the local file header name of every central directory entry, in order. archive/zip reads only the central directory
// name; extractors that use the local name would see another tree, so the two must agree byte for byte (§5.2). The central directory is
// re-parsed here to find each entry's local header offset (archive/zip does not expose it); a directory that does not list exactly the
// entries archive/zip listed is refused.
func zipLocalNames(data []byte, files []*zip.File) ([]string, error) {
	bad := func(format string, args ...any) error { return refuse(RefuseInvalidArchive, format, args...) }
	le := binary.LittleEndian
	const eocdLen = 22
	if len(data) < eocdLen {
		return nil, bad("no end of central directory")
	}
	eocd := -1
	for i := len(data) - eocdLen; i >= 0 && i >= len(data)-eocdLen-0xffff; i-- {
		if le.Uint32(data[i:]) == 0x06054b50 && i+eocdLen+int(le.Uint16(data[i+20:])) <= len(data) {
			eocd = i
			break
		}
	}
	if eocd < 0 {
		return nil, bad("no end of central directory")
	}
	count := uint64(le.Uint16(data[eocd+10:]))
	dirOff := uint64(le.Uint32(data[eocd+16:]))
	if count == 0xffff || dirOff == 0xffffffff {
		loc := eocd - 20
		if loc < 0 || le.Uint32(data[loc:]) != 0x07064b50 {
			return nil, bad("zip64 locator missing")
		}
		z := le.Uint64(data[loc+8:])
		if z > uint64(len(data))-56 || le.Uint32(data[z:]) != 0x06064b50 {
			return nil, bad("zip64 end of central directory missing")
		}
		count, dirOff = le.Uint64(data[z+32:]), le.Uint64(data[z+48:])
	}
	if count != uint64(len(files)) {
		return nil, bad("central directory lists %d entries, archive/zip %d", count, len(files))
	}
	out := make([]string, len(files))
	pos := dirOff
	for i := range files {
		if pos > uint64(len(data)) || uint64(len(data))-pos < 46 || le.Uint32(data[pos:]) != 0x02014b50 {
			return nil, bad("central directory record %d malformed", i)
		}
		rec := data[pos:]
		nameLen, extraLen, commentLen := uint64(le.Uint16(rec[28:])), uint64(le.Uint16(rec[30:])), uint64(le.Uint16(rec[32:]))
		if uint64(len(rec)) < 46+nameLen+extraLen+commentLen {
			return nil, bad("central directory record %d truncated", i)
		}
		name := string(rec[46 : 46+nameLen])
		if name != files[i].Name {
			return nil, bad("central directory record %d does not match archive/zip", i)
		}
		off := uint64(le.Uint32(rec[42:]))
		if off == 0xffffffff {
			found := false
			extra := rec[46+nameLen : 46+nameLen+extraLen]
			for len(extra) >= 4 {
				id, size := le.Uint16(extra), int(le.Uint16(extra[2:]))
				if len(extra) < 4+size {
					break
				}
				if id == 0x0001 {
					field := extra[4 : 4+size]
					skip := 0
					if le.Uint32(rec[24:]) == 0xffffffff {
						skip += 8
					}
					if le.Uint32(rec[20:]) == 0xffffffff {
						skip += 8
					}
					if len(field) >= skip+8 {
						off, found = le.Uint64(field[skip:]), true
					}
					break
				}
				extra = extra[4+size:]
			}
			if !found {
				return nil, bad("zip64 local header offset missing for %q", name)
			}
		}
		if off > uint64(len(data)) || uint64(len(data))-off < 30 || le.Uint32(data[off:]) != 0x04034b50 {
			return nil, bad("bad local header for %q", name)
		}
		localLen := uint64(le.Uint16(data[off+26:]))
		if uint64(len(data))-off-30 < localLen {
			return nil, bad("truncated local header for %q", name)
		}
		out[i] = string(data[off+30 : off+30+localLen])
		pos += 46 + nameLen + extraLen + commentLen
	}
	return out, nil
}

// ----------------------------------------------------------------------------------------------------------------------------- directory (§5.3)

func directoryTree(root string, limits Limits) ([]RawFile, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, refuse(RefuseNonRegular, "root is not a directory (or is a symlink)")
	}
	c := &collector{limits: limits}
	var walk func(dir string, rel []string) error
	walk = func(dir string, rel []string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			seg := e.Name()
			if !utf8.ValidString(seg) {
				return refuse(RefuseInvalidNameEncoding, "%q", seg)
			}
			relPath := strings.Join(append(append([]string(nil), rel...), seg), "/")
			if _, err := cleanMemberPath(relPath, false); err != nil {
				return err
			}
			full := filepath.Join(dir, seg)
			st, err := os.Lstat(full)
			if err != nil {
				return err
			}
			if err := c.countEntry(); err != nil {
				return err
			}
			switch {
			case st.IsDir():
				c.dirs = append(c.dirs, relPath)
				if err := walk(full, append(append([]string(nil), rel...), seg)); err != nil {
					return err
				}
			case st.Mode().IsRegular():
				if err := c.checkSize(relPath, st.Size()); err != nil {
					return err
				}
				f, err := openNoFollow(full)
				if err != nil {
					return refuse(RefuseNonRegular, "%q: %v", relPath, err)
				}
				fst, err := f.Stat()
				if err != nil || !fst.Mode().IsRegular() {
					_ = f.Close()
					return refuse(RefuseNonRegular, "%q changed while it was read", relPath)
				}
				body, err := io.ReadAll(io.LimitReader(f, limits.MaxFileBytes+1))
				_ = f.Close()
				if err != nil {
					return err
				}
				if int64(len(body)) > limits.MaxFileBytes {
					return refuse(RefuseLimitExceeded, "%q grew beyond the file limit", relPath)
				}
				c.files = append(c.files, RawFile{Path: relPath, Data: body, Executable: fst.Mode()&0o111 != 0})
			default:
				return refuse(RefuseNonRegular, "%q is not a regular file or directory", relPath)
			}
		}
		return nil
	}
	if err := walk(root, nil); err != nil {
		return nil, err
	}
	return c.finish(false)
}
