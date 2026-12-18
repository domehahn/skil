package evidence

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/domehahn/skil/internal/signing"
	"github.com/domehahn/skil/pkg/skil"
)

// canonicalIDs returns the declared key id plus the canonical fingerprint of the trusted public key it
// resolved to. Recording both defeats relabelling of an author key (a --key-id that is not the fingerprint).
func canonicalIDs(declared string, trusted map[string]string) []string {
	ids := []string{declared}
	if b, err := base64.StdEncoding.DecodeString(trusted[declared]); err == nil && len(b) == 32 {
		ids = append(ids, signing.KeyID(b))
	}
	return ids
}

// VerifyPackageSignature verifies the detached package signature against the trusted author keys and binds it to
// the package digest. trusted maps key id to base64 raw Ed25519 public key.
func VerifyPackageSignature(stmt *skil.PackageStatement, packageDigest string, trusted map[string]string) AuthorProof {
	if stmt == nil {
		return AuthorProof{}
	}
	p := AuthorProof{Supplied: true}
	if err := signing.VerifyPackageStatement(*stmt, trusted); err != nil {
		p.Detail = err.Error()
		return p
	}
	p.Verified = true
	p.KeyIDs = canonicalIDs(stmt.Signature.KeyID, trusted)
	p.BoundToDigest = packageDigest != "" && stmt.PackageSHA256 == packageDigest
	if !p.BoundToDigest {
		p.Detail = "package signature statement names a different package digest"
	}
	sum := sha256.Sum256([]byte(stmt.PackageSHA256 + "\n" + stmt.Signature.Value))
	p.PayloadDigest = "sha256:" + hex.EncodeToString(sum[:])
	return p
}

// VerifyProvenanceProof verifies the DSSE provenance and that its in-toto subject is the package digest.
func VerifyProvenanceProof(prov *skil.Provenance, packageDigest string, trusted map[string]string) AuthorProof {
	if prov == nil {
		return AuthorProof{}
	}
	p := AuthorProof{Supplied: true}
	stmt, err := signing.ParseProvenance(*prov)
	if err != nil {
		p.Detail = err.Error()
		return p
	}
	for _, s := range prov.Signatures {
		one := *prov
		one.Signatures = []skil.DSSESignature{s}
		if signing.VerifyProvenance(one, trusted) == nil {
			p.Verified = true
			p.KeyIDs = append(p.KeyIDs, canonicalIDs(s.KeyID, trusted)...)
		}
	}
	if !p.Verified {
		p.Detail = "no trusted DSSE signature verified"
		return p
	}
	for _, sub := range stmt.Subject {
		if packageDigest != "" && sub.Digest["sha256"] == packageDigest {
			p.BoundToDigest = true
		}
	}
	if !p.BoundToDigest {
		p.Detail = "provenance subject does not name the package digest"
	}
	p.BuilderID = stmt.Predicate.RunDetails.Builder.ID
	p.SourceRepository = stmt.Predicate.BuildDefinition.ExternalParameters["source_repository"]
	p.SourceCommit = stmt.Predicate.BuildDefinition.ExternalParameters["source_commit"]
	raw, _ := base64.StdEncoding.DecodeString(prov.Payload)
	sum := sha256.Sum256(raw)
	p.PayloadDigest = "sha256:" + hex.EncodeToString(sum[:])
	return p
}

// ParseTrustedKeys validates a key-id -> base64 public key map.
func ParseTrustedKeys(m map[string]string) error {
	for id, k := range m {
		b, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(b) != 32 {
			return fmt.Errorf("trusted key %q is not a base64 raw Ed25519 public key", id)
		}
	}
	return nil
}
