package signing

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/domehahn/skil/pkg/skil"
)

// SessionContextOptions is the agent session a session-bound attestation is bound to. It is supplied by the caller (skil attest
// --session-bound --session-context FILE); skil never invents it. An earlier version bound hard-coded placeholder values ("Canonical Agent
// System Prompt", seed 42), which bound the attestation to no real session.
type SessionContextOptions struct {
	SystemPrompt  string  `json:"system_prompt"`
	Temperature   float64 `json:"temperature"`
	Seed          int64   `json:"seed"`
	SessionMemory string  `json:"session_memory"`
}

const sessionDigestDomain = "skil.session-context/v1"

// Validate refuses a session context that cannot identify a real session.
func (o SessionContextOptions) Validate() error {
	switch {
	case strings.TrimSpace(o.SystemPrompt) == "":
		return errors.New("session context: system_prompt is required")
	case math.IsNaN(o.Temperature) || math.IsInf(o.Temperature, 0) || o.Temperature < 0:
		return errors.New("session context: temperature must be a finite, non-negative number")
	}
	return nil
}

// SessionDigest is sha256 over an unambiguous framing of the session context: a domain tag and length-prefixed fields, so no two different
// contexts share a digest by moving bytes between fields.
func SessionDigest(o SessionContextOptions) string {
	h := sha256.New()
	for _, field := range []string{sessionDigestDomain, o.SystemPrompt, fmt.Sprintf("%v", o.Temperature), fmt.Sprintf("%d", o.Seed), o.SessionMemory} {
		_, _ = fmt.Fprintf(h, "%d:", len(field))
		_, _ = io.WriteString(h, field)
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil))
}

// LoadSessionContext reads a session context file strictly (unknown members and trailing data are refused) and validates it.
func LoadSessionContext(path string) (SessionContextOptions, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return SessionContextOptions{}, fmt.Errorf("session context: %w", err)
	}
	var o SessionContextOptions
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		return SessionContextOptions{}, fmt.Errorf("session context: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return SessionContextOptions{}, errors.New("session context: trailing data")
	}
	return o, o.Validate()
}

// BindSessionDigest appends a session_bound_digest evidence record to the attestation and returns the digest. It binds nothing and returns ""
// for a context that does not validate (fail closed: no binding to an empty or placeholder session).
func BindSessionDigest(attestation *skil.Attestation, opts SessionContextOptions) string {
	if attestation == nil || opts.Validate() != nil {
		return ""
	}
	sessionDigest := SessionDigest(opts)
	attestation.Evidence = append(attestation.Evidence, skil.Evidence{
		Type:          "session_bound_digest",
		Producer:      "skil",
		ProducerVer:   skil.Version,
		SubjectDigest: attestation.Subject.SHA256,
		Timestamp:     time.Now().UTC(),
		PayloadDigest: sessionDigest,
	})
	return sessionDigest
}
