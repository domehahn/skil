// Package vetest builds skeval Verified Evaluations for tests (the producing side lives in skeval). It is imported by tests only and holds no
// production logic: the field-by-field shape below mirrors skeval pkg/record.VerifiedEvaluation.
package vetest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/domehahn/skil/internal/signing"
)

const PayloadType = "application/vnd.skeval.verified-evaluation.v1+json"

// Positive returns a positive, complete, production-capable verified evaluation for the package and tree digests as a generic map, so tests can bend
// single members: the ADP agent harness (adp-harness) with a real provider model over the agent-driver bridge. Scripted bends it into a purely
// scripted one (which production evidence refuses).
func Positive(pkgDigest, treeDigest string, now time.Time) map[string]any {
	d := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	return map[string]any{
		"schema_version": "skeval.verified-evaluation/v1",
		"subject":        map[string]any{"artifact_digest": treeDigest, "package_digest": pkgDigest, "tree_digest": treeDigest},
		"record_digest":  d("1"), "spec_digest": d("2"), "suite_digest": d("3"), "authorization_id": "ea-test-1", "authorization_digest": d("4"),
		"task_id": "task-1", "run_id": "run-1", "runner_key_id": d("5"), "runner_identity": "skeval-runner", "runner_version": "0.1.0", "runner_digest": d("6"),
		"harness_digest": d("7"), "isolation_backend": "adp-harness:docker", "isolation_bridge": "adp-harness-driver", "policy_digest": d("8"),
		"verifier_policy_digest": d("9"), "model_mode": "provider", "harness_adapter": "adp-harness", "driver_digest": d("d"),
		"counts":              map[string]any{"required": 6, "executed": 6, "passed": 6, "failed": 0, "skipped": 0, "errors": 0},
		"coverage_sufficient": true, "executed_all_required": true, "passed": true,
		"observations_digest": d("a"), "results_digest": d("b"),
		"verified_at": now.UTC().Format(time.RFC3339), "expires_at": now.Add(2 * time.Hour).UTC().Format(time.RFC3339),
		"verifier_key_id": "",
	}
}

// Scripted turns a verified evaluation into a purely scripted one: skeval's scripted harness (skeval-scripted, model_mode scripted) in skrun's native
// evaluation mode.
func Scripted(ve map[string]any) {
	ve["harness_adapter"], ve["model_mode"], ve["isolation_bridge"], ve["isolation_backend"] = "skeval-scripted", "scripted", "skrun-evaluation-mode", "skrun"
}

// Sign signs the payload as the verifier (verifier_key_id is set to the signer's fingerprint unless the test already bent it) and returns the
// DSSE envelope as JSON.
func Sign(priv ed25519.PrivateKey, ve map[string]any) []byte {
	if id, _ := ve["verifier_key_id"].(string); id == "" {
		ve["verifier_key_id"] = signing.KeyID(priv.Public().(ed25519.PublicKey))
	}
	payload, _ := json.Marshal(ve)
	return SignRaw(priv, PayloadType, payload)
}

// SignRaw signs arbitrary payload bytes under any payload type with the key (key id = fingerprint).
func SignRaw(priv ed25519.PrivateKey, payloadType string, payload []byte) []byte {
	sig := ed25519.Sign(priv, signing.DSSEPAE(payloadType, payload))
	env, _ := json.Marshal(map[string]any{"payloadType": payloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": signing.KeyID(priv.Public().(ed25519.PublicKey)), "sig": base64.StdEncoding.EncodeToString(sig)}}})
	return env
}

// SignAs signs with priv but names keyID in the envelope (a signer claiming another identity).
func SignAs(priv ed25519.PrivateKey, keyID, payloadType string, payload []byte) []byte {
	sig := ed25519.Sign(priv, signing.DSSEPAE(payloadType, payload))
	env, _ := json.Marshal(map[string]any{"payloadType": payloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": keyID, "sig": base64.StdEncoding.EncodeToString(sig)}}})
	return env
}

// KeyMap is the {key_id: base64 public key} form of a trusted key file.
func KeyMap(pub ed25519.PublicKey) map[string]string {
	return map[string]string{signing.KeyID(pub): base64.StdEncoding.EncodeToString(pub)}
}
