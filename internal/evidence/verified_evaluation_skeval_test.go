package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skil/internal/evidence/vetest"
)

// Records produced by skeval's own signer (testdata/skeval/SOURCE). skil's strict decoder used to refuse every one of them with
// `unknown field "driver_digest"`, because skeval always emits driver_digest (and model_binding when model calls were attested).
func loadSkevalFixture(t *testing.T, name string) ([]byte, map[string]string) {
	t.Helper()
	env, err := os.ReadFile("testdata/skeval/" + name)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/skeval/verifier-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	return env, keys
}

var skevalFixtureNow = time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)

func TestOpenVerifiedEvaluationAcceptsRealSkevalOutput(t *testing.T) {
	for _, name := range []string{"verified-evaluation.skeval.json", "verified-evaluation-model-binding.skeval.json"} {
		env, keys := loadSkevalFixture(t, name)
		o, err := OpenVerifiedEvaluation(env, keys, skevalFixtureNow)
		if err != nil {
			t.Fatalf("%s: current skeval output refused: %v", name, err)
		}
		if o.V.DriverDigest != "sha256:"+strings.Repeat("d", 64) || o.V.Outcome() != OutcomeExecuted || !strings.Contains(o.V.Detail(), "driver_digest=") {
			t.Fatalf("%s: decoded %+v", name, o.V)
		}
		if strings.Contains(name, "model-binding") && (o.V.ModelBinding == nil || o.V.ModelBinding.Calls != 6 || o.V.ModelBinding.Kind != ModelCallBindingKind) {
			t.Fatalf("%s: model_binding not decoded: %+v", name, o.V.ModelBinding)
		}
		if err := o.BindTo("sha256:"+strings.Repeat("e", 64), "sha256:"+strings.Repeat("c", 64)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func payloadOf(t *testing.T, env []byte) map[string]any {
	t.Helper()
	var e struct {
		Payload string `json:"payload"`
	}
	_ = json.Unmarshal(env, &e)
	raw, _ := base64.StdEncoding.DecodeString(e.Payload)
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// The decoder still refuses unknown members, at the top level and inside model_binding, and members skeval's verifier cannot produce.
func TestOpenVerifiedEvaluationStillRefusesUnknownAndInvalidMembers(t *testing.T) {
	env, _ := loadSkevalFixture(t, "verified-evaluation-model-binding.skeval.json")
	base := payloadOf(t, env)
	pub, priv := testKey(t)
	keys := vetest.KeyMap(pub)
	cases := map[string]func(m map[string]any){
		"unknown top-level member":     func(m map[string]any) { m["grader_verdict"] = "PASS" },
		"unknown model_binding member": func(m map[string]any) { m["model_binding"].(map[string]any)["trusted"] = true },
		"malformed driver_digest":      func(m map[string]any) { m["driver_digest"] = "sha256:XYZ" },
		"binding without provider mode": func(m map[string]any) {
			m["model_mode"] = "scripted"
		},
		"wrong binding kind": func(m map[string]any) { m["model_binding"].(map[string]any)["kind"] = "self-reported" },
		"unsorted key ids": func(m map[string]any) {
			m["model_binding"].(map[string]any)["attestation_key_ids"] = []any{"sha256:" + strings.Repeat("2", 64), "sha256:" + strings.Repeat("1", 64)}
		},
		"negative calls": func(m map[string]any) { m["model_binding"].(map[string]any)["calls"] = -1 },
		"bad registry digest": func(m map[string]any) {
			m["model_binding"].(map[string]any)["registry_digest"] = "sha256:" + strings.Repeat("f", 64)
		},
		"bad attestations dig": func(m map[string]any) { m["model_binding"].(map[string]any)["attestations_digest"] = "x" },
	}
	for name, bend := range cases {
		m := map[string]any{}
		b, _ := json.Marshal(base)
		_ = json.Unmarshal(b, &m)
		m["verifier_key_id"] = ""
		bend(m)
		if _, err := OpenVerifiedEvaluation(vetest.Sign(priv, m), keys, skevalFixtureNow); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// control: the unbent payload re-signed with the test key opens
	m := map[string]any{}
	b, _ := json.Marshal(base)
	_ = json.Unmarshal(b, &m)
	m["verifier_key_id"] = ""
	if _, err := OpenVerifiedEvaluation(vetest.Sign(priv, m), keys, skevalFixtureNow); err != nil {
		t.Fatalf("control refused: %v", err)
	}
}

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}
