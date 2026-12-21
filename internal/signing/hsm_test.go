package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/domehahn/skil/pkg/skil"
)

// The hardware signer used to label a software-key signature as "hardware.yubikey" (this test asserted that) and to emit the placeholder
// "hardware_hsm_signature_slot_N" without a key. Both are fake hardware signatures; the signer now fails closed in every case.
func TestSignAttestationHardwareBindsHardwareProvider(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []ed25519.PrivateKey{priv, nil} {
		for _, provider := range []string{"yubikey", "pkcs11", "hsm", ""} {
			att := skil.Attestation{
				Subject:  skil.Subject{Name: "test-skill", SHA256: "abc"},
				Producer: skil.Producer{Name: "skil", Version: "1.0.0"},
			}
			err := SignAttestationHardware(&att, HardwareSignerOptions{Provider: provider, Slot: 3, KeyID: KeyID(pub)}, key)
			if !errors.Is(err, ErrHardwareSignerUnavailable) {
				t.Fatalf("provider %q, key %v: want ErrHardwareSignerUnavailable, got %v", provider, key != nil, err)
			}
			if att.Signature != nil || att.Producer.Name != "skil" {
				t.Fatalf("provider %q: a refused hardware signature modified the attestation: %+v", provider, att)
			}
		}
	}
}
