package signing

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/domehahn/skil/pkg/skil"
)

// ErrHardwareSignerUnavailable is returned for every hardware signer request. skil has no PKCS#11, YubiKey or HSM integration. An earlier
// version wrote the literal string "hardware_hsm_signature_slot_N" as the signature when no key was given, and labelled signatures made with a
// software key as "hardware.<provider>". Neither was a hardware signature, so both paths now fail closed. Signing keys that must not live in a
// file belong to the Trusted Signing Service (internal/evidence/tss, OpenBao Transit custody).
var ErrHardwareSignerUnavailable = errors.New("hardware signers (pkcs11, yubikey, hsm) are not implemented in skil: no hardware signature can be produced; use --signing-key for a file key, or the Trusted Signing Service (skil evidence tss, Transit custody) for a non-file key")

type HardwareSignerOptions struct {
	Provider    string `json:"provider"` // "pkcs11", "yubikey", "hsm"
	Slot        int    `json:"slot"`     // token slot index
	KeyID       string `json:"key_id"`   // key label/identifier
	TokenSerial string `json:"token_serial,omitempty"`
}

// SignAttestationHardware always fails with ErrHardwareSignerUnavailable and leaves the attestation unchanged. It never emits a placeholder
// signature, and it never presents a software-key signature as a hardware one.
func SignAttestationHardware(attestation *skil.Attestation, options HardwareSignerOptions, _ ed25519.PrivateKey) error {
	if attestation == nil {
		return errors.New("attestation is required")
	}
	return fmt.Errorf("signer %q: %w", options.Provider, ErrHardwareSignerUnavailable)
}
