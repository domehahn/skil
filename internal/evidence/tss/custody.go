package tss

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/domehahn/skil/internal/signing"
)

// TransitSigner is the key-custody interface of the evidence-signing key for an OpenBao/Vault-transit-style service (and any KMS behind the same
// two calls): the private key never exists in this process. It implements evidence.PAESigner.
//
//	GET  {Addr}/v1/transit/keys/{Key}        -> {"data":{"type":"ed25519","keys":{"<version>":{"public_key":"<base64>"}},"latest_version":N}}
//	POST {Addr}/v1/transit/sign/{Key}        {"input":"<base64 PAE>"} -> {"data":{"signature":"vault:v<N>:<base64>"}}
//
// Requests carry the token in X-Vault-Token. Plain http is accepted only to a loopback address (tests). Every answer is verified locally before it is
// used: the signature must verify under the public key the service itself reported, and that key's fingerprint is the signer key id; a service that
// returns anything else is a refusal, never a retry with another key.
type TransitSigner struct {
	Addr, Key, Token string
	Client           *http.Client
	pub              ed25519.PublicKey
}

// NewTransitSigner fetches and pins the public key.
func NewTransitSigner(addr, key, token string, client *http.Client) (*TransitSigner, error) {
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1"))) {
		return nil, errors.New("the key custody service must be reached over https (plain http only to loopback)")
	}
	if key == "" || token == "" {
		return nil, errors.New("key name and token are required")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	t := &TransitSigner{Addr: strings.TrimRight(addr, "/"), Key: key, Token: token, Client: client}
	req, _ := http.NewRequest(http.MethodGet, t.Addr+"/v1/transit/keys/"+url.PathEscape(key), nil)
	req.Header.Set("X-Vault-Token", token)
	var out struct {
		Data struct {
			Type          string                       `json:"type"`
			Keys          map[string]map[string]string `json:"keys"`
			LatestVersion int                          `json:"latest_version"`
		} `json:"data"`
	}
	if err := t.do(req, &out); err != nil {
		return nil, err
	}
	if out.Data.Type != "ed25519" {
		return nil, fmt.Errorf("custody key type %q is not ed25519", out.Data.Type)
	}
	k, ok := out.Data.Keys[fmt.Sprint(out.Data.LatestVersion)]
	if !ok {
		return nil, errors.New("custody service reported no key for its latest version")
	}
	raw, err := base64.StdEncoding.DecodeString(k["public_key"])
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("custody service reported a malformed public key")
	}
	t.pub = ed25519.PublicKey(raw)
	return t, nil
}

func (t *TransitSigner) do(req *http.Request, out any) error {
	resp, err := t.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("key custody service: %s", resp.Status)
	}
	return json.Unmarshal(b, out)
}

func (t *TransitSigner) PublicKey() ed25519.PublicKey { return t.pub }
func (t *TransitSigner) KeyID() string                { return signing.KeyID(t.pub) }

func (t *TransitSigner) SignPAE(payloadType string, payload []byte) ([]byte, error) {
	pae := signing.DSSEPAE(payloadType, payload)
	body, _ := json.Marshal(map[string]string{"input": base64.StdEncoding.EncodeToString(pae)})
	req, _ := http.NewRequest(http.MethodPost, t.Addr+"/v1/transit/sign/"+url.PathEscape(t.Key), bytes.NewReader(body))
	req.Header.Set("X-Vault-Token", t.Token)
	req.Header.Set("Content-Type", "application/json")
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := t.do(req, &out); err != nil {
		return nil, err
	}
	parts := strings.SplitN(out.Data.Signature, ":", 3)
	if len(parts) != 3 {
		return nil, errors.New("custody service returned a malformed signature")
	}
	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(t.pub, pae, sig) {
		return nil, errors.New("custody service returned a signature that does not verify under its own public key")
	}
	return sig, nil
}
