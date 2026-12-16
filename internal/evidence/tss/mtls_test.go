package tss

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type pki struct {
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
	serial int64
}

func newPKI(t *testing.T) *pki {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	return &pki{ca: ca, caKey: k, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), serial: 1}
}

func (p *pki) issue(t *testing.T, cn string, dns []string, usage x509.ExtKeyUsage, ips ...string) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: cn}, DNSNames: dns, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.ca, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func writePEM(t *testing.T, dir, name string, c tls.Certificate) (certFile, keyFile string) {
	certFile, keyFile = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), 0o600)
	kb, _ := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600)
	return
}

// The transport authenticates the runner and its workload; the service binds them to the proof.
func TestMutualTLSBindsRunnerAndWorkload(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	e := newH(t)
	e.now = time.Now() // real TLS validity needs the real clock; the proofs follow it
	caFile := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(caFile, p.caPEM, 0o600)
	srvCert, srvKey := writePEM(t, dir, "server", p.issue(t, "tss", []string{"localhost"}, x509.ExtKeyUsageServerAuth))
	cfg, err := ServerTLS(srvCert, srvKey, caFile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(e.svc.Handler())
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(p.caPEM)
	client := func(cert *tls.Certificate) *http.Client {
		c := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, ServerName: "localhost"}
		if cert != nil {
			c.Certificates = []tls.Certificate{*cert}
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: c}, Timeout: 10 * time.Second}
	}
	good := p.issue(t, "runner-1", []string{"ci.example"}, x509.ExtKeyUsageClientAuth)
	r := e.build(t, nil, nil)
	if _, err := RequestV2(client(&good), srv.URL+"/v2/sign", r.req); err != nil {
		t.Fatalf("authenticated runner: %v", err)
	}
	// no client certificate: the handshake fails
	r2 := e.build(t, nil, nil)
	if _, err := RequestV2(client(nil), srv.URL+"/v2/sign", r2.req); err == nil {
		t.Fatal("a client without a certificate was served")
	}
	// a certificate of another CA
	other := newPKI(t)
	foreign := other.issue(t, "runner-1", []string{"ci.example"}, x509.ExtKeyUsageClientAuth)
	if _, err := RequestV2(client(&foreign), srv.URL+"/v2/sign", r2.req); err == nil {
		t.Fatal("a client certificate of a foreign CA was served")
	}
	// a valid certificate of ANOTHER runner or workload cannot sign for runner-1
	for name, c := range map[string]tls.Certificate{"other runner": p.issue(t, "runner-2", []string{"ci.example"}, x509.ExtKeyUsageClientAuth),
		"other workload": p.issue(t, "runner-1", []string{"evil.example"}, x509.ExtKeyUsageClientAuth)} {
		r3 := e.build(t, nil, nil)
		if _, err := RequestV2(client(&c), srv.URL+"/v2/sign", r3.req); err == nil {
			t.Errorf("%s: a certificate that is not runner-1/ci.example signed for it", name)
		}
	}
	// TLS below 1.3 is not offered
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MaxVersion: tls.VersionTLS12, ServerName: "localhost", Certificates: []tls.Certificate{good}}}}
	if _, err := RequestV2(old, srv.URL+"/v2/sign", r2.req); err == nil {
		t.Fatal("TLS 1.2 was accepted")
	}
}
