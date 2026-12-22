package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/danko-miladinovic/fort/atls"
	"github.com/danko-miladinovic/fort/atls/attestation"
	"github.com/danko-miladinovic/fort/atls/ea"
)

// testServerConfig is the verifier's aTLS configuration with dummy evidence
// accepted, as in the plain-VM campaign, so the tests need no SEV-SNP
// hardware; the admission and key checks are the ones under test.
func testServerConfig(t *testing.T) *atls.ServerConfig {
	t.Helper()
	serverCert, err := atls.GenerateCertificate()
	if err != nil {
		t.Fatal(err)
	}
	return &atls.ServerConfig{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		},
		AttestationPolicy: attestation.VerificationPolicy{
			EvidenceVerifier: &SNPEvidenceVerifier{AllowDummy: true},
		},
	}
}

// startEnrollmentServer runs the real accept loop (serve) on a loopback port.
func startEnrollmentServer(t *testing.T) string {
	t.Helper()
	ca, err := newIssuingCA()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go serve(ln, testServerConfig(t), ca)
	return ln.Addr().String()
}

type leafExtensions func(*tls.ConnectionState, *ea.AuthenticatorRequest, *x509.Certificate) ([]ea.Extension, error)

// enroll performs one client enrollment and returns the server's whole reply.
// A rejected worker gets the connection closed without any certificate.
func enroll(t *testing.T, addr string, identity tls.Certificate, exts leafExtensions, csrKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	conn, err := atls.Dial("tcp", addr, &atls.ClientConfig{
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
		},
		Identity:            identity,
		BuildLeafExtensions: exts,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "fort-ray-worker"}}, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	// The server may already have closed a rejected connection, so a failed
	// write or a reset on read just means no certificate arrives.
	_, _ = conn.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	data, _ := io.ReadAll(conn)
	return data
}

func newIdentity(t *testing.T) (tls.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	identity, err := atls.GenerateCertificate()
	if err != nil {
		t.Fatal(err)
	}
	return identity, identity.PrivateKey.(*ecdsa.PrivateKey)
}

func TestEnrollmentIssuesCertForAttestedKey(t *testing.T) {
	addr := startEnrollmentServer(t)
	identity, key := newIdentity(t)

	reply := enroll(t, addr, identity, atls.ExampleAttesterLeafExtensions, key)

	block, _ := pem.Decode(reply)
	if block == nil {
		t.Fatalf("attested worker got no certificate; reply %q", reply)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("issued certificate is not for the attested key")
	}
}

func TestEnrollmentRejectsAuthenticatorWithoutEvidence(t *testing.T) {
	addr := startEnrollmentServer(t)
	identity, key := newIdentity(t)

	// No leaf extensions: a valid EA certificate but no attestation evidence.
	if reply := enroll(t, addr, identity, nil, key); len(reply) != 0 {
		t.Fatalf("worker without evidence was issued %q", reply)
	}
}

func TestEnrollmentRejectsCSRForUnattestedKey(t *testing.T) {
	addr := startEnrollmentServer(t)
	identity, _ := newIdentity(t)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	if reply := enroll(t, addr, identity, atls.ExampleAttesterLeafExtensions, otherKey); len(reply) != 0 {
		t.Fatalf("CSR for a key other than the attested one was issued %q", reply)
	}
}

func TestAdmittedLeaf(t *testing.T) {
	leaf := &x509.Certificate{}
	verified := func(evidence, binding bool) *attestation.VerifiedPayload {
		return &attestation.VerifiedPayload{EvidenceVerified: evidence, BindingVerified: binding}
	}
	tests := []struct {
		name string
		res  *ea.ValidationResult
		ok   bool
	}{
		{"nil result", nil, false},
		{"empty authenticator", &ea.ValidationResult{Empty: true}, false},
		{"no chain", &ea.ValidationResult{Attestation: verified(true, true)}, false},
		{"no attestation", &ea.ValidationResult{Chain: []*x509.Certificate{leaf}}, false},
		{"evidence unverified", &ea.ValidationResult{Chain: []*x509.Certificate{leaf}, Attestation: verified(false, true)}, false},
		{"binding unverified", &ea.ValidationResult{Chain: []*x509.Certificate{leaf}, Attestation: verified(true, false)}, false},
		{"verified", &ea.ValidationResult{Chain: []*x509.Certificate{leaf}, Attestation: verified(true, true)}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := admittedLeaf(tt.res)
			if tt.ok {
				if err != nil || got != leaf {
					t.Fatalf("want leaf admitted, got %v, %v", got, err)
				}
			} else if err == nil {
				t.Fatal("want rejection, got admission")
			}
		})
	}
}

// A client that opens a connection and never handshakes must not hold up
// other workers' enrollment (atls.Listener.Accept handshook inline, so it did).
func TestStalledClientDoesNotBlockEnrollment(t *testing.T) {
	addr := startEnrollmentServer(t)
	stalled, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	time.Sleep(50 * time.Millisecond) // let the server accept it first

	identity, key := newIdentity(t)
	done := make(chan []byte, 1)
	go func() { done <- enroll(t, addr, identity, atls.ExampleAttesterLeafExtensions, key) }()
	select {
	case reply := <-done:
		if block, _ := pem.Decode(reply); block == nil {
			t.Fatalf("no certificate while another client stalls; reply %q", reply)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("enrollment blocked behind a stalled client")
	}
}

func TestHandleConnReportsTiming(t *testing.T) {
	ca, err := newIssuingCA()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// A verifier that takes a known time, so the check does not depend on the
	// clock resolving sub-millisecond phases (Windows ticks at ~0.5 ms).
	const verifyDelay = 30 * time.Millisecond
	cfg := testServerConfig(t)
	cfg.AttestationPolicy.EvidenceVerifier = slowVerifier{cfg.AttestationPolicy.EvidenceVerifier, verifyDelay}
	type result struct {
		t   enrollTiming
		err error
	}
	results := make(chan result, 2)
	go func() {
		for i := 0; i < 2; i++ {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			tm, err := handleConn(raw, cfg, ca)
			results <- result{tm, err}
		}
	}()

	identity, key := newIdentity(t)
	enroll(t, ln.Addr().String(), identity, atls.ExampleAttesterLeafExtensions, key)
	r := <-results
	if r.err != nil {
		t.Fatalf("admitted worker: %v", r.err)
	}
	tm := r.t
	if tm.stage != "done" || tm.worker != "127.0.0.1" {
		t.Fatalf("stage=%q worker=%q", tm.stage, tm.worker)
	}
	if tm.verify < verifyDelay {
		t.Errorf("verify = %v, want at least %v", tm.verify, verifyDelay)
	}
	if tm.verify > tm.ea {
		t.Errorf("verify (%v) is part of ea (%v)", tm.verify, tm.ea)
	}
	if sum := tm.tls + tm.ea + tm.csr + tm.issue + tm.send; sum > tm.total {
		t.Errorf("phases (%v) exceed total (%v)", sum, tm.total)
	}
	line := tm.String()
	for _, k := range []string{"worker=127.0.0.1 ", "stage=done ", "tls_ms=", "verify_ms=", "total_ms=", "done_unix="} {
		if !strings.Contains(line, k) {
			t.Errorf("log line lacks %q: %s", k, line)
		}
	}

	// A rejected worker still reports how far it got.
	identity, key = newIdentity(t)
	enroll(t, ln.Addr().String(), identity, nil, key)
	r = <-results
	if r.err == nil || r.t.stage != "admit" {
		t.Fatalf("worker without evidence: stage=%q err=%v", r.t.stage, r.err)
	}
}

type slowVerifier struct {
	inner attestation.EvidenceVerifier
	delay time.Duration
}

func (v slowVerifier) VerifyEvidence(evidence []byte, reportData [64]byte) error {
	time.Sleep(v.delay)
	return v.inner.VerifyEvidence(evidence, reportData)
}
