package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/danko-miladinovic/fort/atls"
	"github.com/danko-miladinovic/fort/atls/attestation"
	"github.com/danko-miladinovic/fort/atls/ea"
)

// startEnrollmentServer runs the real accept loop and handleConn on a loopback
// port. Dummy evidence is accepted, as in the plain-VM campaign, so the test
// needs no SEV-SNP hardware; the admission and key checks are the ones under test.
func startEnrollmentServer(t *testing.T) string {
	t.Helper()
	ca, err := newIssuingCA()
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := atls.GenerateCertificate()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := atls.Listen("tcp", "127.0.0.1:0", &atls.ServerConfig{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		},
		AttestationPolicy: attestation.VerificationPolicy{
			EvidenceVerifier: &SNPEvidenceVerifier{AllowDummy: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			go handleConn(conn, ca)
		}
	}()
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
