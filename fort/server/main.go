package main

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/danko-miladinovic/fort/atls"
	"github.com/danko-miladinovic/fort/atls/attestation"
	"github.com/danko-miladinovic/fort/atls/ea"
)

// issuingCA holds a self-signed CA and issues short-lived leaf certs.
type issuingCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	counter atomic.Int64
}

func newIssuingCA() (*issuingCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("CA key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Fort Ray CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	ca := &issuingCA{
		cert:    cert,
		key:     key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
	ca.counter.Store(1)
	return ca, nil
}

func (ca *issuingCA) issue(pub interface{}, cn string, ips []net.IP) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(ca.counter.Add(1)),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// admittedLeaf returns the EA leaf certificate whose key is bound to verified
// attestation evidence on this connection, or an error if the worker must not
// be admitted. A non-nil ValidationResult alone proves nothing: the EA layer
// also returns one for an empty authenticator and for a certificate that
// carries no attestation extension.
func admittedLeaf(res *ea.ValidationResult) (*x509.Certificate, error) {
	switch {
	case res == nil:
		return nil, errors.New("no authenticator was validated")
	case res.Empty || len(res.Chain) == 0:
		return nil, errors.New("empty authenticator: no certificate presented")
	case res.Attestation == nil:
		return nil, errors.New("authenticator carries no attestation evidence")
	case !res.Attestation.EvidenceVerified:
		return nil, errors.New("attestation evidence was not verified")
	case !res.Attestation.BindingVerified:
		return nil, errors.New("attestation binder was not verified")
	}
	return res.Chain[0], nil
}

// signCSR issues a Ray TLS certificate only for the key that was attested:
// the CSR must carry the same public key as attestedLeaf, the EA leaf whose
// key the SEV-SNP REPORT_DATA binds.
func (ca *issuingCA) signCSR(csrPEM []byte, workerIP string, attestedLeaf *x509.Certificate) ([]byte, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in CSR")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature: %w", err)
	}
	if attestedLeaf == nil {
		return nil, errors.New("no attested key to issue for")
	}
	attestedKey, ok := attestedLeaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !attestedKey.Equal(csr.PublicKey) {
		return nil, errors.New("CSR public key differs from the attested key")
	}
	var ips []net.IP
	if ip := net.ParseIP(workerIP); ip != nil {
		ips = append(ips, ip)
	}
	return ca.issue(csr.PublicKey, csr.Subject.CommonName, ips)
}

func (ca *issuingCA) issueHeadCert(headIP string) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	var ips []net.IP
	if ip := net.ParseIP(headIP); ip != nil {
		ips = append(ips, ip)
	}
	// Workers dial the head via the bridge IP (verifier_ip=192.168.100.1 on the
	// kernel cmdline), so the cert must cover that address even when headIP is the
	// host's LAN IP.
	const bridgeIP = "192.168.100.1"
	if headIP != bridgeIP {
		ips = append(ips, net.ParseIP(bridgeIP))
	}
	certPEM, err = ca.issue(&key.PublicKey, "fort-ray-head", ips)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// loadOrGenerateATLSCert loads the server's ATLS identity certificate from disk.
// If the files don't exist it generates a fresh key pair, saves it, and logs a
// reminder to copy the cert into the buildroot overlay before the next image
// build — the cert must be embedded in the measured worker image so workers can
// pin it.
func loadOrGenerateATLSCert(certPath, keyPath string) (tls.Certificate, error) {
	certPEM, err1 := os.ReadFile(certPath)
	keyPEM, err2 := os.ReadFile(keyPath)
	if err1 == nil && err2 == nil {
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("load ATLS cert: %w", err)
		}
		log.Printf("ATLS identity loaded from %s", certPath)
		return cert, nil
	}

	cert, err := atls.GenerateCertificate()
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	newCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	if err := os.WriteFile(certPath, newCertPEM, 0644); err != nil {
		return tls.Certificate{}, fmt.Errorf("write ATLS cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return tls.Certificate{}, err
	}
	newKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, newKeyPEM, 0600); err != nil {
		return tls.Certificate{}, fmt.Errorf("write ATLS key: %w", err)
	}
	log.Printf("ATLS identity generated and saved to %s", certPath)
	log.Printf("ACTION REQUIRED: copy %s into the buildroot overlay "+
		"(fort/buildroot/board/fort/rootfs-overlay/root/atls-server.crt) "+
		"and rebuild the worker image before starting workers", certPath)
	return cert, nil
}

func main() {
	// Microsecond log timestamps: enrollment lines are correlated across
	// workers by analysis/enroll_times.py.
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	addr := envOrDefault("ATLS_ADDR", "0.0.0.0:9443")
	headIP := envOrDefault("RAY_HEAD_IP", "127.0.0.1")
	caCertPath := envOrDefault("RAY_CA_CERT_PATH", "ca.crt")
	headCertPath := envOrDefault("RAY_HEAD_CERT_PATH", "head.crt")
	headKeyPath := envOrDefault("RAY_HEAD_KEY_PATH", "head.key")
	atlasCertPath := envOrDefault("FORT_ATLS_CERT_PATH", "atls-server.crt")
	atlasKeyPath := envOrDefault("FORT_ATLS_KEY_PATH", "atls-server.key")

	// SNP verification config (env-driven so it survives binary deploys).
	//
	//   FORT_SKIP_SNP_VERIFY=true   — skip AMD VCEK signature check; accept any
	//                                 valid SEV-SNP proto (for QEMU test setups).
	//   FORT_EXPECTED_MEASUREMENT=<96 hex chars>
	//                               — require this exact 48-byte measurement.
	//
	// Non-SEV (dummy evidence) clients are always rejected once SNP verification
	// is in use; the bypass only affects the AMD signature chain check.
	skipSNPVerify := strings.EqualFold(os.Getenv("FORT_SKIP_SNP_VERIFY"), "true")
	allowDummy := strings.EqualFold(os.Getenv("FORT_ALLOW_DUMMY"), "true")
	var expectedMeasurement []byte
	if m := strings.TrimSpace(os.Getenv("FORT_EXPECTED_MEASUREMENT")); m != "" {
		var err error
		expectedMeasurement, err = hex.DecodeString(m)
		if err != nil || len(expectedMeasurement) != 48 {
			log.Fatalf("FORT_EXPECTED_MEASUREMENT must be 96 hex chars (48 bytes), got %q", m)
		}
	}

	snpVerifier := &SNPEvidenceVerifier{
		SkipVerification:    skipSNPVerify,
		AllowDummy:          allowDummy,
		ExpectedMeasurement: expectedMeasurement,
	}
	if skipSNPVerify {
		log.Printf("WARNING: SNP AMD signature verification DISABLED (FORT_SKIP_SNP_VERIFY=true)")
	}
	if allowDummy {
		log.Printf("WARNING: dummy (non-SEV) evidence ACCEPTED (FORT_ALLOW_DUMMY=true)")
	}
	if expectedMeasurement != nil {
		log.Printf("SNP measurement enforcement enabled: %s", hex.EncodeToString(expectedMeasurement))
	}

	ca, err := newIssuingCA()
	if err != nil {
		log.Fatalf("create CA: %v", err)
	}
	if err := os.WriteFile(caCertPath, ca.certPEM, 0644); err != nil {
		log.Fatalf("write CA cert: %v", err)
	}
	headCert, headKey, err := ca.issueHeadCert(headIP)
	if err != nil {
		log.Fatalf("issue head cert: %v", err)
	}
	if err := os.WriteFile(headCertPath, headCert, 0644); err != nil {
		log.Fatalf("write head cert: %v", err)
	}
	if err := os.WriteFile(headKeyPath, headKey, 0600); err != nil {
		log.Fatalf("write head key: %v", err)
	}
	log.Printf("CA cert → %s  head cert → %s  head key → %s", caCertPath, headCertPath, headKeyPath)

	atlasCert, err := loadOrGenerateATLSCert(atlasCertPath, atlasKeyPath)
	if err != nil {
		log.Fatalf("ATLS identity: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	log.Printf("ATLS server listening on %s", ln.Addr())
	serve(ln, &atls.ServerConfig{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{atlasCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		},
		VerifyOptions: nil, // EA signature + attestation evidence provide the security guarantee
		AttestationPolicy: attestation.VerificationPolicy{
			EvidenceVerifier: snpVerifier,
		},
	}, ca)
}

// enrollTimeout bounds one whole enrollment (TLS handshake, authenticator,
// CSR and reply), so a stalled or malicious client cannot hold a goroutine
// and its socket forever.
const enrollTimeout = 2 * time.Minute

// serve accepts enrollment connections until ln is closed. Each connection is
// handshaken in its own goroutine: atls.Listener.Accept runs the TLS and EA
// handshakes inline, which serialises enrollment (workers that boot together
// queue behind one another) and lets one client that never finishes its
// handshake block every other worker.
func serve(ln net.Listener, cfg *atls.ServerConfig, ca *issuingCA) {
	for {
		raw, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("accept error: %v", err)
			continue
		}
		go func() {
			t, err := handleConn(raw, cfg, ca)
			if err != nil {
				log.Printf("ENROLL_REJECT %s err=%q", t, err)
				return
			}
			log.Printf("ENROLL %s", t)
		}()
	}
}

// enrollTiming is the server-side breakdown of one enrollment, logged as a
// single ENROLL line that analysis/enroll_times.py parses.
//
//	tls     TLS 1.3 handshake
//	ea      authenticator request to validated authenticator: the worker
//	        fetching its SEV-SNP report and building the authenticator, plus
//	        verify
//	verify  evidence verification alone (AMD chain and report checks), part of ea
//	csr     reading the CSR
//	issue   checking the CSR against the attested key and signing it
//	send    writing the certificates
//	total   accept to last byte sent
type enrollTiming struct {
	worker                                   string
	stage                                    string
	tls, ea, verify, csr, issue, send, total time.Duration
	done                                     time.Time
}

func (t enrollTiming) String() string {
	ms := func(d time.Duration) string { return fmt.Sprintf("%.3f", float64(d)/float64(time.Millisecond)) }
	return fmt.Sprintf("worker=%s stage=%s tls_ms=%s ea_ms=%s verify_ms=%s csr_ms=%s issue_ms=%s send_ms=%s total_ms=%s done_unix=%.6f",
		t.worker, t.stage, ms(t.tls), ms(t.ea), ms(t.verify), ms(t.csr), ms(t.issue), ms(t.send), ms(t.total),
		float64(t.done.UnixNano())/1e9)
}

// timedVerifier measures the evidence verification of one connection.
type timedVerifier struct {
	inner attestation.EvidenceVerifier
	took  time.Duration
}

func (v *timedVerifier) VerifyEvidence(evidence []byte, expectedReportData [64]byte) error {
	t0 := time.Now()
	err := v.inner.VerifyEvidence(evidence, expectedReportData)
	v.took += time.Since(t0)
	return err
}

// handleConn enrolls one worker: aTLS handshake with attestation, then a CSR
// for the attested key, answered with the worker certificate and the CA
// certificate. It returns the phase timing whether or not the worker was
// admitted; stage names the phase that failed.
func handleConn(raw net.Conn, cfg *atls.ServerConfig, ca *issuingCA) (enrollTiming, error) {
	start := time.Now()
	t := enrollTiming{stage: "tls"}
	t.worker, _, _ = net.SplitHostPort(raw.RemoteAddr().String())
	defer raw.Close()
	finish := func(err error) (enrollTiming, error) {
		t.done = time.Now()
		t.total = t.done.Sub(start)
		if err == nil {
			t.stage = "done"
		}
		return t, err
	}
	_ = raw.SetDeadline(start.Add(enrollTimeout))

	tlsConn := tls.Server(raw, cfg.TLSConfig.Clone())
	mark := time.Now()
	if err := tlsConn.Handshake(); err != nil {
		return finish(fmt.Errorf("TLS handshake: %w", err))
	}
	t.tls = time.Since(mark)

	// A per-connection copy of the config, so the verifier wrapper times this
	// worker's evidence only.
	connCfg := *cfg
	verifier := &timedVerifier{inner: cfg.AttestationPolicy.EvidenceVerifier}
	if verifier.inner != nil {
		connCfg.AttestationPolicy.EvidenceVerifier = verifier
	}
	t.stage = "ea"
	mark = time.Now()
	atlsConn, err := atls.Server(tlsConn, &connCfg) // the TLS handshake is already done
	t.ea, t.verify = time.Since(mark), verifier.took
	if err != nil {
		return finish(fmt.Errorf("authenticator: %w", err))
	}
	t.stage = "admit"
	attestedLeaf, err := admittedLeaf(atlsConn.ValidationResult)
	if err != nil {
		return finish(fmt.Errorf("attestation required: %w", err))
	}

	// Read CSR PEM line by line until the end marker.
	t.stage = "csr"
	mark = time.Now()
	scanner := bufio.NewScanner(atlsConn)
	var lines []string
	for scanner.Scan() {
		line := scanner.Text()
		lines = append(lines, line)
		if line == "-----END CERTIFICATE REQUEST-----" {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return finish(fmt.Errorf("read CSR: %w", err))
	}
	t.csr = time.Since(mark)
	csrPEM := []byte(strings.Join(lines, "\n") + "\n")

	t.stage = "issue"
	mark = time.Now()
	workerCert, err := ca.signCSR(csrPEM, t.worker, attestedLeaf)
	if err != nil {
		return finish(fmt.Errorf("sign CSR: %w", err))
	}
	t.issue = time.Since(mark)

	// Send worker cert then CA cert; EOF on close signals the client to stop reading.
	t.stage = "send"
	mark = time.Now()
	if _, err := atlsConn.Write(workerCert); err != nil {
		return finish(fmt.Errorf("send cert: %w", err))
	}
	if _, err := atlsConn.Write(ca.certPEM); err != nil {
		return finish(fmt.Errorf("send CA cert: %w", err))
	}
	t.send = time.Since(mark)
	return finish(nil)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
