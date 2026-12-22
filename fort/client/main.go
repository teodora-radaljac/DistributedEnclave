package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/danko-miladinovic/fort/atls"
	"github.com/danko-miladinovic/fort/atls/ea"
)

const (
	defaultATLSAddr            = "127.0.0.1:9443"
	kernelCmdlinePath          = "/proc/cmdline"
	verifierIPKernelParam      = "verifier_ip"
	verifierPortKernelParam    = "verifier_port"
	atls_snp_attestation_param = "atls_snp_attestation"
	connectRetryInterval       = 5 * time.Second
	useSEVSNPAttestationEnv    = "ATLS_USE_SEV_SNP_ATTESTATION"
	rayCertDir                 = "/root"
	// pinnedServerCertPath is the path to the server's ATLS certificate embedded
	// in the worker image at build time. Workers pin this cert to authenticate the
	// central node before sending evidence or a CSR.
	pinnedServerCertPath = "/root/atls-server.crt"
)

func main() {
	addr := resolveDialAddress(os.Getenv, os.ReadFile)
	firstAttempt := uptime()
	for attempt := 1; ; attempt++ {
		t, err := run(addr)
		if err != nil {
			log.Printf("client connection to %s failed: %v", addr, err)
			time.Sleep(connectRetryInterval)
			continue
		}
		t.attempts, t.uptimeStart, t.uptimeDone = attempt, firstAttempt, uptime()
		log.Printf("FORT_ENROLL %s", t)
		return
	}
}

// enrollTiming is the worker-side breakdown of the successful enrollment,
// logged as one FORT_ENROLL line on the console (and so in the host's worker
// log), which analysis/enroll_times.py joins with the verifier's ENROLL line.
//
//	tcp       TCP connect to the verifier
//	tls       TLS 1.3 handshake
//	ea        authenticator request received to authenticator sent, which
//	          includes fetching the SEV-SNP report
//	evidence  building the attestation extension (the report fetch), part of ea
//	issue     CSR sent to certificates received; includes the verifier's
//	          evidence check and signing
//	total     the successful attempt, connect to certificates on disk
//
// uptime_start_s is the guest uptime at the first attempt and uptime_done_s
// when the certificates were written, so failed attempts (verifier not up
// yet) show as attempts > 1 and a gap between the two.
type enrollTiming struct {
	worker                               string
	tcp, tls, ea, evidence, issue, total time.Duration
	attempts                             int
	uptimeStart, uptimeDone              float64
}

func (t enrollTiming) String() string {
	ms := func(d time.Duration) string { return fmt.Sprintf("%.3f", float64(d)/float64(time.Millisecond)) }
	return fmt.Sprintf("worker=%s tcp_ms=%s tls_ms=%s ea_ms=%s evidence_ms=%s issue_ms=%s total_ms=%s attempts=%d uptime_start_s=%.3f uptime_done_s=%.3f",
		t.worker, ms(t.tcp), ms(t.tls), ms(t.ea), ms(t.evidence), ms(t.issue), ms(t.total),
		t.attempts, t.uptimeStart, t.uptimeDone)
}

// uptime returns seconds since the guest kernel booted, or -1.
func uptime() float64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return -1
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return -1
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return -1
	}
	return v
}

// enrollTimeout bounds one attempt, so a verifier that stops answering makes
// the worker retry instead of hanging.
const enrollTimeout = 2 * time.Minute

func run(addr string) (enrollTiming, error) {
	var t enrollTiming
	useSEVSNPAttestation, err := resolveSEVSNPAttestation(os.Getenv, os.ReadFile)
	if err != nil {
		return t, err
	}

	atlasCert, key, csrPEM, err := newWorkerIdentity()
	if err != nil {
		return t, err
	}
	pinnedDER, err := loadPinnedServerCert(pinnedServerCertPath)
	if err != nil {
		return t, err
	}
	buildExtensions := atls.AttesterLeafExtensions(useSEVSNPAttestation)
	cfg := &atls.ClientConfig{
		TLSConfig: &tls.Config{
			// InsecureSkipVerify skips Go's built-in chain check (the server cert
			// is self-signed, so chain verification would always fail). The actual
			// authentication is done by VerifyPeerCertificate, which checks the
			// server's presented cert against the value pinned in the worker image.
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 || !bytes.Equal(rawCerts[0], pinnedDER) {
					return fmt.Errorf("atls: server certificate does not match pinned cert")
				}
				return nil
			},
		},
		Identity: atlasCert,
		BuildLeafExtensions: func(st *tls.ConnectionState, req *ea.AuthenticatorRequest, leaf *x509.Certificate) ([]ea.Extension, error) {
			t0 := time.Now()
			exts, err := buildExtensions(st, req, leaf)
			t.evidence = time.Since(t0)
			return exts, err
		},
	}

	// The steps of atls.Dial, done one by one so each can be timed.
	start := time.Now()
	raw, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return t, err
	}
	defer raw.Close()
	t.tcp = time.Since(start)
	t.worker, _, _ = net.SplitHostPort(raw.LocalAddr().String())
	_ = raw.SetDeadline(start.Add(enrollTimeout))

	tlsConn := tls.Client(raw, cfg.TLSConfig.Clone())
	mark := time.Now()
	if err := tlsConn.Handshake(); err != nil {
		return t, err
	}
	t.tls = time.Since(mark)

	mark = time.Now()
	conn, err := atls.Client(tlsConn, cfg) // the TLS handshake is already done
	if err != nil {
		return t, err
	}
	t.ea = time.Since(mark)
	log.Printf("EA bootstrap complete; sending CSR")

	mark = time.Now()
	if _, err := conn.Write(csrPEM); err != nil {
		return t, fmt.Errorf("send CSR: %w", err)
	}

	// Server closes the connection after sending certs; read until EOF.
	certData, err := io.ReadAll(conn)
	if err != nil {
		return t, fmt.Errorf("read certs: %w", err)
	}
	t.issue = time.Since(mark)

	workerCertPEM, caCertPEM, err := splitCerts(certData)
	if err != nil {
		return t, fmt.Errorf("parse cert response: %w", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return t, fmt.Errorf("marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(rayCertDir+"/ray-worker.crt", workerCertPEM, 0644); err != nil {
		return t, fmt.Errorf("write worker cert: %w", err)
	}
	if err := os.WriteFile(rayCertDir+"/ray-worker.key", keyPEM, 0600); err != nil {
		return t, fmt.Errorf("write worker key: %w", err)
	}
	if err := os.WriteFile(rayCertDir+"/ca.crt", caCertPEM, 0644); err != nil {
		return t, fmt.Errorf("write CA cert: %w", err)
	}
	t.total = time.Since(start)
	log.Printf("Ray TLS certs written to %s", rayCertDir)
	return t, nil
}

// newWorkerIdentity creates the worker's single ephemeral key pair for this
// computation and returns it with a self-signed EA identity certificate and a
// CSR for the same key. The EA authenticator proves possession of the key and
// the SEV-SNP REPORT_DATA binds its public half, so the server can check that
// the Ray TLS certificate it issues is for the attested key. The private key
// never leaves the CVM.
func newWorkerIdentity() (tls.Certificate, *ecdsa.PrivateKey, []byte, error) {
	identity, err := atls.GenerateCertificate()
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("generate identity: %w", err)
	}
	key, ok := identity.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return tls.Certificate{}, nil, nil, fmt.Errorf("identity key is %T, want *ecdsa.PrivateKey", identity.PrivateKey)
	}
	csrPEM, err := generateCSR(key)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("generate CSR: %w", err)
	}
	return identity, key, csrPEM, nil
}

func generateCSR(key *ecdsa.PrivateKey) ([]byte, error) {
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "fort-ray-worker"},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// splitCerts decodes the first two PEM blocks from data (worker cert, CA cert).
func splitCerts(data []byte) (workerCertPEM, caCertPEM []byte, err error) {
	b1, rest := pem.Decode(data)
	if b1 == nil {
		return nil, nil, fmt.Errorf("no worker cert block")
	}
	b2, _ := pem.Decode(rest)
	if b2 == nil {
		return nil, nil, fmt.Errorf("no CA cert block")
	}
	return pem.EncodeToMemory(b1), pem.EncodeToMemory(b2), nil
}

func resolveDialAddress(getenv func(string) string, readFile func(string) ([]byte, error)) string {
	if addr := strings.TrimSpace(getenv("ATLS_ADDR")); addr != "" {
		return addr
	}
	if addr, ok := verifierAddressFromSource(getenv("VERIFIER_IP"), getenv("VERIFIER_PORT")); ok {
		return addr
	}
	cmdline, err := readFile(kernelCmdlinePath)
	if err != nil {
		log.Printf("unable to read %s: %v", kernelCmdlinePath, err)
		return defaultATLSAddr
	}
	params := parseKernelCmdline(string(cmdline))
	if addr, ok := verifierAddressFromSource(
		params[verifierIPKernelParam],
		params[verifierPortKernelParam],
	); ok {
		return addr
	}
	return defaultATLSAddr
}

func verifierAddressFromSource(ip, port string) (string, bool) {
	ip = strings.TrimSpace(ip)
	port = strings.TrimSpace(port)
	if ip == "" || port == "" {
		return "", false
	}
	return net.JoinHostPort(ip, port), true
}

func parseKernelCmdline(cmdline string) map[string]string {
	params := make(map[string]string)
	for _, field := range strings.Fields(cmdline) {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		params[key] = value
	}
	return params
}

// resolveSEVSNPAttestation returns true if real SEV-SNP attestation should be
// used. The kernel cmdline parameter atls_snp_attestation takes precedence over
// the ATLS_USE_SEV_SNP_ATTESTATION env var, so a plain VM can be launched with
// atls_snp_attestation=false on the cmdline without a separate image.
func resolveSEVSNPAttestation(getenv func(string) string, readFile func(string) ([]byte, error)) (bool, error) {
	cmdline, err := readFile(kernelCmdlinePath)
	if err == nil {
		params := parseKernelCmdline(string(cmdline))
		if v, ok := params[atls_snp_attestation_param]; ok {
			enabled, err := strconv.ParseBool(v)
			if err != nil {
				return false, fmt.Errorf("invalid %s value %q in kernel cmdline", atls_snp_attestation_param, v)
			}
			return enabled, nil
		}
	}
	return boolEnv(useSEVSNPAttestationEnv)
}

func boolEnv(key string) (bool, error) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return false, nil
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("invalid %s value %q", key, value)
	}
	return enabled, nil
}

// loadPinnedServerCert reads a PEM-encoded certificate from path and returns
// its raw DER bytes for use in VerifyPeerCertificate.
func loadPinnedServerCert(path string) ([]byte, error) {
	pemData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("atls: read pinned server cert %s: %w", path, err)
	}
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("atls: no PEM block in pinned server cert %s", path)
	}
	return block.Bytes, nil
}
