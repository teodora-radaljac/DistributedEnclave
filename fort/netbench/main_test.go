package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// writePKI writes a CA plus a server and a client certificate, the way the
// verifier issues them: the server certificate carries the worker IP.
func writePKI(t *testing.T, dir string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	writePEM(t, filepath.Join(dir, "ca.crt"), "CERTIFICATE", caDER)
	for i, name := range []string{"server", "client"} {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, _ := x509.MarshalECPrivateKey(key)
		writePEM(t, filepath.Join(dir, name+".crt"), "CERTIFICATE", der)
		writePEM(t, filepath.Join(dir, name+".key"), "EC PRIVATE KEY", keyDER)
	}
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
}

// startServers runs the plaintext and TLS servers on loopback and returns their ports.
func startServers(t *testing.T, dir string) (tcpPort, tlsPort string) {
	t.Helper()
	cfg, err := serverTLSConfig(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { plain.Close(); raw.Close() })
	go serve(plain)
	go serve(tls.NewListener(raw, cfg))
	_, tcpPort, _ = net.SplitHostPort(plain.Addr().String())
	_, tlsPort, _ = net.SplitHostPort(raw.Addr().String())
	return tcpPort, tlsPort
}

func TestRunProducesOneRowPerMeasuredRound(t *testing.T) {
	dir := t.TempDir()
	writePKI(t, dir)
	tcpPort, tlsPort := startServers(t, dir)

	var out bytes.Buffer
	csvPath := filepath.Join(dir, "out.csv")
	err := runMain([]string{
		"-targets", "127.0.0.1,127.0.0.1", "-tcp-port", tcpPort, "-tls-port", tlsPort,
		"-ns", "1,2,4", "-sizes", "8B,2MiB", "-runs", "3", "-warmup", "1",
		"-ca", filepath.Join(dir, "ca.crt"),
		"-cert", filepath.Join(dir, "client.crt"), "-key", filepath.Join(dir, "client.key"),
		"-platform", "plain", "-netem", "d1ms", "-csv", csvPath,
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	stdout := out.Bytes()
	rows, err := csv.NewReader(bytes.NewReader(stdout)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	fileData, _ := os.ReadFile(csvPath)
	if !bytes.Equal(fileData, stdout) {
		t.Error("-csv file differs from stdout")
	}
	if got := len(rows[0]); got != len(csvFields) {
		t.Fatalf("header has %d fields", got)
	}
	// 2 transports x N in {1,2} (4 > targets is skipped) x 2 sizes x 2 directions x 3 runs.
	if got, want := len(rows)-1, 2*2*2*2*3; got != want {
		t.Fatalf("got %d rows, want %d", got, want)
	}
	col := map[string]int{}
	for i, f := range rows[0] {
		col[f] = i
	}
	for _, r := range rows[1:] {
		if r[col["platform"]] != "plain" || r[col["netem"]] != "d1ms" {
			t.Fatalf("labels not carried: %v", r)
		}
		if run, _ := strconv.Atoi(r[col["run"]]); run < 0 || run > 2 {
			t.Fatalf("warm-up recorded: %v", r)
		}
		wantUnit := map[string]string{"8B": "ms/round", "2MiB": "MiB/s"}[r[col["size"]]]
		if r[col["unit"]] != wantUnit {
			t.Fatalf("size %s has unit %s", r[col["size"]], r[col["unit"]])
		}
		if v, err := strconv.ParseFloat(r[col["throughput"]], 64); err != nil || v <= 0 {
			// ms/round can round to 0.000 on a coarse clock; MiB/s must be positive.
			if r[col["unit"]] == "MiB/s" {
				t.Fatalf("bad throughput: %v", r)
			}
		}
		switch r[col["tls"]] {
		case "notls":
			if r[col["cipher"]] != "none" {
				t.Fatalf("plaintext row with cipher %s", r[col["cipher"]])
			}
		case "tls":
			if r[col["cipher"]] == "none" || r[col["cipher"]] == "" {
				t.Fatalf("tls row without cipher: %v", r)
			}
		default:
			t.Fatalf("bad tls column: %v", r)
		}
	}
}

func TestTLSRequiresClientCertificate(t *testing.T) {
	dir := t.TempDir()
	writePKI(t, dir)
	_, tlsPort := startServers(t, dir)
	err := runMain([]string{
		"-targets", "127.0.0.1", "-tls-port", tlsPort, "-transport", "tls",
		"-ns", "1", "-sizes", "8B", "-runs", "1", "-warmup", "0",
		"-ca", filepath.Join(dir, "ca.crt"),
	}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("TLS without a client certificate was accepted")
	}
}

func TestParseSizes(t *testing.T) {
	got, err := parseSizes("8B,64KiB,32MiB,1GiB")
	if err != nil {
		t.Fatal(err)
	}
	want := []int64{8, 64 << 10, 32 << 20, 1 << 30}
	for i, s := range got {
		if s.n != want[i] {
			t.Errorf("%s = %d, want %d", s.label, s.n, want[i])
		}
	}
	for _, bad := range []string{"MiB", "-1B", "3XB", "0B"} {
		if _, err := parseSizes(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
