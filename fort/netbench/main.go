// Command netbench measures raw TCP and TLS 1.3 transfer between the Ray head
// host and the workers, with the same sizes and worker counts as the XFER
// workload of analysis/bench_ray.py, so the Ray numbers can be split into
// network/channel cost and Ray's own serialization, copying and RPC cost.
//
// Each worker runs the server (started by /root/net_baseline.sh when the VM
// is booted with net_baseline=1); the host runs the client:
//
//	netbench serve -tcp :5301 -tls :5302 -cert ray-worker.crt -key ray-worker.key -client-ca ca.crt
//	netbench run   -targets 192.168.100.2,192.168.100.3 -ca ca.crt -cert head.crt -key head.key \
//	               -csv netbench.csv -platform sev
//
// TLS uses the certificates the verifier issued for Ray, mutually
// authenticated as Ray's gRPC channels are. Connections are opened once and
// reused, so handshakes are outside every timer, as they are for Ray's
// long-lived channels.
//
// One round sends (NET_IN) or fetches (NET_OUT) one buffer of the given size
// to or from each of the N workers concurrently and ends when all N are done.
// NET_IN waits for a one-byte acknowledgement after the worker has read the
// whole buffer. For sizes below 1 MiB the round time (ms/round) is reported;
// otherwise the aggregate rate N*size/round in MiB/s.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	opUpload   = 'U' // client sends n bytes, server acks with one byte
	opDownload = 'D' // server sends n bytes
	ack        = 'K'
	chunkSize  = 1 << 20
	opTimeout  = 5 * time.Minute
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serveMain(os.Args[2:])
	case "run":
		err = runMain(os.Args[2:], os.Stdout)
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: netbench serve [flags] | netbench run [flags]   (-h for flags)")
	os.Exit(2)
}

// ── server ──────────────────────────────────────────────────────────────────

func serveMain(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	tcpAddr := fs.String("tcp", ":5301", "plaintext TCP listen address (empty: off)")
	tlsAddr := fs.String("tls", ":5302", "TLS listen address (empty: off)")
	certFile := fs.String("cert", "/root/ray-worker.crt", "TLS certificate")
	keyFile := fs.String("key", "/root/ray-worker.key", "TLS key")
	clientCA := fs.String("client-ca", "/root/ca.crt", "require client certificates from this CA (empty: no client auth)")
	_ = fs.Parse(args)

	var lns []net.Listener
	if *tcpAddr != "" {
		ln, err := net.Listen("tcp", *tcpAddr)
		if err != nil {
			return err
		}
		lns = append(lns, ln)
	}
	if *tlsAddr != "" {
		cfg, err := serverTLSConfig(*certFile, *keyFile, *clientCA)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", *tlsAddr)
		if err != nil {
			return err
		}
		lns = append(lns, tls.NewListener(ln, cfg))
	}
	if len(lns) == 0 {
		return errors.New("serve: both -tcp and -tls are off")
	}
	var wg sync.WaitGroup
	for _, ln := range lns {
		log.Printf("netbench serving on %s", ln.Addr())
		wg.Add(1)
		go func(ln net.Listener) {
			defer wg.Done()
			serve(ln)
		}(ln)
	}
	wg.Wait()
	return nil
}

func serverTLSConfig(certFile, keyFile, clientCA string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	if clientCA != "" {
		pool, err := loadPool(clientCA)
		if err != nil {
			return nil, err
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

// serve handles connections until ln is closed.
func serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("accept: %v", err)
			continue
		}
		go func() {
			defer c.Close()
			if err := handle(c); err != nil && !errors.Is(err, io.EOF) {
				log.Printf("%s: %v", c.RemoteAddr(), err)
			}
		}()
	}
}

func handle(c net.Conn) error {
	buf := make([]byte, chunkSize)
	var hdr [9]byte
	for {
		_ = c.SetDeadline(time.Time{})
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return err
		}
		_ = c.SetDeadline(time.Now().Add(opTimeout))
		n := int64(binary.BigEndian.Uint64(hdr[1:]))
		switch hdr[0] {
		case opUpload:
			if err := readN(c, buf, n); err != nil {
				return err
			}
			if _, err := c.Write([]byte{ack}); err != nil {
				return err
			}
		case opDownload:
			if err := writeN(c, buf, n); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unknown op %q", hdr[0])
		}
	}
}

func readN(r io.Reader, buf []byte, n int64) error {
	for n > 0 {
		k := int64(len(buf))
		if n < k {
			k = n
		}
		if _, err := io.ReadFull(r, buf[:k]); err != nil {
			return err
		}
		n -= k
	}
	return nil
}

func writeN(w io.Writer, buf []byte, n int64) error {
	for n > 0 {
		k := int64(len(buf))
		if n < k {
			k = n
		}
		if _, err := w.Write(buf[:k]); err != nil {
			return err
		}
		n -= k
	}
	return nil
}

// ── client ──────────────────────────────────────────────────────────────────

// Fields of the CSV; tls is tls|notls as in bench_ray.py, so the rows line up
// with the XFER rows of the same campaign configuration.
var csvFields = []string{"platform", "tls", "netem", "N", "run", "workload", "size", "round_ms", "throughput", "unit", "cipher"}

type runConfig struct {
	targets    []string
	tcpPort    string
	tlsPort    string
	transports []string
	ns         []int
	sizes      []namedSize
	runs       int
	warmup     int
	platform   string
	netem      string
	tlsConfig  *tls.Config // nil when TLS is not measured
}

type namedSize struct {
	label string
	n     int64
}

func runMain(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	targets := fs.String("targets", "", "comma-separated worker addresses, in worker order (required)")
	tcpPort := fs.String("tcp-port", "5301", "workers' plaintext port")
	tlsPort := fs.String("tls-port", "5302", "workers' TLS port")
	transports := fs.String("transport", "notls,tls", "comma-separated subset of notls,tls")
	ns := fs.String("ns", "1,2,4,8", "worker counts; counts above the number of targets are skipped")
	sizes := fs.String("sizes", "8B,32MiB,128MiB,288MiB", "transfer sizes (B, KiB, MiB suffixes)")
	runs := fs.Int("runs", 10, "measured rounds per (N, size, direction)")
	warmup := fs.Int("warmup", 2, "unrecorded rounds before the measured ones")
	caFile := fs.String("ca", "", "CA that issued the workers' certificates (required for tls)")
	certFile := fs.String("cert", "", "client certificate (for workers requiring client auth)")
	keyFile := fs.String("key", "", "client key")
	csvPath := fs.String("csv", "", "write rows here as well as to stdout")
	platform := fs.String("platform", "unknown", "platform label for the rows (sev|plain)")
	netem := fs.String("netem", "", "netem label for the rows (empty: none)")
	_ = fs.Parse(args)

	cfg := runConfig{
		tcpPort: *tcpPort, tlsPort: *tlsPort,
		runs: *runs, warmup: *warmup, platform: *platform, netem: *netem,
	}
	var err error
	if cfg.targets = splitList(*targets); len(cfg.targets) == 0 {
		return errors.New("run: -targets is required")
	}
	cfg.transports = splitList(*transports)
	for _, tr := range cfg.transports {
		if tr != "tls" && tr != "notls" {
			return fmt.Errorf("run: unknown transport %q (want tls or notls)", tr)
		}
		if tr == "tls" && cfg.tlsConfig == nil {
			if *caFile == "" {
				return errors.New("run: -ca is required for the tls transport")
			}
			if cfg.tlsConfig, err = clientTLSConfig(*caFile, *certFile, *keyFile); err != nil {
				return err
			}
		}
	}
	if cfg.ns, err = parseInts(*ns); err != nil {
		return err
	}
	if cfg.sizes, err = parseSizes(*sizes); err != nil {
		return err
	}
	if cfg.runs < 1 || cfg.warmup < 0 {
		return errors.New("run: -runs must be >= 1 and -warmup >= 0")
	}

	out := csv.NewWriter(stdout)
	writers := []*csv.Writer{out}
	if *csvPath != "" {
		f, err := os.Create(*csvPath)
		if err != nil {
			return err
		}
		defer f.Close()
		writers = append(writers, csv.NewWriter(f))
	}
	emit := func(row []string) error {
		for _, w := range writers {
			if err := w.Write(row); err != nil {
				return err
			}
			w.Flush()
			if err := w.Error(); err != nil {
				return err
			}
		}
		return nil
	}
	if err := emit(csvFields); err != nil {
		return err
	}
	return run(cfg, emit)
}

func clientTLSConfig(caFile, certFile, keyFile string) (*tls.Config, error) {
	pool, err := loadPool(caFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	if certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// run measures every (transport, N, size, direction) and emits one row per
// measured round.
func run(cfg runConfig, emit func([]string) error) error {
	for _, tr := range cfg.transports {
		pool := &connPool{cfg: cfg, transport: tr}
		err := runTransport(cfg, tr, pool, emit)
		pool.closeAll()
		if err != nil {
			return fmt.Errorf("%s: %w", tr, err)
		}
	}
	return nil
}

func runTransport(cfg runConfig, tr string, pool *connPool, emit func([]string) error) error {
	src := make([]byte, chunkSize)
	for _, n := range cfg.ns {
		if n > len(cfg.targets) {
			log.Printf("%s: skipping N=%d, only %d targets", tr, n, len(cfg.targets))
			continue
		}
		conns, err := pool.first(n)
		if err != nil {
			return err
		}
		cipher := pool.cipher
		bufs := make([][]byte, n) // receive buffers, allocated outside the timer
		for i := range bufs {
			bufs[i] = make([]byte, chunkSize)
		}
		for _, sz := range cfg.sizes {
			for _, dir := range []string{"NET_IN", "NET_OUT"} {
				for i := -cfg.warmup; i < cfg.runs; i++ {
					d, err := round(conns, bufs, dir, sz.n, src)
					if err != nil {
						return fmt.Errorf("N=%d %s %s: %w", n, dir, sz.label, err)
					}
					if i < 0 {
						continue
					}
					tput, unit := throughput(n, sz.n, d)
					if err := emit([]string{
						cfg.platform, tr, cfg.netem, strconv.Itoa(n), strconv.Itoa(i), dir, sz.label,
						fmt.Sprintf("%.3f", ms(d)), tput, unit, cipher,
					}); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func throughput(n int, size int64, d time.Duration) (string, string) {
	if size < 1<<20 {
		return fmt.Sprintf("%.3f", ms(d)), "ms/round"
	}
	return fmt.Sprintf("%.1f", float64(n)*float64(size)/d.Seconds()/float64(1<<20)), "MiB/s"
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// round transfers size bytes to (NET_IN) or from (NET_OUT) every connection
// at once and returns the time until the last one finished.
func round(conns []net.Conn, bufs [][]byte, dir string, size int64, src []byte) (time.Duration, error) {
	var hdr [9]byte
	hdr[0] = opUpload
	if dir == "NET_OUT" {
		hdr[0] = opDownload
	}
	binary.BigEndian.PutUint64(hdr[1:], uint64(size))

	errs := make([]error, len(conns))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, c := range conns {
		wg.Add(1)
		go func(i int, c net.Conn) {
			defer wg.Done()
			<-start
			_ = c.SetDeadline(time.Now().Add(opTimeout))
			errs[i] = transfer(c, hdr, size, src, bufs[i])
		}(i, c)
	}
	t0 := time.Now()
	close(start)
	wg.Wait()
	d := time.Since(t0)
	return d, errors.Join(errs...)
}

func transfer(c net.Conn, hdr [9]byte, size int64, src, buf []byte) error {
	if _, err := c.Write(hdr[:]); err != nil {
		return err
	}
	if hdr[0] == opDownload {
		return readN(c, buf, size)
	}
	if err := writeN(c, src, size); err != nil {
		return err
	}
	var a [1]byte
	if _, err := io.ReadFull(c, a[:]); err != nil {
		return err
	}
	if a[0] != ack {
		return fmt.Errorf("bad ack %q", a[0])
	}
	return nil
}

// connPool keeps one open connection per target, so handshakes happen once,
// before any timer.
type connPool struct {
	cfg       runConfig
	transport string
	conns     []net.Conn
	cipher    string
}

func (p *connPool) first(n int) ([]net.Conn, error) {
	for len(p.conns) < n {
		c, err := p.dial(p.cfg.targets[len(p.conns)])
		if err != nil {
			return nil, err
		}
		p.conns = append(p.conns, c)
	}
	return p.conns[:n], nil
}

func (p *connPool) dial(target string) (net.Conn, error) {
	host := target
	if p.transport == "notls" {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, p.cfg.tcpPort), 10*time.Second)
		if err != nil {
			return nil, err
		}
		p.cipher = "none"
		return c, nil
	}
	cfg := p.cfg.tlsConfig.Clone()
	cfg.ServerName = host // the worker certificates carry the worker IP
	d := &net.Dialer{Timeout: 10 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, p.cfg.tlsPort), cfg)
	if err != nil {
		return nil, err
	}
	st := c.ConnectionState()
	p.cipher = tls.CipherSuiteName(st.CipherSuite)
	return c, nil
}

func (p *connPool) closeAll() {
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

// ── parsing ─────────────────────────────────────────────────────────────────

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func parseInts(s string) ([]int, error) {
	var out []int
	for _, f := range splitList(s) {
		v, err := strconv.Atoi(f)
		if err != nil || v < 1 {
			return nil, fmt.Errorf("bad worker count %q", f)
		}
		out = append(out, v)
	}
	return out, nil
}

// parseSizes accepts labels such as 8B, 64KiB, 32MiB, as bench_ray.py prints them.
func parseSizes(s string) ([]namedSize, error) {
	var out []namedSize
	for _, f := range splitList(s) {
		num, mult := f, int64(1)
		for _, u := range []struct {
			suffix string
			mult   int64
		}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}} {
			if strings.HasSuffix(f, u.suffix) {
				num, mult = strings.TrimSuffix(f, u.suffix), u.mult
				break
			}
		}
		v, err := strconv.ParseInt(num, 10, 64)
		if err != nil || v < 1 {
			return nil, fmt.Errorf("bad size %q (want e.g. 8B, 32MiB)", f)
		}
		out = append(out, namedSize{f, v * mult})
	}
	return out, nil
}

func loadPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates in %s", path)
	}
	return pool, nil
}
