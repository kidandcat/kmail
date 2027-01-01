package interop

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/resend/resend-go/v2"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func genSelfSignedECDSA(t *testing.T, cn string, dir string) (certPath, keyPath string, cert tls.Certificate, caPool *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Mail CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	certPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caPEM...)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPath = filepath.Join(dir, "fullchain.pem")
	keyPath = filepath.Join(dir, "privkey.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPool = x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	return certPath, keyPath, cert, caPool
}

// ---- Minimal Loopback Mock UDP DNS Server ----------------------------------

type mockDNS struct {
	pc   net.PacketConn
	port int
	mu   sync.Mutex
	txt  map[string][]string
	mx   map[string][]string
	a    map[string]net.IP
	ptr  map[string]string
}

func startMockDNS(t *testing.T) *mockDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockDNS{
		pc:   pc,
		port: pc.LocalAddr().(*net.UDPAddr).Port,
		txt:  map[string][]string{},
		mx:   map[string][]string{},
		a:    map[string]net.IP{},
		ptr:  map[string]string{},
	}
	go m.serve()
	t.Cleanup(func() { _ = pc.Close() })
	return m
}

func encodeDNSName(name string) []byte {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" {
		return []byte{0}
	}
	var out []byte
	for _, lbl := range strings.Split(name, ".") {
		out = append(out, byte(len(lbl)))
		out = append(out, lbl...)
	}
	return append(out, 0)
}

func decodeDNSName(pkt []byte, off int) (string, int) {
	var labels []string
	for off < len(pkt) {
		l := int(pkt[off])
		off++
		if l == 0 {
			break
		}
		if off+l > len(pkt) {
			break
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	return strings.ToLower(strings.Join(labels, ".")), off
}

func (m *mockDNS) nameExistsLocked(qname string) bool {
	if _, ok := m.a[qname]; ok {
		return true
	}
	if _, ok := m.mx[qname]; ok {
		return true
	}
	if _, ok := m.txt[qname]; ok {
		return true
	}
	if _, ok := m.ptr[qname]; ok {
		return true
	}
	return false
}

func (m *mockDNS) serve() {
	buf := make([]byte, 2048)
	for {
		n, addr, err := m.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		pkt := buf[:n]
		qname, off := decodeDNSName(pkt, 12)
		if off+4 > len(pkt) {
			continue
		}
		qtype := binary.BigEndian.Uint16(pkt[off : off+2])
		qEnd := off + 4

		var resp []byte
		resp = append(resp, pkt[0], pkt[1]) // TXID
		resp = append(resp, 0x81, 0x80)     // QR=1, RD=1, RA=1, NOERROR
		resp = append(resp, 0, 1, 0, 0, 0, 0, 0, 0)
		resp = append(resp, pkt[12:qEnd]...)
		ancount := uint16(0)

		m.mu.Lock()
		exists := m.nameExistsLocked(qname)
		switch qtype {
		case 1: // A
			if ip, ok := m.a[qname]; ok {
				v4 := ip.To4()
				resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
				resp = append(resp, v4...)
				ancount++
			}
		case 12: // PTR
			if host, ok := m.ptr[qname]; ok {
				rd := encodeDNSName(host)
				resp = append(resp, 0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 60, byte(len(rd)>>8), byte(len(rd)))
				resp = append(resp, rd...)
				ancount++
			}
		case 15: // MX
			for idx, host := range m.mx[qname] {
				pref := uint16((idx + 1) * 10)
				rd := append([]byte{byte(pref >> 8), byte(pref)}, encodeDNSName(host)...)
				resp = append(resp, 0xC0, 0x0C, 0, 15, 0, 1, 0, 0, 0, 60, byte(len(rd)>>8), byte(len(rd)))
				resp = append(resp, rd...)
				ancount++
			}
		case 16: // TXT
			for _, tv := range m.txt[qname] {
				var rd []byte
				for i := 0; i < len(tv); i += 250 {
					end := i + 250
					if end > len(tv) {
						end = len(tv)
					}
					chunk := tv[i:end]
					rd = append(rd, byte(len(chunk)))
					rd = append(rd, chunk...)
				}
				if len(tv) == 0 {
					rd = []byte{0}
				}
				resp = append(resp, 0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60, byte(len(rd)>>8), byte(len(rd)))
				resp = append(resp, rd...)
				ancount++
			}
		}
		if ancount == 0 && !exists {
			resp[3] = 0x83 // NXDOMAIN
		}
		m.mu.Unlock()
		binary.BigEndian.PutUint16(resp[6:8], ancount)
		_, _ = m.pc.WriteTo(resp, addr)
	}
}

// ---- Standard Svix v1 Signature Verifier -----------------------------------

func verifySvixSignature(secret string, header http.Header, body []byte) error {
	msgID := header.Get("svix-id")
	timestamp := header.Get("svix-timestamp")
	signature := header.Get("svix-signature")
	if msgID == "" || timestamp == "" || signature == "" {
		return fmt.Errorf("missing svix headers")
	}
	var ts int64
	fmt.Sscanf(timestamp, "%d", &ts)
	if math.Abs(float64(time.Now().Unix()-ts)) > 300 {
		return fmt.Errorf("timestamp skew too large: %d", ts)
	}
	s := strings.TrimPrefix(secret, "whsec_")
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msgID + "." + timestamp + "." + string(body)))
	expected := mac.Sum(nil)
	for _, sig := range strings.Split(signature, " ") {
		parts := strings.SplitN(sig, ",", 2)
		if len(parts) != 2 || parts[0] != "v1" {
			continue
		}
		got, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			continue
		}
		if hmac.Equal(got, expected) {
			return nil
		}
	}
	return fmt.Errorf("no matching svix v1 signature")
}

// ---- Independent Go DKIM Verifier (RFC 6376 / RFC 8463) --------------------

func canonHeaderRelaxed(raw string) string {
	idx := strings.IndexByte(raw, ':')
	if idx < 0 {
		return ""
	}
	name := strings.ToLower(strings.TrimSpace(raw[:idx]))
	val := strings.ReplaceAll(raw[idx+1:], "\r\n", "")
	val = strings.ReplaceAll(val, "\t", " ")
	re := regexp.MustCompile(` +`)
	val = strings.TrimSpace(re.ReplaceAllString(val, " "))
	return name + ":" + val
}

func canonBodyRelaxed(body string) string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	lines := strings.Split(body, "\n")
	re := regexp.MustCompile(`[ \t]+`)
	for i, ln := range lines {
		ln = strings.TrimRight(ln, " \t")
		lines[i] = re.ReplaceAllString(ln, " ")
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return "\r\n"
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

func parseDKIMTags(v string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			continue
		}
		k := strings.TrimSpace(part[:eq])
		val := strings.TrimSpace(part[eq+1:])
		out[k] = val
	}
	return out
}

func verifyAllDKIM(t *testing.T, rawMsg string, dnsTXT map[string]string) (sawRSA, sawEd bool) {
	t.Helper()
	parts := strings.SplitN(rawMsg, "\r\n\r\n", 2)
	if len(parts) != 2 {
		t.Fatalf("missing header/body separator in outbound message")
	}
	hdrRaw, bodyRaw := parts[0], parts[1]
	var hdrs []string
	for _, line := range strings.Split(hdrRaw, "\r\n") {
		if len(hdrs) > 0 && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) {
			hdrs[len(hdrs)-1] += "\r\n" + line
		} else {
			hdrs = append(hdrs, line)
		}
	}
	for i, h := range hdrs {
		if !strings.HasPrefix(strings.ToLower(h), "dkim-signature:") {
			continue
		}
		tags := parseDKIMTags(h[len("dkim-signature:"):])
		alg := strings.ToLower(tags["a"])
		sel := tags["s"]
		dom := strings.ToLower(tags["d"])
		qname := sel + "._domainkey." + dom
		txt, ok := dnsTXT[qname]
		if !ok {
			t.Fatalf("missing DKIM DNS record %s", qname)
		}
		ktags := parseDKIMTags(txt)
		pubB64 := strings.ReplaceAll(strings.ReplaceAll(ktags["p"], " ", ""), "\t", "")
		pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
		if err != nil {
			t.Fatalf("bad DNS pubkey b64 for %s: %v", qname, err)
		}
		bhGot, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(tags["bh"], " ", ""))
		if err != nil {
			t.Fatalf("bad bh b64: %v", err)
		}
		cb := canonBodyRelaxed(bodyRaw)
		bhExp := sha256.Sum256([]byte(cb))
		if !bytes.Equal(bhGot, bhExp[:]) {
			t.Fatalf("DKIM body hash mismatch for %s (%s)", alg, qname)
		}
		used := make([]bool, len(hdrs))
		var signIn strings.Builder
		for _, hn := range strings.Split(tags["h"], ":") {
			want := strings.ToLower(strings.TrimSpace(hn))
			for j := len(hdrs) - 1; j >= 0; j-- {
				if used[j] {
					continue
				}
				ci := strings.IndexByte(hdrs[j], ':')
				if ci > 0 && strings.ToLower(strings.TrimSpace(hdrs[j][:ci])) == want {
					used[j] = true
					signIn.WriteString(canonHeaderRelaxed(hdrs[j]))
					signIn.WriteString("\r\n")
					break
				}
			}
		}
		reB := regexp.MustCompile(`(\bb\s*=\s*)[^;]*`)
		hNoB := reB.ReplaceAllString(h, "$1")
		signIn.WriteString(canonHeaderRelaxed(hNoB))
		sigRaw := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(tags["b"], " ", ""), "\r", ""), "\n", "")
		sigBytes, err := base64.StdEncoding.DecodeString(sigRaw)
		if err != nil {
			t.Fatalf("bad sig b64 for %s: %v", alg, err)
		}
		hsum := sha256.Sum256([]byte(signIn.String()))
		switch alg {
		case "rsa-sha256":
			pubAny, err := x509.ParsePKIXPublicKey(pubBytes)
			if err != nil {
				t.Fatalf("parse RSA SPKI: %v", err)
			}
			rsaPub := pubAny.(*rsa.PublicKey)
			if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, hsum[:], sigBytes); err != nil {
				t.Fatalf("RSA DKIM verify failed: %v", err)
			}
			sawRSA = true
		case "ed25519-sha256":
			if len(pubBytes) != 32 {
				t.Fatalf("expected 32-byte Ed25519 pubkey, got %d", len(pubBytes))
			}
			if !verifyEd25519Digest(pubBytes, hsum[:], sigBytes) {
				t.Fatalf("Ed25519 DKIM verify failed for %s (hdr idx %d)", qname, i)
			}
			sawEd = true
		default:
			t.Fatalf("unexpected DKIM alg %q", alg)
		}
	}
	return sawRSA, sawEd
}

// ---- Minimal Loopback SMTP Sink with STARTTLS ------------------------------

type sinkMsg struct {
	EHLO    string
	SNI     string
	From    string
	To      string
	Data    string
	UsedTLS bool
}

type smtpSink struct {
	ln       net.Listener
	port     int
	tlsCfg   *tls.Config
	mu       sync.Mutex
	msgs     []sinkMsg
	rejectTo map[string]string
}

func startSMTPSink(t *testing.T, cert tls.Certificate) *smtpSink {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpSink{
		ln:       ln,
		port:     ln.Addr().(*net.TCPAddr).Port,
		tlsCfg:   &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, ClientAuth: tls.RequestClientCert},
		rejectTo: map[string]string{},
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *smtpSink) handle(conn net.Conn) {
	defer conn.Close()
	usedTLS := false
	var ehloName, sniName string
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) {
		_, _ = rw.WriteString(line + "\r\n")
		_ = rw.Flush()
	}
	writeLine("220 mx.dest.test ESMTP ready")
	var from, to string
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO "):
			ehloName = strings.TrimSpace(line[5:])
			writeLine("250-mx.dest.test")
			if !usedTLS {
				writeLine("250-STARTTLS")
			}
			writeLine("250-8BITMIME")
			writeLine("250 SIZE 26214400")
		case up == "STARTTLS":
			writeLine("220 2.0.0 Ready to start TLS")
			tc := tls.Server(conn, s.tlsCfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			sniName = tc.ConnectionState().ServerName
			conn = tc
			rw = bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
			usedTLS = true
		case strings.HasPrefix(up, "MAIL FROM:"):
			from = line[len("MAIL FROM:"):]
			writeLine("250 2.1.0 OK")
		case strings.HasPrefix(up, "RCPT TO:"):
			to = strings.Trim(line[len("RCPT TO:"):], "<> ")
			s.mu.Lock()
			rej, has := s.rejectTo[strings.ToLower(to)]
			s.mu.Unlock()
			if has {
				writeLine(rej)
			} else {
				writeLine("250 2.1.5 OK")
			}
		case up == "DATA":
			writeLine("354 Start mail input")
			var data strings.Builder
			for {
				dl, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				if dl == ".\r\n" || dl == ".\n" {
					break
				}
				if strings.HasPrefix(dl, "..") {
					dl = dl[1:]
				}
				data.WriteString(dl)
			}
			s.mu.Lock()
			s.msgs = append(s.msgs, sinkMsg{EHLO: ehloName, SNI: sniName, From: from, To: to, Data: data.String(), UsedTLS: usedTLS})
			s.mu.Unlock()
			writeLine("250 2.0.0 Accepted")
		case up == "QUIT":
			writeLine("221 2.0.0 Bye")
			return
		default:
			writeLine("250 OK")
		}
	}
}

// ---- Full Bidirectional Interop Test ---------------------------------------

func TestBidirectionalInterop(t *testing.T) {
	bin := os.Getenv("KM_BIN")
	if bin == "" {
		bin = filepath.Join("..", "..", "build", "kernite-mail")
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	tlsDir := filepath.Join(tmp, "tls")
	_ = os.MkdirAll(tlsDir, 0o700)
	certPath, keyPath, serverCert, caPool := genSelfSignedECDSA(t, "mail.example.com", tlsDir)

	runCLI := func(args ...string) string {
		t.Helper()
		full := append(args, "--data-dir", dataDir)
		cmd := exec.Command(bin, full...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cli %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}
	runCLIFail := func(args ...string) string {
		t.Helper()
		full := append(args, "--data-dir", dataDir)
		cmd := exec.Command(bin, full...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected cli %v to fail, but succeeded:\n%s", args, string(out))
		}
		return string(out)
	}

	// Register example.org (default: bounce.example.org, inbound=false) and inbox.example.net (--inbound)
	runCLI("domain", "add", "example.org")
	runCLI("domain", "add", "inbox.example.net", "--inbound")

	// Verify `dns` requires --server-ipv4 (no hardcoded IP default)
	missIPOut := runCLIFail("dns", "example.org")
	if !strings.Contains(missIPOut, "--server-ipv4") {
		t.Fatalf("expected --server-ipv4 error message, got: %s", missIPOut)
	}

	// Verify `--http-tls` fails closed without TLS cert/key
	badTLSOut := runCLIFail("serve", "--http-tls", "--http-bind", "127.0.0.1", "--http-port", strconv.Itoa(freeTCPPort(t)), "--smtp-bind", "127.0.0.1", "--smtp-port", strconv.Itoa(freeTCPPort(t)))
	if !strings.Contains(badTLSOut, "--http-tls") {
		t.Fatalf("expected fail-closed --http-tls message, got: %s", badTLSOut)
	}

	// Start mock DNS reflecting existing root MX, root SPF, DMARC p=none, send.* rollback records, and wrong PTR
	dnsSrv := startMockDNS(t)
	dnsSrv.mx["example.org"] = []string{"mx1.mailprovider.test", "mx2.mailprovider.test", "mx3.mailprovider.test"}
	dnsSrv.txt["example.org"] = []string{"v=spf1 include:mx.mailprovider.test -all"}
	dnsSrv.txt["_dmarc.example.org"] = []string{"v=DMARC1; p=none; rua=mailto:dmarc-reports@example.net"}
	dnsSrv.mx["send.example.org"] = []string{"feedback.previous-provider.test"}
	dnsSrv.txt["send.example.org"] = []string{"v=spf1 include:previous-provider.test ~all"}
	dnsSrv.ptr["1.0.0.127.in-addr.arpa"] = "old-host.provider.test"

	dnsDiff := runCLI("dns", "example.org", "--hostname", "mail.example.com", "--server-ipv4", "127.0.0.1", "--dns-server", "127.0.0.1", "--dns-port", strconv.Itoa(dnsSrv.port))
	t.Logf("dns diff output:\n%s", dnsDiff)
	for _, want := range []string{
		"[ADD] A mail.example.com:",
		"[CONFLICT] PTR 127.0.0.1: currently points to old-host.provider.test",
		"[KEEP] MX example.org: 10 mx1.mailprovider.test",
		"[KEEP] SPF example.org:",
		"[ADD] BOUNCE_MX bounce.example.org:",
		"[ADD] BOUNCE_SPF bounce.example.org:",
		"[ADD] DKIM_RSA rsa1._domainkey.example.org:",
		"[ADD] DKIM_ED25519 ed1._domainkey.example.org:",
		"[KEEP] DMARC _dmarc.example.org:",
		"[KEEP] RESEND_SEND send.example.org:",
	} {
		if !strings.Contains(dnsDiff, want) {
			t.Fatalf("dns diff missing %q in:\n%s", want, dnsDiff)
		}
	}

	// Conflicting SPF on bounce subdomain must report [CONFLICT]
	dnsSrv.mu.Lock()
	dnsSrv.txt["bounce.example.org"] = []string{"v=spf1 ip4:198.51.100.9 -all"}
	dnsSrv.mu.Unlock()
	dnsConflict := runCLI("dns", "example.org", "--hostname", "mail.example.com", "--server-ipv4", "127.0.0.1", "--dns-server", "127.0.0.1", "--dns-port", strconv.Itoa(dnsSrv.port))
	if !strings.Contains(dnsConflict, "[CONFLICT] BOUNCE_SPF bounce.example.org:") {
		t.Fatalf("expected BOUNCE_SPF conflict, got:\n%s", dnsConflict)
	}
	dnsSrv.mu.Lock()
	delete(dnsSrv.txt, "bounce.example.org")
	dnsSrv.mu.Unlock()

	extractPub := func(sel string) string {
		re := regexp.MustCompile(sel + `\._domainkey\.example\.org\..*TXT "([^"]+)"`)
		m := re.FindStringSubmatch(dnsDiff)
		if m == nil {
			t.Fatalf("missing %s DKIM record in dns diff output", sel)
		}
		return m[1]
	}
	rsaTXT := extractPub("rsa1")
	edTXT := extractPub("ed1")

	var fullKeyObj, sendKeyObj, domKeyObj struct {
		ID     string `json:"id"`
		APIKey string `json:"api_key"`
	}
	_ = json.Unmarshal([]byte(runCLI("key", "create", "admin", "full_access", "*", "200")), &fullKeyObj)
	_ = json.Unmarshal([]byte(runCLI("key", "create", "sender", "send_only", "example.org", "200")), &sendKeyObj)
	_ = json.Unmarshal([]byte(runCLI("key", "create", "wrongdom", "send_only", "other.example", "200")), &domKeyObj)

	// Start webhook receiver using standard Svix v1 verification
	var whMu sync.Mutex
	var whSecret string
	var whEvents []struct {
		Type string                 `json:"type"`
		Data map[string]interface{} `json:"data"`
	}
	whSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			whMu.Lock()
			sec := whSecret
			whMu.Unlock()
			if err := verifySvixSignature(sec, r.Header, body); err != nil {
				t.Errorf("svix verification failed: %v", err)
				w.WriteHeader(401)
				return
			}
			var ev struct {
				Type string                 `json:"type"`
				Data map[string]interface{} `json:"data"`
			}
			_ = json.Unmarshal(body, &ev)
			whMu.Lock()
			whEvents = append(whEvents, ev)
			whMu.Unlock()
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}),
	}
	whLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer whSrv.Close()
	go func() { _ = whSrv.Serve(whLn) }()
	whURL := "http://" + whLn.Addr().String() + "/webhook"

	var whObj struct {
		ID     string `json:"id"`
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal([]byte(runCLI("webhook", "add", whURL)), &whObj)
	whMu.Lock()
	whSecret = whObj.Secret
	whMu.Unlock()

	// Start SMTP sink + external RSA-2048 sender key for inbound DKIM+SPF+DMARC testing
	sink := startSMTPSink(t, serverCert)
	sink.rejectTo["hardbounce@dest.test"] = "550 5.1.1 User unknown"
	extKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	extSPKI, _ := x509.MarshalPKIXPublicKey(&extKey.PublicKey)
	extDKIMTXT := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(extSPKI)

	dnsSrv.mu.Lock()
	dnsSrv.mx["dest.test"] = []string{"mx.dest.test"}
	dnsSrv.a["mx.dest.test"] = net.ParseIP("127.0.0.1")
	dnsSrv.txt["sender.test"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	dnsSrv.txt["ext1._domainkey.sender.test"] = []string{extDKIMTXT}
	dnsSrv.txt["_dmarc.sender.test"] = []string{"v=DMARC1; p=reject; adkim=r; aspf=r"}
	dnsSrv.txt["strict.test"] = []string{"v=spf1 ip4:198.51.100.1 -all"}
	dnsSrv.txt["_dmarc.strict.test"] = []string{"v=DMARC1; p=reject"}
	dnsSrv.mu.Unlock()

	httpPort := freeTCPPort(t)
	smtpPort := freeTCPPort(t)
	baseURL := fmt.Sprintf("https://mail.example.com:%d", httpPort)
	logPath := filepath.Join(tmp, "server.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()

	srvCmd := exec.Command(bin, "serve",
		"--data-dir", dataDir,
		"--hostname", "mail.example.com",
		"--server-ipv4", "127.0.0.1",
		"--http-bind", "127.0.0.1",
		"--http-port", strconv.Itoa(httpPort),
		"--http-tls",
		"--smtp-bind", "127.0.0.1",
		"--smtp-port", strconv.Itoa(smtpPort),
		"--smtp-outbound-port", strconv.Itoa(sink.port),
		"--tls-cert", certPath,
		"--tls-key", keyPath,
		"--public-base-url", baseURL,
		"--dns-server", "127.0.0.1",
		"--dns-port", strconv.Itoa(dnsSrv.port),
		"--allow-loopback-webhooks",
		"--dkim-ed25519=true",
		"--delivery-interval-ms", "200",
	)
	srvCmd.Stdout = logFile
	srvCmd.Stderr = logFile
	if err := srvCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if srvCmd.Process != nil && srvCmd.Process.Pid > 1 {
			_ = srvCmd.Process.Signal(syscall.SIGTERM)
			_, _ = srvCmd.Process.Wait()
		}
	}()

	// Verified HTTPS client trusting our test CA (maps mail.example.com:<port> -> 127.0.0.1:<port>)
	httpsClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool,
				MinVersion: tls.VersionTLS12,
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				if strings.HasPrefix(addr, "mail.example.com:") {
					_, port, _ := net.SplitHostPort(addr)
					return d.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", port))
				}
				return d.DialContext(ctx, network, addr)
			},
		},
	}

	// Wait for verified HTTPS /health
	deadline := time.Now().Add(10 * time.Second)
	healthy := false
	for time.Now().Before(deadline) {
		r, err := httpsClient.Get(baseURL + "/health")
		if err == nil {
			_ = r.Body.Close()
			if r.StatusCode == 200 {
				healthy = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !healthy {
		lb, _ := os.ReadFile(logPath)
		t.Fatalf("HTTPS /health did not become ready; logs:\n%s", string(lb))
	}

	// Confirm plaintext HTTP is NOT accepted on --http-tls port
	plainResp, plainErr := (&http.Client{Timeout: 2 * time.Second}).Get(fmt.Sprintf("http://127.0.0.1:%d/health", httpPort))
	if plainErr == nil {
		_ = plainResp.Body.Close()
		if plainResp.StatusCode == 200 {
			t.Fatal("plaintext HTTP unexpectedly succeeded on --http-tls port!")
		}
	}

	// 0. Real POST /domains/example.org/verify: pending before publishing, verified after (root MX/SPF/DMARC untouched!)
	verifyDomain := func() string {
		t.Helper()
		req, _ := http.NewRequest("POST", baseURL+"/domains/example.org/verify", nil)
		req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
		resp, err := httpsClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("POST /domains/example.org/verify failed: %v %v", err, resp)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(b)
	}
	if v1 := verifyDomain(); !strings.Contains(v1, `"status":"pending"`) {
		t.Fatalf("expected pending before DNS records published, got: %s", v1)
	}
	dnsSrv.mu.Lock()
	dnsSrv.a["mail.example.com"] = net.ParseIP("127.0.0.1")
	dnsSrv.ptr["1.0.0.127.in-addr.arpa"] = "mail.example.com"
	dnsSrv.mx["bounce.example.org"] = []string{"mail.example.com"}
	dnsSrv.txt["bounce.example.org"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	dnsSrv.txt["rsa1._domainkey.example.org"] = []string{rsaTXT}
	dnsSrv.txt["ed1._domainkey.example.org"] = []string{edTXT}
	dnsSrv.mu.Unlock()
	if v2 := verifyDomain(); !strings.Contains(v2, `"status":"verified"`) {
		t.Fatalf("expected verified after publishing bounce+DKIM+A+PTR (keeping root MX/SPF/DMARC), got: %s", v2)
	}

	// 1. Official resend-go/v2 SDK send over verified HTTPS ([]int attachment bytes + OTP in Subject!)
	rClient := resend.NewCustomClient(httpsClient, sendKeyObj.APIKey)
	rClient.BaseURL, _ = rClient.BaseURL.Parse(baseURL + "/")
	pdfBytes := []byte("%PDF-1.4\nhello-from-resend-go-v2\n%%EOF\n")
	sent, err := rClient.Emails.Send(&resend.SendEmailRequest{
		From:    "Sender <noreply@example.org>",
		To:      []string{"alice@dest.test"},
		Subject: "Your login code is 849201",
		Text:    "Secret body marker XYZZY_999111",
		Html:    "<p>Secret HTML</p>",
		Attachments: []*resend.Attachment{
			{Filename: "guide.pdf", Content: pdfBytes, ContentType: "application/pdf"},
		},
	})
	if err != nil {
		t.Fatalf("resend-go/v2 Send over HTTPS failed: %v", err)
	}

	// 1b. scheduled_at validation, deferred delivery, and POST /emails/{id}/cancel
	for _, badSched := range []string{"not-a-date", "2020-01-01T00:00:00Z"} {
		body := fmt.Sprintf(`{"from":"a@example.org","to":["badsched@dest.test"],"subject":"s","text":"t","scheduled_at":%q}`, badSched)
		req, _ := http.NewRequest("POST", baseURL+"/emails", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
		resp, err := httpsClient.Do(req)
		if err != nil || resp.StatusCode != 422 {
			t.Fatalf("expected 422 for scheduled_at=%q, got %v %v", badSched, err, resp)
		}
		_ = resp.Body.Close()
	}
	dueAt := time.Now().UTC().Add(3 * time.Second).Format(time.RFC3339)
	schedBody := fmt.Sprintf(`{"from":"a@example.org","to":["sched@dest.test"],"subject":"later","text":"later","scheduled_at":%q}`, dueAt)
	req, _ := http.NewRequest("POST", baseURL+"/emails", strings.NewReader(schedBody))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err := httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("scheduled send failed: %v %v", err, resp)
	}
	var schedResp struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&schedResp)
	_ = resp.Body.Close()
	req, _ = http.NewRequest("GET", baseURL+"/emails/"+schedResp.ID, nil)
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET scheduled email failed: %v %v", err, resp)
	}
	sbBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(sbBytes), `"last_event":"scheduled"`) {
		t.Fatalf("expected last_event=scheduled, got %s", string(sbBytes))
	}
	time.Sleep(1 * time.Second)
	sink.mu.Lock()
	for _, m := range sink.msgs {
		if m.To == "sched@dest.test" {
			sink.mu.Unlock()
			t.Fatal("scheduled email delivered too early!")
		}
	}
	sink.mu.Unlock()
	waitFor(t, 8*time.Second, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		for _, m := range sink.msgs {
			if m.To == "sched@dest.test" {
				return true
			}
		}
		return false
	}, "scheduled email delivery after due time")

	cancelAt := time.Now().UTC().Add(120 * time.Second).Format(time.RFC3339)
	cancelSendBody := fmt.Sprintf(`{"from":"a@example.org","to":["canceled@dest.test"],"subject":"c","text":"c","scheduled_at":%q}`, cancelAt)
	req, _ = http.NewRequest("POST", baseURL+"/emails", strings.NewReader(cancelSendBody))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("cancelable send failed: %v %v", err, resp)
	}
	var cancelResp struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&cancelResp)
	_ = resp.Body.Close()
	req, _ = http.NewRequest("POST", baseURL+"/emails/"+cancelResp.ID+"/cancel", nil)
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /emails/%s/cancel failed: %v %v", cancelResp.ID, err, resp)
	}
	_ = resp.Body.Close()
	req, _ = http.NewRequest("GET", baseURL+"/emails/"+cancelResp.ID, nil)
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	cbBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(cbBytes), `"last_event":"canceled"`) {
		t.Fatalf("expected last_event=canceled, got %s", string(cbBytes))
	}

	// 2. Scope & domain restriction enforcement
	req, _ = http.NewRequest("GET", baseURL+"/emails", nil)
	req.Header.Set("Authorization", "Bearer "+sendKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403 for send_only GET /emails, got %v %v", err, resp)
	}
	_ = resp.Body.Close()

	badDomBody := `{"from":"a@example.org","to":["b@dest.test"],"subject":"s","text":"t"}`
	req, _ = http.NewRequest("POST", baseURL+"/emails", strings.NewReader(badDomBody))
	req.Header.Set("Authorization", "Bearer "+domKeyObj.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403 for wrong domain key, got %v %v", err, resp)
	}
	_ = resp.Body.Close()

	// 3. Idempotency-Key replay (200 identical ID) + payload mismatch (409)
	idemPayload := `{"from":"a@example.org","to":["bob@dest.test"],"subject":"Idem test","text":"hello"}`
	req, _ = http.NewRequest("POST", baseURL+"/emails", strings.NewReader(idemPayload))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	req.Header.Set("Idempotency-Key", "idem-001")
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("idem send 1 failed: %v %v", err, resp)
	}
	var id1, id2 struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&id1)
	_ = resp.Body.Close()

	req, _ = http.NewRequest("POST", baseURL+"/emails", strings.NewReader(idemPayload))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	req.Header.Set("Idempotency-Key", "idem-001")
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("idem replay failed: %v %v", err, resp)
	}
	_ = json.NewDecoder(resp.Body).Decode(&id2)
	_ = resp.Body.Close()
	if id1.ID != id2.ID || id1.ID == "" {
		t.Fatalf("expected identical idempotent ID, got %q vs %q", id1.ID, id2.ID)
	}

	req, _ = http.NewRequest("POST", baseURL+"/emails", strings.NewReader(`{"from":"a@example.org","to":["bob@dest.test"],"subject":"DIFFERENT","text":"hello"}`))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	req.Header.Set("Idempotency-Key", "idem-001")
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 409 {
		t.Fatalf("expected 409 for idem mismatch, got %v %v", err, resp)
	}
	_ = resp.Body.Close()

	// 4. POST /emails/batch strict (atomic) & permissive + batch Idempotency-Key
	batchStrictBad := `[{"from":"a@example.org","to":["atomic0@dest.test"],"subject":"ok","text":"hi"},{"from":"a@example.org","to":["not-an-email"],"subject":"bad","text":"hi"}]`
	req, _ = http.NewRequest("POST", baseURL+"/emails/batch", strings.NewReader(batchStrictBad))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	req.Header.Set("x-batch-validation", "strict")
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 422 {
		t.Fatalf("expected 422 strict batch, got %v %v", err, resp)
	}
	_ = resp.Body.Close()

	batchBad := `[{"from":"a@example.org","to":["perm0@dest.test"],"subject":"ok","text":"hi"},{"from":"a@example.org","to":["not-an-email"],"subject":"bad","text":"hi"}]`
	req, _ = http.NewRequest("POST", baseURL+"/emails/batch", strings.NewReader(batchBad))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	req.Header.Set("x-batch-validation", "permissive")
	req.Header.Set("Idempotency-Key", "batch-001")
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("expected 200 permissive batch, got %v %v", err, resp)
	}
	_ = resp.Body.Close()

	// 5. Hard 550 bounce -> email.bounced webhook + auto-suppression
	bounceBody := `{"from":"a@example.org","to":["hardbounce@dest.test"],"subject":"bounce","text":"hi"}`
	req, _ = http.NewRequest("POST", baseURL+"/emails", strings.NewReader(bounceBody))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("bounce send failed: %v %v", err, resp)
	}
	_ = resp.Body.Close()

	// Wait for outbound alice delivery and verify global EHLO, remote SNI, bounce subdomain VERP, STARTTLS, and dual DKIM
	waitFor(t, 12*time.Second, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		for _, m := range sink.msgs {
			if m.To == "alice@dest.test" {
				return true
			}
		}
		return false
	}, "outbound alice delivery in sink")

	sink.mu.Lock()
	msgsCopy := append([]sinkMsg(nil), sink.msgs...)
	sink.mu.Unlock()
	dnsTXTMap := map[string]string{
		"rsa1._domainkey.example.org": rsaTXT,
		"ed1._domainkey.example.org":  edTXT,
	}
	foundPDF := false
	for _, sm := range msgsCopy {
		if !sm.UsedTLS {
			t.Fatalf("outbound delivery to %s did not upgrade via STARTTLS!", sm.To)
		}
		if sm.EHLO != "mail.example.com" {
			t.Fatalf("expected global EHLO mail.example.com, got %q", sm.EHLO)
		}
		if sm.SNI != "mx.dest.test" {
			t.Fatalf("expected outbound STARTTLS SNI mx.dest.test, got %q", sm.SNI)
		}
		if !strings.Contains(sm.From, "@bounce.example.org>") {
			t.Fatalf("expected VERP MAIL FROM on bounce.example.org, got %q", sm.From)
		}
		sawRSA, sawEd := verifyAllDKIM(t, sm.Data, dnsTXTMap)
		if !sawRSA || !sawEd {
			t.Fatalf("expected BOTH rsa-sha256 and ed25519-sha256 DKIM signatures on %s (rsa=%v ed=%v)", sm.To, sawRSA, sawEd)
		}
		if sm.To == "alice@dest.test" && strings.Contains(sm.Data, base64.StdEncoding.EncodeToString(pdfBytes)[:20]) {
			foundPDF = true
		}
	}
	if !foundPDF {
		t.Fatalf("PDF attachment from resend-go/v2 []int payload missing in delivered MIME")
	}

	// 6. Inbound SMTP tests: open-relay, inbound-disabled root, VERP-only bounce subdomain, smuggling, DMARC reject, valid inbound
	smtpAddr := fmt.Sprintf("127.0.0.1:%d", smtpPort)
	testRejectRcpt := func(rcpt string) {
		t.Helper()
		c, err := smtp.Dial(smtpAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.Hello("client.test")
		_ = c.Mail("x@sender.test")
		if err := c.Rcpt(rcpt); err == nil {
			t.Fatalf("expected RCPT rejection for %q, but accepted!", rcpt)
		}
	}
	testRejectRcpt("victim@external.test")
	testRejectRcpt("victim%external.test@inbox.example.net")
	testRejectRcpt("external.test!victim@inbox.example.net")
	testRejectRcpt("@inbox.example.net:victim@external.test")
	// Root example.org has inbound_enabled=false; bounce.example.org is VERP-only; VERP on root is rejected
	testRejectRcpt("support@example.org")
	testRejectRcpt("hello@bounce.example.org")
	testRejectRcpt("bounces+" + sent.Id + "@example.org")

	// Bare-LF smuggling rejection on enabled inbound domain
	rawConn, err := net.Dial("tcp4", smtpAddr)
	if err != nil {
		t.Fatal(err)
	}
	rr := bufio.NewReader(rawConn)
	_, _ = rr.ReadString('\n')
	_, _ = rawConn.Write([]byte("EHLO attacker.test\r\n"))
	for {
		ln, _ := rr.ReadString('\n')
		if strings.HasPrefix(ln, "250 ") {
			break
		}
	}
	_, _ = rawConn.Write([]byte("MAIL FROM:<x@sender.test>\r\n"))
	_, _ = rr.ReadString('\n')
	_, _ = rawConn.Write([]byte("RCPT TO:<support@inbox.example.net>\r\n"))
	_, _ = rr.ReadString('\n')
	_, _ = rawConn.Write([]byte("DATA\r\n"))
	_, _ = rr.ReadString('\n')
	_, _ = rawConn.Write([]byte("Subject: smug\r\n\r\nfoo\n.\nbar\r\n.\r\n"))
	smugResp, _ := rr.ReadString('\n')
	_ = rawConn.Close()
	if !strings.HasPrefix(smugResp, "554") {
		t.Fatalf("expected 554 bare-LF smuggling rejection, got %q", smugResp)
	}

	// Forged DMARC p=reject sender
	c, err := smtp.Dial(smtpAddr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Hello("forger.test")
	_ = c.Mail("ceo@strict.test")
	_ = c.Rcpt("support@inbox.example.net")
	wc, _ := c.Data()
	_, _ = wc.Write([]byte("From: ceo@strict.test\r\nTo: support@inbox.example.net\r\nSubject: forged\r\n\r\nfake\r\n"))
	if err := wc.Close(); err != nil {
		t.Fatalf("expected DMARC p=reject to be accepted (250) and marked spam, got %v", err)
	}
	_ = c.Close()

	// Valid RSA-2048 DKIM + SPF + STARTTLS inbound email with PDF attachment to enabled inbox.example.net
	inAtt := []byte("%PDF-1.4\ninbound-invoice\n%%EOF\n")
	rawIn := buildSignedInbound(t, extKey, "sender.test", "ext1", "support@inbox.example.net", inAtt)
	inConn, err := smtp.Dial(smtpAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := inConn.StartTLS(&tls.Config{InsecureSkipVerify: true, ServerName: "mail.example.com"}); err != nil {
		t.Fatalf("inbound STARTTLS failed: %v", err)
	}
	_ = inConn.Hello("mail.sender.test")
	if err := inConn.Mail("billing@sender.test"); err != nil {
		t.Fatal(err)
	}
	if err := inConn.Rcpt("support@inbox.example.net"); err != nil {
		t.Fatal(err)
	}
	wc, err = inConn.Data()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wc.Write([]byte(rawIn))
	if err := wc.Close(); err != nil {
		t.Fatalf("valid inbound mail rejected: %v", err)
	}
	_ = inConn.Quit()

	// OpenSSL STARTTLS check (TLS 1.2 & TLS 1.3) + SIGHUP hot-reload
	for _, flag := range []string{"-tls1_2", "-tls1_3"} {
		ossl := exec.Command("openssl", "s_client", "-starttls", "smtp", "-connect", smtpAddr, "-servername", "mail.example.com", flag)
		ossl.Stdin = strings.NewReader("QUIT\r\n")
		out, err := ossl.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "Verify return code") {
			t.Fatalf("openssl %s -starttls smtp failed: %v\n%s", flag, err, string(out))
		}
	}
	_ = srvCmd.Process.Signal(syscall.SIGHUP)

	// Wait for Svix webhooks: email.delivered, email.bounced, email.received
	waitFor(t, 12*time.Second, func() bool {
		whMu.Lock()
		defer whMu.Unlock()
		got := map[string]bool{}
		gotSpam := false
		for _, ev := range whEvents {
			if ev.Type == "email.received" {
				if sp, _ := ev.Data["is_spam"].(bool); sp {
					gotSpam = true
				} else {
					got[ev.Type] = true
				}
			} else {
				got[ev.Type] = true
			}
		}
		return got["email.delivered"] && got["email.bounced"] && got["email.received"] && gotSpam
	}, "delivered+bounced+received Svix webhooks")

	// Verify GET /emails/receiving/{id} + unauthenticated verified HTTPS download_url with anti-XSS headers
	var recID string
	whMu.Lock()
	for _, ev := range whEvents {
		if ev.Type == "email.received" {
			if sp, _ := ev.Data["is_spam"].(bool); !sp {
				recID, _ = ev.Data["email_id"].(string)
			}
		}
	}
	whMu.Unlock()
	if recID == "" {
		t.Fatal("missing email_id in email.received webhook")
	}
	req, _ = http.NewRequest("GET", baseURL+"/emails/receiving/"+recID, nil)
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /emails/receiving/%s failed: %v %v", recID, err, resp)
	}
	rawRecBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var recDetail struct {
		ID          string `json:"id"`
		Attachments []struct {
			ID          string `json:"id"`
			DownloadURL string `json:"download_url"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(rawRecBody, &recDetail); err != nil {
		t.Fatalf("bad receiving JSON: %v body=%s", err, string(rawRecBody))
	}
	if len(recDetail.Attachments) != 1 {
		t.Fatalf("expected 1 attachment, got %+v", recDetail)
	}
	dlResp, err := httpsClient.Get(recDetail.Attachments[0].DownloadURL)
	if err != nil || dlResp.StatusCode != 200 {
		t.Fatalf("unauthenticated download_url failed: %v %v", err, dlResp)
	}
	if dlResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff, got %q", dlResp.Header.Get("X-Content-Type-Options"))
	}
	if dlResp.Header.Get("Content-Disposition") != "attachment" {
		t.Fatalf("missing Content-Disposition: attachment, got %q", dlResp.Header.Get("Content-Disposition"))
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if !bytes.Equal(dlBytes, inAtt) {
		t.Fatalf("downloaded attachment mismatch: got %q want %q", dlBytes, inAtt)
	}

	// Verify GET /emails/{id} reports updated last_event: delivered
	req, _ = http.NewRequest("GET", baseURL+"/emails/"+sent.Id, nil)
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /emails/%s failed: %v %v", sent.Id, err, resp)
	}
	metaBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(metaBytes), `"last_event":"delivered"`) {
		t.Fatalf("expected last_event=delivered on GET /emails/%s, got %s", sent.Id, string(metaBytes))
	}

	// 7. Async VERP bounce DSN to bounce.example.org + anti-suppression-poisoning
	verpSendBody := `{"from":"a@example.org","to":["verpuser@dest.test"],"subject":"verp","text":"hi"}`
	req, _ = http.NewRequest("POST", baseURL+"/emails", strings.NewReader(verpSendBody))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("verp seed send failed: %v %v", err, resp)
	}
	var verpSent struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&verpSent)
	_ = resp.Body.Close()
	waitFor(t, 12*time.Second, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		for _, m := range sink.msgs {
			if m.To == "verpuser@dest.test" {
				return true
			}
		}
		return false
	}, "verpuser delivery")

	sendBounceDSN := func(targetRcpt string) {
		t.Helper()
		dsnMsg := "From: mailer-daemon@dest.test\r\n" +
			"To: bounces+" + verpSent.ID + "@bounce.example.org\r\n" +
			"Subject: Undelivered Mail Returned to Sender\r\n" +
			"Content-Type: multipart/report; report-type=delivery-status; boundary=\"dsn1\"\r\n\r\n" +
			"--dsn1\r\n" +
			"Content-Type: text/plain\r\n\r\nDelivery failed.\r\n" +
			"--dsn1\r\n" +
			"Content-Type: message/delivery-status\r\n\r\n" +
			"Final-Recipient: rfc822; " + targetRcpt + "\r\n" +
			"Action: failed\r\n" +
			"Status: 5.1.1\r\n" +
			"Diagnostic-Code: smtp; 550 5.1.1 User unknown\r\n\r\n" +
			"--dsn1--\r\n"
		dc, err := smtp.Dial(smtpAddr)
		if err != nil {
			t.Fatal(err)
		}
		_ = dc.Hello("mx.dest.test")
		if err := dc.Mail(""); err != nil {
			t.Fatal(err)
		}
		if err := dc.Rcpt("bounces+" + verpSent.ID + "@bounce.example.org"); err != nil {
			t.Fatal(err)
		}
		wc2, err := dc.Data()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = wc2.Write([]byte(dsnMsg))
		if err := wc2.Close(); err != nil {
			t.Fatalf("VERP DSN to bounce subdomain rejected: %v", err)
		}
		_ = dc.Quit()
	}

	// Forged DSN claiming innocent@dest.test bounced must NOT suppress innocent@dest.test
	sendBounceDSN("innocent@dest.test")
	innocentSend := `{"from":"a@example.org","to":["innocent@dest.test"],"subject":"after forged dsn","text":"ok"}`
	req, _ = http.NewRequest("POST", baseURL+"/emails", strings.NewReader(innocentSend))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("innocent send failed: %v %v", err, resp)
	}
	_ = resp.Body.Close()
	waitFor(t, 12*time.Second, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		for _, m := range sink.msgs {
			if m.To == "innocent@dest.test" {
				return true
			}
		}
		return false
	}, "innocent@dest.test delivery after forged DSN")

	// Legitimate async VERP DSN to bounce.example.org MUST mark bounced and suppress verpuser@dest.test
	sendBounceDSN("verpuser@dest.test")
	req, _ = http.NewRequest("GET", baseURL+"/emails/"+verpSent.ID, nil)
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	vbBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(vbBytes), `"last_event":"bounced"`) {
		t.Fatalf("expected last_event=bounced after legitimate VERP DSN, got %s", string(vbBytes))
	}

	req, _ = http.NewRequest("POST", baseURL+"/emails", strings.NewReader(verpSendBody))
	req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
	resp, err = httpsClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("post-verp send failed: %v %v", err, resp)
	}
	_ = resp.Body.Close()
	waitFor(t, 12*time.Second, func() bool {
		whMu.Lock()
		defer whMu.Unlock()
		for _, ev := range whEvents {
			if ev.Type == "email.bounced" {
				if bm, ok := ev.Data["bounce"].(map[string]interface{}); ok {
					if sub, _ := bm["subType"].(string); sub == "Suppressed" {
						return true
					}
				}
			}
		}
		return false
	}, "Suppressed webhook after legitimate VERP bounce")

	// Confirm atomic0@dest.test was never delivered despite valid item 0 in failed strict batch
	sink.mu.Lock()
	for _, m := range sink.msgs {
		if m.To == "atomic0@dest.test" {
			sink.mu.Unlock()
			t.Fatalf("strict batch atomicity violated: atomic0@dest.test was delivered!")
		}
	}
	sink.mu.Unlock()

	// Verify log privacy invariant: ZERO OTP codes, bodies, API keys, or webhook secrets
	_ = srvCmd.Process.Signal(syscall.SIGTERM)
	_, _ = srvCmd.Process.Wait()
	srvCmd.Process = nil
	logsBytes, _ := os.ReadFile(logPath)
	logs := string(logsBytes)
	if !strings.Contains(logs, `"event":"smtp_delivered"`) || !strings.Contains(logs, `"reply":"250 `) || !strings.Contains(logs, `"tls":"TLSv1.3"`) || !strings.Contains(logs, `"cipher":"TLS_AES_`) {
		t.Fatalf("expected smtp_delivered with TLSv1.3 cipher + reply, got:\n%s", logs)
	}
	if strings.Contains(logs, `"event":"smtp_starttls_fallback"`) {
		t.Fatalf("unexpected smtp_starttls_fallback in happy path:\n%s", logs)
	}
	for _, secret := range []string{"849201", "XYZZY_999111", "re_km_", "whsec_", fullKeyObj.APIKey, whObj.Secret} {
		if strings.Contains(logs, secret) {
			t.Fatalf("LOG PRIVACY VIOLATION: found %q in structured logs:\n%s", secret, logs)
		}
	}
	t.Log("All bidirectional interop checks passed!")
}

func buildSignedInbound(t *testing.T, key *rsa.PrivateKey, dom, sel, to string, att []byte) string {
	t.Helper()
	b64Att := base64.StdEncoding.EncodeToString(att)
	body := "--bnd1\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Hello inbound!\r\n" +
		"--bnd1\r\n" +
		"Content-Type: application/pdf; name=\"inv.pdf\"\r\n" +
		"Content-Disposition: attachment; filename=\"inv.pdf\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" +
		b64Att + "\r\n" +
		"--bnd1--\r\n"
	bh := sha256.Sum256([]byte(canonBodyRelaxed(body)))
	bhB64 := base64.StdEncoding.EncodeToString(bh[:])
	fromHdr := "From: billing@" + dom
	toHdr := "To: " + to
	subjHdr := "Subject: Inbound invoice"
	ctHdr := "Content-Type: multipart/mixed; boundary=\"bnd1\""
	dkimPrefix := fmt.Sprintf("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=%s; h=from:to:subject:content-type; bh=%s; b=", dom, sel, bhB64)
	signIn := canonHeaderRelaxed(fromHdr) + "\r\n" +
		canonHeaderRelaxed(toHdr) + "\r\n" +
		canonHeaderRelaxed(subjHdr) + "\r\n" +
		canonHeaderRelaxed(ctHdr) + "\r\n" +
		canonHeaderRelaxed(dkimPrefix)
	hsum := sha256.Sum256([]byte(signIn))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hsum[:])
	if err != nil {
		t.Fatal(err)
	}
	return dkimPrefix + base64.StdEncoding.EncodeToString(sig) + "\r\n" +
		fromHdr + "\r\n" + toHdr + "\r\n" + subjHdr + "\r\n" + ctHdr + "\r\n\r\n" + body
}

func waitFor(t *testing.T, timeout time.Duration, fn func() bool, label string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", label)
}


func TestStarttlsFallbackWarningAndDefaultRsaOnly(t *testing.T) {
	bin := os.Getenv("KM_BIN")
	if bin == "" {
		bin = filepath.Join("..", "..", "build", "kernite-mail")
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	runCLI := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cli %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}
	runCLI("domain", "add", "example.org", "--data-dir", dataDir)
	var keyObj struct {
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal([]byte(runCLI("key", "create", "fb", "send_only", "example.org", "60", "--data-dir", dataDir)), &keyObj); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sinkPort := ln.Addr().(*net.TCPAddr).Port
	var mu sync.Mutex
	connCount := 0
	rawMsg := ""
	done := make(chan struct{}, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connCount++
			num := connCount
			mu.Unlock()
			go func(conn net.Conn, attempt int) {
				defer conn.Close()
				rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
				wl := func(s string) { _, _ = rw.WriteString(s + "\r\n"); _ = rw.Flush() }
				wl("220 mx.fb.test ESMTP")
				var dataBuf strings.Builder
				inData := false
				for {
					line, err := rw.ReadString('\n')
					if err != nil {
						return
					}
					if inData {
						if line == ".\r\n" || line == ".\n" {
							mu.Lock()
							rawMsg = dataBuf.String()
							mu.Unlock()
							wl("250 2.0.0 OK plain")
							inData = false
							select {
							case done <- struct{}{}:
							default:
							}
							continue
						}
						dataBuf.WriteString(line)
						continue
					}
					up := strings.ToUpper(strings.TrimRight(line, "\r\n"))
					switch {
					case strings.HasPrefix(up, "EHLO "):
						wl("250-mx.fb.test")
						if attempt == 1 {
							wl("250-STARTTLS")
						}
						wl("250 8BITMIME")
					case up == "STARTTLS":
						wl("220 2.0.0 Ready to start TLS")
						_, _ = rw.WriteString("NOTTLS_CORRUPT\r\n")
						_ = rw.Flush()
						return
					case strings.HasPrefix(up, "MAIL FROM:"):
						wl("250 2.1.0 OK")
					case strings.HasPrefix(up, "RCPT TO:"):
						wl("250 2.1.5 OK")
					case up == "DATA":
						wl("354 End data")
						inData = true
					case up == "QUIT":
						wl("221 Bye")
						return
					default:
						wl("250 OK")
					}
				}
			}(c, num)
		}
	}()

	dnsSrv := startMockDNS(t)
	dnsSrv.mu.Lock()
	dnsSrv.mx["fb.test"] = []string{"mx.fb.test"}
	dnsSrv.a["mx.fb.test"] = net.ParseIP("127.0.0.1")
	dnsSrv.mu.Unlock()

	httpPort := freeTCPPort(t)
	smtpPort := freeTCPPort(t)
	logPath := filepath.Join(tmp, "fb.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	srv := exec.Command(bin, "serve",
		"--data-dir", dataDir,
		"--hostname", "mail.example.com",
		"--server-ipv4", "127.0.0.1",
		"--http-bind", "127.0.0.1",
		"--http-port", strconv.Itoa(httpPort),
		"--smtp-bind", "127.0.0.1",
		"--smtp-port", strconv.Itoa(smtpPort),
		"--smtp-outbound-port", strconv.Itoa(sinkPort),
		"--dns-server", "127.0.0.1",
		"--dns-port", strconv.Itoa(dnsSrv.port),
		"--delivery-interval-ms", "150",
	)
	srv.Stdout = logFile
	srv.Stderr = logFile
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if srv.Process != nil && srv.Process.Pid > 1 {
			_ = srv.Process.Signal(syscall.SIGTERM)
			_, _ = srv.Process.Wait()
		}
	}()

	base := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	ready := false
	for i := 0; i < 40; i++ {
		if resp, err := http.Get(base + "/health"); err == nil && resp.StatusCode == 200 {
			_ = resp.Body.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("fallback test server did not become ready")
	}
	body := `{"from":"noreply@example.org","to":["u@fb.test"],"subject":"Fallback check","text":"hello"}`
	req, _ := http.NewRequest("POST", base+"/emails", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+keyObj.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 from /emails, got %d", resp.StatusCode)
	}
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("timed out waiting for fallback delivery")
	}
	time.Sleep(250 * time.Millisecond)
	_ = srv.Process.Signal(syscall.SIGTERM)
	_, _ = srv.Process.Wait()
	srv.Process = nil

	mu.Lock()
	gotRaw := rawMsg
	mu.Unlock()
	if strings.Count(strings.ToLower(gotRaw), "\r\ndkim-signature:")+boolInt(strings.HasPrefix(strings.ToLower(gotRaw), "dkim-signature:")) != 1 {
		t.Fatalf("expected exactly 1 DKIM-Signature (rsa1 only by default), got:\n%s", gotRaw)
	}
	if !strings.Contains(gotRaw, "s=rsa1;") || strings.Contains(gotRaw, "s=ed1;") {
		t.Fatalf("expected default signing to emit s=rsa1 only, got:\n%s", gotRaw)
	}
	logsBytes, _ := os.ReadFile(logPath)
	logs := string(logsBytes)
	if !strings.Contains(logs, `"level":"warn"`) || !strings.Contains(logs, `"event":"smtp_starttls_fallback"`) {
		t.Fatalf("expected smtp_starttls_fallback warn event, got:\n%s", logs)
	}
	if !strings.Contains(logs, `"tls":"none","cipher":"none"`) {
		t.Fatalf("expected tls=none and cipher=none on plaintext fallback delivery, got:\n%s", logs)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}


func TestHotBackupBackupHealthQuarantineAndNoOutbound(t *testing.T) {
	bin := os.Getenv("KM_BIN")
	if bin == "" {
		bin = filepath.Join("..", "..", "build", "kernite-mail")
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	runCLI := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cli %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}
	runCLI("domain", "add", "example.org", "--data-dir", dataDir)
	fullJSON := runCLI("key", "create", "ops", "full_access", "*", "60", "--data-dir", dataDir)
	sendJSON := runCLI("key", "create", "snd", "send_only", "example.org", "60", "--data-dir", dataDir)
	var fullKey, sendKey struct {
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal([]byte(fullJSON), &fullKey); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(sendJSON), &sendKey); err != nil {
		t.Fatal(err)
	}
	sendKeyFile := filepath.Join(tmp, "snd.json")
	if err := os.WriteFile(sendKeyFile, []byte(sendJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	sinkLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sinkLn.Close()
	sinkHits := 0
	var sinkMu sync.Mutex
	go func() {
		for {
			c, err := sinkLn.Accept()
			if err != nil {
				return
			}
			sinkMu.Lock()
			sinkHits++
			sinkMu.Unlock()
			_ = c.Close()
		}
	}()

	httpPort := freeTCPPort(t)
	smtpPort := freeTCPPort(t)
	srv := exec.Command(bin, "serve",
		"--data-dir", dataDir,
		"--hostname", "mail.example.com",
		"--server-ipv4", "127.0.0.1",
		"--http-bind", "127.0.0.1",
		"--http-port", strconv.Itoa(httpPort),
		"--smtp-bind", "127.0.0.1",
		"--smtp-port", strconv.Itoa(smtpPort),
		"--smtp-outbound-port", strconv.Itoa(sinkLn.Addr().(*net.TCPAddr).Port),
		"--no-outbound",
		"--backup-max-age-sec", "60",
	)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	stopSrv := func(cmd *exec.Cmd) {
		if cmd.Process != nil && cmd.Process.Pid > 1 {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
			cmd.Process = nil
		}
	}
	defer stopSrv(srv)

	base := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	waitFor(t, 5*time.Second, func() bool {
		r, err := http.Get(base + "/health")
		if err != nil {
			return false
		}
		_ = r.Body.Close()
		return r.StatusCode == 200
	}, "no-outbound server health")

	getBH := func() string {
		t.Helper()
		r, err := http.Get(base + "/backup-health")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("/backup-health status=%d", r.StatusCode)
		}
		return string(b)
	}
	if b := getBH(); !strings.HasPrefix(b, "fail:") {
		t.Fatalf("expected missing backup-health to report fail:, got %q", b)
	}
	now := time.Now().Unix()
	_ = os.WriteFile(filepath.Join(dataDir, "backup-health.json"), []byte(fmt.Sprintf(`{"ok":true,"last_ok_ts":%d,"enc_bytes":1234,"snapshots":3,"error":""}`, now)), 0o644)
	if b := getBH(); !strings.HasPrefix(b, "ok s3_age_s=") {
		t.Fatalf("expected fresh backup-health ok, got %q", b)
	}
	_ = os.WriteFile(filepath.Join(dataDir, "backup-health.json"), []byte(fmt.Sprintf(`{"ok":true,"last_ok_ts":%d,"enc_bytes":1234,"snapshots":3,"error":""}`, now-120)), 0o644)
	if b := getBH(); !strings.HasPrefix(b, "fail: external backup stale") {
		t.Fatalf("expected stale backup-health fail, got %q", b)
	}
	_ = os.WriteFile(filepath.Join(dataDir, "backup-health.json"), []byte(fmt.Sprintf(`{"ok":false,"last_ok_ts":%d,"enc_bytes":1234,"snapshots":3,"error":"S3 PUT failed"}`, now)), 0o644)
	if b := getBH(); !strings.HasPrefix(b, "fail: S3 PUT failed") {
		t.Fatalf("expected error backup-health fail, got %q", b)
	}

	// Queue one email while --no-outbound is active; verify sink receives 0 hits
	req, _ := http.NewRequest("POST", base+"/emails", strings.NewReader(`{"from":"a@example.org","to":["u@dest.test"],"subject":"hold","text":"hi"}`))
	req.Header.Set("Authorization", "Bearer "+sendKey.APIKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /emails failed: %v %v", err, resp)
	}
	_ = resp.Body.Close()
	time.Sleep(1200 * time.Millisecond)
	sinkMu.Lock()
	hits := sinkHits
	sinkMu.Unlock()
	if hits != 0 {
		t.Fatalf("--no-outbound violated: sink got %d connections", hits)
	}

	// send_only key rejected on POST /admin/backup
	req, _ = http.NewRequest("POST", base+"/admin/backup", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+sendKey.APIKey)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403 for send_only on /admin/backup, got %v %v", err, resp)
	}
	_ = resp.Body.Close()

	// full_access hot backup while running
	req, _ = http.NewRequest("POST", base+"/admin/backup", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+fullKey.APIKey)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /admin/backup failed: %v %v", err, resp)
	}
	var bk struct {
		Status   string `json:"status"`
		StageDir string `json:"stage_dir"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&bk)
	_ = resp.Body.Close()
	if bk.Status != "ok" || bk.StageDir == "" {
		t.Fatalf("bad /admin/backup response: %+v", bk)
	}

	// Restore with --quarantine-pending into a fresh dir and verify stats
	restoredDir := filepath.Join(tmp, "restored")
	runCLI("restore", bk.StageDir, "--quarantine-pending", "--data-dir", restoredDir)
	statsOut := runCLI("queue", "stats", "--data-dir", restoredDir)
	if !strings.Contains(statsOut, `"quarantined":1`) || !strings.Contains(statsOut, `"queued":0`) {
		t.Fatalf("expected quarantined=1 queued=0 after restore, got %s", statsOut)
	}

	// Verify key import + domain add --reuse-keys CLI roundtrip
	bootDir := filepath.Join(tmp, "boot")
	if err := os.MkdirAll(filepath.Join(bootDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, suf := range []string{"_rsa.pem", "_ed.seed"} {
		b, err := os.ReadFile(filepath.Join(dataDir, "keys", "example.org"+suf))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bootDir, "keys", "example.org"+suf), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runCLI("domain", "add", "example.org", "--bounce-domain", "bounce.example.org", "--no-inbound", "--reuse-keys", "--data-dir", bootDir)
	runCLI("key", "import", "snd", "send_only", "example.org", "60", "--key-file", sendKeyFile, "--data-dir", bootDir)
	origPub, _ := os.ReadFile(filepath.Join(dataDir, "keys", "example.org_rsa.pub"))
	bootPub, _ := os.ReadFile(filepath.Join(bootDir, "keys", "example.org_rsa.pub"))
	if !bytes.Equal(origPub, bootPub) {
		t.Fatal("reused RSA public key mismatch")
	}
	stopSrv(srv)
}
