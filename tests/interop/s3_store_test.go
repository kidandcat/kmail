package interop

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

type mockS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	ctypes  map[string]string
	down    atomic.Bool
	puts    atomic.Int64
	gets    atomic.Int64
	srv     *httptest.Server
	bucket  string
}

func startMockS3(t *testing.T, bucket string) *mockS3 {
	t.Helper()
	m := &mockS3{
		objects: map[string][]byte{},
		ctypes:  map[string]string{},
		bucket:  bucket,
	}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.down.Load() {
			http.Error(w, "simulated S3 outage", http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") == "" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			http.Error(w, "missing SigV4 authorization", http.StatusForbidden)
			return
		}
		pfx := "/" + bucket
		if r.URL.Path == pfx || r.URL.Path == pfx+"/" {
			if r.Method != "GET" || r.URL.Query().Get("list-type") != "2" {
				http.Error(w, "unsupported bucket request", http.StatusBadRequest)
				return
			}
			prefix := r.URL.Query().Get("prefix")
			m.mu.Lock()
			var keys []string
			for k := range m.objects {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			type content struct {
				Key  string `xml:"Key"`
				Size int    `xml:"Size"`
			}
			type listResp struct {
				XMLName     xml.Name  `xml:"ListBucketResult"`
				IsTruncated bool      `xml:"IsTruncated"`
				Contents    []content `xml:"Contents"`
			}
			lr := listResp{IsTruncated: false}
			for _, k := range keys {
				lr.Contents = append(lr.Contents, content{Key: k, Size: len(m.objects[k])})
			}
			m.mu.Unlock()
			w.Header().Set("Content-Type", "application/xml")
			_ = xml.NewEncoder(w).Encode(lr)
			return
		}
		if !strings.HasPrefix(r.URL.Path, pfx+"/") {
			http.Error(w, "wrong bucket", http.StatusNotFound)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, pfx+"/")
		switch r.Method {
		case "PUT":
			b, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			m.mu.Lock()
			m.objects[key] = append([]byte(nil), b...)
			m.ctypes[key] = r.Header.Get("Content-Type")
			m.mu.Unlock()
			m.puts.Add(1)
			sum := sha256.Sum256(b)
			w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
			w.WriteHeader(http.StatusOK)
		case "GET":
			m.mu.Lock()
			b, ok := m.objects[key]
			ct := m.ctypes[key]
			m.mu.Unlock()
			if !ok {
				http.Error(w, "NoSuchKey", http.StatusNotFound)
				return
			}
			m.gets.Add(1)
			if ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
		case "DELETE":
			http.Error(w, "delete forbidden", http.StatusForbidden)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func TestPermanentRetentionS3StoreReindexAndSelector(t *testing.T) {
	bin := os.Getenv("KM_BIN")
	if bin == "" {
		t.Fatal("KM_BIN is required")
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	certPath, keyPath, cert, caPool := genSelfSignedECDSA(t, "mail.example.com", tmp)
	httpsClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool, ServerName: "mail.example.com"},
		},
	}

	dnsSrv := startMockDNS(t)
	sink := startSMTPSink(t, cert)
	s3 := startMockS3(t, "mail-archive-test")
	s3.down.Store(true) // Start with S3 outage!

	extKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	extPubDER, err := x509.MarshalPKIXPublicKey(&extKey.PublicKey)
	if err != nil { t.Fatal(err) }
	dnsSrv.mu.Lock()
	dnsSrv.a["mail.example.com"] = net.ParseIP("127.0.0.1")
	dnsSrv.ptr["1.0.0.127.in-addr.arpa"] = "mail.example.com"
	dnsSrv.mx["dest.test"] = []string{"mx.dest.test"}
	dnsSrv.a["mx.dest.test"] = net.ParseIP("127.0.0.1")
	dnsSrv.txt["sender.test"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	dnsSrv.txt["ext1._domainkey.sender.test"] = []string{"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(extPubDER)}
	dnsSrv.txt["_dmarc.sender.test"] = []string{"v=DMARC1; p=reject; adkim=r; aspf=r"}
	dnsSrv.txt["strict.test"] = []string{"v=spf1 ip4:198.51.100.1 -all"}
	dnsSrv.txt["_dmarc.strict.test"] = []string{"v=DMARC1; p=reject"}
	dnsSrv.mu.Unlock()

	httpPort := freeTCPPort(t)
	smtpPort := freeTCPPort(t)
	baseURL := fmt.Sprintf("https://127.0.0.1:%d", httpPort)
	smtpAddr := fmt.Sprintf("127.0.0.1:%d", smtpPort)

	s3Args := []string{
		"--store-s3-endpoint", s3.srv.URL,
		"--store-s3-bucket", "mail-archive-test",
		"--store-s3-region", "test-region",
		"--store-s3-prefix", "v1",
		"--store-s3-access-key", "test-access",
		"--store-s3-secret-key", "test-secret-key",
		"--store-s3-sse=false",
	}

	runCLI := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cli %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	// Bootstrap domain with custom selector "kmail" and inbound enabled
	runCLI("domain", "add", "inbox.example.com", "--bounce-domain", "bounce.inbox.example.com", "--inbound", "--dkim-selector", "kmail", "--data-dir", dataDir)
	fullKeyJSON := runCLI("key", "create", "admin", "full_access", "", "600", "--data-dir", dataDir)
	var fullKeyObj struct {
		ID     string `json:"id"`
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal([]byte(fullKeyJSON), &fullKeyObj); err != nil {
		t.Fatal(err)
	}

	startSrv := func(extra ...string) *exec.Cmd {
		t.Helper()
		args := []string{
			"serve",
			"--data-dir", dataDir,
			"--http-bind", "127.0.0.1",
			"--http-port", fmt.Sprintf("%d", httpPort),
			"--smtp-bind", "127.0.0.1",
			"--smtp-port", fmt.Sprintf("%d", smtpPort),
			"--smtp-outbound-port", fmt.Sprintf("%d", sink.port),
			"--hostname", "mail.example.com",
			"--server-ipv4", "127.0.0.1",
			"--public-base-url", baseURL,
			"--dns-server", "127.0.0.1",
			"--dns-port", fmt.Sprintf("%d", dnsSrv.port),
			"--tls-cert", certPath,
			"--tls-key", keyPath,
			"--http-tls",
			"--delivery-interval-ms", "150",
			"--allow-loopback-webhooks",
			"--retention-days", "1",
		}
		args = append(args, s3Args...)
		args = append(args, extra...)
		cmd := exec.Command(bin, args...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 10*time.Second, func() bool {
			r, err := httpsClient.Get(baseURL + "/health")
			if err != nil {
				return false
			}
			_ = r.Body.Close()
			return r.StatusCode == 200
		}, "kmail server health")
		return cmd
	}
	stopSrv := func(cmd *exec.Cmd) {
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	}
	doAPI := func(method, path, body string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, baseURL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+fullKeyObj.APIKey)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := httpsClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, b
	}

	srv := startSrv()
	defer func() { stopSrv(srv) }()

	// 1. Hot admin endpoints: PATCH domain, api-keys CRUD, webhooks CRUD
	st, body := doAPI("GET", "/domains", "")
	if st != 200 || !strings.Contains(string(body), `"dkim_selector":"kmail"`) {
		t.Fatalf("expected custom dkim_selector kmail in GET /domains: %d %s", st, body)
	}
	st, body = doAPI("POST", "/api-keys", `{"name":"temp-snd","scope":"send_only","domain":"inbox.example.com","rpm":60}`)
	if st != 200 {
		t.Fatalf("POST /api-keys failed: %d %s", st, body)
	}
	var newKey struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	_ = json.Unmarshal(body, &newKey)
	if newKey.ID == "" || !strings.HasPrefix(newKey.Token, "re_km_") {
		t.Fatalf("bad POST /api-keys body: %s", body)
	}
	st, _ = doAPI("DELETE", "/api-keys/"+newKey.ID, "")
	if st != 200 {
		t.Fatalf("DELETE /api-keys failed: %d", st)
	}
	st, body = doAPI("POST", "/webhooks", `{"url":"http://127.0.0.1:19999/hook","secret":"whsec_dGVzdHNlY3JldGtleTEyMzQ1Njc4OTA="}`)
	if st != 200 {
		t.Fatalf("POST /webhooks failed: %d %s", st, body)
	}
	var whResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(body, &whResp)
	st, _ = doAPI("DELETE", "/webhooks/"+whResp.ID, "")
	if st != 200 {
		t.Fatalf("DELETE /webhooks failed: %d", st)
	}

	// 2. Verify EHLO SIZE advertisement and foreign domain 550 rejection
	c, err := smtp.Dial(smtpAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Hello("probe.sender.test"); err != nil {
		t.Fatal(err)
	}
	okSize, sizeArg := c.Extension("SIZE")
	if !okSize || sizeArg != "26214400" {
		t.Fatalf("expected EHLO SIZE 26214400, got ok=%v arg=%q", okSize, sizeArg)
	}
	if err := c.Mail("a@sender.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("nobody@foreign.example"); err == nil || !strings.Contains(err.Error(), "550") {
		t.Fatalf("expected 550 relay rejection, got %v", err)
	}
	_ = c.Quit()

	// 3. During S3 outage: accept valid inbound (with attachment) AND forged DMARC p=reject (spam marked, 250!)
	inAtt := []byte("%PDF-1.4\npermanent-s3-archive-test\n%%EOF\n")
	rawIn := buildSignedInbound(t, extKey, "sender.test", "ext1", "archive@inbox.example.com", inAtt)
	inConn, err := smtp.Dial(smtpAddr)
	if err != nil {
		t.Fatal(err)
	}
	_ = inConn.Hello("mail.sender.test")
	_ = inConn.Mail("billing@sender.test")
	_ = inConn.Rcpt("archive@inbox.example.com")
	wc, err := inConn.Data()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wc.Write([]byte(rawIn))
	if err := wc.Close(); err != nil {
		t.Fatalf("valid inbound should succeed (250) during S3 outage: %v", err)
	}
	_ = inConn.Quit()

	spamConn, err := smtp.Dial(smtpAddr)
	if err != nil {
		t.Fatal(err)
	}
	_ = spamConn.Hello("forger.test")
	_ = spamConn.Mail("ceo@strict.test")
	_ = spamConn.Rcpt("archive@inbox.example.com")
	wc, err = spamConn.Data()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wc.Write([]byte("From: ceo@strict.test\r\nTo: archive@inbox.example.com\r\nSubject: forged-spam-keyword\r\n\r\nfake body\r\n"))
	if err := wc.Close(); err != nil {
		t.Fatalf("forged DMARC p=reject must be accepted (250) and marked spam: %v", err)
	}
	_ = spamConn.Quit()

	// Send outbound email signed with custom DKIM selector "kmail"
	st, body = doAPI("POST", "/emails", `{"from":"bot@inbox.example.com","to":["user@dest.test"],"subject":"selector-kmail-test","text":"hello selector"}`)
	if st != 200 {
		t.Fatalf("POST /emails failed: %d %s", st, body)
	}
	var outObj struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(body, &outObj)
	waitFor(t, 10*time.Second, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return len(sink.msgs) >= 1
	}, "outbound delivery to mock sink")
	sink.mu.Lock()
	deliveredRaw := sink.msgs[0].Data
	sink.mu.Unlock()
	if !strings.Contains(deliveredRaw, "s=kmail;") {
		t.Fatalf("expected outbound DKIM header with s=kmail;, got:\n%s", deliveredRaw)
	}

	// Verify both inbound emails remain durably in local_spool while S3 is down
	st, body = doAPI("GET", "/emails/receiving?spam=true", "")
	if st != 200 || !strings.Contains(string(body), "forged-spam-keyword") || !strings.Contains(string(body), `"storage_state":"local_spool"`) {
		t.Fatalf("expected spam email in local_spool: %d %s", st, body)
	}
	st, body = doAPI("GET", "/emails/receiving?spam=false", "")
	if st != 200 || strings.Contains(string(body), "forged-spam-keyword") {
		t.Fatalf("expected spam=false to exclude forged email: %d %s", st, body)
	}

	// 4. Restart server with S3 still queued, THEN bring S3 back online -> verify upload + SHA-256 + local spool release!
	stopSrv(srv)
	srv = nil
	s3.down.Store(false)
	srv = startSrv()

	waitFor(t, 25*time.Second, func() bool {
		_, b1 := doAPI("GET", "/emails/receiving?limit=10", "")
		_, b2 := doAPI("GET", "/emails/"+outObj.ID, "")
		return strings.Count(string(b1), `"storage_state":"s3_verified"`) == 2 &&
			strings.Contains(string(b2), `"storage_state":"s3_verified"`)
	}, "S3 sync after restart")

	// Confirm local spool files were released!
	inFiles, _ := os.ReadDir(filepath.Join(dataDir, "inbound"))
	attFiles, _ := os.ReadDir(filepath.Join(dataDir, "att"))
	qFiles, _ := os.ReadDir(filepath.Join(dataDir, "queue"))
	if len(inFiles) != 0 || len(attFiles) != 0 || len(qFiles) != 0 {
		t.Fatalf("expected empty local spools after S3 verification: in=%d att=%d queue=%d", len(inFiles), len(attFiles), len(qFiles))
	}

	// 5. Read, search, download raw & attachment transparently from S3 with empty local spool!
	st, body = doAPI("GET", "/emails/receiving?q=forged-spam-keyword", "")
	if st != 200 || !strings.Contains(string(body), "forged-spam-keyword") {
		t.Fatalf("search ?q= failed: %d %s", st, body)
	}
	var listResp struct {
		Data []struct {
			ID     string `json:"id"`
			IsSpam bool   `json:"is_spam"`
		} `json:"data"`
	}
	_, allInBody := doAPI("GET", "/emails/receiving?spam=false", "")
	_ = json.Unmarshal(allInBody, &listResp)
	if len(listResp.Data) != 1 {
		t.Fatalf("expected 1 non-spam inbound email, got: %s", allInBody)
	}
	validInID := listResp.Data[0].ID

	st, detailBody := doAPI("GET", "/emails/receiving/"+validInID, "")
	if st != 200 {
		t.Fatalf("GET detail from S3 failed: %d %s", st, detailBody)
	}
	var detailObj struct {
		Raw struct {
			DownloadURL string `json:"download_url"`
		} `json:"raw"`
		Attachments []struct {
			ID          string `json:"id"`
			DownloadURL string `json:"download_url"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(detailBody, &detailObj); err != nil {
		t.Fatal(err)
	}
	if len(detailObj.Attachments) != 1 {
		t.Fatalf("expected 1 attachment from S3 detail, got: %s", detailBody)
	}
	// Authenticated /raw
	st, rawFromAPI := doAPI("GET", "/emails/receiving/"+validInID+"/raw", "")
	if st != 200 || !strings.Contains(string(rawFromAPI), "X-Kmail-Spam: no") {
		t.Fatalf("GET inbound /raw from S3 failed: %d", st)
	}
	// Signed /raw/download/{id}
	rr, err := httpsClient.Get(detailObj.Raw.DownloadURL)
	if err != nil || rr.StatusCode != 200 {
		t.Fatalf("signed raw download failed: %v %v", err, rr)
	}
	signedRaw, _ := io.ReadAll(rr.Body)
	_ = rr.Body.Close()
	if !bytes.Equal(signedRaw, rawFromAPI) {
		t.Fatal("signed raw download bytes mismatch")
	}
	// Signed attachment download from S3
	ar, err := httpsClient.Get(detailObj.Attachments[0].DownloadURL)
	if err != nil || ar.StatusCode != 200 {
		t.Fatalf("signed attachment download from S3 failed: %v %v", err, ar)
	}
	gotAtt, _ := io.ReadAll(ar.Body)
	_ = ar.Body.Close()
	if !bytes.Equal(gotAtt, inAtt) {
		t.Fatalf("attachment bytes from S3 mismatch: got %q want %q", gotAtt, inAtt)
	}
	// Outbound /raw from S3
	st, outRaw := doAPI("GET", "/emails/"+outObj.ID+"/raw", "")
	if st != 200 || !strings.Contains(string(outRaw), "selector-kmail-test") {
		t.Fatalf("GET outbound /raw from S3 failed: %d", st)
	}

	// GET /disk-health
	dr, err := httpsClient.Get(baseURL + "/disk-health")
	if err != nil || dr.StatusCode != 200 {
		t.Fatalf("GET /disk-health failed: %v %v", err, dr)
	}
	dhBody, _ := io.ReadAll(dr.Body)
	_ = dr.Body.Close()
	if !strings.HasPrefix(string(dhBody), "ok ") || !strings.Contains(string(dhBody), "s3_pending=0") {
		t.Fatalf("unexpected /disk-health body: %q", string(dhBody))
	}

	// 6. Read-only inbound spool must return 451 (never 250!)
	if os.Geteuid() != 0 {
		inbDir := filepath.Join(dataDir, "inbound")
		if err := os.Chmod(inbDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(inbDir, 0o700) })
		roConn, err := smtp.Dial(smtpAddr)
		if err != nil {
			t.Fatal(err)
		}
		_ = roConn.Hello("mail.sender.test")
		_ = roConn.Mail("billing@sender.test")
		_ = roConn.Rcpt("archive@inbox.example.com")
		wc, err = roConn.Data()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = wc.Write([]byte("From: a@sender.test\r\nTo: archive@inbox.example.com\r\nSubject: ro-test\r\n\r\nhi\r\n"))
		if err := wc.Close(); err == nil || !strings.Contains(err.Error(), "451") {
			t.Fatalf("expected 451 on read-only inbound spool, got %v", err)
		}
		_ = roConn.Close()
		_ = os.Chmod(inbDir, 0o700)
	}

	// 7. Rebuild archive index from scratch into a brand new empty --data-dir!
	stopSrv(srv)
	srv = nil
	reindexDir := filepath.Join(tmp, "reindexed")
	reArgs := append([]string{"s3-reindex", "--verify-blobs", "--data-dir", reindexDir}, s3Args...)
	reOut := runCLI(reArgs...)
	if !strings.Contains(reOut, `"inbound":2`) || !strings.Contains(reOut, `"attachments":1`) || !strings.Contains(reOut, `"outbound":1`) {
		t.Fatalf("unexpected s3-reindex output: %s", reOut)
	}
	// Also test live POST /admin/s3-reindex
	srv = startSrv()
	st, postReOut := doAPI("POST", "/admin/s3-reindex", `{"verify_blobs":true}`)
	if st != 200 || !strings.Contains(string(postReOut), `"inbound":2`) || !strings.Contains(string(postReOut), `"outbound":1`) {
		t.Fatalf("POST /admin/s3-reindex failed: %d %s", st, postReOut)
	}
}

func TestSelfDeliveryLoopback(t *testing.T) {
	bin := os.Getenv("KM_BIN")
	if bin == "" {
		t.Fatal("KM_BIN is required")
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	certPath, keyPath, _, caPool := genSelfSignedECDSA(t, "mail.example.com", tmp)
	httpsClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool, ServerName: "mail.example.com"},
		},
	}
	dnsSrv := startMockDNS(t)
	dnsSrv.mu.Lock()
	dnsSrv.a["mail.example.com"] = net.ParseIP("127.0.0.1")
	dnsSrv.mx["self.example.com"] = []string{"mail.example.com"}
	dnsSrv.mu.Unlock()

	httpPort := freeTCPPort(t)
	smtpPort := freeTCPPort(t)
	baseURL := fmt.Sprintf("https://127.0.0.1:%d", httpPort)

	runCLI := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cli %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runCLI("domain", "add", "self.example.com", "--bounce-domain", "bounce.self.example.com", "--inbound", "--data-dir", dataDir)
	runCLI("domain", "add", "noin.example.com", "--bounce-domain", "bounce.noin.example.com", "--no-inbound", "--data-dir", dataDir)
	fullKeyJSON := runCLI("key", "create", "admin", "full_access", "", "600", "--data-dir", dataDir)
	var keyObj struct {
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal([]byte(fullKeyJSON), &keyObj); err != nil {
		t.Fatal(err)
	}
	// Crucial: --smtp-outbound-port equals --smtp-port so TCP self-dial would deadlock.
	cmd := exec.Command(bin,
		"serve",
		"--data-dir", dataDir,
		"--http-bind", "127.0.0.1",
		"--http-port", fmt.Sprintf("%d", httpPort),
		"--smtp-bind", "127.0.0.1",
		"--smtp-port", fmt.Sprintf("%d", smtpPort),
		"--smtp-outbound-port", fmt.Sprintf("%d", smtpPort),
		"--hostname", "mail.example.com",
		"--server-ipv4", "127.0.0.1",
		"--public-base-url", baseURL,
		"--dns-server", "127.0.0.1",
		"--dns-port", fmt.Sprintf("%d", dnsSrv.port),
		"--tls-cert", certPath,
		"--tls-key", keyPath,
		"--http-tls",
		"--delivery-interval-ms", "150",
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	})
	waitFor(t, 10*time.Second, func() bool {
		r, err := httpsClient.Get(baseURL + "/health")
		if err != nil {
			return false
		}
		_ = r.Body.Close()
		return r.StatusCode == 200
	}, "self-delivery server health")

	doAPI := func(method, path, bodyStr string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if bodyStr != "" {
			rdr = strings.NewReader(bodyStr)
		}
		req, _ := http.NewRequest(method, baseURL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+keyObj.APIKey)
		if bodyStr != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := httpsClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s error: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	att := []byte("%PDF-1.4\nself-delivery-ok\n%%EOF\n")
	payload, _ := json.Marshal(map[string]any{
		"from":    "sender@self.example.com",
		"to":      []string{"inbox@self.example.com"},
		"subject": "self-delivery-loopback-test",
		"text":    "Delivered locally without TCP deadlock",
		"attachments": []map[string]string{{
			"filename":     "local.pdf",
			"content":      base64.StdEncoding.EncodeToString(att),
			"content_type": "application/pdf",
		}},
	})
	st, body := doAPI("POST", "/emails", string(payload))
	if st != 200 {
		t.Fatalf("POST /emails failed: %d %s", st, body)
	}
	var sent struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(body, &sent)

	waitFor(t, 10*time.Second, func() bool {
		s1, b1 := doAPI("GET", "/emails/"+sent.ID, "")
		s2, b2 := doAPI("GET", "/emails/receiving?q=self-delivery-loopback-test", "")
		return s1 == 200 && strings.Contains(string(b1), `"last_event":"delivered"`) &&
			s2 == 200 && strings.Contains(string(b2), "self-delivery-loopback-test")
	}, "self-delivery completed without deadlock")

	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_, lb := doAPI("GET", "/emails/receiving?q=self-delivery-loopback-test", "")
	_ = json.Unmarshal(lb, &list)
	if len(list.Data) != 1 {
		t.Fatalf("expected 1 local inbound message, got: %s", lb)
	}
	_, detail := doAPI("GET", "/emails/receiving/"+list.Data[0].ID, "")
	if !strings.Contains(string(detail), "local.pdf") || !strings.Contains(string(detail), `"spf":"pass"`) {
		t.Fatalf("unexpected local inbound detail: %s", detail)
	}
	// Ensure outbound to inbound-disabled local domain bounces instead of deadlocking
	dnsSrv.mu.Lock()
	dnsSrv.mx["noin.example.com"] = []string{"mail.example.com"}
	dnsSrv.mu.Unlock()
	st, body = doAPI("POST", "/emails", `{"from":"sender@self.example.com","to":["x@noin.example.com"],"subject":"noin-bounce","text":"hi"}`)
	if st != 200 {
		t.Fatalf("POST /emails noin failed: %d %s", st, body)
	}
	var sent2 struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(body, &sent2)
	waitFor(t, 10*time.Second, func() bool {
		_, b := doAPI("GET", "/emails/"+sent2.ID, "")
		return strings.Contains(string(b), `"last_event":"bounced"`)
	}, "no-inbound local domain bounced")
}

func TestMinervaWebhookScopingAndUtf8Truncation(t *testing.T) {
	bin := os.Getenv("KM_BIN")
	if bin == "" {
		t.Fatal("KM_BIN is required")
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	certPath, keyPath, _, caPool := genSelfSignedECDSA(t, "mail.example.com", tmp)
	httpsClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool, ServerName: "mail.example.com"},
		},
	}
	dnsSrv := startMockDNS(t)
	dnsSrv.mu.Lock()
	dnsSrv.a["mail.example.com"] = net.ParseIP("127.0.0.1")
	dnsSrv.mx["scoped.example.com"] = []string{"mail.example.com"}
	dnsSrv.mx["sub.scoped.example.com"] = []string{"mail.example.com"}
	dnsSrv.mx["other.example.com"] = []string{"mail.example.com"}
	dnsSrv.mu.Unlock()

	rawSec := make([]byte, 32)
	if _, err := rand.Read(rawSec); err != nil {
		t.Fatal(err)
	}
	whSecret := "whsec_" + base64.StdEncoding.EncodeToString(rawSec)
	var whMu sync.Mutex
	var whEvents [][]byte
	var whSigOK []bool
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sid := r.Header.Get("svix-id")
		sts := r.Header.Get("svix-timestamp")
		ssig := r.Header.Get("svix-signature")
		mac := hmac.New(sha256.New, rawSec)
		mac.Write([]byte(sid + "." + sts + "."))
		mac.Write(b)
		exp := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		ok := sid != "" && sts != "" && hmac.Equal([]byte(ssig), []byte(exp))
		tsInt, err := strconv.ParseInt(sts, 10, 64)
		if err != nil || tsInt <= 0 {
			ok = false
		}
		whMu.Lock()
		whEvents = append(whEvents, b)
		whSigOK = append(whSigOK, ok)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer hookSrv.Close()

	httpPort := freeTCPPort(t)
	smtpPort := freeTCPPort(t)
	baseURL := fmt.Sprintf("https://127.0.0.1:%d", httpPort)

	runCLI := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cli %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runCLI("domain", "add", "scoped.example.com", "--bounce-domain", "bounce.scoped.example.com", "--inbound", "--data-dir", dataDir)
	runCLI("domain", "add", "sub.scoped.example.com", "--bounce-domain", "bounce.sub.scoped.example.com", "--inbound", "--data-dir", dataDir)
	runCLI("domain", "add", "other.example.com", "--bounce-domain", "bounce.other.example.com", "--inbound", "--data-dir", dataDir)
	fullKeyJSON := runCLI("key", "create", "admin", "full_access", "", "600", "--data-dir", dataDir)
	var keyObj struct {
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal([]byte(fullKeyJSON), &keyObj); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin,
		"serve",
		"--data-dir", dataDir,
		"--http-bind", "127.0.0.1",
		"--http-port", fmt.Sprintf("%d", httpPort),
		"--smtp-bind", "127.0.0.1",
		"--smtp-port", fmt.Sprintf("%d", smtpPort),
		"--smtp-outbound-port", fmt.Sprintf("%d", smtpPort),
		"--hostname", "mail.example.com",
		"--server-ipv4", "127.0.0.1",
		"--public-base-url", baseURL,
		"--dns-server", "127.0.0.1",
		"--dns-port", fmt.Sprintf("%d", dnsSrv.port),
		"--tls-cert", certPath,
		"--tls-key", keyPath,
		"--http-tls",
		"--delivery-interval-ms", "150",
		"--allow-loopback-webhooks",
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	})
	waitFor(t, 10*time.Second, func() bool {
		r, err := httpsClient.Get(baseURL + "/health")
		if err != nil {
			return false
		}
		_ = r.Body.Close()
		return r.StatusCode == 200
	}, "scoped webhook server health")

	doAPI := func(method, path, bodyStr string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if bodyStr != "" {
			rdr = strings.NewReader(bodyStr)
		}
		req, _ := http.NewRequest(method, baseURL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+keyObj.APIKey)
		if bodyStr != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := httpsClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s error: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	// Reject invalid base64 custom secret
	st, _ := doAPI("POST", "/webhooks", `{"url":"`+hookSrv.URL+`","secret":"whsec_not-valid-base64!!!"}`)
	if st != 422 {
		t.Fatalf("expected 422 for bad base64 secret, got %d", st)
	}
	// Register webhook scoped to scoped.example.com (incl subdomains) & email.received only
	st, wb := doAPI("POST", "/webhooks", `{"url":"`+hookSrv.URL+`","secret":"`+whSecret+`","domain":"scoped.example.com","events":["email.received"]}`)
	if st != 200 || !strings.Contains(string(wb), `"domain":"scoped.example.com"`) {
		t.Fatalf("POST /webhooks scoped failed: %d %s", st, wb)
	}

	// Verify scoped.example.com in mock DNS so /inbound-health transitions 503 -> 200
	pubBytes, err := os.ReadFile(filepath.Join(dataDir, "keys", "scoped.example.com_rsa.pub"))
	if err != nil {
		t.Fatal(err)
	}
	dnsSrv.mu.Lock()
	dnsSrv.mx["bounce.scoped.example.com"] = []string{"mail.example.com"}
	dnsSrv.txt["bounce.scoped.example.com"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	edPubBytes, err := os.ReadFile(filepath.Join(dataDir, "keys", "scoped.example.com_ed.pub"))
	if err != nil {
		t.Fatal(err)
	}
	dnsSrv.ptr["1.0.0.127.in-addr.arpa"] = "mail.example.com"
	dnsSrv.txt["rsa1._domainkey.scoped.example.com"] = []string{"v=DKIM1; k=rsa; p=" + strings.TrimSpace(string(pubBytes))}
	dnsSrv.txt["ed1._domainkey.scoped.example.com"] = []string{"v=DKIM1; k=ed25519; p=" + strings.TrimSpace(string(edPubBytes))}
	dnsSrv.txt["_dmarc.scoped.example.com"] = []string{"v=DMARC1; p=none"}
	dnsSrv.mu.Unlock()
	st, vb := doAPI("POST", "/domains/scoped.example.com/verify", "")
	if st != 200 || !strings.Contains(string(vb), `"status":"verified"`) {
		t.Fatalf("verify scoped.example.com failed: %d %s", st, vb)
	}

	// Health endpoints
	for _, ep := range []string{"/inbound-health", "/webhook-health"} {
		r, err := httpsClient.Get(baseURL + ep)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("GET %s failed: %v %v", ep, err, r)
		}
		bb, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if !strings.HasPrefix(string(bb), "ok ") {
			t.Fatalf("unexpected %s body: %q", ep, string(bb))
		}
	}
	// /replica-health returns 503 when missing
	rr, err := httpsClient.Get(baseURL + "/replica-health")
	if err != nil || rr.StatusCode != 503 {
		t.Fatalf("expected 503 for missing replica-health, got %v %v", err, rr)
	}
	_ = rr.Body.Close()

	// 1) Unrelated domain should NOT trigger scoped webhook
	_, _ = doAPI("POST", "/emails", `{"from":"a@other.example.com","to":["b@other.example.com"],"subject":"ignored-other","text":"nope"}`)
	// 2) Subdomain email with >22 KB UTF-8 text (euros + accents) and attachment MUST trigger webhook with valid UTF-8 <= 20480B
	bigText := strings.Repeat("Hola ñ á € ", 2100)
	attBytes := []byte("adjunto-prueba")
	pl, _ := json.Marshal(map[string]any{
		"from":    "sender@scoped.example.com",
		"to":      []string{"in@sub.scoped.example.com"},
		"cc":      []string{"cc@other.example.com"},
		"subject": "[TEST] UTF-8 20KB webhook",
		"text":    bigText,
		"attachments": []map[string]string{{
			"filename":     "nota.txt",
			"content":      base64.StdEncoding.EncodeToString(attBytes),
			"content_type": "text/plain",
		}},
	})
	st, _ = doAPI("POST", "/emails", string(pl))
	if st != 200 {
		t.Fatalf("POST /emails scoped failed: %d", st)
	}

	waitFor(t, 10*time.Second, func() bool {
		whMu.Lock()
		defer whMu.Unlock()
		return len(whEvents) >= 1
	}, "scoped webhook received")
	time.Sleep(500 * time.Millisecond)

	whMu.Lock()
	defer whMu.Unlock()
	if len(whEvents) != 1 {
		t.Fatalf("expected exactly 1 scoped email.received webhook (no other domain or email.delivered), got %d", len(whEvents))
	}
	if !whSigOK[0] {
		t.Fatalf("webhook Svix signature verification failed")
	}
	var ev struct {
		Type string `json:"type"`
		Data struct {
			ID          string   `json:"id"`
			EmailID     string   `json:"email_id"`
			From        string   `json:"from"`
			To          []string `json:"to"`
			CC          []string `json:"cc"`
			Subject     string   `json:"subject"`
			CreatedAt   string   `json:"created_at"`
			IsSpam      *bool    `json:"is_spam"`
			Text        string   `json:"text"`
			Attachments []struct {
				Filename    string `json:"filename"`
				ContentType string `json:"content_type"`
			} `json:"attachments"`
		} `json:"data"`
	}
	if err := json.Unmarshal(whEvents[0], &ev); err != nil {
		t.Fatalf("invalid webhook JSON: %v", err)
	}
	if ev.Type != "email.received" || ev.Data.ID == "" || ev.Data.ID != ev.Data.EmailID || ev.Data.IsSpam == nil {
		t.Fatalf("missing required fields in webhook payload: %s", whEvents[0])
	}
	if len(ev.Data.CC) != 1 || ev.Data.CC[0] != "cc@other.example.com" {
		t.Fatalf("expected cc field preserved, got %v", ev.Data.CC)
	}
	if len(ev.Data.Attachments) != 1 || ev.Data.Attachments[0].Filename != "nota.txt" || ev.Data.Attachments[0].ContentType != "text/plain" {
		t.Fatalf("unexpected attachments: %+v", ev.Data.Attachments)
	}
	if !utf8.ValidString(ev.Data.Text) || len(ev.Data.Text) > 20480 || len(ev.Data.Text) < 20400 {
		t.Fatalf("expected valid UTF-8 truncated near 20480B, got valid=%v len=%d", utf8.ValidString(ev.Data.Text), len(ev.Data.Text))
	}
}

func TestInboundDedupCoalescingAndDistinctContent(t *testing.T) {
	bin := os.Getenv("KM_BIN")
	if bin == "" {
		t.Fatal("KM_BIN is required")
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	certPath, keyPath, _, caPool := genSelfSignedECDSA(t, "mail.example.com", tmp)
	httpsClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool, ServerName: "mail.example.com"},
		},
	}
	dnsSrv := startMockDNS(t)
	dnsSrv.mu.Lock()
	dnsSrv.a["mail.example.com"] = net.ParseIP("127.0.0.1")
	dnsSrv.mx["dedup.example.com"] = []string{"mail.example.com"}
	dnsSrv.mu.Unlock()

	rawSec := make([]byte, 32)
	_, _ = rand.Read(rawSec)
	whSecret := "whsec_" + base64.StdEncoding.EncodeToString(rawSec)
	var whMu sync.Mutex
	var whEvents [][]byte
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		whMu.Lock()
		whEvents = append(whEvents, b)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer hookSrv.Close()

	httpPort := freeTCPPort(t)
	smtpPort := freeTCPPort(t)
	baseURL := fmt.Sprintf("https://127.0.0.1:%d", httpPort)
	smtpAddr := fmt.Sprintf("127.0.0.1:%d", smtpPort)

	runCLI := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cli %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runCLI("domain", "add", "dedup.example.com", "--bounce-domain", "bounce.dedup.example.com", "--inbound", "--data-dir", dataDir)
	fullKeyJSON := runCLI("key", "create", "admin", "full_access", "", "600", "--data-dir", dataDir)
	var keyObj struct {
		APIKey string `json:"api_key"`
	}
	_ = json.Unmarshal([]byte(fullKeyJSON), &keyObj)

	cmd := exec.Command(bin,
		"serve", "--data-dir", dataDir,
		"--http-bind", "127.0.0.1", "--http-port", fmt.Sprintf("%d", httpPort),
		"--smtp-bind", "127.0.0.1", "--smtp-port", fmt.Sprintf("%d", smtpPort),
		"--smtp-outbound-port", fmt.Sprintf("%d", smtpPort),
		"--hostname", "mail.example.com", "--server-ipv4", "127.0.0.1",
		"--public-base-url", baseURL, "--dns-server", "127.0.0.1", "--dns-port", fmt.Sprintf("%d", dnsSrv.port),
		"--tls-cert", certPath, "--tls-key", keyPath, "--http-tls",
		"--delivery-interval-ms", "150", "--allow-loopback-webhooks",
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	})
	waitFor(t, 10*time.Second, func() bool {
		r, err := httpsClient.Get(baseURL + "/health")
		if err != nil {
			return false
		}
		_ = r.Body.Close()
		return r.StatusCode == 200
	}, "dedup server health")

	doAPI := func(method, path, bodyStr string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if bodyStr != "" {
			rdr = strings.NewReader(bodyStr)
		}
		req, _ := http.NewRequest(method, baseURL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+keyObj.APIKey)
		if bodyStr != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := httpsClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s error: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	st, _ := doAPI("POST", "/webhooks", `{"url":"`+hookSrv.URL+`","secret":"`+whSecret+`","domain":"dedup.example.com","events":"email.received"}`)
	if st != 200 {
		t.Fatalf("POST /webhooks failed: %d", st)
	}

	// 1. Outbound To + Cc on same domain -> 2 saved rows, 1 coalesced webhook with BOTH in received_for and single-space Subject!
	pl, _ := json.Marshal(map[string]any{
		"from":    "sender@dedup.example.com",
		"to":      []string{"a@dedup.example.com"},
		"cc":      []string{"b@dedup.example.com"},
		"subject": "[PRUEBA] Aviso UTF-8 (ñ/á/€) y adjunto",
		"text":    "Mismo mensaje para To y CC.",
	})
	st, _ = doAPI("POST", "/emails", string(pl))
	if st != 200 {
		t.Fatalf("POST /emails dedup failed: %d", st)
	}
	waitFor(t, 12*time.Second, func() bool {
		whMu.Lock()
		defer whMu.Unlock()
		return len(whEvents) >= 1
	}, "coalesced webhook delivered")
	time.Sleep(1500 * time.Millisecond)

	_, listB := doAPI("GET", "/emails/receiving?limit=10", "")
	var lr struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(listB, &lr)
	if len(lr.Data) != 2 {
		t.Fatalf("expected 2 saved inbound rows for To+Cc, got %d: %s", len(lr.Data), listB)
	}
	whMu.Lock()
	if len(whEvents) != 1 {
		whMu.Unlock()
		t.Fatalf("expected 1 coalesced webhook for To+Cc, got %d", len(whEvents))
	}
	var ev1 struct {
		Data struct {
			Subject     string   `json:"subject"`
			ReceivedFor []string `json:"received_for"`
		} `json:"data"`
	}
	_ = json.Unmarshal(whEvents[0], &ev1)
	whMu.Unlock()
	if ev1.Data.Subject != "[PRUEBA] Aviso UTF-8 (ñ/á/€) y adjunto" {
		t.Fatalf("unexpected decoded Subject (double space?): %q", ev1.Data.Subject)
	}
	rfJoined := strings.Join(ev1.Data.ReceivedFor, ",")
	if !strings.Contains(rfJoined, "a@dedup.example.com") || !strings.Contains(rfJoined, "b@dedup.example.com") {
		t.Fatalf("expected both recipients in received_for, got %v", ev1.Data.ReceivedFor)
	}

	// 2. Reused Message-ID with DIFFERENT body content MUST save both AND fire 2 separate webhooks!
	sendSMTP := func(msgBody string) {
		c, err := smtp.Dial(smtpAddr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Hello("ext.sender.test")
		_ = c.Mail("x@sender.test")
		_ = c.Rcpt("a@dedup.example.com")
		wc, _ := c.Data()
		_, _ = wc.Write([]byte("From: x@sender.test\r\nTo: a@dedup.example.com\r\nMessage-ID: <reused-mid@sender.test>\r\nSubject: reused-mid\r\n\r\n" + msgBody + "\r\n"))
		if err := wc.Close(); err != nil {
			t.Fatal(err)
		}
		_ = c.Quit()
	}
	sendSMTP("content version ONE")
	sendSMTP("content version TWO")
	waitFor(t, 12*time.Second, func() bool {
		whMu.Lock()
		defer whMu.Unlock()
		return len(whEvents) >= 3
	}, "distinct reused Message-ID webhooks")
	_, listB2 := doAPI("GET", "/emails/receiving?limit=10", "")
	var lr2 struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(listB2, &lr2)
	if len(lr2.Data) != 4 {
		t.Fatalf("expected 4 total saved inbound rows, got %d", len(lr2.Data))
	}
	whMu.Lock()
	defer whMu.Unlock()
	if len(whEvents) != 3 {
		t.Fatalf("expected exactly 3 total webhooks (1 coalesced + 2 distinct), got %d", len(whEvents))
	}
}
