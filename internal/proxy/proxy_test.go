package proxy

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/binbashing/ssecs3proxy/internal/config"
	"github.com/binbashing/ssecs3proxy/internal/sigv4"
)

type captured struct {
	method, path, query string
	hdr                 http.Header
	body                string
	verifyErr           error
}

func setup(t *testing.T, mode config.ExistingSSECMode) (*httptest.Server, *captured, *config.Config) {
	t.Helper()
	var mu sync.Mutex
	got := &captured{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uv := &sigv4.Verifier{AccessKeyID: "UPK", SecretAccessKey: "UPS"}
		_, verifyErr := uv.Verify(r)
		b, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("read upstream request body: %v", readErr)
		}
		mu.Lock()
		*got = captured{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(b), verifyErr}
		mu.Unlock()
		w.Header().Set("ETag", `"abc"`)
		w.Header().Set("Content-Type", "text/plain")
		if strings.HasSuffix(r.URL.Path, "/missing") {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(404)
			if _, writeErr := w.Write([]byte("<Error><Code>NoSuchKey</Code></Error>")); writeErr != nil {
				t.Errorf("write upstream error response: %v", writeErr)
			}
			return
		}
		if _, writeErr := w.Write([]byte("hello")); writeErr != nil {
			t.Errorf("write upstream response: %v", writeErr)
		}
	}))
	t.Cleanup(up.Close)
	u, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	cfg := &config.Config{
		ProxyAccessKeyID: "PK", ProxySecretAccessKey: "PS",
		UpstreamEndpoint: u, UpstreamRegion: "us-east-1",
		UpstreamAccessKeyID: "UPK", UpstreamSecretAccessKey: "UPS",
		KeyBase64: base64.StdEncoding.EncodeToString(key), KeyMD5: "md5val",
		ExistingSSECMode: mode,
	}
	px := httptest.NewServer(New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil))
	t.Cleanup(px.Close)
	return px, got, cfg
}

func do(t *testing.T, base, method, target, body string, hdr map[string]string, c aws.Credentials) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, base+target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	req.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	s := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err := s.SignHTTP(context.Background(), c, req, "UNSIGNED-PAYLOAD", "s3", "us-east-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := resp.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	})
	return resp
}

var _goodCredentials = aws.Credentials{AccessKeyID: "PK", SecretAccessKey: "PS"}

func TestInjection(t *testing.T) {
	px, got, _ := setup(t, config.ModePassthrough)
	copyH := map[string]string{"X-Amz-Copy-Source": "/b/src"}
	tests := []struct {
		name, method, target string
		hdr                  map[string]string
		inject, copySrc      bool
	}{
		{name: "put", method: "PUT", target: "/b/k", inject: true},
		{name: "get", method: "GET", target: "/b/k", inject: true},
		{name: "head", method: "HEAD", target: "/b/k", inject: true},
		{name: "copy", method: "PUT", target: "/b/k", hdr: copyH, inject: true, copySrc: true},
		{name: "create mpu", method: "POST", target: "/b/k?uploads", inject: true},
		{name: "upload part", method: "PUT", target: "/b/k?partNumber=1&uploadId=u", inject: true},
		{name: "upload part copy", method: "PUT", target: "/b/k?partNumber=1&uploadId=u", hdr: copyH, inject: true, copySrc: true},
		{name: "list buckets", method: "GET", target: "/"},
		{name: "head bucket", method: "HEAD", target: "/b"},
		{name: "list objects v2", method: "GET", target: "/b?list-type=2&prefix=x"},
		{name: "list uploads", method: "GET", target: "/b?uploads"},
		{name: "list parts", method: "GET", target: "/b/k?uploadId=u"},
		{name: "delete object", method: "DELETE", target: "/b/k"},
		{name: "delete objects", method: "POST", target: "/b?delete"},
		{name: "complete mpu", method: "POST", target: "/b/k?uploadId=u"},
		{name: "abort mpu", method: "DELETE", target: "/b/k?uploadId=u"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := do(t, px.URL, tc.method, tc.target, "", tc.hdr, _goodCredentials)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
			if got.verifyErr != nil {
				t.Fatalf("upstream signature invalid: %v", got.verifyErr)
			}
			if got.hdr.Get("Authorization") == "" || !strings.Contains(got.hdr.Get("Authorization"), "UPK/") {
				t.Fatal("not re-signed with upstream credentials")
			}
			if got.hdr.Get("X-Amz-Content-Sha256") != "UNSIGNED-PAYLOAD" {
				t.Fatal("expected unsigned payload")
			}
			if (got.hdr.Get(hAlgo) == "AES256") != tc.inject ||
				(got.hdr.Get(hKey) != "") != tc.inject || (got.hdr.Get(hKeyMD5) != "") != tc.inject {
				t.Fatalf("injection mismatch, want %v: %v", tc.inject, got.hdr)
			}
			if (got.hdr.Get(hCopyAlgo) == "AES256") != tc.copySrc || (got.hdr.Get(hCopyKey) != "") != tc.copySrc {
				t.Fatalf("copy-source injection mismatch, want %v", tc.copySrc)
			}
		})
	}
}

func TestPutStreamsBodyAndPreservesResponse(t *testing.T) {
	px, got, _ := setup(t, config.ModePassthrough)
	resp := do(t, px.URL, "PUT", "/b/a%20b%2Bc", "payload", map[string]string{"Content-Type": "text/x"}, _goodCredentials)
	if got.body != "payload" || got.hdr.Get("Content-Type") != "text/x" || got.path != "/b/a b+c" {
		t.Fatalf("got %+v", got)
	}
	if resp.Header.Get("ETag") != `"abc"` {
		t.Fatal("ETag lost")
	}
	if got.verifyErr != nil {
		t.Fatal(got.verifyErr)
	}
}

func TestUpstreamErrorPassthrough(t *testing.T) {
	px, _, _ := setup(t, config.ModePassthrough)
	resp := do(t, px.URL, "GET", "/b/missing", "", nil, _goodCredentials)
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 404 || !strings.Contains(string(b), "NoSuchKey") {
		t.Fatalf("got %d %s", resp.StatusCode, b)
	}
}

func TestAuthRejected(t *testing.T) {
	px, got, _ := setup(t, config.ModePassthrough)
	resp := do(t, px.URL, "GET", "/b/k", "", nil, aws.Credentials{AccessKeyID: "PK", SecretAccessKey: "wrong"})
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 403 || !strings.Contains(string(b), "SignatureDoesNotMatch") {
		t.Fatalf("got %d %s", resp.StatusCode, b)
	}
	if got.method != "" {
		t.Fatal("request reached upstream")
	}
	r, err := http.Get(px.URL + "/b/k")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != 403 {
		t.Fatalf("unsigned got %d", r.StatusCode)
	}
}

func TestExistingSSECModes(t *testing.T) {
	h := map[string]string{hAlgo: "AES256", hKey: "clientkey", hKeyMD5: "clientmd5"}
	px, got, _ := setup(t, config.ModePassthrough)
	if resp := do(t, px.URL, "GET", "/b/k", "", h, _goodCredentials); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got.hdr.Get(hKey) != "clientkey" {
		t.Fatal("client key should pass through untouched")
	}
	px, got, _ = setup(t, config.ModeEnforce)
	resp := do(t, px.URL, "GET", "/b/k", "", h, _goodCredentials)
	if resp.StatusCode != 400 || got.method != "" {
		t.Fatalf("expected rejection, got %d", resp.StatusCode)
	}
}

func TestIndependentCopyAndDestinationInjection(t *testing.T) {
	tests := []struct {
		name, destKey, copyKey string
		hdr                    map[string]string
	}{
		{"neither", "", "", nil},
		{"destination only", "dest", "", map[string]string{hAlgo: "AES256", hKey: "dest", hKeyMD5: "dest-md5"}},
		{"copy only", "", "src", map[string]string{hCopyAlgo: "AES256", hCopyKey: "src", hCopyKeyMD5: "src-md5"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			px, got, cfg := setup(t, config.ModePassthrough)
			hdr := map[string]string{"X-Amz-Copy-Source": "/b/src"}
			for k, v := range tc.hdr {
				hdr[k] = v
			}
			resp := do(t, px.URL, "PUT", "/b/k", "", hdr, _goodCredentials)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
			destKey := got.hdr.Get(hKey)
			copyKey := got.hdr.Get(hCopyKey)
			wantDest := cfg.KeyBase64
			wantCopy := cfg.KeyBase64
			if tc.destKey != "" {
				wantDest = tc.destKey
			}
			if tc.copyKey != "" {
				wantCopy = tc.copyKey
			}
			if tc.name == "neither" {
				wantDest, wantCopy = cfg.KeyBase64, cfg.KeyBase64
			}
			if destKey != wantDest || copyKey != wantCopy {
				t.Fatalf("got dest=%q copy=%q, want dest=%q copy=%q", destKey, copyKey, wantDest, wantCopy)
			}
		})
	}
}

func TestMetricsAndReady(t *testing.T) {
	m := NewMetrics()
	m.observe("PutObject", 200, true, 25*time.Millisecond)
	m.observe("", 500, false, 50*time.Millisecond)
	rr := httptest.NewRecorder()
	m.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rr.Body.String()
	if !strings.Contains(body, "ssecs3proxy_requests_total") || !strings.Contains(body, "Unknown") {
		t.Fatalf("unexpected metrics: %s", body)
	}
	ready := &Ready{}
	if ready.Get() {
		t.Fatal("ready should start false")
	}
	ready.Set(true)
	if !ready.Get() {
		t.Fatal("ready did not become true")
	}
}

func TestVirtualHostedAndPresigned(t *testing.T) {
	px, got, cfg := setup(t, config.ModePassthrough)
	cfg.VirtualHostDomains = []string{"s3.test"}
	// virtual-hosted: bucket in Host header
	req, err := http.NewRequest("GET", px.URL+"/key", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "bkt.s3.test"
	req.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	s := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err := s.SignHTTP(context.Background(), _goodCredentials, req, "UNSIGNED-PAYLOAD", "s3", "us-east-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("vhost failed: %v %v", err, resp)
	}
	if err := resp.Body.Close(); err != nil {
		t.Errorf("close virtual-hosted response body: %v", err)
	}
	if got.path != "/bkt/key" || got.hdr.Get(hAlgo) != "AES256" {
		t.Fatalf("got %+v", got)
	}

	// presigned
	preq, err := http.NewRequest("GET", px.URL+"/b/k?X-Amz-Expires=60", nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _, err := s.PresignHTTP(context.Background(), _goodCredentials, preq, "UNSIGNED-PAYLOAD", "s3", "us-east-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.Get(u)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("presigned failed: %v %v", err, resp)
	}
	defer resp.Body.Close()
	if strings.Contains(got.query, "X-Amz-") && got.hdr.Get("Authorization") == "" {
		t.Fatal("presign params leaked")
	}
	if got.verifyErr != nil {
		t.Fatal(got.verifyErr)
	}
}

func TestOutboundQueryUsesPercentEncoding(t *testing.T) {
	px, got, _ := setup(t, config.ModePassthrough)
	resp := do(t, px.URL, "GET", "/b/k?prefix=dir%20with%20space%2Fa%2Bb", "", nil, _goodCredentials)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !strings.Contains(got.query, "prefix=dir%20with%20space%2Fa%2Bb") {
		t.Fatalf("query used wrong encoding: %q", got.query)
	}
}

func TestCopySSECEnforceMode(t *testing.T) {
	tests := []struct {
		name string
		hdr  map[string]string
	}{
		{"destination key", map[string]string{"X-Amz-Copy-Source": "/b/src", hKey: "client-destination"}},
		{"copy-source key", map[string]string{"X-Amz-Copy-Source": "/b/src", hCopyKey: "client-source"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			px, got, _ := setup(t, config.ModeEnforce)
			resp := do(t, px.URL, "PUT", "/b/k", "", tc.hdr, _goodCredentials)
			if resp.StatusCode != 400 || got.method != "" {
				t.Fatalf("expected enforce rejection, got %d", resp.StatusCode)
			}
		})
	}
}

func TestSpecialCharacterObjectPath(t *testing.T) {
	px, got, _ := setup(t, config.ModePassthrough)
	resp := do(t, px.URL, "PUT", "/b/dir%20with%20space/a%2Bb%20%281%29.txt", "payload", map[string]string{"x-amz-meta-note": "hello  world"}, _goodCredentials)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got.verifyErr != nil {
		t.Fatalf("upstream signature invalid: %v", got.verifyErr)
	}
	if got.path != "/b/dir with space/a+b (1).txt" {
		t.Fatalf("unexpected upstream path: %q", got.path)
	}
}
