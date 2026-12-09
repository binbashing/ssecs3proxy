package proxy

import (
	"bytes"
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

func setup(t *testing.T) (*httptest.Server, *captured, *config.Config) {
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
		w.Header().Set("X-Amz-Meta-Meta1", "mymeta")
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
		UpstreamEndpoint: u, UpstreamRegion: "us-east-1",
		UpstreamAccessKeyID: "UPK", UpstreamSecretAccessKey: "UPS",
		KeyBase64: base64.StdEncoding.EncodeToString(key), KeyMD5: "md5val",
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

var _goodCredentials = aws.Credentials{AccessKeyID: "UPK", SecretAccessKey: "UPS"}

func TestInjection(t *testing.T) {
	px, got, _ := setup(t)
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
	px, got, _ := setup(t)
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
	px, _, _ := setup(t)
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
	px, got, _ := setup(t)
	resp := do(t, px.URL, "GET", "/b/k", "", nil, aws.Credentials{AccessKeyID: "UPK", SecretAccessKey: "wrong"})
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

func TestClientSSECRejected(t *testing.T) {
	px, got, _ := setup(t)
	resp := do(t, px.URL, "GET", "/b/k", "", map[string]string{hAlgo: "AES256", hKey: "clientkey", hKeyMD5: "clientmd5"}, _goodCredentials)
	if resp.StatusCode != http.StatusBadRequest || got.method != "" {
		t.Fatalf("expected rejection, got %d", resp.StatusCode)
	}
}

func TestPresignedSSECQueryRejected(t *testing.T) {
	px, got, _ := setup(t)
	unsigned, err := http.Get(px.URL + "/b/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Server-Side-Encryption-Customer-Key=secret")
	if err != nil {
		t.Fatal(err)
	}
	defer unsigned.Body.Close()
	if unsigned.StatusCode != http.StatusForbidden || got.method != "" {
		t.Fatalf("unsigned SSE-C query status = %d", unsigned.StatusCode)
	}

	request, err := http.NewRequest(http.MethodGet, px.URL+"/b/k?X-Amz-Server-Side-Encryption-Customer-Key=secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	query := request.URL.Query()
	query.Set("X-Amz-Expires", "60")
	request.URL.RawQuery = query.Encode()
	signer := v4.NewSigner()
	presignedURL, _, err := signer.PresignHTTP(context.Background(), _goodCredentials, request, "UNSIGNED-PAYLOAD", "s3", "us-east-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(presignedURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || got.method != "" {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected presigned SSE-C query rejection, got %d: %s", resp.StatusCode, body)
	}
}

func TestSSECHeaderPresence(t *testing.T) {
	tests := []http.Header{
		{hAlgo: []string{""}},
		{hKey: []string{"", "client-key"}},
		{"x-amz-server-side-encryption-customer-key-md5": []string{""}},
		{"X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key": []string{""}},
	}
	for _, header := range tests {
		if !hasSSECHeaders(header) {
			t.Fatalf("SSE-C header not detected: %v", header)
		}
	}
	if hasSSECHeaders(http.Header{"X-Amz-Meta-Note": []string{""}}) {
		t.Fatal("non-SSE-C header detected")
	}
}

func TestEmptyClientSSECHeaderRejected(t *testing.T) {
	px, got, _ := setup(t)
	resp := do(t, px.URL, "DELETE", "/b/k", "", map[string]string{hCopyAlgo: ""}, _goodCredentials)
	if resp.StatusCode != http.StatusBadRequest || got.method != "" {
		t.Fatalf("expected empty SSE-C header rejection, got %d", resp.StatusCode)
	}
}

func TestClientCancellationRecordedAs499(t *testing.T) {
	p := New(&config.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodGet, "http://proxy/b/k", nil).WithContext(ctx)
	response := httptest.NewRecorder()
	p.rp.ErrorHandler(response, request, context.Canceled)
	if response.Code != 499 {
		t.Fatalf("status = %d, want 499", response.Code)
	}
}

func TestCopyAlwaysUsesConfiguredKey(t *testing.T) {
	px, got, cfg := setup(t)
	resp := do(t, px.URL, http.MethodPut, "/b/k", "", map[string]string{"X-Amz-Copy-Source": "/b/src"}, _goodCredentials)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got.hdr.Get(hKey) != cfg.KeyBase64 || got.hdr.Get(hCopyKey) != cfg.KeyBase64 {
		t.Fatalf("configured key not used: dest=%q copy=%q", got.hdr.Get(hKey), got.hdr.Get(hCopyKey))
	}
}

func TestBucketOperationsPassThrough(t *testing.T) {
	px, got, _ := setup(t)
	tests := []struct{ method, target string }{
		{http.MethodGet, "/"},
		{http.MethodPut, "/new-bucket"},
		{http.MethodHead, "/new-bucket"},
		{http.MethodGet, "/new-bucket?list-type=2"},
		{http.MethodDelete, "/new-bucket"},
		{http.MethodGet, "/new-bucket?acl"},
	}
	for _, test := range tests {
		resp := do(t, px.URL, test.method, test.target, "", nil, _goodCredentials)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s status = %d", test.method, test.target, resp.StatusCode)
		}
		if got.verifyErr != nil {
			t.Fatalf("%s %s upstream signature invalid: %v", test.method, test.target, got.verifyErr)
		}
		if got.hdr.Get(hKey) != "" || got.hdr.Get(hCopyKey) != "" {
			t.Fatalf("%s %s unexpectedly received SSE-C headers", test.method, test.target)
		}
	}
}

func TestUnknownOperationRejectedAfterAuthentication(t *testing.T) {
	px, got, _ := setup(t)
	for _, request := range []struct{ method, target string }{
		{http.MethodPatch, "/b/k"},
		{http.MethodPut, "/b/k?restore"},
	} {
		resp := do(t, px.URL, request.method, request.target, "", nil, _goodCredentials)
		if resp.StatusCode != http.StatusNotImplemented {
			t.Fatalf("%s %s status = %d", request.method, request.target, resp.StatusCode)
		}
		if got.method != "" {
			t.Fatal("unsupported operation reached upstream")
		}
	}
}

func TestMetricsAndReady(t *testing.T) {
	metrics := NewMetrics()
	metrics.observe("PutObject", http.StatusOK, true, 25*time.Millisecond)
	recorder := httptest.NewRecorder()
	metrics.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("metrics status = %d", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), `ssecs3proxy_requests_total`) {
		t.Fatalf("metrics body missing request counter: %s", recorder.Body.String())
	}

	ready := &Ready{}
	if ready.Get() {
		t.Fatal("new readiness should be false")
	}
	ready.Set(true)
	if !ready.Get() {
		t.Fatal("readiness did not become true")
	}
}

func TestVirtualHostedAndPresigned(t *testing.T) {
	px, got, cfg := setup(t)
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
	query := preq.URL.Query()
	query.Set("X-Amz-Expires", "60")
	preq.URL.RawQuery = query.Encode()
	signer := v4.NewSigner(func(options *v4.SignerOptions) { options.DisableURIPathEscaping = true })
	presignedURL, _, err := signer.PresignHTTP(context.Background(), _goodCredentials, preq, "UNSIGNED-PAYLOAD", "s3", "us-east-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.Get(presignedURL)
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
	px, got, _ := setup(t)
	resp := do(t, px.URL, "GET", "/b/k?prefix=dir%20with%20space%2Fa%2Bb", "", nil, _goodCredentials)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !strings.Contains(got.query, "prefix=dir%20with%20space%2Fa%2Bb") {
		t.Fatalf("query used wrong encoding: %q", got.query)
	}
}

func TestCopyClientSSECRejected(t *testing.T) {
	tests := []struct {
		name string
		hdr  map[string]string
	}{
		{"destination key", map[string]string{"X-Amz-Copy-Source": "/b/src", hKey: "client-destination"}},
		{"copy-source key", map[string]string{"X-Amz-Copy-Source": "/b/src", hCopyKey: "client-source"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			px, got, _ := setup(t)
			resp := do(t, px.URL, "PUT", "/b/k", "", tc.hdr, _goodCredentials)
			if resp.StatusCode != 400 || got.method != "" {
				t.Fatalf("expected enforce rejection, got %d", resp.StatusCode)
			}
		})
	}
}

func TestSpecialCharacterObjectPath(t *testing.T) {
	px, got, _ := setup(t)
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type blockingResponseBody struct {
	ctx     context.Context
	started chan struct{}
	sent    bool
}

func (b *blockingResponseBody) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		p[0] = 'x'
		close(b.started)
		return 1, nil
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (*blockingResponseBody) Close() error { return nil }

func TestStreamCancellationFinalizesAs499(t *testing.T) {
	started := make(chan struct{})
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       &blockingResponseBody{ctx: request.Context(), started: started},
		}, nil
	})
	p := New(&config.Config{
		UpstreamEndpoint: &url.URL{Scheme: "http", Host: "upstream.invalid"}, UpstreamRegion: "us-east-1",
		UpstreamAccessKeyID: "UPK", UpstreamSecretAccessKey: "UPS",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)), transport)
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "http://proxy/b/k", nil).WithContext(ctx)
	request.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	signer := v4.NewSigner()
	if err := signer.SignHTTP(context.Background(), _goodCredentials, request, "UNSIGNED-PAYLOAD", "s3", "us-east-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil && recovered != http.ErrAbortHandler {
				t.Errorf("unexpected panic: %v", recovered)
			}
		}()
		p.ServeHTTP(response, request)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("response streaming did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ServeHTTP did not finish after cancellation")
	}
	metrics := httptest.NewRecorder()
	p.Metrics.ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(metrics.Body.String(), `code="499"`) {
		t.Fatalf("metrics missing 499: %s", metrics.Body.String())
	}
}

func TestPutMetadataNamesAreLowercase(t *testing.T) {
	var outbound *http.Request
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		outbound = request.Clone(request.Context())
		outbound.Header = request.Header.Clone()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"X-Amz-Meta-Meta1": []string{"mymeta"},
			},
			Body: io.NopCloser(strings.NewReader("ok")),
		}, nil
	})

	p := New(&config.Config{
		UpstreamEndpoint:        &url.URL{Scheme: "http", Host: "upstream.invalid"},
		UpstreamRegion:          "us-east-1",
		UpstreamAccessKeyID:     "UPK",
		UpstreamSecretAccessKey: "UPS",
		KeyBase64:               base64.StdEncoding.EncodeToString(make([]byte, 32)),
		KeyMD5:                  "md5val",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)), transport)

	request := httptest.NewRequest(http.MethodPut, "http://proxy/b/k", strings.NewReader("payload"))
	request.Header.Set("X-Amz-Meta-Meta1", "mymeta")
	request.Header.Set("X-Amz-Meta-Key1", "value1")
	request.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	signer := v4.NewSigner(func(o *v4.SignerOptions) {
		o.DisableURIPathEscaping = true
	})
	if err := signer.SignHTTP(context.Background(), _goodCredentials, request, "UNSIGNED-PAYLOAD", "s3", "us-east-1", time.Now()); err != nil {
		t.Fatal(err)
	}

	recorded := httptest.NewRecorder()
	p.ServeHTTP(recorded, request)

	if outbound == nil {
		t.Fatal("outbound request was not captured")
	}
	for _, name := range []string{"x-amz-meta-meta1", "x-amz-meta-key1"} {
		if _, ok := outbound.Header[name]; !ok {
			t.Errorf("outbound Header missing exact key %q: %v", name, outbound.Header)
		}
	}
	for _, name := range []string{"X-Amz-Meta-Meta1", "X-Amz-Meta-Key1"} {
		if _, ok := outbound.Header[name]; ok {
			t.Errorf("outbound Header contains non-lowercase key %q: %v", name, outbound.Header)
		}
	}

	values, ok := recorded.Header()["x-amz-meta-meta1"]
	if !ok || len(values) != 1 || values[0] != "mymeta" {
		t.Fatalf("recorded lowercase metadata value = %v, want [mymeta]", values)
	}
	if _, ok := recorded.Header()["X-Amz-Meta-Meta1"]; ok {
		t.Errorf("recorded Header contains title-cased metadata key: %v", recorded.Header())
	}
}

func TestNormalizeMetadataHeaderNamesMergesMixedCasings(t *testing.T) {
	header := http.Header{
		"X-Amz-Meta-Tag": []string{"title", "shared"},
		"x-amz-meta-tag": []string{"lower"},
	}

	normalizeMetadataHeaderNames(header)

	values, ok := header["x-amz-meta-tag"]
	if !ok {
		t.Fatalf("lowercase metadata key missing: %v", header)
	}
	wanted := map[string]bool{"title": false, "shared": false, "lower": false}
	for _, value := range values {
		if _, expected := wanted[value]; expected {
			wanted[value] = true
		}
	}
	for value, found := range wanted {
		if !found {
			t.Errorf("value %q missing from merged metadata values %v", value, values)
		}
	}
	if _, ok := header["X-Amz-Meta-Tag"]; ok {
		t.Errorf("title-cased metadata key remains: %v", header)
	}
}

func TestRequestLoggingIncludesPayloadMode(t *testing.T) {
	var logs bytes.Buffer
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	})
	p := New(&config.Config{
		UpstreamEndpoint:        &url.URL{Scheme: "http", Host: "upstream.invalid"},
		UpstreamRegion:          "us-east-1",
		UpstreamAccessKeyID:     "UPK",
		UpstreamSecretAccessKey: "UPS",
		KeyBase64:               base64.StdEncoding.EncodeToString(make([]byte, 32)),
		KeyMD5:                  "md5val",
	}, slog.New(slog.NewTextHandler(&logs, nil)), transport)

	request := httptest.NewRequest(http.MethodPut, "http://proxy/b/k", strings.NewReader("payload"))
	request.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	signer := v4.NewSigner()
	if err := signer.SignHTTP(context.Background(), _goodCredentials, request, "UNSIGNED-PAYLOAD", "s3", "us-east-1", time.Now()); err != nil {
		t.Fatal(err)
	}

	p.ServeHTTP(httptest.NewRecorder(), request)
	output := logs.String()
	for _, want := range []string{"msg=request", "method=PUT", "path=/b/k", "payload_mode=unsigned", "status=200", "ssec_injected=true"} {
		if !strings.Contains(output, want) {
			t.Errorf("request log missing %q: %s", want, output)
		}
	}
}
