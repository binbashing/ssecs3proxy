package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/binbashing/ssecs3proxy/internal/managedconfig"
	"github.com/binbashing/ssecs3proxy/internal/sigv4"
)

type bucketConfigSource struct {
	mu       sync.RWMutex
	document managedconfig.Document
	etag     string
}

func (s *bucketConfigSource) Current() (managedconfig.Document, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	document := s.document
	document.Buckets = append([]managedconfig.Bucket(nil), document.Buckets...)
	return document, s.etag
}

type managedCaptured struct {
	method, path string
	header       http.Header
	verifyErr    error
}

func managedBucket(name, upstreamBucket, endpoint string, key byte) managedconfig.Bucket {
	return managedconfig.Bucket{
		Name:                 name,
		UpstreamEndpoint:     endpoint,
		UpstreamBucket:       upstreamBucket,
		Region:               "garage",
		AccessKeyID:          "garage-access",
		SecretAccessKey:      "garage-secret",
		SSECustomerKeyBase64: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{key}, 32)),
	}
}

func setupManaged(t *testing.T) (*httptest.Server, *managedCaptured, *bucketConfigSource) {
	t.Helper()
	captured := &managedCaptured{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, captured.verifyErr = (&sigv4.Verifier{
			AccessKeyID: "garage-access", SecretAccessKey: "garage-secret",
		}).Verify(r)
		captured.method, captured.path, captured.header = r.Method, r.URL.Path, r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)
	source := &bucketConfigSource{document: managedconfig.Document{
		Version: managedconfig.CurrentVersion,
		Buckets: []managedconfig.Bucket{
			managedBucket("client-backups", "garage-backups", upstream.URL, 0x31),
			managedBucket("client-archive", "garage-archive", upstream.URL, 0x32),
		},
	}, etag: "etag-1"}
	server := httptest.NewServer(NewManaged(source, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil))
	t.Cleanup(server.Close)
	return server, captured, source
}

func managedRequest(t *testing.T, base, method, path string, headers map[string]string, credentials aws.Credentials) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	request.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	signer := v4.NewSigner(func(options *v4.SignerOptions) { options.DisableURIPathEscaping = true })
	if err := signer.SignHTTP(context.Background(), credentials, request, "UNSIGNED-PAYLOAD", "s3", "garage", time.Now()); err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

func TestManagedRoutesAndInjectsPerBucket(t *testing.T) {
	server, captured, _ := setupManaged(t)
	credentials := aws.Credentials{AccessKeyID: "garage-access", SecretAccessKey: "garage-secret"}
	response := managedRequest(t, server.URL, http.MethodPut, "/client-backups/object.txt", nil, credentials)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if captured.verifyErr != nil {
		t.Fatalf("upstream signature invalid: %v", captured.verifyErr)
	}
	if captured.path != "/garage-backups/object.txt" {
		t.Fatalf("path = %q", captured.path)
	}
	if captured.header.Get(hAlgo) != "AES256" || captured.header.Get(hKey) == "" || captured.header.Get(hKeyMD5) == "" {
		t.Fatalf("managed SSE-C headers missing: %v", captured.header)
	}
	if authorization := captured.header.Get("Authorization"); authorization == "" {
		t.Fatal("upstream request was not signed")
	}
}

func TestManagedRejectsWrongCredentials(t *testing.T) {
	server, captured, _ := setupManaged(t)
	response := managedRequest(t, server.URL, http.MethodGet, "/client-backups/object.txt", nil,
		aws.Credentials{AccessKeyID: "garage-access", SecretAccessKey: "wrong"})
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if captured.method != "" {
		t.Fatal("unauthorized request reached upstream")
	}
}

func TestManagedRejectsUnconfiguredBucket(t *testing.T) {
	server, captured, _ := setupManaged(t)
	response := managedRequest(t, server.URL, http.MethodGet, "/missing/object.txt", nil,
		aws.Credentials{AccessKeyID: "garage-access", SecretAccessKey: "garage-secret"})
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if captured.method != "" {
		t.Fatal("unconfigured bucket request reached upstream")
	}
}

func TestManagedRejectsClientSSECHeaders(t *testing.T) {
	server, captured, _ := setupManaged(t)
	credentials := aws.Credentials{AccessKeyID: "garage-access", SecretAccessKey: "garage-secret"}
	for _, test := range []struct {
		method, path string
		headers      map[string]string
	}{
		{http.MethodGet, "/client-backups/object.txt", map[string]string{hKey: "client-key"}},
		{http.MethodDelete, "/client-backups/object.txt", map[string]string{hAlgo: "AES256"}},
	} {
		response := managedRequest(t, server.URL, test.method, test.path, test.headers, credentials)
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s status = %d", test.method, response.StatusCode)
		}
	}
	if captured.method != "" {
		t.Fatal("client-supplied SSE-C request reached upstream")
	}
}

func TestManagedRejectsUnknownAndBucketlessOperations(t *testing.T) {
	server, captured, _ := setupManaged(t)
	credentials := aws.Credentials{AccessKeyID: "garage-access", SecretAccessKey: "garage-secret"}
	for _, test := range []struct {
		method, path string
		headers      map[string]string
	}{
		{http.MethodGet, "/", nil},
		{http.MethodPatch, "/client-backups/object.txt", nil},
	} {
		response := managedRequest(t, server.URL, test.method, test.path, test.headers, credentials)
		if response.StatusCode != http.StatusNotImplemented {
			t.Fatalf("%s %s status = %d", test.method, test.path, response.StatusCode)
		}
	}
	if captured.method != "" {
		t.Fatal("unsupported request reached upstream")
	}
}

func TestManagedCopyUsesSeparateSourceAndDestinationKeys(t *testing.T) {
	server, captured, _ := setupManaged(t)
	credentials := aws.Credentials{AccessKeyID: "garage-access", SecretAccessKey: "garage-secret"}
	for _, test := range []struct {
		name, path string
	}{
		{"CopyObject", "/client-backups/copied.txt"},
		{"UploadPartCopy", "/client-backups/copied.txt?partNumber=1&uploadId=upload-id"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := managedRequest(t, server.URL, http.MethodPut, test.path,
				map[string]string{"X-Amz-Copy-Source": "/client-archive/source%20object.txt?versionId=1"}, credentials)
			if response.StatusCode != http.StatusOK {
				t.Fatalf("status = %d", response.StatusCode)
			}
			if captured.verifyErr != nil {
				t.Fatalf("upstream signature invalid: %v", captured.verifyErr)
			}
			if captured.header.Get(hKey) == captured.header.Get(hCopyKey) {
				t.Fatal("destination and copy-source keys are identical")
			}
			if captured.header.Get("X-Amz-Copy-Source") != "/garage-archive/source%20object.txt?versionId=1" {
				t.Fatalf("copy source = %q", captured.header.Get("X-Amz-Copy-Source"))
			}
			if captured.header.Get(hCopyAlgo) != "AES256" || captured.header.Get(hCopyKeyMD5) == "" {
				t.Fatal("copy-source SSE-C headers missing")
			}
		})
	}
}

func TestManagedCopyRejectsUnconfiguredSource(t *testing.T) {
	server, captured, _ := setupManaged(t)
	response := managedRequest(t, server.URL, http.MethodPut, "/client-backups/copied.txt",
		map[string]string{"X-Amz-Copy-Source": "/missing/source.txt"},
		aws.Credentials{AccessKeyID: "garage-access", SecretAccessKey: "garage-secret"})
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if captured.method != "" {
		t.Fatal("invalid copy reached upstream")
	}
}

func TestManagedCopyRejectsDifferentUpstreamIdentity(t *testing.T) {
	server, captured, source := setupManaged(t)
	document := source.document
	document.Buckets = append([]managedconfig.Bucket(nil), document.Buckets...)
	document.Buckets[1].SecretAccessKey = "different-secret"
	source.mu.Lock()
	source.document = document
	source.mu.Unlock()
	response := managedRequest(t, server.URL, http.MethodPut, "/client-backups/copied.txt",
		map[string]string{"X-Amz-Copy-Source": "/client-archive/source.txt"},
		aws.Credentials{AccessKeyID: "garage-access", SecretAccessKey: "garage-secret"})
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if captured.method != "" {
		t.Fatal("cross-identity copy reached upstream")
	}
}
