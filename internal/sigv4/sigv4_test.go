package sigv4

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

var (
	_testCredentials = aws.Credentials{AccessKeyID: "AKID", SecretAccessKey: "secret"}
	_testTime        = time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)
	_testVerifier    = &Verifier{AccessKeyID: "AKID", SecretAccessKey: "secret", Now: func() time.Time { return _testTime }}
)

func signed(t *testing.T, method, target, hash string, c aws.Credentials, at time.Time) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, "http://s3.local"+target, strings.NewReader(""))
	r.Header.Set("X-Amz-Content-Sha256", hash)
	s := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err := s.SignHTTP(context.Background(), c, r, hash, "s3", "us-east-1", at); err != nil {
		t.Fatal(err)
	}
	return r
}

func code(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

func TestVerifyHeader(t *testing.T) {
	tests := []struct {
		name   string
		target string
		creds  aws.Credentials
		at     time.Time
		tamper func(*http.Request)
		want   string
	}{
		{name: "ok simple", target: "/bucket/key", creds: _testCredentials, at: _testTime},
		{name: "ok special chars", target: "/bucket/a%20b%2Bc%281%29%21/k%C3%A9?prefix=a%2Fb&x=1&x=0&empty=", creds: _testCredentials, at: _testTime},
		{name: "ok subresource", target: "/bucket/key?uploads", creds: _testCredentials, at: _testTime},
		{name: "wrong secret", target: "/bucket/key", creds: aws.Credentials{AccessKeyID: "AKID", SecretAccessKey: "bad"}, at: _testTime, want: CodeSignatureDoesNotMatch},
		{name: "wrong key id", target: "/bucket/key", creds: aws.Credentials{AccessKeyID: "OTHER", SecretAccessKey: "secret"}, at: _testTime, want: CodeInvalidAccessKeyID},
		{name: "skewed", target: "/bucket/key", creds: _testCredentials, at: _testTime.Add(-time.Hour), want: CodeRequestTimeTooSkewed},
		{name: "tampered path", target: "/bucket/key", creds: _testCredentials, at: _testTime, tamper: func(r *http.Request) { r.URL.Path = "/bucket/other" }, want: CodeSignatureDoesNotMatch},
		{name: "tampered query", target: "/bucket/key?a=1", creds: _testCredentials, at: _testTime, tamper: func(r *http.Request) { r.URL.RawQuery = "a=2" }, want: CodeSignatureDoesNotMatch},
		{name: "no auth", target: "/bucket/key", creds: _testCredentials, at: _testTime, tamper: func(r *http.Request) { r.Header.Del("Authorization") }, want: CodeAccessDenied},
		{name: "streaming", target: "/bucket/key", creds: _testCredentials, at: _testTime, tamper: func(r *http.Request) { r.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD") }, want: CodeNotImplemented},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := signed(t, "GET", tc.target, "UNSIGNED-PAYLOAD", tc.creds, tc.at)
			if tc.tamper != nil {
				tc.tamper(r)
			}
			_, err := _testVerifier.Verify(r)
			if code(err) != tc.want {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestVerifyPresigned(t *testing.T) {
	mk := func(at time.Time) *http.Request {
		r := httptest.NewRequest("GET", "http://s3.local/bucket/key?X-Amz-Expires=60", nil)
		s := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
		u, _, err := s.PresignHTTP(context.Background(), _testCredentials, r, "UNSIGNED-PAYLOAD", "s3", "us-east-1", at)
		if err != nil {
			t.Fatal(err)
		}
		return httptest.NewRequest("GET", u, nil)
	}
	res, err := _testVerifier.Verify(mk(_testTime))
	if err != nil || !res.Presigned {
		t.Fatalf("expected ok, got %v", err)
	}
	if _, err := _testVerifier.Verify(mk(_testTime.Add(-time.Hour))); code(err) != CodeExpiredToken {
		t.Fatalf("expected expired, got %v", err)
	}
	r := mk(_testTime)
	r.URL.Path = "/bucket/other"
	if _, err := _testVerifier.Verify(r); code(err) != CodeSignatureDoesNotMatch {
		t.Fatalf("expected mismatch, got %v", err)
	}
}

func TestSigV4Helpers(t *testing.T) {
	if !IsPresignParam("X-Amz-Credential") || IsPresignParam("prefix") {
		t.Fatal("presign parameter detection mismatch")
	}
	if EncodePath("/bucket/a b/c+d") != "/bucket/a%20b/c%2Bd" {
		t.Fatal("unexpected encoded path")
	}
	q := url.Values{
		"X-Amz-Signature": {"sig"}, "uploadId": {"u"},
		"X-Amz-Server-Side-Encryption-Customer-Key": {"secret"},
	}
	stripped := StripPresign(q)
	if stripped.Get("X-Amz-Signature") != "" || stripped.Get("X-Amz-Server-Side-Encryption-Customer-Key") != "" || stripped.Get("uploadId") != "u" {
		t.Fatal("presign query was not stripped correctly")
	}
	if (&Error{Code: CodeAccessDenied, Message: "denied"}).Error() != "AccessDenied: denied" {
		t.Fatal("unexpected error string")
	}
}

func TestRejectUnsignedOperationHeader(t *testing.T) {
	r := httptest.NewRequest(http.MethodPut, "http://s3.local/bucket/key", nil)
	r.Header.Set("X-Amz-Copy-Source", "/bucket/source")
	if err := rejectUnsignedOperationHeaders(r, []string{"host", "x-amz-date"}); err == nil {
		t.Fatal("unsigned copy-source header should be rejected")
	}
	if err := rejectUnsignedOperationHeaders(r, []string{"host", "x-amz-copy-source"}); err != nil {
		t.Fatal("signed copy-source header should be accepted")
	}
}

func TestCanonicalRequestDoesNotMutateHeaders(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://s3.local/bucket/key", nil)
	r.Header["X-Amz-Meta-Note"] = []string{"hello  world"}
	before := r.Header["X-Amz-Meta-Note"][0]
	if _, err := canonicalRequest(r, []string{"host", "x-amz-meta-note"}, unsignedPay, false); err != nil {
		t.Fatal(err)
	}
	if got := r.Header["X-Amz-Meta-Note"][0]; got != before {
		t.Fatalf("header mutated: got %q, want %q", got, before)
	}
}

func TestDuplicateSignedHeadersRejected(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://s3.local/bucket/key", nil)
	if _, err := canonicalRequest(r, []string{"host", "host"}, unsignedPay, false); err == nil {
		t.Fatal("duplicate signed headers should be rejected")
	}
}

func TestCanonicalURI(t *testing.T) {
	tests := map[string]string{
		"/bucket/backup_2026-12-03T12:00:00Z.cfg": "/bucket/backup_2026-12-03T12%3A00%3A00Z.cfg",
		"/bucket/a(1)+b.txt":                      "/bucket/a%281%29%2Bb.txt",
		"/bucket/a%3ab/c%2fd":                     "/bucket/a%3Ab/c%2Fd",
	}
	for input, want := range tests {
		if got := canonicalURI(input); got != want {
			t.Fatalf("canonicalURI(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestCanonicalRequestContentLengthFallback(t *testing.T) {
	r := httptest.NewRequest(http.MethodPut, "http://s3.local/bucket/key", strings.NewReader("payload"))
	r.Header.Del("Content-Length")
	canonical, err := canonicalRequest(r, []string{"content-length", "host"}, unsignedPay, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(canonical, "content-length:7\n") {
		t.Fatalf("canonical request missing Content-Length fallback:\n%s", canonical)
	}
}

func TestCanonicalRequestRejectsOtherMissingHeaders(t *testing.T) {
	r := httptest.NewRequest(http.MethodPut, "http://s3.local/bucket/key", strings.NewReader("payload"))
	if _, err := canonicalRequest(r, []string{"host", "x-amz-copy-source"}, unsignedPay, false); code(err) != CodeAccessDenied {
		t.Fatalf("missing x-amz-copy-source = %v, want AccessDenied", err)
	}
}
