package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/binbashing/ssecs3proxy/internal/config"
)

func TestRunInvalidConfiguration(t *testing.T) {
	t.Setenv("SSECS3PROXY_UPSTREAM_ACCESS_KEY_ID", "")
	t.Setenv("SSECS3PROXY_UPSTREAM_SECRET_ACCESS_KEY", "")
	t.Setenv("SSECS3PROXY_UPSTREAM_ENDPOINT", "")
	t.Setenv("SSECS3PROXY_SSEC_KEY_BASE64", "")
	t.Setenv("SSECS3PROXY_TLS_SELF_SIGNED", "true")
	t.Setenv("SSECS3PROXY_LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("SSECS3PROXY_ADMIN_ADDR", "127.0.0.1:-1")
	t.Setenv("SSECS3PROXY_LOG_LEVEL", "info")
	t.Setenv("SSECS3PROXY_LOG_FORMAT", "json")
	if got := run(); got != 1 {
		t.Fatalf("run() = %d, want 1", got)
	}
}

func TestRunSelfSignedListenerFailure(t *testing.T) {
	settings := map[string]string{
		"SSECS3PROXY_UPSTREAM_ACCESS_KEY_ID":     "upstreamkey",
		"SSECS3PROXY_UPSTREAM_SECRET_ACCESS_KEY": "upstreamsecret",
		"SSECS3PROXY_UPSTREAM_ENDPOINT":          "http://127.0.0.1:1",
		"SSECS3PROXY_UPSTREAM_REGION":            "garage",
		"SSECS3PROXY_SSEC_KEY_BASE64":            "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		"SSECS3PROXY_TLS_SELF_SIGNED":            "true",
		"SSECS3PROXY_LISTEN_ADDR":                "127.0.0.1:0",
		"SSECS3PROXY_ADMIN_ADDR":                 "127.0.0.1:-1",
		"SSECS3PROXY_LOG_LEVEL":                  "info",
		"SSECS3PROXY_LOG_FORMAT":                 "json",
	}
	for name, value := range settings {
		t.Setenv(name, value)
	}
	if _, err := config.Load(); err != nil {
		t.Fatalf("test configuration is invalid: %v", err)
	}
	if got := run(); got != 1 {
		t.Fatalf("run() = %d, want 1 for invalid admin listener", got)
	}
}

func TestListenerTLSIsPerServer(t *testing.T) {
	certificate, err := newSelfSignedCertificate(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s3TLS := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
	s3Listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	adminListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s3Server := &http.Server{TLSConfig: serverTLSConfig(0, s3TLS), Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = s3Server.ServeTLS(s3Listener, "", "") }()
	adminServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = adminServer.Serve(adminListener) }()
	t.Cleanup(func() { _ = s3Server.Close(); _ = adminServer.Close() })

	parsedCertificate, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsedCertificate)
	tlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12,
	}, ForceAttemptHTTP2: true}}
	s3Response, err := tlsClient.Get("https://" + s3Listener.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer s3Response.Body.Close()
	if s3Response.StatusCode != http.StatusNoContent {
		t.Fatalf("S3 TLS status = %d", s3Response.StatusCode)
	}
	if s3Response.ProtoMajor != 2 {
		t.Fatalf("S3 TLS protocol = %s, want HTTP/2", s3Response.Proto)
	}

	response, err := http.Get("http://" + adminListener.Addr().String() + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("admin HTTP status = %d", response.StatusCode)
	}
	httpsAttempt := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, //nolint:gosec // Expected TLS rejection test.
	}}}
	if _, err := httpsAttempt.Get("https://" + adminListener.Addr().String() + "/readyz"); err == nil {
		t.Fatal("admin listener unexpectedly accepted HTTPS")
	}
}

func TestServeTLSWithPreloadedCertificate(t *testing.T) {
	certificateServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	certificate := certificateServer.TLS.Certificates[0]
	certificateServer.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			t.Errorf("shutdown TLS test server: %v", err)
		}
	})

	parsedCertificate, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsedCertificate)
	serverName := parsedCertificate.DNSNames[0]
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12},
	}}
	response, err := client.Get(fmt.Sprintf("https://%s/healthz", listener.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
}

func TestSelfSignedCertificate(t *testing.T) {
	certificate, err := newSelfSignedCertificate(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("localhost"); err != nil {
		t.Fatalf("certificate does not cover localhost: %v", err)
	}
	if err := leaf.VerifyHostname("ssecs3proxy"); err != nil {
		t.Fatalf("certificate does not cover Compose service hostname: %v", err)
	}
}
