package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func base() map[string]string {
	return map[string]string{
		"SSECS3PROXY_UPSTREAM_ENDPOINT":          "http://garage:3900",
		"SSECS3PROXY_UPSTREAM_ACCESS_KEY_ID":     "a",
		"SSECS3PROXY_UPSTREAM_SECRET_ACCESS_KEY": "b",
		"SSECS3PROXY_SSEC_KEY_BASE64":            base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
}

func TestLoad(t *testing.T) {
	c, err := LoadFrom(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Key) != 32 || c.KeyMD5 != "cLyPS3KoaSFGi/joRB3OUQ==" || c.ListenAddr != ":8080" || c.AdminAddr != ":9090" {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := map[string]func(map[string]string){
		"short key": func(m map[string]string) {
			m["SSECS3PROXY_SSEC_KEY_BASE64"] = base64.StdEncoding.EncodeToString([]byte("x"))
		},
		"bad base64":   func(m map[string]string) { m["SSECS3PROXY_SSEC_KEY_BASE64"] = "!!!" },
		"no key":       func(m map[string]string) { delete(m, "SSECS3PROXY_SSEC_KEY_BASE64") },
		"bad endpoint": func(m map[string]string) { m["SSECS3PROXY_UPSTREAM_ENDPOINT"] = "garage" },
		"no creds":     func(m map[string]string) { delete(m, "SSECS3PROXY_UPSTREAM_ACCESS_KEY_ID") },
	}
	for name, mut := range tests {
		t.Run(name, func(t *testing.T) {
			m := base()
			mut(m)
			if _, err := LoadFrom(env(m)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestKeyNotLeakedInError(t *testing.T) {
	m := base()
	m["SSECS3PROXY_SSEC_KEY_BASE64"] = "c2VjcmV0"
	_, err := LoadFrom(env(m))
	if err == nil || strings.Contains(err.Error(), "c2VjcmV0") {
		t.Fatalf("bad error: %v", err)
	}
}

func TestLogAndNetworkOptions(t *testing.T) {
	m := base()
	m["SSECS3PROXY_LOG_FORMAT"] = "text"
	m["SSECS3PROXY_LOG_LEVEL"] = "debug"
	m["SSECS3PROXY_ENABLE_METRICS"] = "false"
	m["SSECS3PROXY_VIRTUAL_HOST_DOMAINS"] = "s3.example.com, , storage.example.com"
	c, err := LoadFrom(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.LogFormat != "text" || c.EnableMetrics || len(c.VirtualHostDomains) != 2 {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestSSECKeyErrors(t *testing.T) {
	m := base()
	delete(m, "SSECS3PROXY_SSEC_KEY_BASE64")
	if _, err := LoadFrom(env(m)); err == nil {
		t.Fatal("expected missing encryption key error")
	}
	m = base()
	m["SSECS3PROXY_SSEC_KEY_BASE64"] = "not-base64"
	if _, err := LoadFrom(env(m)); err == nil {
		t.Fatal("expected invalid encryption key error")
	}
	m = base()
	m["SSECS3PROXY_LOG_FORMAT"] = "xml"
	m["SSECS3PROXY_LOG_LEVEL"] = "invalid"
	if _, err := LoadFrom(env(m)); err == nil {
		t.Fatal("expected log errors")
	}
	m = base()
	m["SSECS3PROXY_ENABLE_METRICS"] = "enabled"
	if _, err := LoadFrom(env(m)); err == nil {
		t.Fatal("expected invalid ENABLE_METRICS boolean to fail")
	}
}

func TestTLSCertificateConfiguration(t *testing.T) {
	missingKey := base()
	missingKey["SSECS3PROXY_TLS_CERT_FILE"] = "/tmp/server.crt"
	if _, err := LoadFrom(env(missingKey)); err == nil {
		t.Fatal("expected error when TLS certificate has no key")
	}

	missingCertificate := base()
	missingCertificate["SSECS3PROXY_TLS_KEY_FILE"] = "/tmp/server.key"
	if _, err := LoadFrom(env(missingCertificate)); err == nil {
		t.Fatal("expected error when TLS key has no certificate")
	}

	invalidPair := base()
	invalidPair["SSECS3PROXY_TLS_CERT_FILE"] = "/tmp/missing-server.crt"
	invalidPair["SSECS3PROXY_TLS_KEY_FILE"] = "/tmp/missing-server.key"
	if _, err := LoadFrom(env(invalidPair)); err == nil {
		t.Fatal("expected error for invalid TLS certificate pair")
	}

	selfSigned := base()
	selfSigned["SSECS3PROXY_TLS_SELF_SIGNED"] = "true"
	cfg, err := LoadFrom(env(selfSigned))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TLSSelfSigned {
		t.Fatal("expected generated self-signed TLS to be enabled")
	}
	selfSigned["SSECS3PROXY_TLS_CERT_FILE"] = "/tmp/server.crt"
	selfSigned["SSECS3PROXY_TLS_KEY_FILE"] = "/tmp/server.key"
	if _, err := LoadFrom(env(selfSigned)); err == nil {
		t.Fatal("expected invalid explicit TLS files to fail")
	}

	invalidValue := base()
	invalidValue["SSECS3PROXY_TLS_SELF_SIGNED"] = "enabled"
	if _, err := LoadFrom(env(invalidValue)); err == nil {
		t.Fatal("expected invalid TLS_SELF_SIGNED boolean to fail")
	}

	certPath, keyPath := writeTLSFiles(t)
	explicit := base()
	explicit["SSECS3PROXY_TLS_SELF_SIGNED"] = "true"
	explicit["SSECS3PROXY_TLS_CERT_FILE"] = certPath
	explicit["SSECS3PROXY_TLS_KEY_FILE"] = keyPath
	cfg, err = LoadFrom(env(explicit))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSCertificate == nil || cfg.TLSSelfSigned {
		t.Fatal("explicit TLS certificate did not override self-signed mode")
	}
}

func writeTLSFiles(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := dir+"/server.crt", dir+"/server.key"
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
