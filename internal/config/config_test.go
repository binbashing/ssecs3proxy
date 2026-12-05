package config

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func base() map[string]string {
	return map[string]string{
		"SSECS3PROXY_PROXY_ACCESS_KEY_ID":        "a",
		"SSECS3PROXY_PROXY_SECRET_ACCESS_KEY":    "b",
		"SSECS3PROXY_UPSTREAM_ACCESS_KEY_ID":     "c",
		"SSECS3PROXY_UPSTREAM_SECRET_ACCESS_KEY": "d",
		"SSECS3PROXY_UPSTREAM_ENDPOINT":          "http://garage:3900",
		"SSECS3PROXY_KEY_BASE64":                 base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
}

func TestLoad(t *testing.T) {
	c, err := LoadFrom(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	// MD5 of 32 zero bytes
	if c.KeyMD5 != "cLyPS3KoaSFGi/joRB3OUQ==" || c.ListenAddr != ":8080" || c.AdminAddr != ":9090" || c.ExistingSSECMode != ModePassthrough {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := map[string]func(map[string]string){
		"short key": func(m map[string]string) {
			m["SSECS3PROXY_KEY_BASE64"] = base64.StdEncoding.EncodeToString([]byte("x"))
		},
		"bad base64":   func(m map[string]string) { m["SSECS3PROXY_KEY_BASE64"] = "!!!" },
		"no key":       func(m map[string]string) { delete(m, "SSECS3PROXY_KEY_BASE64") },
		"bad endpoint": func(m map[string]string) { m["SSECS3PROXY_UPSTREAM_ENDPOINT"] = "garage" },
		"bad mode":     func(m map[string]string) { m["SSECS3PROXY_EXISTING_SSEC_MODE"] = "x" },
		"no creds":     func(m map[string]string) { delete(m, "SSECS3PROXY_PROXY_ACCESS_KEY_ID") },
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
	m["SSECS3PROXY_KEY_BASE64"] = "c2VjcmV0"
	_, err := LoadFrom(env(m))
	if err == nil || strings.Contains(err.Error(), "c2VjcmV0") {
		t.Fatalf("bad error: %v", err)
	}
}

func TestKeyFileAndLogOptions(t *testing.T) {
	key := make([]byte, 32)
	path := t.TempDir() + "/key.b64"
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m := base()
	delete(m, "SSECS3PROXY_KEY_BASE64")
	m["SSECS3PROXY_KEY_FILE"] = path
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

func TestKeyFileErrors(t *testing.T) {
	m := base()
	delete(m, "SSECS3PROXY_KEY_BASE64")
	m["SSECS3PROXY_KEY_FILE"] = "/does/not/exist"
	if _, err := LoadFrom(env(m)); err == nil {
		t.Fatal("expected missing key file error")
	}
	m = base()
	m["SSECS3PROXY_KEY_FILE"] = "/tmp/key"
	if _, err := LoadFrom(env(m)); err == nil {
		t.Fatal("expected mutually exclusive key settings error")
	}
	m = base()
	m["SSECS3PROXY_LOG_FORMAT"] = "xml"
	m["SSECS3PROXY_LOG_LEVEL"] = "invalid"
	if _, err := LoadFrom(env(m)); err == nil {
		t.Fatal("expected log errors")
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
		t.Fatal("expected self-signed and file-based TLS to be mutually exclusive")
	}

	invalidValue := base()
	invalidValue["SSECS3PROXY_TLS_SELF_SIGNED"] = "enabled"
	if _, err := LoadFrom(env(invalidValue)); err == nil {
		t.Fatal("expected invalid TLS_SELF_SIGNED boolean to fail")
	}
}
