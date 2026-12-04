package config

import (
	"encoding/base64"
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
