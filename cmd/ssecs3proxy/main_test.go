package main

import (
	"testing"
)

func TestRunInvalidConfiguration(t *testing.T) {
	t.Setenv("SSECS3PROXY_PROXY_ACCESS_KEY_ID", "")
	t.Setenv("SSECS3PROXY_PROXY_SECRET_ACCESS_KEY", "")
	t.Setenv("SSECS3PROXY_UPSTREAM_ACCESS_KEY_ID", "")
	t.Setenv("SSECS3PROXY_UPSTREAM_SECRET_ACCESS_KEY", "")
	t.Setenv("SSECS3PROXY_UPSTREAM_ENDPOINT", "")
	t.Setenv("SSECS3PROXY_KEY_BASE64", "")
	if got := run(); got != 1 {
		t.Fatalf("run() = %d, want 1", got)
	}
}
