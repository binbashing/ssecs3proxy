// Package config loads and validates ssecs3proxy configuration from the environment.
package config

import (
	"crypto/md5" //nolint:gosec // MD5 is mandated by the S3 SSE-C protocol.
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
)

// ExistingSSECMode controls behaviour when a client already sends SSE-C headers.
type ExistingSSECMode string

const (
	ModePassthrough ExistingSSECMode = "PASSTHROUGH"
	ModeEnforce     ExistingSSECMode = "ENFORCE"
)

// Config is the full proxy configuration.
type Config struct {
	ListenAddr string
	AdminAddr  string
	LogLevel   slog.Level
	LogFormat  string

	ProxyAccessKeyID     string
	ProxySecretAccessKey string
	// VirtualHostDomains are base domains for virtual-hosted-style requests.
	VirtualHostDomains []string

	UpstreamEndpoint        *url.URL
	UpstreamRegion          string
	UpstreamAccessKeyID     string
	UpstreamSecretAccessKey string

	Key       []byte
	KeyBase64 string // base64 of the raw key, for the SSE-C key header
	KeyMD5    string // base64 of MD5(key)

	ExistingSSECMode ExistingSSECMode
	EnableMetrics    bool
}

// Load reads configuration using os.Getenv.
func Load() (*Config, error) { return LoadFrom(os.Getenv) }

// LoadFrom reads configuration using the given lookup function.
func LoadFrom(getenv func(string) string) (*Config, error) {
	get := func(name, def string) string {
		if v := strings.TrimSpace(getenv("SSECS3PROXY_" + name)); v != "" {
			return v
		}
		return def
	}
	c := &Config{
		ListenAddr:              get("LISTEN_ADDR", ":8080"),
		AdminAddr:               get("ADMIN_ADDR", ":9090"),
		LogFormat:               strings.ToLower(get("LOG_FORMAT", "json")),
		ProxyAccessKeyID:        get("PROXY_ACCESS_KEY_ID", ""),
		ProxySecretAccessKey:    get("PROXY_SECRET_ACCESS_KEY", ""),
		UpstreamRegion:          get("UPSTREAM_REGION", "us-east-1"),
		UpstreamAccessKeyID:     get("UPSTREAM_ACCESS_KEY_ID", ""),
		UpstreamSecretAccessKey: get("UPSTREAM_SECRET_ACCESS_KEY", ""),
		ExistingSSECMode:        ExistingSSECMode(strings.ToUpper(get("EXISTING_SSEC_MODE", string(ModePassthrough)))),
		EnableMetrics:           strings.EqualFold(get("ENABLE_METRICS", "true"), "true"),
	}

	var errs []error
	if err := c.LogLevel.UnmarshalText([]byte(get("LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, fmt.Errorf("invalid SSECS3PROXY_LOG_LEVEL: %w", err))
	}
	if c.LogFormat != "json" && c.LogFormat != "text" {
		errs = append(errs, errors.New("SSECS3PROXY_LOG_FORMAT must be json or text"))
	}
	if c.ExistingSSECMode != ModePassthrough && c.ExistingSSECMode != ModeEnforce {
		errs = append(errs, errors.New("SSECS3PROXY_EXISTING_SSEC_MODE must be PASSTHROUGH or ENFORCE"))
	}
	for _, r := range []struct{ name, val string }{
		{"PROXY_ACCESS_KEY_ID", c.ProxyAccessKeyID},
		{"PROXY_SECRET_ACCESS_KEY", c.ProxySecretAccessKey},
		{"UPSTREAM_ACCESS_KEY_ID", c.UpstreamAccessKeyID},
		{"UPSTREAM_SECRET_ACCESS_KEY", c.UpstreamSecretAccessKey},
	} {
		if r.val == "" {
			errs = append(errs, fmt.Errorf("SSECS3PROXY_%s is required", r.name))
		}
	}
	for _, d := range strings.Split(get("VIRTUAL_HOST_DOMAINS", ""), ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			c.VirtualHostDomains = append(c.VirtualHostDomains, d)
		}
	}

	ep := get("UPSTREAM_ENDPOINT", "")
	if u, err := url.Parse(ep); err != nil || ep == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		errs = append(errs, errors.New("SSECS3PROXY_UPSTREAM_ENDPOINT must be an http(s) URL"))
	} else {
		c.UpstreamEndpoint = u
	}

	key, err := loadKey(getenv("SSECS3PROXY_KEY_BASE64"), getenv("SSECS3PROXY_KEY_FILE"))
	if err != nil {
		errs = append(errs, err)
	} else {
		c.Key = key
		c.KeyBase64 = base64.StdEncoding.EncodeToString(key)
		sum := md5.Sum(key) //nolint:gosec
		c.KeyMD5 = base64.StdEncoding.EncodeToString(sum[:])
	}
	return c, errors.Join(errs...)
}

func loadKey(b64, file string) ([]byte, error) {
	b64, file = strings.TrimSpace(b64), strings.TrimSpace(file)
	switch {
	case b64 != "" && file != "":
		return nil, errors.New("set only one of SSECS3PROXY_KEY_BASE64 and SSECS3PROXY_KEY_FILE")
	case b64 == "" && file == "":
		return nil, errors.New("one of SSECS3PROXY_KEY_BASE64 or SSECS3PROXY_KEY_FILE is required")
	case file != "":
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("reading SSECS3PROXY_KEY_FILE: %w", err)
		}
		b64 = strings.TrimSpace(string(data))
	}
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("encryption key is not valid base64")
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes, got %d", len(key))
	}
	return key, nil
}
