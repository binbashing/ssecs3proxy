// Package config loads and validates ssecs3proxy configuration from the environment.
package config

import (
	"crypto/md5" //nolint:gosec // MD5 is mandated by the S3 SSE-C protocol.
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// ExistingSSECMode controls behaviour when a client already sends SSE-C headers.
type ExistingSSECMode string

const (
	// ModePassthrough preserves client-supplied SSE-C headers and injects only missing headers.
	ModePassthrough ExistingSSECMode = "PASSTHROUGH"
	// ModeEnforce rejects requests containing client-supplied SSE-C headers.
	ModeEnforce ExistingSSECMode = "ENFORCE"
)

// Config is the full proxy configuration.
type Config struct {
	// ListenAddr is the address for the S3 proxy listener.
	ListenAddr string
	// AdminAddr is the address for health, readiness, and metrics endpoints.
	AdminAddr string
	// TLSCertFile is the PEM certificate used for both listeners when TLS is enabled.
	TLSCertFile string
	// TLSKeyFile is the PEM private key paired with TLSCertFile.
	TLSKeyFile string
	// TLSSelfSigned enables a generated, process-local certificate when cert files are absent.
	TLSSelfSigned bool
	// LogLevel is the minimum level written to the configured logger.
	LogLevel slog.Level
	// LogFormat selects JSON or text output.
	LogFormat string

	// ProxyAccessKeyID is the access key clients use to authenticate to the proxy.
	ProxyAccessKeyID string
	// ProxySecretAccessKey is the secret paired with ProxyAccessKeyID.
	ProxySecretAccessKey string
	// VirtualHostDomains are base domains for virtual-hosted-style requests.
	VirtualHostDomains []string

	// UpstreamEndpoint is the S3-compatible backend URL.
	UpstreamEndpoint *url.URL
	// UpstreamRegion is the SigV4 region used for backend requests.
	UpstreamRegion string
	// UpstreamAccessKeyID is the credential used to sign backend requests.
	UpstreamAccessKeyID string
	// UpstreamSecretAccessKey is the secret paired with UpstreamAccessKeyID.
	UpstreamSecretAccessKey string

	// Key contains the raw 32-byte AES-256 customer key.
	Key []byte
	// KeyBase64 is the standard-base64 encoding sent in SSE-C key headers.
	KeyBase64 string
	// KeyMD5 is the standard-base64 MD5 digest required by SSE-C headers.
	KeyMD5 string

	// ExistingSSECMode controls how client-supplied SSE-C headers are handled.
	ExistingSSECMode ExistingSSECMode
	// EnableMetrics controls registration of the Prometheus metrics endpoint.
	EnableMetrics bool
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
		TLSCertFile:             get("TLS_CERT_FILE", ""),
		TLSKeyFile:              get("TLS_KEY_FILE", ""),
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
	if selfSigned, err := strconv.ParseBool(get("TLS_SELF_SIGNED", "false")); err != nil {
		errs = append(errs, fmt.Errorf("invalid SSECS3PROXY_TLS_SELF_SIGNED: %w", err))
	} else {
		c.TLSSelfSigned = selfSigned
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		errs = append(errs, errors.New("SSECS3PROXY_TLS_CERT_FILE and SSECS3PROXY_TLS_KEY_FILE must be set together"))
	} else if c.TLSSelfSigned && c.TLSCertFile != "" {
		errs = append(errs, errors.New("SSECS3PROXY_TLS_SELF_SIGNED cannot be combined with TLS certificate files"))
	} else if c.TLSCertFile != "" {
		if _, err := tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile); err != nil {
			errs = append(errs, fmt.Errorf("loading TLS certificate pair: %w", err))
		}
	}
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
