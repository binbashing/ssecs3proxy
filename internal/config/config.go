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

// Config is the full proxy configuration.
type Config struct {
	// ListenAddr is the address for the S3 proxy listener.
	ListenAddr string
	// AdminAddr is the address for health, readiness, and metrics endpoints.
	AdminAddr string
	// TLSCertFile is the PEM certificate used for the S3 listener when TLS is enabled.
	TLSCertFile string
	// TLSKeyFile is the PEM private key paired with TLSCertFile.
	TLSKeyFile string
	// TLSCertificate is the validated certificate/key pair loaded from TLSCertFile and TLSKeyFile.
	TLSCertificate *tls.Certificate
	// TLSSelfSigned enables a generated, process-local certificate when cert files are absent.
	TLSSelfSigned bool
	// LogLevel is the minimum level written to the configured logger.
	LogLevel slog.Level
	// LogFormat selects JSON or text output.
	LogFormat string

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
		UpstreamRegion:          get("UPSTREAM_REGION", "us-east-1"),
		UpstreamAccessKeyID:     get("UPSTREAM_ACCESS_KEY_ID", ""),
		UpstreamSecretAccessKey: get("UPSTREAM_SECRET_ACCESS_KEY", ""),
	}

	var errs []error
	if selfSigned, err := strconv.ParseBool(get("TLS_SELF_SIGNED", "false")); err != nil {
		errs = append(errs, fmt.Errorf("invalid SSECS3PROXY_TLS_SELF_SIGNED: %w", err))
	} else {
		c.TLSSelfSigned = selfSigned
	}
	if metrics, parseErr := strconv.ParseBool(get("ENABLE_METRICS", "true")); parseErr != nil {
		errs = append(errs, fmt.Errorf("invalid SSECS3PROXY_ENABLE_METRICS: %w", parseErr))
	} else {
		c.EnableMetrics = metrics
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		errs = append(errs, errors.New("SSECS3PROXY_TLS_CERT_FILE and SSECS3PROXY_TLS_KEY_FILE must be set together"))
	} else if c.TLSCertFile != "" {
		if certificate, err := tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile); err != nil {
			errs = append(errs, fmt.Errorf("loading TLS certificate pair: %w", err))
		} else {
			c.TLSCertificate = &certificate
			c.TLSSelfSigned = false
		}
	}
	if err := c.LogLevel.UnmarshalText([]byte(get("LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, fmt.Errorf("invalid SSECS3PROXY_LOG_LEVEL: %w", err))
	}
	if c.LogFormat != "json" && c.LogFormat != "text" {
		errs = append(errs, errors.New("SSECS3PROXY_LOG_FORMAT must be json or text"))
	}
	for _, r := range []struct{ name, val string }{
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

	key, err := base64.StdEncoding.DecodeString(get("SSEC_KEY_BASE64", ""))
	if err != nil {
		errs = append(errs, errors.New("SSECS3PROXY_SSEC_KEY_BASE64 is not valid base64"))
	} else if len(key) != 32 {
		errs = append(errs, fmt.Errorf("SSECS3PROXY_SSEC_KEY_BASE64 must decode to 32 bytes, got %d", len(key)))
	} else {
		c.Key = key
		c.KeyBase64 = base64.StdEncoding.EncodeToString(key)
		sum := md5.Sum(key) //nolint:gosec
		c.KeyMD5 = base64.StdEncoding.EncodeToString(sum[:])
	}
	return c, errors.Join(errs...)
}
