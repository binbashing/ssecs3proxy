// Package config loads and validates ssecs3proxy configuration from the environment.
package config

import (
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
	// ManagedConfigEndpoint is the S3 endpoint containing the encrypted config object.
	ManagedConfigEndpoint *url.URL
	// ManagedConfigBucket is the bucket containing the config object.
	ManagedConfigBucket string
	// ManagedConfigObject is the config object key.
	ManagedConfigObject string
	// ManagedConfigRegion is the SigV4 region for config-bucket requests.
	ManagedConfigRegion string
	// ManagedConfigAccessKeyID authenticates config-bucket requests.
	ManagedConfigAccessKeyID string
	// ManagedConfigSecretAccessKey signs config-bucket requests.
	ManagedConfigSecretAccessKey string
	// ManagedConfigEncryptionKey decrypts the stored configuration.
	ManagedConfigEncryptionKey []byte
	// AdminToken authenticates managed configuration requests.
	AdminToken string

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
		ListenAddr:                   get("LISTEN_ADDR", ":8080"),
		AdminAddr:                    get("ADMIN_ADDR", ":9090"),
		TLSCertFile:                  get("TLS_CERT_FILE", ""),
		TLSKeyFile:                   get("TLS_KEY_FILE", ""),
		LogFormat:                    strings.ToLower(get("LOG_FORMAT", "json")),
		ProxyAccessKeyID:             get("PROXY_ACCESS_KEY_ID", ""),
		ProxySecretAccessKey:         get("PROXY_SECRET_ACCESS_KEY", ""),
		UpstreamRegion:               get("UPSTREAM_REGION", "us-east-1"),
		UpstreamAccessKeyID:          get("UPSTREAM_ACCESS_KEY_ID", ""),
		UpstreamSecretAccessKey:      get("UPSTREAM_SECRET_ACCESS_KEY", ""),
		ExistingSSECMode:             ExistingSSECMode(strings.ToUpper(get("EXISTING_SSEC_MODE", string(ModePassthrough)))),
		EnableMetrics:                strings.EqualFold(get("ENABLE_METRICS", "true"), "true"),
		ManagedConfigBucket:          get("CONFIG_BUCKET", ""),
		ManagedConfigObject:          get("CONFIG_OBJECT", "managed-config.json"),
		ManagedConfigRegion:          get("CONFIG_REGION", "garage"),
		ManagedConfigAccessKeyID:     get("CONFIG_ACCESS_KEY_ID", ""),
		ManagedConfigSecretAccessKey: get("CONFIG_SECRET_ACCESS_KEY", ""),
		AdminToken:                   get("ADMIN_TOKEN", ""),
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
		{"CONFIG_BUCKET", c.ManagedConfigBucket},
		{"CONFIG_OBJECT", c.ManagedConfigObject},
		{"CONFIG_REGION", c.ManagedConfigRegion},
		{"CONFIG_ACCESS_KEY_ID", c.ManagedConfigAccessKeyID},
		{"CONFIG_SECRET_ACCESS_KEY", c.ManagedConfigSecretAccessKey},
		{"ADMIN_TOKEN", c.AdminToken},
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

	ep := get("CONFIG_ENDPOINT", "")
	if u, err := url.Parse(ep); err != nil || ep == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		errs = append(errs, errors.New("SSECS3PROXY_CONFIG_ENDPOINT must be an http(s) URL"))
	} else {
		c.ManagedConfigEndpoint = u
	}

	key, err := base64.StdEncoding.DecodeString(get("CONFIG_ENCRYPTION_KEY_BASE64", ""))
	if err != nil {
		errs = append(errs, errors.New("SSECS3PROXY_CONFIG_ENCRYPTION_KEY_BASE64 is not valid base64"))
	} else if len(key) != 32 {
		errs = append(errs, fmt.Errorf("SSECS3PROXY_CONFIG_ENCRYPTION_KEY_BASE64 must decode to 32 bytes, got %d", len(key)))
	} else {
		c.ManagedConfigEncryptionKey = key
	}
	return c, errors.Join(errs...)
}
