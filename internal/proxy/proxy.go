// Package proxy implements the SSE-C injecting, re-signing S3 reverse proxy.
package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/binbashing/ssecs3proxy/internal/config"
	"github.com/binbashing/ssecs3proxy/internal/s3op"
	"github.com/binbashing/ssecs3proxy/internal/sigv4"
)

const (
	hAlgo       = "X-Amz-Server-Side-Encryption-Customer-Algorithm"
	hKey        = "X-Amz-Server-Side-Encryption-Customer-Key"
	hKeyMD5     = "X-Amz-Server-Side-Encryption-Customer-Key-Md5"
	hCopyAlgo   = "X-Amz-Copy-Source-Server-Side-Encryption-Customer-Algorithm"
	hCopyKey    = "X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key"
	hCopyKeyMD5 = "X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key-Md5"
)

type ctxKey struct{}

type reqInfo struct {
	op           s3op.Operation
	presign      bool
	injected     bool
	destInjected bool
	copyInjected bool
	payloadHash  string
}

// Proxy is the S3 handler.
type Proxy struct {
	cfg      *config.Config
	log      *slog.Logger
	verifier *sigv4.Verifier
	signer   *v4.Signer
	creds    aws.Credentials
	rp       *httputil.ReverseProxy
	// Metrics exposes request counters and duration totals to the admin handler.
	Metrics *Metrics
}

// New builds a Proxy. transport may be nil for a default transport.
func New(cfg *config.Config, log *slog.Logger, transport http.RoundTripper) *Proxy {
	p := &Proxy{
		cfg: cfg, log: log,
		verifier: &sigv4.Verifier{AccessKeyID: cfg.UpstreamAccessKeyID, SecretAccessKey: cfg.UpstreamSecretAccessKey},
		signer: v4.NewSigner(func(o *v4.SignerOptions) {
			o.DisableURIPathEscaping = true
		}),
		creds:   aws.Credentials{AccessKeyID: cfg.UpstreamAccessKeyID, SecretAccessKey: cfg.UpstreamSecretAccessKey},
		Metrics: NewMetrics(),
	}
	p.initReverseProxy(transport)
	return p
}

func (p *Proxy) initReverseProxy(transport http.RoundTripper) {
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.DisableCompression = true
		transport = t
	}
	p.rp = &httputil.ReverseProxy{
		Rewrite:       p.rewrite,
		Transport:     transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				p.log.Debug("client disconnected", "error", err.Error())
				writeError(w, r, 499, "ClientClosedRequest", "client closed the request")
				return
			}
			p.log.Error("upstream error", "error", err.Error())
			writeError(w, r, http.StatusBadGateway, "BadGateway", "upstream request failed")
		},
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) {
	if w.status == 0 {
		w.status = c
		normalizeMetadataHeaderNames(w.ResponseWriter.Header())
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
		normalizeMetadataHeaderNames(w.ResponseWriter.Header())
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w := &statusWriter{ResponseWriter: rw}
	info := &reqInfo{}
	defer func() {
		if w.status == 0 {
			w.status = http.StatusOK
		}
		if r.Context().Err() != nil {
			w.status = 499
		}
		dur := time.Since(start)
		p.Metrics.observe(info.op.Name, w.status, info.injected, dur)
		level := slog.LevelInfo
		if r.Context().Err() != nil {
			level = slog.LevelDebug
		}
		payloadMode := "none"
		if strings.HasPrefix(info.payloadHash, "STREAMING-") {
			payloadMode = "streaming"
		} else if info.payloadHash == "UNSIGNED-PAYLOAD" {
			payloadMode = "unsigned"
		} else if info.payloadHash != "" {
			payloadMode = "sha256"
		}
		p.log.Log(r.Context(), level, "request",
			"method", r.Method,
			"path", r.URL.EscapedPath(),
			"operation", info.op.Name,
			"bucket", info.op.Bucket,
			"key", info.op.Key,
			"status", w.status,
			"latency_ms", dur.Milliseconds(),
			"payload_mode", payloadMode,
			"ssec_injected", info.injected,
		)
	}()
	p.handle(w, r, info)
}

func (p *Proxy) handle(w *statusWriter, r *http.Request, info *reqInfo) {
	// Classify before authentication so rejected requests retain operation context in logs.
	bucket, key := s3op.SplitBucketKey(r.Host, r.URL.Path, p.cfg.VirtualHostDomains)
	info.op = s3op.Classify(r.Method, bucket, key, r.URL.Query(), r.Header)

	res, err := p.verifier.Verify(r)
	if err != nil {
		var se *sigv4.Error
		if !errors.As(err, &se) {
			se = &sigv4.Error{Code: sigv4.CodeAccessDenied, Message: err.Error()}
		}
		status := http.StatusForbidden
		if se.Code == sigv4.CodeNotImplemented {
			status = http.StatusNotImplemented
		}
		writeError(w, r, status, se.Code, se.Message)
		return
	}
	info.presign = res.Presigned
	info.payloadHash = res.PayloadHash
	if info.op.Name == s3op.Unknown {
		writeError(w, r, http.StatusNotImplemented, "NotImplemented", "operation is not supported")
		return
	}
	if hasSSECInputs(r.Header, r.URL.Query()) {
		writeError(w, r, http.StatusBadRequest, "InvalidRequest",
			"client-supplied SSE-C headers are not allowed")
		return
	}

	if info.op.InjectSSEC {
		info.destInjected = true

		if info.op.InjectCopySource {
			info.copyInjected = true
		}
	}
	info.injected = info.destInjected || info.copyInjected
	p.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, info)))
}

func hasSSECHeaders(header http.Header) bool {
	for name := range header {
		if sigv4.IsSSECParam(name) {
			return true
		}
	}
	return false
}

func hasSSECInputs(header http.Header, query url.Values) bool {
	if hasSSECHeaders(header) {
		return true
	}
	for name := range query {
		if sigv4.IsSSECParam(name) {
			return true
		}
	}
	return false
}

func (p *Proxy) rewrite(pr *httputil.ProxyRequest) {
	// The inbound signature is verified before this hook; the upstream request is signed anew.
	info := pr.In.Context().Value(ctxKey{}).(*reqInfo)
	out := pr.Out
	ep := p.cfg.UpstreamEndpoint

	for _, h := range []string{"Authorization", "X-Amz-Date", "X-Amz-Content-Sha256", "X-Amz-Security-Token", "Date"} {
		out.Header.Del(h)
	}
	if info.destInjected {
		out.Header.Set(hAlgo, "AES256")
		out.Header.Set(hKey, p.cfg.KeyBase64)
		out.Header.Set(hKeyMD5, p.cfg.KeyMD5)
	}
	if info.copyInjected {
		out.Header.Set(hCopyAlgo, "AES256")
		out.Header.Set(hCopyKey, p.cfg.KeyBase64)
		out.Header.Set(hCopyKeyMD5, p.cfg.KeyMD5)
	}

	path := info.op.Path()
	q := pr.In.URL.Query()
	if info.presign {
		q = sigv4.StripPresign(q)
	}
	type encodedPair struct{ key, value string }
	encoded := make([]encodedPair, 0)
	for key, values := range q {
		for _, value := range values {
			encoded = append(encoded, encodedPair{
				key: sigv4.URIEncode(key, true), value: sigv4.URIEncode(value, true),
			})
		}
	}
	sort.Slice(encoded, func(i, j int) bool {
		if encoded[i].key != encoded[j].key {
			return encoded[i].key < encoded[j].key
		}
		return encoded[i].value < encoded[j].value
	})
	rawQuery := make([]string, len(encoded))
	for i, pair := range encoded {
		rawQuery[i] = pair.key + "=" + pair.value
	}
	encodedPath := sigv4.EncodePath(path)
	out.URL = &url.URL{
		Scheme:   ep.Scheme,
		Host:     ep.Host,
		Path:     strings.TrimSuffix(ep.Path, "/") + path,
		RawPath:  strings.TrimSuffix(ep.EscapedPath(), "/") + encodedPath,
		RawQuery: strings.Join(rawQuery, "&"),
	}
	out.Host = ep.Host
	payloadHash := info.payloadHash
	if payloadHash == "" {
		payloadHash = "UNSIGNED-PAYLOAD"
	}
	out.Header.Set("X-Amz-Content-Sha256", payloadHash)
	out.Header.Del("Accept-Encoding")

	// Normalize metadata values before signing. Header-name canonicalization by
	// net/http or the AWS signer is handled exactly once after signing succeeds.
	for name, values := range out.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-amz-meta-") {
			for i := range values {
				values[i] = strings.Join(strings.Fields(values[i]), " ")
			}
		}
	}

	if err := p.signer.SignHTTP(out.Context(), p.creds, out, payloadHash, "s3", p.cfg.UpstreamRegion, time.Now()); err != nil {
		p.log.Error("signing failed", "error", err.Error())
		ctx, cancel := context.WithCancel(out.Context())
		cancel()
		*out = *out.WithContext(ctx)
	} else {
		normalizeMetadataHeaderNames(out.Header)
	}
}

type s3Error struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string
	Message   string
	Resource  string
	RequestID string `xml:"RequestId"`
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	// Error responses are best-effort because a disconnected client cannot receive write failures.
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(s3Error{Code: code, Message: msg, Resource: r.URL.Path, RequestID: hex.EncodeToString(id)})
}

// Ready reports whether the proxy can accept requests.
type Ready struct {
	v atomic.Bool
}

// Set updates the readiness state.
func (r *Ready) Set(b bool) { r.v.Store(b) }

// Get returns the current readiness state.
func (r *Ready) Get() bool { return r.v.Load() }

func normalizeMetadataHeaderNames(header http.Header) {
	var staged map[string][]string
	for name, values := range header {
		lower := strings.ToLower(name)
		if name == lower {
			continue
		}
		if !strings.HasPrefix(lower, "x-amz-meta-") {
			continue
		}
		if staged == nil {
			staged = make(map[string][]string)
		}
		delete(header, name)
		staged[lower] = append(staged[lower], values...)
	}
	for lower, values := range staged {
		header[lower] = append(header[lower], values...)
	}
}
