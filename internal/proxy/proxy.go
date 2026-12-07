// Package proxy implements the SSE-C injecting, re-signing S3 reverse proxy.
package proxy

import (
	"context"
	"crypto/md5" //nolint:gosec // MD5 is mandated by the S3 SSE-C protocol.
	"crypto/rand"
	"encoding/base64"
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
	"github.com/binbashing/ssecs3proxy/internal/managedconfig"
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
	route        route
	copyRoute    route
	presign      bool
	injected     bool
	destInjected bool
	copyInjected bool
	copySource   string
	payloadHash  string
}

type route struct {
	endpoint       *url.URL
	upstreamBucket string
	region         string
	accessKeyID    string
	secretKey      string
	keyBase64      string
	keyMD5         string
}

// BucketConfigSource provides a current managed-bucket snapshot.
type BucketConfigSource interface {
	Current() (managedconfig.Document, string)
}

// Proxy is the S3 handler.
type Proxy struct {
	cfg      *config.Config
	buckets  BucketConfigSource
	managed  bool
	domains  []string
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
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.DisableCompression = true
		transport = t
	}
	p := &Proxy{
		cfg: cfg, log: log,
		verifier: &sigv4.Verifier{AccessKeyID: cfg.ProxyAccessKeyID, SecretAccessKey: cfg.ProxySecretAccessKey},
		signer: v4.NewSigner(func(o *v4.SignerOptions) {
			o.DisableURIPathEscaping = true
		}),
		creds:   aws.Credentials{AccessKeyID: cfg.UpstreamAccessKeyID, SecretAccessKey: cfg.UpstreamSecretAccessKey},
		Metrics: NewMetrics(),
	}
	p.initReverseProxy(transport)
	return p
}

// NewManaged builds a proxy that selects credentials and SSE-C keys per client-facing bucket.
func NewManaged(source BucketConfigSource, virtualHostDomains []string, log *slog.Logger, transport http.RoundTripper) *Proxy {
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.DisableCompression = true
		transport = t
	}
	p := &Proxy{
		buckets: source,
		managed: true,
		domains: append([]string(nil), virtualHostDomains...),
		log:     log,
		signer:  v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }),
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
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w := &statusWriter{ResponseWriter: rw}
	info := &reqInfo{}
	p.handle(w, r, info)
	if w.status == 0 {
		w.status = http.StatusOK
	}
	dur := time.Since(start)
	p.Metrics.observe(info.op.Name, w.status, info.injected, dur)
	p.log.Info("request",
		"operation", info.op.Name, "bucket", info.op.Bucket, "key", info.op.Key,
		"status", w.status, "latency_ms", dur.Milliseconds(), "ssec_injected", info.injected)
}

func (p *Proxy) handle(w *statusWriter, r *http.Request, info *reqInfo) {
	// Classify before authentication so rejected requests retain operation context in logs.
	domains := p.domains
	if !p.managed {
		domains = p.cfg.VirtualHostDomains
	}
	bucket, key := s3op.SplitBucketKey(r.Host, r.URL.Path, domains)
	info.op = s3op.Classify(r.Method, bucket, key, r.URL.Query(), r.Header)
	if p.managed {
		if hasSSECHeaders(r.Header) {
			writeError(w, r, http.StatusBadRequest, "InvalidRequest",
				"client-supplied SSE-C headers are not allowed")
			return
		}
		if info.op.Name == s3op.Unknown {
			writeError(w, r, http.StatusNotImplemented, "NotImplemented", "operation is not supported")
			return
		}
		if bucket == "" {
			writeError(w, r, http.StatusNotImplemented, "NotImplemented", "bucket-scoped configuration is required")
			return
		}
		selected, ok := p.route(bucket)
		if !ok {
			writeError(w, r, http.StatusNotFound, "NoSuchBucket", "managed bucket is not configured")
			return
		}
		info.route = selected
		if info.op.InjectCopySource {
			copyRoute, copySource, copyErr := p.copyRoute(r.Header.Get("X-Amz-Copy-Source"))
			if copyErr != nil {
				writeError(w, r, http.StatusBadRequest, "InvalidRequest", copyErr.Error())
				return
			}
			if !sameUpstreamIdentity(info.route, copyRoute) {
				writeError(w, r, http.StatusBadRequest, "InvalidRequest",
					"copy source and destination must use the same upstream endpoint and credentials")
				return
			}
			info.copyRoute = copyRoute
			info.copySource = copySource
		}
	}

	verifier := p.verifier
	if p.managed {
		verifier = &sigv4.Verifier{AccessKeyID: info.route.accessKeyID, SecretAccessKey: info.route.secretKey}
	}
	res, err := verifier.Verify(r)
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

	if info.op.InjectSSEC {
		destinationPresent := r.Header.Get(hAlgo) != "" || r.Header.Get(hKey) != "" || r.Header.Get(hKeyMD5) != ""
		if destinationPresent && (p.managed || p.cfg.ExistingSSECMode == config.ModeEnforce) {
			writeError(w, r, http.StatusBadRequest, "InvalidRequest",
				"client-supplied SSE-C headers are not allowed")
			return
		}
		if !destinationPresent {
			info.destInjected = true
		}

		if info.op.InjectCopySource {
			copyPresent := r.Header.Get(hCopyAlgo) != "" || r.Header.Get(hCopyKey) != "" || r.Header.Get(hCopyKeyMD5) != ""
			if copyPresent && (p.managed || p.cfg.ExistingSSECMode == config.ModeEnforce) {
				writeError(w, r, http.StatusBadRequest, "InvalidRequest",
					"client-supplied SSE-C headers are not allowed")
				return
			}
			if !copyPresent {
				info.copyInjected = true
			}
		}
		info.injected = info.destInjected || info.copyInjected
	}
	p.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, info)))
}

func (p *Proxy) route(bucket string) (route, bool) {
	if p.buckets == nil {
		return route{}, false
	}
	document, _ := p.buckets.Current()
	for _, configured := range document.Buckets {
		if configured.Name != bucket {
			continue
		}
		endpoint, err := url.Parse(configured.UpstreamEndpoint)
		if err != nil || endpoint.Host == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") {
			return route{}, false
		}
		key, err := base64.StdEncoding.DecodeString(configured.SSECustomerKeyBase64)
		if err != nil || len(key) != 32 {
			return route{}, false
		}
		digest := md5.Sum(key) //nolint:gosec // MD5 is required by the S3 SSE-C protocol.
		return route{
			endpoint:       endpoint,
			upstreamBucket: configured.UpstreamBucket,
			region:         configured.Region,
			accessKeyID:    configured.AccessKeyID,
			secretKey:      configured.SecretAccessKey,
			keyBase64:      configured.SSECustomerKeyBase64,
			keyMD5:         base64.StdEncoding.EncodeToString(digest[:]),
		}, true
	}
	return route{}, false
}

func (p *Proxy) copyRoute(header string) (route, string, error) {
	if header == "" {
		return route{}, "", errors.New("copy source is required")
	}
	pathAndQuery := strings.TrimPrefix(header, "/")
	path, query, _ := strings.Cut(pathAndQuery, "?")
	sourceBucket, sourceKey, found := strings.Cut(path, "/")
	if !found || sourceBucket == "" || sourceKey == "" {
		return route{}, "", errors.New("copy source must contain a managed bucket and key")
	}
	decodedBucket, err := url.PathUnescape(sourceBucket)
	if err != nil {
		return route{}, "", errors.New("copy source bucket is not valid URL encoding")
	}
	selected, ok := p.route(decodedBucket)
	if !ok {
		return route{}, "", errors.New("copy source bucket is not configured")
	}
	rewritten := "/" + selected.upstreamBucket + "/" + sourceKey
	if query != "" {
		rewritten += "?" + query
	}
	return selected, rewritten, nil
}

func sameUpstreamIdentity(destination, source route) bool {
	if destination.region != source.region || destination.accessKeyID != source.accessKeyID || destination.secretKey != source.secretKey {
		return false
	}
	return destination.endpoint.Scheme == source.endpoint.Scheme &&
		destination.endpoint.Host == source.endpoint.Host &&
		strings.TrimSuffix(destination.endpoint.Path, "/") == strings.TrimSuffix(source.endpoint.Path, "/")
}

func hasSSECHeaders(header http.Header) bool {
	for _, name := range []string{hAlgo, hKey, hKeyMD5, hCopyAlgo, hCopyKey, hCopyKeyMD5} {
		if header.Get(name) != "" {
			return true
		}
	}
	return false
}

func (p *Proxy) rewrite(pr *httputil.ProxyRequest) {
	// The inbound signature is verified before this hook; the upstream request is signed anew.
	info := pr.In.Context().Value(ctxKey{}).(*reqInfo)
	out := pr.Out
	var (
		ep                *url.URL
		region, keyBase64 string
		keyMD5            string
		credentials       aws.Credentials
	)
	if p.managed {
		ep = info.route.endpoint
		region = info.route.region
		credentials = aws.Credentials{AccessKeyID: info.route.accessKeyID, SecretAccessKey: info.route.secretKey}
		keyBase64, keyMD5 = info.route.keyBase64, info.route.keyMD5
	} else {
		ep = p.cfg.UpstreamEndpoint
		region = p.cfg.UpstreamRegion
		credentials = p.creds
		keyBase64, keyMD5 = p.cfg.KeyBase64, p.cfg.KeyMD5
	}

	for _, h := range []string{"Authorization", "X-Amz-Date", "X-Amz-Content-Sha256", "X-Amz-Security-Token", "Date"} {
		out.Header.Del(h)
	}
	if info.destInjected {
		out.Header.Set(hAlgo, "AES256")
		out.Header.Set(hKey, keyBase64)
		out.Header.Set(hKeyMD5, keyMD5)
	}
	if info.copyInjected {
		out.Header.Set(hCopyAlgo, "AES256")
		if p.managed {
			out.Header.Set(hCopyKey, info.copyRoute.keyBase64)
			out.Header.Set(hCopyKeyMD5, info.copyRoute.keyMD5)
			out.Header.Set("X-Amz-Copy-Source", info.copySource)
		} else {
			out.Header.Set(hCopyKey, keyBase64)
			out.Header.Set(hCopyKeyMD5, keyMD5)
		}
	}

	path := info.op.Path()
	if p.managed {
		path = strings.TrimPrefix(path, "/"+info.op.Bucket)
		path = "/" + info.route.upstreamBucket + path
	}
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

	// Garage and aws-sdk-go-v2 disagree on repeated whitespace in
	// canonicalized x-amz-meta-* values. Normalize the outbound clone (not pr.In)
	// so the upstream signature and on-wire value match SigV4 canonicalization.
	for name, values := range out.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-amz-meta-") {
			for i := range values {
				values[i] = strings.Join(strings.Fields(values[i]), " ")
			}
			out.Header[name] = values
		}
	}

	if err := p.signer.SignHTTP(out.Context(), credentials, out, payloadHash, "s3", region, time.Now()); err != nil {
		p.log.Error("signing failed", "error", err.Error())
		ctx, cancel := context.WithCancel(out.Context())
		cancel()
		*out = *out.WithContext(ctx)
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
