// Package sigv4 verifies incoming AWS Signature Version 4 requests
// (Authorization header and presigned URLs) for the S3 service.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	algorithm   = "AWS4-HMAC-SHA256"
	timeFormat  = "20060102T150405Z"
	dateFormat  = "20060102"
	maxSkew     = 15 * time.Minute
	unsignedPay = "UNSIGNED-PAYLOAD"
)

const (
	// CodeAccessDenied indicates that authentication or authorization failed.
	CodeAccessDenied = "AccessDenied"
	// CodeSignatureDoesNotMatch indicates that SigV4 verification failed.
	CodeSignatureDoesNotMatch = "SignatureDoesNotMatch"
	// CodeInvalidAccessKeyID indicates that the request uses an unknown access key.
	CodeInvalidAccessKeyID = "InvalidAccessKeyId"
	// CodeNotImplemented indicates that the request uses an unsupported feature.
	CodeNotImplemented = "NotImplemented"
	// CodeRequestTimeTooSkewed indicates that the request timestamp is outside the allowed window.
	CodeRequestTimeTooSkewed = "RequestTimeTooSkewed"
	// CodeExpiredToken indicates that a presigned request has expired.
	CodeExpiredToken = "ExpiredToken"
)

// Error is a verification failure carrying an S3 error code.
type Error struct {
	// Code is the S3-compatible error code.
	Code string
	// Message describes why verification failed.
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func fail(code, msg string) *Error { return &Error{Code: code, Message: msg} }

// Verifier checks requests against a single credential pair.
type Verifier struct {
	// AccessKeyID is the only client access key accepted by this verifier.
	AccessKeyID string
	// SecretAccessKey is the secret used to derive the SigV4 signing key.
	SecretAccessKey string
	// Now overrides the clock for deterministic verification tests.
	Now func() time.Time
}

// Result describes a successfully verified request.
type Result struct {
	// Presigned indicates authentication used query parameters.
	Presigned bool
	// PayloadHash is the authenticated payload marker or SHA-256 value.
	PayloadHash string
}

// IsPresignParam reports whether the query parameter belongs to a presigned URL.
func IsPresignParam(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), "x-amz-") && _presignParams[strings.ToLower(name)]
}

// IsSSECParam reports whether a query parameter is an SSE-C signing input.
func IsSSECParam(name string) bool {
	lower := strings.ToLower(name)
	return lower == "x-amz-server-side-encryption-customer-algorithm" ||
		lower == "x-amz-server-side-encryption-customer-key" ||
		lower == "x-amz-server-side-encryption-customer-key-md5" ||
		lower == "x-amz-copy-source-server-side-encryption-customer-algorithm" ||
		lower == "x-amz-copy-source-server-side-encryption-customer-key" ||
		lower == "x-amz-copy-source-server-side-encryption-customer-key-md5"
}

var _presignParams = map[string]bool{
	"x-amz-algorithm": true, "x-amz-credential": true, "x-amz-date": true,
	"x-amz-expires": true, "x-amz-signedheaders": true, "x-amz-signature": true,
	"x-amz-security-token": true,
}

// Verify validates the signature of r. The request body is never read; the
// payload hash is taken from X-Amz-Content-Sha256 (which is itself signed).
func (v *Verifier) Verify(r *http.Request) (*Result, error) {
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	q := r.URL.Query()
	var (
		credential, signedHeaders, signature, amzDate string
		presigned                                     bool
		expires                                       time.Duration
	)
	switch {
	case q.Get("X-Amz-Algorithm") != "":
		presigned = true
		if q.Get("X-Amz-Algorithm") != algorithm {
			return nil, fail(CodeAccessDenied, "unsupported signing algorithm")
		}
		credential, signedHeaders = q.Get("X-Amz-Credential"), q.Get("X-Amz-SignedHeaders")
		signature, amzDate = q.Get("X-Amz-Signature"), q.Get("X-Amz-Date")
		secs, err := strconv.Atoi(q.Get("X-Amz-Expires"))
		if err != nil || secs < 1 || secs > 7*24*3600 {
			return nil, fail(CodeAccessDenied, "invalid X-Amz-Expires")
		}
		expires = time.Duration(secs) * time.Second
	case r.Header.Get("Authorization") != "":
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, algorithm+" ") {
			return nil, fail(CodeAccessDenied, "unsupported authorization scheme")
		}
		for _, part := range strings.Split(strings.TrimPrefix(auth, algorithm+" "), ",") {
			k, val, _ := strings.Cut(strings.TrimSpace(part), "=")
			switch k {
			case "Credential":
				credential = val
			case "SignedHeaders":
				signedHeaders = val
			case "Signature":
				signature = val
			}
		}
		amzDate = r.Header.Get("X-Amz-Date")
		if amzDate == "" {
			if d, err := http.ParseTime(r.Header.Get("Date")); err == nil {
				amzDate = d.UTC().Format(timeFormat)
			}
		}
	default:
		return nil, fail(CodeAccessDenied, "missing authentication")
	}
	if credential == "" || signedHeaders == "" || signature == "" || amzDate == "" {
		return nil, fail(CodeAccessDenied, "malformed authentication")
	}

	// Credential = AKID/date/region/service/aws4_request
	cp := strings.Split(credential, "/")
	if len(cp) != 5 || cp[3] != "s3" || cp[4] != "aws4_request" {
		return nil, fail(CodeAccessDenied, "malformed credential scope")
	}
	if !hmac.Equal([]byte(cp[0]), []byte(v.AccessKeyID)) {
		return nil, fail(CodeInvalidAccessKeyID, "unknown access key")
	}
	ts, err := time.Parse(timeFormat, amzDate)
	if err != nil || ts.UTC().Format(dateFormat) != cp[1] {
		return nil, fail(CodeAccessDenied, "invalid request date")
	}
	if presigned {
		if now().Before(ts.Add(-maxSkew)) {
			return nil, fail(CodeRequestTimeTooSkewed, "request not yet valid")
		}
		if now().After(ts.Add(expires)) {
			return nil, fail(CodeExpiredToken, "presigned URL expired")
		}
	} else if d := now().Sub(ts); d > maxSkew || d < -maxSkew {
		return nil, fail(CodeRequestTimeTooSkewed, "request time too skewed")
	}

	payloadHash := unsignedPay
	if !presigned {
		payloadHash = r.Header.Get("X-Amz-Content-Sha256")
		if payloadHash == "" {
			return nil, fail(CodeAccessDenied, "missing x-amz-content-sha256")
		}
		if strings.HasPrefix(payloadHash, "STREAMING-") {
			return nil, fail(CodeNotImplemented, "aws-chunked streaming payloads are not supported; use UNSIGNED-PAYLOAD or a payload hash")
		}
	}

	signed := strings.Split(signedHeaders, ";")
	if err := rejectUnsignedOperationHeaders(r, signed); err != nil {
		return nil, err
	}

	canon, err := canonicalRequest(r, signed, payloadHash, presigned)
	if err != nil {
		return nil, err
	}
	scope := strings.Join(cp[1:], "/")
	sts := algorithm + "\n" + amzDate + "\n" + scope + "\n" + hexSHA(canon)
	key := hmacSHA([]byte("AWS4"+v.SecretAccessKey), cp[1])
	key = hmacSHA(key, cp[2])
	key = hmacSHA(key, cp[3])
	key = hmacSHA(key, cp[4])
	want := hex.EncodeToString(hmacSHA(key, sts))
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(signature))) {
		return nil, fail(CodeSignatureDoesNotMatch, "the request signature does not match")
	}
	return &Result{Presigned: presigned, PayloadHash: payloadHash}, nil
}

func rejectUnsignedOperationHeaders(r *http.Request, signed []string) error {
	signedSet := make(map[string]bool, len(signed))
	for _, name := range signed {
		signedSet[strings.ToLower(strings.TrimSpace(name))] = true
	}
	for name := range r.Header {
		lower := strings.ToLower(name)
		if !strings.HasPrefix(lower, "x-amz-") || lower == "x-amz-trace-id" {
			continue
		}
		if _presignParams[lower] || lower == "x-amz-date" || lower == "x-amz-security-token" || lower == "x-amz-content-sha256" {
			continue
		}
		if !signedSet[lower] {
			return fail(CodeAccessDenied, "unsigned operation-affecting x-amz header: "+name)
		}
	}
	return nil
}

func canonicalRequest(r *http.Request, signed []string, payloadHash string, presigned bool) (string, error) {
	var hb strings.Builder
	hasHost := false
	normalizedSigned := make([]string, len(signed))
	for i, name := range signed {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || (i > 0 && name <= normalizedSigned[i-1]) {
			return "", fail(CodeAccessDenied, "malformed signed headers")
		}
		normalizedSigned[i] = name
		var val string
		if name == "host" {
			hasHost = true
			val = r.Host
		} else {
			vals := r.Header.Values(name)
			if len(vals) == 0 && name == "content-length" && r.ContentLength >= 0 {
				vals = []string{strconv.FormatInt(r.ContentLength, 10)}
			}
			if len(vals) == 0 {
				return "", fail(CodeAccessDenied, "signed header missing: "+name)
			}
			normalizedVals := make([]string, len(vals))
			for j := range vals {
				normalizedVals[j] = strings.Join(strings.Fields(vals[j]), " ")
			}
			val = strings.Join(normalizedVals, ",")
		}
		hb.WriteString(name + ":" + val + "\n")
	}
	if !hasHost {
		return "", fail(CodeAccessDenied, "host must be a signed header")
	}

	var pairs []string
	type encodedPair struct{ key, value string }
	var encoded []encodedPair
	for k, vals := range r.URL.Query() {
		if presigned && strings.EqualFold(k, "X-Amz-Signature") {
			continue
		}
		for _, val := range vals {
			encoded = append(encoded, encodedPair{URIEncode(k, true), URIEncode(val, true)})
		}
	}
	pairs = make([]string, len(encoded))
	// SigV4 orders the encoded parameter name first, then its encoded value.
	sort.Slice(encoded, func(i, j int) bool {
		if encoded[i].key != encoded[j].key {
			return encoded[i].key < encoded[j].key
		}
		return encoded[i].value < encoded[j].value
	})
	for i := range encoded {
		pairs[i] = encoded[i].key + "=" + encoded[i].value
	}

	// URL.Path is decoded; EscapedPath preserves encoded slashes and other escapes.
	path := canonicalURI(r.URL.EscapedPath())
	return strings.Join([]string{
		r.Method,
		path,
		strings.Join(pairs, "&"),
		hb.String(),
		strings.Join(normalizedSigned, ";"),
		payloadHash,
	}, "\n"), nil
}

func canonicalURI(escapedPath string) string {
	if escapedPath == "" {
		return "/"
	}
	const upperHex = "0123456789ABCDEF"
	var result strings.Builder
	for i := 0; i < len(escapedPath); i++ {
		c := escapedPath[i]
		if c == '%' && i+2 < len(escapedPath) {
			hi, hiOK := hexDigit(escapedPath[i+1])
			lo, loOK := hexDigit(escapedPath[i+2])
			if hiOK && loOK {
				result.WriteByte('%')
				result.WriteByte(upperHex[hi])
				result.WriteByte(upperHex[lo])
				i += 2
				continue
			}
		}
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~', c == '/':
			result.WriteByte(c)
		default:
			result.WriteByte('%')
			result.WriteByte(upperHex[c>>4])
			result.WriteByte(upperHex[c&15])
		}
	}
	return result.String()
}

func hexDigit(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	default:
		return 0, false
	}
}

// EncodePath URI-encodes each segment of a decoded path using S3 rules.
func EncodePath(p string) string { return URIEncode(p, false) }

// URIEncode percent-encodes s per SigV4 rules. Slashes are kept unless encodeSlash.
func URIEncode(s string, encodeSlash bool) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexUpper[c>>4])
			b.WriteByte(hexUpper[c&15])
		}
	}
	return b.String()
}

func hmacSHA(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func hexSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// StripPresign returns q without presigned-URL parameters.
func StripPresign(q url.Values) url.Values {
	out := url.Values{}
	for k, v := range q {
		if !IsPresignParam(k) && !IsSSECParam(k) {
			out[k] = v
		}
	}
	return out
}
