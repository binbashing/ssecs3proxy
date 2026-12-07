package managedconfig

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

const maxAdminRequestSize = 64 << 10

// Admin serves authenticated managed-bucket configuration operations.
type Admin struct {
	manager *Manager
	token   []byte
}

// NewAdmin builds an authenticated admin API handler.
func NewAdmin(manager *Manager, token string) (*Admin, error) {
	if manager == nil {
		return nil, errors.New("managed configuration manager is required")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("admin bearer token is required")
	}
	return &Admin{manager: manager, token: []byte(token)}, nil
}

// ServeHTTP authenticates and dispatches admin configuration requests.
func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !a.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer`)
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if r.URL.Path == "/admin/v1/config/reload" {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		a.reload(w, r)
		return
	}
	if r.URL.Path == "/admin/v1/buckets" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		a.list(w)
		return
	}
	const prefix = "/admin/v1/buckets/"
	if !strings.HasPrefix(r.URL.Path, prefix) || strings.TrimPrefix(r.URL.Path, prefix) == "" || strings.Contains(strings.TrimPrefix(r.URL.Path, prefix), "/") {
		http.NotFound(w, r)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, prefix)
	switch r.Method {
	case http.MethodPut:
		a.putBucket(w, r, name)
	case http.MethodDelete:
		a.deleteBucket(w, r, name)
	default:
		methodNotAllowed(w, http.MethodPut, http.MethodDelete)
	}
}

func (a *Admin) authorized(r *http.Request) bool {
	const prefix = "Bearer "
	authorization := r.Header.Get("Authorization")
	if len(authorization) <= len(prefix) || !strings.HasPrefix(authorization, prefix) {
		return false
	}
	provided := []byte(authorization[len(prefix):])
	return len(provided) == len(a.token) && subtle.ConstantTimeCompare(provided, a.token) == 1
}

func (a *Admin) list(w http.ResponseWriter) {
	document, etag := a.manager.Current()
	buckets := make([]redactedBucket, len(document.Buckets))
	for i, bucket := range document.Buckets {
		buckets[i] = redactBucket(bucket)
	}
	writeJSON(w, http.StatusOK, bucketListResponse{ETag: etag, Buckets: buckets})
}

func (a *Admin) putBucket(w http.ResponseWriter, r *http.Request, name string) {
	var bucket Bucket
	if err := decodeAdminJSON(w, r, &bucket); err != nil {
		writeAdminError(w, err.status, err.message)
		return
	}
	if bucket.Name == "" {
		bucket.Name = name
	}
	if bucket.Name != name {
		writeAdminError(w, http.StatusBadRequest, "bucket name in URL and JSON must match")
		return
	}

	updated := false
	newETag, err := a.manager.Mutate(r.Context(), func(document Document) (Document, error) {
		document.Version = CurrentVersion
		for i := range document.Buckets {
			if document.Buckets[i].Name == name {
				document.Buckets[i] = bucket
				updated = true
				return document, nil
			}
		}
		document.Buckets = append(document.Buckets, bucket)
		return document, nil
	})
	if err != nil {
		writeManagerError(w, err)
		return
	}
	status := http.StatusCreated
	if updated {
		status = http.StatusOK
	}
	writeJSON(w, status, bucketResponse{ETag: newETag, Bucket: redactBucket(bucket)})
}

func (a *Admin) deleteBucket(w http.ResponseWriter, r *http.Request, name string) {
	_, err := a.manager.Mutate(r.Context(), func(document Document) (Document, error) {
		for i := range document.Buckets {
			if document.Buckets[i].Name != name {
				continue
			}
			if len(document.Buckets) == 1 {
				return Document{}, errLastManagedBucket
			}
			document.Buckets = append(document.Buckets[:i], document.Buckets[i+1:]...)
			return document, nil
		}
		return Document{}, errManagedBucketNotFound
	})
	if err != nil {
		switch {
		case errors.Is(err, errManagedBucketNotFound):
			writeAdminError(w, http.StatusNotFound, "bucket not found")
		case errors.Is(err, errLastManagedBucket):
			writeAdminError(w, http.StatusConflict, "the managed configuration must retain at least one bucket")
		default:
			writeManagerError(w, err)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Admin) reload(w http.ResponseWriter, r *http.Request) {
	changed, err := a.manager.Refresh(r.Context())
	if err != nil {
		writeManagerError(w, err)
		return
	}
	_, etag := a.manager.Current()
	writeJSON(w, http.StatusOK, reloadResponse{Changed: changed, ETag: etag})
}

type redactedBucket struct {
	Name             string `json:"name"`
	UpstreamEndpoint string `json:"upstream_endpoint"`
	UpstreamBucket   string `json:"upstream_bucket"`
	Region           string `json:"region"`
	AccessKeyID      string `json:"access_key_id"`
}

type bucketListResponse struct {
	ETag    string           `json:"etag"`
	Buckets []redactedBucket `json:"buckets"`
}

type bucketResponse struct {
	ETag   string         `json:"etag"`
	Bucket redactedBucket `json:"bucket"`
}

type reloadResponse struct {
	Changed bool   `json:"changed"`
	ETag    string `json:"etag"`
}

func redactBucket(bucket Bucket) redactedBucket {
	return redactedBucket{
		Name:             bucket.Name,
		UpstreamEndpoint: bucket.UpstreamEndpoint,
		UpstreamBucket:   bucket.UpstreamBucket,
		Region:           bucket.Region,
		AccessKeyID:      bucket.AccessKeyID,
	}
}

type requestError struct {
	status  int
	message string
}

func decodeAdminJSON(w http.ResponseWriter, r *http.Request, target any) *requestError {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestSize)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			return &requestError{status: http.StatusRequestEntityTooLarge, message: "request body is too large"}
		}
		return &requestError{status: http.StatusBadRequest, message: "invalid JSON request"}
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return &requestError{status: http.StatusBadRequest, message: "invalid JSON request"}
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return &requestError{status: http.StatusBadRequest, message: "request must contain one JSON value"}
	}
	return nil
}

func writeManagerError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrConflict):
		writeAdminError(w, http.StatusConflict, "configuration changed; retry the request")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeAdminError(w, http.StatusRequestTimeout, "request canceled")
	default:
		writeAdminError(w, http.StatusBadRequest, "invalid managed bucket configuration")
	}
}

func methodNotAllowed(w http.ResponseWriter, allowed ...string) {
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func writeAdminError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{Error: message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

var (
	errManagedBucketNotFound = errors.New("managed bucket not found")
	errLastManagedBucket     = errors.New("cannot remove the last managed bucket")
)
