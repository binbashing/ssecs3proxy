// Package s3op classifies S3 requests and decides whether SSE-C applies.
package s3op

import (
	"net/http"
	"net/url"
	"strings"
)

const (
	// ListBuckets is the operation that lists all buckets.
	ListBuckets = "ListBuckets"
	// HeadBucket is the operation that retrieves bucket metadata.
	HeadBucket = "HeadBucket"
	// CreateBucket is the operation that creates a bucket.
	CreateBucket = "CreateBucket"
	// DeleteBucket is the operation that deletes a bucket.
	DeleteBucket = "DeleteBucket"
	// ListObjects is the legacy operation that lists bucket objects.
	ListObjects = "ListObjects"
	// ListObjectsV2 is the current operation that lists bucket objects.
	ListObjectsV2 = "ListObjectsV2"
	// ListMultipartUploads lists active multipart uploads in a bucket.
	ListMultipartUploads = "ListMultipartUploads"
	// DeleteObjects deletes multiple objects in one request.
	DeleteObjects = "DeleteObjects"
	// BucketSubresource identifies operations on bucket configuration.
	BucketSubresource = "BucketSubresource"
	// PutObject stores a new object.
	PutObject = "PutObject"
	// GetObject retrieves an object.
	GetObject = "GetObject"
	// HeadObject retrieves object metadata without its body.
	HeadObject = "HeadObject"
	// DeleteObject deletes one object.
	DeleteObject = "DeleteObject"
	// CopyObject copies an existing object to a destination key.
	CopyObject = "CopyObject"
	// CreateMultipartUpload starts a multipart upload.
	CreateMultipartUpload = "CreateMultipartUpload"
	// UploadPart uploads one part of a multipart upload.
	UploadPart = "UploadPart"
	// UploadPartCopy copies a source object range as a multipart part.
	UploadPartCopy = "UploadPartCopy"
	// ListParts lists uploaded parts for a multipart upload.
	ListParts = "ListParts"
	// CompleteMultipartUpload completes a multipart upload.
	CompleteMultipartUpload = "CompleteMultipartUpload"
	// AbortMultipartUpload cancels a multipart upload.
	AbortMultipartUpload = "AbortMultipartUpload"
	// ObjectSubresource identifies operations on object configuration or metadata.
	ObjectSubresource = "ObjectSubresource"
	// Unknown identifies an unclassified S3 operation.
	Unknown = "Unknown"
)

// Operation is a classified S3 request.
type Operation struct {
	// Name is the classified S3 operation name.
	Name string
	// Bucket is the request bucket, if present.
	Bucket string
	// Key is the request object key, if present.
	Key string
	// InjectSSEC indicates that destination SSE-C headers are required.
	InjectSSEC bool
	// InjectCopySource indicates that copy-source SSE-C headers are required.
	InjectCopySource bool
}

// Path returns the path-style path ("/bucket/key") for the operation.
func (o Operation) Path() string {
	switch {
	case o.Bucket == "":
		return "/"
	case o.Key == "":
		return "/" + o.Bucket
	}
	return "/" + o.Bucket + "/" + o.Key
}

// SplitBucketKey extracts bucket and key from the request host and decoded
// path. virtualHostDomains lists base domains for virtual-hosted-style
// addressing (e.g. "s3.example.com").
func SplitBucketKey(host, path string, virtualHostDomains []string) (bucket, key string) {
	h := strings.ToLower(host)
	if i := strings.LastIndex(h, ":"); i >= 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	for _, domain := range virtualHostDomains {
		if strings.HasSuffix(h, "."+domain) && len(h) > len(domain)+1 {
			return strings.TrimSuffix(h, "."+domain), strings.TrimPrefix(path, "/")
		}
	}
	p := strings.TrimPrefix(path, "/")
	bucket, key, _ = strings.Cut(p, "/")
	return bucket, key
}

var objectSubresourceMethods = map[string]map[string]bool{
	"acl":        {http.MethodGet: true, http.MethodPut: true},
	"tagging":    {http.MethodGet: true, http.MethodPut: true, http.MethodDelete: true},
	"retention":  {http.MethodGet: true, http.MethodPut: true},
	"legal-hold": {http.MethodGet: true, http.MethodPut: true},
	"torrent":    {http.MethodGet: true},
	"restore":    {http.MethodPost: true},
	"select":     {http.MethodPost: true},
}

var bucketSubresourceMethods = map[string]map[string]bool{
	"acl":          {http.MethodGet: true, http.MethodPut: true},
	"location":     {http.MethodGet: true},
	"versioning":   {http.MethodGet: true, http.MethodPut: true},
	"tagging":      {http.MethodGet: true, http.MethodPut: true, http.MethodDelete: true},
	"policy":       {http.MethodGet: true, http.MethodPut: true, http.MethodDelete: true},
	"cors":         {http.MethodGet: true, http.MethodPut: true, http.MethodDelete: true},
	"lifecycle":    {http.MethodGet: true, http.MethodPut: true, http.MethodDelete: true},
	"versions":     {http.MethodGet: true},
	"encryption":   {http.MethodGet: true, http.MethodPut: true, http.MethodDelete: true},
	"website":      {http.MethodGet: true, http.MethodPut: true, http.MethodDelete: true},
	"object-lock":  {http.MethodGet: true, http.MethodPut: true},
	"notification": {http.MethodGet: true, http.MethodPut: true},
	"logging":      {http.MethodGet: true, http.MethodPut: true},
}

// Classify determines the operation for a request. hdr is used only to
// detect copy requests via x-amz-copy-source.
func Classify(method, bucket, key string, q url.Values, hdr http.Header) Operation {
	op := Operation{Name: Unknown, Bucket: bucket, Key: key}
	has := func(k string) bool { _, ok := q[k]; return ok }

	if bucket == "" {
		if method == http.MethodGet {
			op.Name = ListBuckets
		}
		return op
	}

	if key == "" {
		if hasPresentSubresource(q, bucketSubresourceMethods) && !hasAllowedSubresource(method, q, bucketSubresourceMethods) {
			return op
		}
		if (has("delete") && method != http.MethodPost) ||
			(has("uploads") && method != http.MethodGet) ||
			(has("list-type") && method != http.MethodGet) {
			return op
		}
		switch {
		case method == http.MethodPost && has("delete"):
			op.Name = DeleteObjects
		case method == http.MethodGet && has("uploads"):
			op.Name = ListMultipartUploads
		case method == http.MethodGet && q.Get("list-type") == "2":
			op.Name = ListObjectsV2
		case hasAllowedSubresource(method, q, bucketSubresourceMethods):
			op.Name = BucketSubresource
		case method == http.MethodGet:
			op.Name = ListObjects
		case method == http.MethodHead:
			op.Name = HeadBucket
		case method == http.MethodPut:
			op.Name = CreateBucket
		case method == http.MethodDelete:
			op.Name = DeleteBucket
		}
		return op
	}

	if hasAllowedSubresource(method, q, objectSubresourceMethods) {
		op.Name = ObjectSubresource
		if method == http.MethodPost && has("select") {
			op.InjectSSEC = true
		}
		return op
	}
	for subresource := range objectSubresourceMethods {
		if has(subresource) {
			return op
		}
	}
	isCopy := hdr.Get("X-Amz-Copy-Source") != ""
	switch method {
	case http.MethodGet:
		if has("uploadId") {
			op.Name = ListParts
		} else {
			op.Name, op.InjectSSEC = GetObject, true
		}
	case http.MethodHead:
		op.Name, op.InjectSSEC = HeadObject, true
	case http.MethodPut:
		switch {
		case has("partNumber") && has("uploadId") && isCopy:
			op.Name, op.InjectSSEC, op.InjectCopySource = UploadPartCopy, true, true
		case has("partNumber") && has("uploadId"):
			op.Name, op.InjectSSEC = UploadPart, true
		case isCopy:
			op.Name, op.InjectSSEC, op.InjectCopySource = CopyObject, true, true
		default:
			op.Name, op.InjectSSEC = PutObject, true
		}
	case http.MethodPost:
		switch {
		case has("uploads"):
			op.Name, op.InjectSSEC = CreateMultipartUpload, true
		case has("uploadId"):
			op.Name = CompleteMultipartUpload
		}
	case http.MethodDelete:
		if has("uploadId") {
			op.Name = AbortMultipartUpload
		} else {
			op.Name = DeleteObject
		}
	}
	return op
}

func hasAllowedSubresource(method string, query url.Values, allowed map[string]map[string]bool) bool {
	for subresource, methods := range allowed {
		if _, present := query[subresource]; present && methods[method] {
			return true
		}
	}
	return false
}

func hasPresentSubresource(query url.Values, allowed map[string]map[string]bool) bool {
	for subresource := range allowed {
		if _, present := query[subresource]; present {
			return true
		}
	}
	return false
}
