// Package s3op classifies S3 requests and decides whether SSE-C applies.
package s3op

import (
	"net/http"
	"net/url"
	"strings"
)

// Operation names.
const (
	ListBuckets             = "ListBuckets"
	HeadBucket              = "HeadBucket"
	CreateBucket            = "CreateBucket"
	DeleteBucket            = "DeleteBucket"
	ListObjects             = "ListObjects"
	ListObjectsV2           = "ListObjectsV2"
	ListMultipartUploads    = "ListMultipartUploads"
	DeleteObjects           = "DeleteObjects"
	BucketSubresource       = "BucketSubresource"
	PutObject               = "PutObject"
	GetObject               = "GetObject"
	HeadObject              = "HeadObject"
	DeleteObject            = "DeleteObject"
	CopyObject              = "CopyObject"
	CreateMultipartUpload   = "CreateMultipartUpload"
	UploadPart              = "UploadPart"
	UploadPartCopy          = "UploadPartCopy"
	ListParts               = "ListParts"
	CompleteMultipartUpload = "CompleteMultipartUpload"
	AbortMultipartUpload    = "AbortMultipartUpload"
	ObjectSubresource       = "ObjectSubresource"
	Unknown                 = "Unknown"
)

// Operation is a classified S3 request.
type Operation struct {
	Name   string
	Bucket string
	Key    string
	// InjectSSEC is true when SSE-C headers must be added.
	InjectSSEC bool
	// InjectCopySource is true when copy-source SSE-C headers must be added too.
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

// objectSubresources are query parameters that turn an object request into a
// metadata operation that must not carry SSE-C headers.
var objectSubresources = []string{"acl", "tagging", "retention", "legal-hold", "attributes", "torrent", "restore", "select"}

// SplitBucketKey extracts bucket and key from the request host and decoded
// path. virtualHostDomains lists base domains for virtual-hosted-style
// addressing (e.g. "s3.example.com").
func SplitBucketKey(host, path string, virtualHostDomains []string) (bucket, key string) {
	h := strings.ToLower(host)
	if i := strings.LastIndex(h, ":"); i >= 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	for _, d := range virtualHostDomains {
		if strings.HasSuffix(h, "."+d) && len(h) > len(d)+1 {
			return strings.TrimSuffix(h, "."+d), strings.TrimPrefix(path, "/")
		}
	}
	p := strings.TrimPrefix(path, "/")
	bucket, key, _ = strings.Cut(p, "/")
	return bucket, key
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
		switch {
		case method == http.MethodPost && has("delete"):
			op.Name = DeleteObjects
		case method == http.MethodGet && has("uploads"):
			op.Name = ListMultipartUploads
		case method == http.MethodGet && q.Get("list-type") == "2":
			op.Name = ListObjectsV2
		case isBucketSub(q):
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

	for _, s := range objectSubresources {
		if has(s) {
			op.Name = ObjectSubresource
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

func isBucketSub(q url.Values) bool {
	for k := range q {
		switch k {
		case "acl", "location", "versioning", "tagging", "policy", "cors", "lifecycle",
			"versions", "encryption", "website", "object-lock", "notification", "logging":
			return true
		}
	}
	return false
}
