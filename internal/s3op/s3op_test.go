package s3op

import (
	"net/http"
	"net/url"
	"testing"
)

func TestClassify(t *testing.T) {
	copyHdr := http.Header{"X-Amz-Copy-Source": {"/b/src"}}
	tests := []struct {
		name, method, bucket, key, query string
		hdr                              http.Header
		want                             string
		inject, injectCopy               bool
	}{
		{"list buckets", "GET", "", "", "", nil, ListBuckets, false, false},
		{"head bucket", "HEAD", "b", "", "", nil, HeadBucket, false, false},
		{"list objects", "GET", "b", "", "prefix=a", nil, ListObjects, false, false},
		{"list objects v2", "GET", "b", "", "list-type=2", nil, ListObjectsV2, false, false},
		{"list uploads", "GET", "b", "", "uploads", nil, ListMultipartUploads, false, false},
		{"delete objects", "POST", "b", "", "delete", nil, DeleteObjects, false, false},
		{"bucket location", "GET", "b", "", "location", nil, BucketSubresource, false, false},
		{"put object", "PUT", "b", "k", "", nil, PutObject, true, false},
		{"get object", "GET", "b", "k", "versionId=1", nil, GetObject, true, false},
		{"head object", "HEAD", "b", "k", "", nil, HeadObject, true, false},
		{"copy object", "PUT", "b", "k", "", copyHdr, CopyObject, true, true},
		{"create mpu", "POST", "b", "k", "uploads", nil, CreateMultipartUpload, true, false},
		{"upload part", "PUT", "b", "k", "partNumber=1&uploadId=x", nil, UploadPart, true, false},
		{"upload part copy", "PUT", "b", "k", "partNumber=1&uploadId=x", copyHdr, UploadPartCopy, true, true},
		{"partNumber without uploadId is put", "PUT", "b", "k", "partNumber=1", nil, PutObject, true, false},
		{"list parts", "GET", "b", "k", "uploadId=x", nil, ListParts, false, false},
		{"complete mpu", "POST", "b", "k", "uploadId=x", nil, CompleteMultipartUpload, false, false},
		{"abort mpu", "DELETE", "b", "k", "uploadId=x", nil, AbortMultipartUpload, false, false},
		{"delete object", "DELETE", "b", "k", "", nil, DeleteObject, false, false},
		{"object acl", "GET", "b", "k", "acl", nil, ObjectSubresource, false, false},
		{"object tagging put", "PUT", "b", "k", "tagging", nil, ObjectSubresource, false, false},
		{"get object attributes", "GET", "b", "k", "attributes", nil, GetObject, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			q, _ := url.ParseQuery(tc.query)
			h := tc.hdr
			if h == nil {
				h = http.Header{}
			}
			op := Classify(tc.method, tc.bucket, tc.key, q, h)
			if op.Name != tc.want || op.InjectSSEC != tc.inject || op.InjectCopySource != tc.injectCopy {
				t.Fatalf("got %+v", op)
			}
		})
	}
}

func TestSplitBucketKey(t *testing.T) {
	d := []string{"s3.example.com"}
	tests := []struct{ host, path, b, k string }{
		{"s3.example.com", "/b/k/x", "b", "k/x"},
		{"s3.example.com:8080", "/b", "b", ""},
		{"b.s3.example.com", "/k/x", "b", "k/x"},
		{"b.s3.example.com:443", "/", "b", ""},
		{"s3.example.com", "/", "", ""},
		{"other", "/b/k", "b", "k"},
	}
	for _, tc := range tests {
		b, k := SplitBucketKey(tc.host, tc.path, d)
		if b != tc.b || k != tc.k {
			t.Errorf("%v: got %q %q", tc, b, k)
		}
	}
}

func TestOperationPath(t *testing.T) {
	tests := []struct {
		op   Operation
		want string
	}{
		{Operation{}, "/"},
		{Operation{Bucket: "b"}, "/b"},
		{Operation{Bucket: "b", Key: "k/x"}, "/b/k/x"},
	}
	for _, tc := range tests {
		if got := tc.op.Path(); got != tc.want {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}
}
