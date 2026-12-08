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
		{name: "list buckets", method: "GET", want: ListBuckets},
		{name: "head bucket", method: "HEAD", bucket: "b", want: HeadBucket},
		{name: "list objects", method: "GET", bucket: "b", query: "prefix=a", want: ListObjects},
		{name: "list objects v2", method: "GET", bucket: "b", query: "list-type=2", want: ListObjectsV2},
		{name: "list uploads", method: "GET", bucket: "b", query: "uploads", want: ListMultipartUploads},
		{name: "delete objects", method: "POST", bucket: "b", query: "delete", want: DeleteObjects},
		{name: "bucket location", method: "GET", bucket: "b", query: "location", want: BucketSubresource},
		{name: "bucket location delete rejected", method: "DELETE", bucket: "b", query: "location", want: Unknown},
		{name: "bucket acl delete rejected", method: "DELETE", bucket: "b", query: "acl", want: Unknown},
		{name: "bucket versions put rejected", method: "PUT", bucket: "b", query: "versions", want: Unknown},
		{name: "delete subresource post rejected", method: "PUT", bucket: "b", query: "delete", want: Unknown},
		{name: "uploads post rejected", method: "POST", bucket: "b", query: "uploads", want: Unknown},
		{name: "put object", method: "PUT", bucket: "b", key: "k", want: PutObject, inject: true},
		{name: "get object", method: "GET", bucket: "b", key: "k", query: "versionId=1", want: GetObject, inject: true},
		{name: "head object", method: "HEAD", bucket: "b", key: "k", want: HeadObject, inject: true},
		{name: "copy object", method: "PUT", bucket: "b", key: "k", hdr: copyHdr, want: CopyObject, inject: true, injectCopy: true},
		{name: "create mpu", method: "POST", bucket: "b", key: "k", query: "uploads", want: CreateMultipartUpload, inject: true},
		{name: "upload part", method: "PUT", bucket: "b", key: "k", query: "partNumber=1&uploadId=x", want: UploadPart, inject: true},
		{name: "upload part copy", method: "PUT", bucket: "b", key: "k", query: "partNumber=1&uploadId=x", hdr: copyHdr, want: UploadPartCopy, inject: true, injectCopy: true},
		{name: "partNumber without uploadId is put", method: "PUT", bucket: "b", key: "k", query: "partNumber=1", want: PutObject, inject: true},
		{name: "list parts", method: "GET", bucket: "b", key: "k", query: "uploadId=x", want: ListParts},
		{name: "complete mpu", method: "POST", bucket: "b", key: "k", query: "uploadId=x", want: CompleteMultipartUpload},
		{name: "abort mpu", method: "DELETE", bucket: "b", key: "k", query: "uploadId=x", want: AbortMultipartUpload},
		{name: "delete object", method: "DELETE", bucket: "b", key: "k", want: DeleteObject},
		{name: "object acl", method: "GET", bucket: "b", key: "k", query: "acl", want: ObjectSubresource},
		{name: "object tagging put", method: "PUT", bucket: "b", key: "k", query: "tagging", want: ObjectSubresource},
		{name: "object restore post", method: "POST", bucket: "b", key: "k", query: "restore", want: ObjectSubresource},
		{name: "object restore put rejected", method: "PUT", bucket: "b", key: "k", query: "restore", want: Unknown},
		{name: "object select post", method: "POST", bucket: "b", key: "k", query: "select", want: ObjectSubresource, inject: true},
		{name: "object select get rejected", method: "GET", bucket: "b", key: "k", query: "select", want: Unknown, inject: false},
		{name: "get object attributes", method: "GET", bucket: "b", key: "k", query: "attributes", want: GetObject, inject: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			q, err := url.ParseQuery(tc.query)
			if err != nil {
				t.Fatal(err)
			}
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
	tests := []struct {
		host       string
		path       string
		wantBucket string
		wantKey    string
	}{
		{host: "s3.example.com", path: "/b/k/x", wantBucket: "b", wantKey: "k/x"},
		{host: "s3.example.com:8080", path: "/b", wantBucket: "b"},
		{host: "b.s3.example.com", path: "/k/x", wantBucket: "b", wantKey: "k/x"},
		{host: "b.s3.example.com:443", path: "/", wantBucket: "b"},
		{host: "s3.example.com", path: "/"},
		{host: "other", path: "/b/k", wantBucket: "b", wantKey: "k"},
	}
	for _, tc := range tests {
		bucket, key := SplitBucketKey(tc.host, tc.path, d)
		if bucket != tc.wantBucket || key != tc.wantKey {
			t.Errorf("%v: got %q %q", tc, bucket, key)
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
