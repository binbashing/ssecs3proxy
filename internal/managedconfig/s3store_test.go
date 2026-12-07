package managedconfig

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type fakeS3Client struct {
	body         []byte
	etag         string
	getInput     *s3.GetObjectInput
	headInput    *s3.HeadObjectInput
	putInput     *s3.PutObjectInput
	getOutput    *s3.GetObjectOutput
	putOutput    *s3.PutObjectOutput
	operation    string
	operationErr error
}

func (f *fakeS3Client) GetObject(_ context.Context, input *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.getInput = input
	if f.operation == "get" && f.operationErr != nil {
		return nil, f.operationErr
	}
	if f.getOutput != nil {
		return f.getOutput, nil
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(f.body)), ETag: aws.String(f.etag)}, nil
}

func (f *fakeS3Client) HeadObject(_ context.Context, input *s3.HeadObjectInput, _ ...func(*s3.Options)) (*s3.HeadObjectOutput, error) {
	f.headInput = input
	if f.operation == "head" && f.operationErr != nil {
		return nil, f.operationErr
	}
	return &s3.HeadObjectOutput{ETag: aws.String(f.etag)}, nil
}

func (f *fakeS3Client) PutObject(_ context.Context, input *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	f.putInput = input
	if f.operation == "put" && f.operationErr != nil {
		return nil, f.operationErr
	}
	if f.putOutput != nil {
		return f.putOutput, nil
	}
	return &s3.PutObjectOutput{ETag: aws.String(f.etag)}, nil
}

func TestS3ObjectStoreOperations(t *testing.T) {
	client := &fakeS3Client{body: []byte(`{"version":1}`), etag: `"etag-1"`}
	store := NewS3ObjectStore(client, "config-bucket", "managed.json")

	body, etag, err := store.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `{"version":1}` || etag != `"etag-1"` {
		t.Fatalf("Get = %q, %q", body, etag)
	}
	if aws.ToString(client.getInput.Bucket) != "config-bucket" || aws.ToString(client.getInput.Key) != "managed.json" {
		t.Fatalf("unexpected GetObject input: %+v", client.getInput)
	}

	headETag, err := store.ETag(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if headETag != `"etag-1"` {
		t.Fatalf("ETag = %q", headETag)
	}

	putETag, err := store.Put(context.Background(), []byte(`{}`), `"etag-1"`)
	if err != nil {
		t.Fatal(err)
	}
	if putETag != `"etag-1"` || aws.ToString(client.putInput.IfMatch) != `"etag-1"` {
		t.Fatalf("conditional PUT mismatch: etag=%q input=%+v", putETag, client.putInput)
	}
	if client.putInput.IfNoneMatch != nil {
		t.Fatal("replacement PUT unexpectedly set If-None-Match")
	}
	storedBody, err := io.ReadAll(client.putInput.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(storedBody) != `{}` {
		t.Fatalf("PUT body = %q", storedBody)
	}
}

func TestS3ObjectStoreInitialPutUsesIfNoneMatch(t *testing.T) {
	client := &fakeS3Client{etag: `"etag-1"`}
	store := NewS3ObjectStore(client, "config-bucket", "managed.json")
	if _, err := store.Put(context.Background(), []byte(`{}`), ""); err != nil {
		t.Fatal(err)
	}
	if aws.ToString(client.putInput.IfNoneMatch) != "*" || client.putInput.IfMatch != nil {
		t.Fatalf("initial PUT conditions = %+v", client.putInput)
	}
}

func TestS3ObjectStoreRejectsOversizedDocument(t *testing.T) {
	client := &fakeS3Client{body: bytes.Repeat([]byte{'x'}, maxDocumentSize+1)}
	store := NewS3ObjectStore(client, "config-bucket", "managed.json")
	if _, _, err := store.Get(context.Background()); err == nil {
		t.Fatal("expected oversized document error")
	}
}
