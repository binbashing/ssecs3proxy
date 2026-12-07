//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/binbashing/ssecs3proxy/internal/config"
	"github.com/binbashing/ssecs3proxy/internal/proxy"
	"github.com/stretchr/testify/require"
	testcontainers "github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	_garageImage       = "dxflrs/garage:v2.6.0"
	_garageRegion      = "garage"
	_garageAccessKey   = "GK0123456789abcdef01234567"
	_garageSecretKey   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	_customerKeyBase64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
)

var (
	_garageContainer *testcontainers.DockerContainer
	_proxyServer     *httptest.Server
	_adminServer     *httptest.Server
	_proxyClient     *s3.Client
	_garageDirect    *s3.Client
	_customerKey     []byte
	_logOutput       synchronizedBuffer

	_garageEndpoint string
)

type synchronizedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *synchronizedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *synchronizedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestMain(m *testing.M) {
	os.Exit(runIntegrationTests(m))
}

// runIntegrationTests owns the shared Garage/proxy lifecycle so setup failures
// and test completion both pass through the same cleanup path.
func runIntegrationTests(m *testing.M) int {
	cleanup, err := setupIntegration()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer cleanup()

	code := m.Run()
	logs := _logOutput.String()
	if strings.Contains(logs, _customerKeyBase64) || strings.Contains(logs, _garageSecretKey) {
		fmt.Fprintln(os.Stderr, "proxy logs exposed an integration secret")
		return 1
	}
	return code
}

func setupIntegration() (func(), error) {
	ctx := context.Background()
	var container *testcontainers.DockerContainer
	var proxyHTTP, adminHTTP *httptest.Server
	cleanup := func() {
		if adminHTTP != nil {
			adminHTTP.Close()
		}
		if proxyHTTP != nil {
			proxyHTTP.Close()
		}
		if container != nil {
			if err := testcontainers.TerminateContainer(container, testcontainers.StopTimeout(0)); err != nil {
				fmt.Fprintf(os.Stderr, "terminate Garage container: %v\n", err)
			}
		}
	}

	decodedCustomerKey, err := base64.StdEncoding.DecodeString(_customerKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("decode customer key: %w", err)
	}
	_customerKey = decodedCustomerKey
	customerMD5 := md5.Sum(_customerKey)

	container, err = testcontainers.Run(ctx, _garageImage,
		testcontainers.WithExposedPorts("3900/tcp", "3901/tcp", "3903/tcp"),
		testcontainers.WithEnv(map[string]string{}),
		testcontainers.WithFiles(testcontainers.ContainerFile{
			HostFilePath:      "garage-test.toml",
			ContainerFilePath: "/etc/garage.toml",
			FileMode:          0o644,
		}),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("3900/tcp").WithStartupTimeout(60*time.Second)),
	)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("start Garage container: %w", err)
	}
	if container == nil {
		cleanup()
		return nil, fmt.Errorf("Testcontainers returned no Garage container")
	}
	_garageContainer = container
	if err := initializeGarage(ctx, container); err != nil {
		cleanup()
		return nil, fmt.Errorf("initialize Garage: %w", err)
	}

	host, err := container.Host(ctx)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("resolve Garage host: %w", err)
	}
	port, err := container.MappedPort(ctx, "3900/tcp")
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("resolve Garage S3 port: %w", err)
	}
	_garageEndpoint = "http://" + host + ":" + port.Port()
	garageURL, err := url.Parse(_garageEndpoint)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("parse Garage endpoint: %w", err)
	}

	cfg := &config.Config{
		UpstreamEndpoint:        garageURL,
		UpstreamRegion:          _garageRegion,
		UpstreamAccessKeyID:     _garageAccessKey,
		UpstreamSecretAccessKey: _garageSecretKey,
		Key:                     _customerKey,
		KeyBase64:               _customerKeyBase64,
		KeyMD5:                  base64.StdEncoding.EncodeToString(customerMD5[:]),
		EnableMetrics:           true,
	}
	px := proxy.New(cfg, slog.New(slog.NewTextHandler(&_logOutput, nil)), nil)
	proxyMux := http.NewServeMux()
	proxyMux.Handle("/", px)
	proxyHTTP = httptest.NewServer(proxyMux)
	_proxyServer = proxyHTTP

	adminMux := http.NewServeMux()
	ready := &proxy.Ready{}
	ready.Set(true)
	adminMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	adminMux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Get() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	adminMux.Handle("/metrics", px.Metrics)
	adminHTTP = httptest.NewServer(adminMux)
	_adminServer = adminHTTP
	_proxyClient = newS3Client(proxyHTTP.URL, _garageAccessKey, _garageSecretKey, _garageRegion)
	_garageDirect = newS3Client(_garageEndpoint, _garageAccessKey, _garageSecretKey, _garageRegion)
	return cleanup, nil
}

func initializeGarage(ctx context.Context, ctr *testcontainers.DockerContainer) error {
	var status int
	var statusReader io.Reader
	var err error
	for attempt := 0; attempt < 30; attempt++ {
		status, statusReader, err = ctr.Exec(ctx, []string{"/garage", "status"})
		if err == nil && status == 0 {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return err
	}
	if status != 0 {
		return fmt.Errorf("garage status failed")
	}
	statusBody, err := io.ReadAll(statusReader)
	if err != nil {
		return fmt.Errorf("read Garage status: %w", err)
	}
	match := regexp.MustCompile(`(?m)^([0-9a-f]{16})\s`).FindStringSubmatch(string(statusBody))
	if len(match) != 2 {
		return fmt.Errorf("could not find Garage node ID in status: %s", statusBody)
	}
	commands := [][]string{
		{"/garage", "layout", "assign", "-z", "dc1", "-c", "1G", match[1]},
		{"/garage", "layout", "apply", "--version", "1"},
		{"/garage", "key", "import", "--yes", "-n", "ssecs3proxy", _garageAccessKey, _garageSecretKey},
	}
	for _, command := range commands {
		status, reader, execErr := ctr.Exec(ctx, command)
		if execErr != nil {
			return execErr
		}
		if status != 0 {
			body, readErr := io.ReadAll(reader)
			if readErr != nil {
				return fmt.Errorf("read Garage command %v output: %w", command, readErr)
			}
			return fmt.Errorf("garage command %v failed: %s", command, body)
		}
	}
	return nil
}

func newS3Client(endpoint, accessKey, secretKey, region string) *s3.Client {
	creds := credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")
	return s3.New(s3.Options{
		BaseEndpoint:               aws.String(endpoint),
		Region:                     region,
		Credentials:                aws.NewCredentialsCache(creds),
		UsePathStyle:               true,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
}

func bucketFor(t *testing.T) string {
	name := strings.ToLower(t.Name())
	name = regexp.MustCompile(`[^a-z0-9.-]+`).ReplaceAllString(name, "-")
	name = strings.Trim(name, "-.")
	if len(name) > 50 {
		name = name[:50]
	}
	suffix, err := randomBytes(4)
	require.NoError(t, err)
	return name + "-" + fmt.Sprintf("%x", suffix)
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

func createBucket(t *testing.T) string {
	t.Helper()
	bucket := bucketFor(t)
	ctx := context.Background()
	status, _, execErr := _garageContainer.Exec(ctx, []string{"/garage", "bucket", "create", bucket})
	require.NoError(t, execErr)
	require.Equal(t, 0, status)
	status, _, execErr = _garageContainer.Exec(ctx, []string{"/garage", "bucket", "allow", "--read", "--write", "--owner", bucket, "--key", _garageAccessKey})
	require.NoError(t, execErr)
	require.Equal(t, 0, status)
	return bucket
}

func putBytes(t *testing.T, bucket, key string, body []byte) {
	_, err := _proxyClient.PutObject(context.Background(), &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(key), Body: bytes.NewReader(body)})
	require.NoError(t, err)
}

func getBytes(t *testing.T, bucket, key string) []byte {
	out, err := _proxyClient.GetObject(context.Background(), &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	require.NoError(t, err)
	defer out.Body.Close()
	b, err := io.ReadAll(out.Body)
	require.NoError(t, err)
	return b
}

func directGetWithoutKey(t *testing.T, bucket, key string) error {
	t.Helper()
	out, err := _garageDirect.GetObject(context.Background(), &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	if out != nil && out.Body != nil {
		_ = out.Body.Close()
	}
	return err
}

func directGetWithKey(t *testing.T, bucket, key string) []byte {
	customerMD5 := md5.Sum(_customerKey)
	out, err := _garageDirect.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(key),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(_customerKeyBase64),
		SSECustomerKeyMD5:    aws.String(base64.StdEncoding.EncodeToString(customerMD5[:])),
	})
	require.NoError(t, err)
	defer out.Body.Close()
	b, err := io.ReadAll(out.Body)
	require.NoError(t, err)
	return b
}

func directGetWithCustomerKey(t *testing.T, bucket, key, keyBase64 string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(keyBase64)
	require.NoError(t, err)
	out, err := _garageDirect.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(key),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(keyBase64),
		SSECustomerKeyMD5:    aws.String(base64.StdEncoding.EncodeToString(mustMD5(decoded))),
	})
	require.NoError(t, err)
	defer out.Body.Close()
	body, err := io.ReadAll(out.Body)
	require.NoError(t, err)
	return body
}

func TestPutHeadGetListAndEncryption(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bucket := createBucket(t)
	body := []byte("SSE-C integration round trip")
	putBytes(t, bucket, "roundtrip.txt", body)

	_, err := _proxyClient.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("roundtrip.txt")})
	require.NoError(t, err)
	require.Equal(t, body, getBytes(t, bucket, "roundtrip.txt"))

	list, err := _proxyClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket)})
	require.NoError(t, err)
	require.Len(t, list.Contents, 1)
	require.Error(t, directGetWithoutKey(t, bucket, "roundtrip.txt"))
	require.Equal(t, body, directGetWithKey(t, bucket, "roundtrip.txt"))
}

func TestDirectAndProxySSECParity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bucket := createBucket(t)
	body := []byte("same credentials, same SSE-C key")
	customerMD5 := md5.Sum(_customerKey)

	_, err := _garageDirect.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("direct.txt"), Body: bytes.NewReader(body),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: aws.String(_customerKeyBase64),
		SSECustomerKeyMD5: aws.String(base64.StdEncoding.EncodeToString(customerMD5[:])),
	})
	require.NoError(t, err)
	_, err = _proxyClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("proxy.txt"), Body: bytes.NewReader(body),
	})
	require.NoError(t, err)

	require.Equal(t, body, getBytes(t, bucket, "direct.txt"))
	require.Equal(t, body, directGetWithKey(t, bucket, "proxy.txt"))
	require.Error(t, directGetWithoutKey(t, bucket, "direct.txt"))
	require.Error(t, directGetWithoutKey(t, bucket, "proxy.txt"))
}

func TestBucketLifecycleAndCrossBucketCopy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	deniedBucket := bucketFor(t)
	_, directErr := _garageDirect.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(deniedBucket)})
	_, proxyErr := _proxyClient.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(deniedBucket)})
	require.Error(t, directErr)
	require.Error(t, proxyErr)
	var directAPIError, proxyAPIError smithy.APIError
	require.ErrorAs(t, directErr, &directAPIError)
	require.ErrorAs(t, proxyErr, &proxyAPIError)
	require.Equal(t, directAPIError.ErrorCode(), proxyAPIError.ErrorCode())

	sourceBucket := createBucket(t)
	destinationBucket := createBucket(t)

	buckets, err := _proxyClient.ListBuckets(ctx, &s3.ListBucketsInput{})
	require.NoError(t, err)
	found := map[string]bool{}
	for _, bucket := range buckets.Buckets {
		found[aws.ToString(bucket.Name)] = true
	}
	require.True(t, found[sourceBucket])
	require.True(t, found[destinationBucket])

	body := []byte("cross-bucket copy uses the global key")
	_, err = _proxyClient.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(sourceBucket), Key: aws.String("source.txt"), Body: bytes.NewReader(body),
	})
	require.NoError(t, err)
	_, err = _proxyClient.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket: aws.String(destinationBucket), Key: aws.String("destination.txt"),
		CopySource: aws.String(sourceBucket + "/source.txt"),
	})
	require.NoError(t, err)

	out, err := _proxyClient.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(destinationBucket), Key: aws.String("destination.txt"),
	})
	require.NoError(t, err)
	copied, err := io.ReadAll(out.Body)
	out.Body.Close()
	require.NoError(t, err)
	require.Equal(t, body, copied)
	require.Error(t, directGetWithoutKey(t, destinationBucket, "destination.txt"))
	require.Equal(t, body, directGetWithKey(t, destinationBucket, "destination.txt"))
}

func TestCopyObject(t *testing.T) {
	t.Parallel()
	bucket := createBucket(t)
	body := []byte("copy payload")
	putBytes(t, bucket, "source.txt", body)
	_, err := _proxyClient.CopyObject(context.Background(), &s3.CopyObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("copy.txt"), CopySource: aws.String(bucket + "/source.txt"),
	})
	require.NoError(t, err)
	require.Equal(t, body, getBytes(t, bucket, "copy.txt"))
	require.Error(t, directGetWithoutKey(t, bucket, "copy.txt"))
	require.Equal(t, body, directGetWithKey(t, bucket, "copy.txt"))
}

func TestRangeSpecialPrefixAndMetadata(t *testing.T) {
	t.Parallel()
	bucket := createBucket(t)
	key := "dir with space/a+b (1).txt"
	body := []byte("0123456789abcdefghij")
	_, err := _proxyClient.PutObject(context.Background(), &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(key), Body: bytes.NewReader(body), Metadata: map[string]string{"note": "hello  world"},
	})
	require.NoError(t, err)

	out, err := _proxyClient.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(key), Range: aws.String("bytes=0-9"),
	})
	require.NoError(t, err)
	defer out.Body.Close()
	rangeBody, err := io.ReadAll(out.Body)
	require.NoError(t, err)
	require.Equal(t, []byte("0123456789"), rangeBody)

	head, err := _proxyClient.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	require.NoError(t, err)
	require.Contains(t, head.Metadata, "note")
	require.Equal(t, "hello world", head.Metadata["note"])

	list, err := _proxyClient.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{Bucket: aws.String(bucket), Prefix: aws.String("dir with space/")})
	require.NoError(t, err)
	require.Len(t, list.Contents, 1)
}

func TestBadAuthAndPresignedURL(t *testing.T) {
	t.Parallel()
	bucket := createBucket(t)
	body := []byte("presign payload")
	putBytes(t, bucket, "presigned.txt", body)

	badClient := newS3Client(_proxyServer.URL, _garageAccessKey, "wrong-secret", _garageRegion)
	_, err := badClient.GetObject(context.Background(), &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("presigned.txt")})
	require.Error(t, err)
	var apiErr smithy.APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, "SignatureDoesNotMatch", apiErr.ErrorCode())

	presigner := s3.NewPresignClient(_proxyClient)
	pre, err := presigner.PresignGetObject(context.Background(), &s3.GetObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("presigned.txt"),
	}, func(o *s3.PresignOptions) { o.Expires = time.Minute })
	require.NoError(t, err)
	resp, err := httpGet(pre.URL)
	require.NoError(t, err)
	defer resp.Body.Close()
	presignedBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, body, presignedBody)
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func httpGet(rawURL string) (*http.Response, error) {
	return http.DefaultClient.Get(rawURL)
}

func TestMultipartLifecycle(t *testing.T) {
	t.Parallel()
	bucket := createBucket(t)
	ctx := context.Background()
	created, err := _proxyClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String("multipart.bin")})
	require.NoError(t, err)
	uploadID := created.UploadId

	part1 := bytes.Repeat([]byte{'A'}, 5*1024*1024)
	part2 := []byte("part-two")
	up1, err := _proxyClient.UploadPart(ctx, &s3.UploadPartInput{Bucket: aws.String(bucket), Key: aws.String("multipart.bin"), UploadId: uploadID, PartNumber: aws.Int32(1), Body: bytes.NewReader(part1)})
	require.NoError(t, err)
	up2, err := _proxyClient.UploadPart(ctx, &s3.UploadPartInput{Bucket: aws.String(bucket), Key: aws.String("multipart.bin"), UploadId: uploadID, PartNumber: aws.Int32(2), Body: bytes.NewReader(part2)})
	require.NoError(t, err)

	parts, err := _proxyClient.ListParts(ctx, &s3.ListPartsInput{Bucket: aws.String(bucket), Key: aws.String("multipart.bin"), UploadId: uploadID})
	require.NoError(t, err)
	require.Len(t, parts.Parts, 2)

	_, err = _proxyClient.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("multipart.bin"), UploadId: uploadID,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: up1.ETag}, {PartNumber: aws.Int32(2), ETag: up2.ETag}}},
	})
	require.NoError(t, err)
	want := append(append([]byte{}, part1...), part2...)
	require.Equal(t, want, getBytes(t, bucket, "multipart.bin"))
	require.Error(t, directGetWithoutKey(t, bucket, "multipart.bin"))
	require.Equal(t, want, directGetWithKey(t, bucket, "multipart.bin"))
}

func TestMultipartAbort(t *testing.T) {
	t.Parallel()
	bucket := createBucket(t)
	ctx := context.Background()
	created, err := _proxyClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String("aborted.bin")})
	require.NoError(t, err)
	_, err = _proxyClient.UploadPart(ctx, &s3.UploadPartInput{Bucket: aws.String(bucket), Key: aws.String("aborted.bin"), UploadId: created.UploadId, PartNumber: aws.Int32(1), Body: bytes.NewReader(bytes.Repeat([]byte{'A'}, 5*1024*1024))})
	require.NoError(t, err)
	list, err := _proxyClient.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(bucket)})
	require.NoError(t, err)
	require.NotEmpty(t, list.Uploads)
	_, err = _proxyClient.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String("aborted.bin"), UploadId: created.UploadId})
	require.NoError(t, err)
}

func TestUploadPartCopy(t *testing.T) {
	t.Parallel()
	bucket := createBucket(t)
	ctx := context.Background()
	putBytes(t, bucket, "source.bin", bytes.Repeat([]byte{'B'}, 5*1024*1024))
	created, err := _proxyClient.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String("part-copy.bin")})
	require.NoError(t, err)
	copied, err := _proxyClient.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
		Bucket: aws.String(bucket), Key: aws.String("part-copy.bin"), UploadId: created.UploadId, PartNumber: aws.Int32(1), CopySource: aws.String(bucket + "/source.bin"),
	})
	require.NoError(t, err)
	etag := copied.CopyPartResult.ETag
	_, err = _proxyClient.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("part-copy.bin"), UploadId: created.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: etag}}},
	})
	require.NoError(t, err)
	partCopyBody := bytes.Repeat([]byte{'B'}, 5*1024*1024)
	require.Equal(t, partCopyBody, getBytes(t, bucket, "part-copy.bin"))
	require.Error(t, directGetWithoutKey(t, bucket, "part-copy.bin"))
	require.Equal(t, partCopyBody, directGetWithKey(t, bucket, "part-copy.bin"))
}

func TestClientSSECRejected(t *testing.T) {
	t.Parallel()
	bucket := createBucket(t)
	body := []byte("passthrough payload")
	keyBytes := bytes.Repeat([]byte{'K'}, 32)
	_, err := _proxyClient.PutObject(context.Background(), &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("passthrough.txt"), Body: bytes.NewReader(body),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: aws.String(base64.StdEncoding.EncodeToString(keyBytes)),
		SSECustomerKeyMD5: aws.String(base64.StdEncoding.EncodeToString(mustMD5(keyBytes))),
	})
	require.Error(t, err)
	var apiErr smithy.APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, "InvalidRequest", apiErr.ErrorCode())
}

func TestBatchDeleteSingleDeleteAndMetrics(t *testing.T) {
	t.Parallel()
	bucket := createBucket(t)
	putBytes(t, bucket, "batch-1.txt", []byte("one"))
	putBytes(t, bucket, "batch-2.txt", []byte("two"))
	_, err := _proxyClient.DeleteObjects(context.Background(), &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket), Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: aws.String("batch-1.txt")}, {Key: aws.String("batch-2.txt")}}, Quiet: aws.Bool(true)},
	})
	require.NoError(t, err)
	list, err := _proxyClient.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{Bucket: aws.String(bucket)})
	require.NoError(t, err)
	require.Empty(t, list.Contents)

	putBytes(t, bucket, "single.txt", []byte("single"))
	_, err = _proxyClient.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String("single.txt")})
	require.NoError(t, err)

	_, err = _proxyClient.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("single.txt")})
	require.Error(t, err)
	resp, err := httpGet(_adminServer.URL + "/metrics")
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	metrics := string(b)
	require.Contains(t, metrics, `ssec_injected="true"`)
	require.Contains(t, metrics, `ssec_injected="false"`)
}

func mustMD5(key []byte) []byte {
	sum := md5.Sum(key)
	return sum[:]
}

func TestExistingSSECEnforce(t *testing.T) {
	t.Parallel()
	bucket := createBucket(t)
	customerMD5 := md5.Sum(_customerKey)
	cfg := &config.Config{
		UpstreamEndpoint: mustURL(t, _garageEndpoint), UpstreamRegion: _garageRegion,
		UpstreamAccessKeyID: _garageAccessKey, UpstreamSecretAccessKey: _garageSecretKey,
		Key: _customerKey, KeyBase64: _customerKeyBase64,
		KeyMD5: base64.StdEncoding.EncodeToString(customerMD5[:]),
	}
	enforceServer := httptest.NewServer(proxy.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil))
	defer enforceServer.Close()
	enforceClient := newS3Client(enforceServer.URL, _garageAccessKey, _garageSecretKey, _garageRegion)
	_, err := enforceClient.PutObject(context.Background(), &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("enforce.txt"), Body: bytes.NewReader([]byte("blocked")),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: aws.String(_customerKeyBase64),
		SSECustomerKeyMD5: aws.String(base64.StdEncoding.EncodeToString(customerMD5[:])),
	})
	require.Error(t, err)
	var apiErr smithy.APIError
	require.ErrorAs(t, err, &apiErr)
	require.Contains(t, apiErr.Error(), "InvalidRequest")
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	require.NoError(t, err)
	return u
}

func TestAdminEndpoints(t *testing.T) {
	t.Parallel()
	health, err := httpGet(_adminServer.URL + "/healthz")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, health.StatusCode)
	health.Body.Close()

	ready, err := httpGet(_adminServer.URL + "/readyz")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, ready.StatusCode)
	ready.Body.Close()
}
