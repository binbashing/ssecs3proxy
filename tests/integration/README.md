# Garage integration tests

The integration suite is implemented in Go with `testcontainers-go` and
`aws-sdk-go-v2`. It starts one shared Garage container, initializes it, starts
`ssecs3proxy` in-process, and runs parallel tests against unique buckets.

## Requirements

- Docker
- Go
- Network access to pull `dxflrs/garage:v2.6.0`

## Run

Unit tests only:

```sh
go test ./...
```

Native integration suite:

```sh
cd tests/integration
go test -v -race -tags=integration ./...
```

The files in this directory with the `integration` build tag run only when
`-tags=integration` is supplied.

## Harness

`integration_test.go` owns the shared resources:

- Starts `dxflrs/garage:v2.6.0` with Testcontainers.
- Initializes the Garage layout and integration key.
- Starts the Go proxy with `httptest.NewServer`.
- Creates AWS SDK v2 clients pointing at the proxy.
- Terminates the proxy and Garage container after tests finish.

Tests use `t.Parallel()` and sanitized, random bucket names so they can run
concurrently against the same Garage container.

## Coverage

The suite covers:

- PUT, HEAD, GET, and list operations
- Direct Garage encryption checks
- CopyObject
- Multipart create/upload/list/complete/abort
- UploadPartCopy
- Range and metadata operations
- Special-character keys and prefix listing
- Presigned URLs and bad credentials
- PASSTHROUGH SSE-C keys in the legacy unit fixture
- Managed direct-versus-proxy SSE-C parity
- Managed cross-bucket `CopyObject` and multipart copy with separate keys
- Managed admin authentication, redaction, encrypted persistence, and replica refresh
- ENFORCE SSE-C rejection
- Batch and single-object deletion
- Proxy readiness and metrics
