# ssecs3proxy

A lightweight S3 reverse proxy that transparently adds **SSE-C** (server-side encryption with
customer-provided keys) to requests from S3 clients that cannot do it themselves (e.g. Longhorn),
in front of an S3-compatible backend such as GarageHQ or MinIO.

```
 S3 client (no SSE-C)        ssecs3proxy                         S3 backend
┌──────────────────┐  SigV4  ┌──────────────────────────┐ SigV4 ┌─────────────┐
│ Longhorn, etc.   │ ──────► │ 1. verify client SigV4   │ ────► │ GarageHQ /  │
│ (proxy creds)    │         │ 2. classify S3 operation │ (up-  │ MinIO       │
└──────────────────┘ ◄────── │ 3. inject SSE-C headers  │ stream│ (stores     │
                      stream │ 4. re-sign, stream body  │ creds)│ ciphertext) │
                             └──────────────────────────┘       └─────────────┘
```

Bodies are streamed (never buffered) and forwarded with `x-amz-content-sha256: UNSIGNED-PAYLOAD`;
use TLS between proxy and backend where possible since the SSE-C key travels in request headers.

## SSE-C injection rules

Injected (`x-amz-server-side-encryption-customer-{algorithm,key,key-MD5}`; for copies also the
`x-amz-copy-source-…` equivalents): `PutObject`, `GetObject`, `HeadObject`, `CopyObject`,
`CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`.

Never injected (backends reject with 400): `ListBuckets`, `HeadBucket`, `ListObjects(V2)`,
`ListMultipartUploads`, `ListParts`, `DeleteObject(s)`, `CompleteMultipartUpload`,
`AbortMultipartUpload`, and bucket/object subresources (`?acl`, `?tagging`, …).

## Configuration

| Variable | Default | Description |
|---|---|---|
| `SSECS3PROXY_LISTEN_ADDR` | `:8080` | S3 listener |
| `SSECS3PROXY_ADMIN_ADDR` | `:9090` | Admin listener (`/healthz`, `/readyz`, `/metrics`) |
| `SSECS3PROXY_KEY_BASE64` | – | Base64 of the 32-byte AES-256 key (one of this or `KEY_FILE`) |
| `SSECS3PROXY_KEY_FILE` | – | File containing the base64 key (e.g. a mounted Secret) |
| `SSECS3PROXY_PROXY_ACCESS_KEY_ID` | – | Access key clients must sign with |
| `SSECS3PROXY_PROXY_SECRET_ACCESS_KEY` | – | Secret for the above |
| `SSECS3PROXY_UPSTREAM_ENDPOINT` | – | Backend URL, e.g. `http://garage:3900` |
| `SSECS3PROXY_UPSTREAM_REGION` | `us-east-1` | Region used to sign upstream requests |
| `SSECS3PROXY_UPSTREAM_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` | – | Backend credentials |
| `SSECS3PROXY_VIRTUAL_HOST_DOMAINS` | – | Comma-separated base domains enabling virtual-hosted-style (`bucket.domain`); path-style always works |
| `SSECS3PROXY_EXISTING_SSEC_MODE` | `PASSTHROUGH` | Client already sends SSE-C headers: `PASSTHROUGH` leaves them untouched, `ENFORCE` rejects with 400 |
| `SSECS3PROXY_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `SSECS3PROXY_LOG_FORMAT` | `json` | `json` or `text` |
| `SSECS3PROXY_ENABLE_METRICS` | `true` | Serve Prometheus `/metrics` on the admin port |

The process fails fast on a missing/invalid key (must decode to exactly 32 bytes). Keys and secrets
are never logged. Logs include operation, bucket, key, status, latency and whether SSE-C was injected.

Container images are published to Docker Hub on merges to `main`:

```sh
docker pull binbashing/ssecs3proxy:latest
```

Immutable images are also published with the merge commit SHA as the tag. Pushing a Git tag also
publishes the exact tag name and updates `latest` on Docker Hub. For example,
`git tag v1.0.0 && git push origin v1.0.0` creates `binbashing/ssecs3proxy:v1.0.0` and updates
`binbashing/ssecs3proxy:latest`.

Limitations: `aws-chunked` streaming payload signatures (`STREAMING-…`) are not supported
(respond 501). AWS CLI and SDK clients should use regular hashed payloads or set
`AWS_REQUEST_CHECKSUM_CALCULATION=when_required` (and optionally
`AWS_RESPONSE_CHECKSUM_VALIDATION=when_required`) to avoid `STREAMING-UNSIGNED-PAYLOAD-TRAILER`.

## Streaming uploads

When using AWS CLI or AWS SDK v2, prefer:

```sh
export AWS_REQUEST_CHECKSUM_CALCULATION=when_required
export AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
```

This keeps uploads on the regular payload signature path currently supported by the proxy.

## Run

```sh
openssl rand -base64 32 > key.b64        # keep this safe: losing it loses your data
docker compose up --build                # local test against MinIO
```

## Garage integration test

The opt-in integration test starts a disposable single-node `dxflrs/garage` container and the
proxy, then uses AWS CLI v2 against live S3 operations. It covers single-part PUT/GET/HEAD/list,
CopyObject, multipart create/upload/list/complete/abort, UploadPartCopy, range reads, custom
metadata, nested and special-character keys, presigned URLs, bad credentials, PASSTHROUGH SSE-C,
batch and single-object deletion, `/readyz`, `/metrics`, and direct key-required reads from Garage.

The test has two documented phases:

- `tests/integration/run.sh` provisions Garage, builds and starts the proxy, waits for `/readyz`,
  runs the client container, checks proxy logs for test secrets, and removes all containers and volumes.
- `tests/integration/client-test.sh` performs the AWS CLI assertions and expects its environment to
  contain the proxy endpoint, Garage endpoint, upstream credentials, and base64 customer key.

See [`tests/integration/README.md`](tests/integration/README.md) for prerequisites, coverage, environment
variables, debugging, and cleanup behavior.

Requirements: Docker with Compose, `curl`, and permission to build/run containers.

```sh
sh tests/integration/run.sh
```

The script provisions a temporary Garage layout and credentials, builds the proxy image, and
removes its containers and volumes when finished. CI runs this as a separate job.

## Kubernetes

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: {name: ssecs3proxy}
spec:
  replicas: 2
  selector: {matchLabels: {app: ssecs3proxy}}
  template:
    metadata: {labels: {app: ssecs3proxy}}
    spec:
      containers:
        - name: ssecs3proxy
          image: binbashing/ssecs3proxy:latest
          ports: [{name: s3, containerPort: 8080}, {name: admin, containerPort: 9090}]
          env:
            - {name: SSECS3PROXY_KEY_FILE, value: /keys/key.b64}
            - {name: SSECS3PROXY_UPSTREAM_ENDPOINT, value: "http://garage.garage:3900"}
            - {name: SSECS3PROXY_UPSTREAM_REGION, value: garage}
          envFrom: [{secretRef: {name: ssecs3proxy-credentials}}]  # PROXY_* and UPSTREAM_* keys
          volumeMounts: [{name: key, mountPath: /keys, readOnly: true}]
          livenessProbe: {httpGet: {path: /healthz, port: admin}}
          readinessProbe: {httpGet: {path: /readyz, port: admin}}
      volumes:
        - name: key
          secret: {secretName: ssecs3proxy-key}
---
apiVersion: v1
kind: Service
metadata: {name: ssecs3proxy}
spec:
  selector: {app: ssecs3proxy}
  ports: [{name: s3, port: 80, targetPort: s3}]
```

## Disaster recovery

If the proxy is down, read objects straight from the backend with the same key and the backend's
credentials:

```sh
base64 --decode key.b64 > key.bin
aws --endpoint-url http://garage:3900 s3api get-object \
  --bucket my-bucket --key path/to/object \
  --sse-customer-algorithm AES256 --sse-customer-key fileb://key.bin out.bin

# or with s5cmd
s5cmd --endpoint-url http://garage:3900 cp --sse-c AES256 --sse-c-key fileb://key.bin s3://my-bucket/path/to/object .
```

`aws s3 cp` accepts `--sse-c AES256 --sse-c-key fileb://key.bin`. Decode only into a binary file;
shell variables cannot safely preserve arbitrary 32-byte keys.

## Development

```sh
go vet ./... && go test -race ./...
```

Layout: `cmd/ssecs3proxy` (entrypoint), `internal/config`, `internal/s3op` (operation
classification), `internal/sigv4` (inbound verification), `internal/proxy` (reverse proxy).

License: MIT.
