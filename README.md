# ssecs3proxy

A lightweight S3 reverse proxy that transparently adds **SSE-C** (server-side encryption with
customer-provided keys) for explicitly managed buckets. Clients use their normal upstream S3
credentials and omit SSE-C headers; the proxy selects the configured bucket key, injects SSE-C,
and re-signs the request for the S3-compatible backend such as GarageHQ or MinIO.

```
 S3 client (no SSE-C)        ssecs3proxy                         S3 backend
┌──────────────────┐  SigV4  ┌──────────────────────────┐ SigV4 ┌─────────────┐
│ Longhorn, etc.   │ ──────► │ 1. select managed bucket  │ ────► │ GarageHQ /  │
│ (Garage creds)   │         │ 2. verify client SigV4    │ (same│ MinIO       │
└──────────────────┘ ◄────── │ 3. inject SSE-C headers  │ creds)│ (stores     │
                      stream │ 4. re-sign, stream body   │ creds)│ ciphertext) │
                             └──────────────────────────┘       └─────────────┘
```

Bodies are streamed (never buffered) and forwarded with `x-amz-content-sha256: UNSIGNED-PAYLOAD`;
use TLS between proxy and backend where possible since the SSE-C key travels in request headers.

## SSE-C injection rules

Injected (`x-amz-server-side-encryption-customer-{algorithm,key,key-MD5}`; for copies also the
`x-amz-copy-source-…` equivalents): `PutObject`, `GetObject`, `HeadObject`, `CopyObject`,
`CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`.

Never injected (backends reject with 400): `HeadBucket`, `ListObjects(V2)`,
`ListMultipartUploads`, `ListParts`, `DeleteObject(s)`, `CompleteMultipartUpload`,
`AbortMultipartUpload`, and bucket/object subresources (`?acl`, `?tagging`, …).

Every managed bucket has one immutable SSE-C key. Client-supplied SSE-C headers are rejected.
Unknown operations and unconfigured buckets fail closed. `ListBuckets` is not supported because
managed credentials are bucket-scoped.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `SSECS3PROXY_LISTEN_ADDR` | `:8080` | S3 listener |
| `SSECS3PROXY_ADMIN_ADDR` | `:9090` | Admin listener (`/healthz`, `/readyz`, `/metrics`) |
| `SSECS3PROXY_TLS_SELF_SIGNED` | `false` (binary), `true` (Docker image) | Generate an ephemeral self-signed certificate for local/container use; set `false` when supplying cert files |
| `SSECS3PROXY_TLS_CERT_FILE` | – | PEM certificate; set with `TLS_KEY_FILE` to serve HTTPS on both listeners |
| `SSECS3PROXY_TLS_KEY_FILE` | – | PEM private key paired with `TLS_CERT_FILE`; TLS 1.2 or newer is required |
| `SSECS3PROXY_CONFIG_ENDPOINT` | – | S3 endpoint containing the managed configuration object |
| `SSECS3PROXY_CONFIG_BUCKET` | – | Dedicated config bucket |
| `SSECS3PROXY_CONFIG_OBJECT` | `managed-config.json` | Encrypted config object key |
| `SSECS3PROXY_CONFIG_REGION` | `garage` | Region used for config-bucket requests |
| `SSECS3PROXY_CONFIG_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` | – | Bootstrap credentials allowed to read/write only the config object |
| `SSECS3PROXY_CONFIG_ENCRYPTION_KEY_BASE64` | – | Base64 of the 32-byte config encryption key |
| `SSECS3PROXY_ADMIN_TOKEN` | – | Bearer token for `/admin/v1/*` |
| `SSECS3PROXY_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `SSECS3PROXY_LOG_FORMAT` | `json` | `json` or `text` |
| `SSECS3PROXY_ENABLE_METRICS` | `true` | Serve Prometheus `/metrics` on the admin port |

The process fails fast on invalid bootstrap configuration. The config encryption key must decode
to exactly 32 bytes. The config object may be absent on first startup so an administrator can
create the first bucket; no S3 data route is available until at least one managed bucket exists. Keys and secrets
are never logged. Logs include operation, bucket, key, status, latency and whether SSE-C was injected.
When TLS certificate files are set, the S3 and admin listeners serve HTTPS with that certificate.
Otherwise, `TLS_SELF_SIGNED=true` generates an ephemeral certificate at process startup. The Docker
image enables this by default; running the binary directly remains HTTP unless TLS is configured.
The generated certificate covers `localhost`, `ssecs3proxy`, and loopback addresses. It is intended
for local/testing use, is regenerated on restart, and is not trusted automatically by clients. Use a
trusted certificate for production or clients that require normal certificate verification.

## Managed configuration

The bootstrap credentials access only the config bucket. Managed bucket entries contain the normal
upstream endpoint, bucket name, Garage credentials, and one SSE-C key. The admin API encrypts the
Garage secret and SSE-C key before writing the config object; list responses redact them.

Protect the admin port with private networking in addition to the bearer token. To create the first
managed bucket:

```sh
curl -k --fail -X PUT https://localhost:9090/admin/v1/buckets/backups \
  -H "Authorization: Bearer $SSECS3PROXY_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{"name":"backups","upstream_endpoint":"http://garage:3900","upstream_bucket":"garage-backups","region":"garage","access_key_id":"GK...","secret_access_key":"...","ssec_key":"BASE64_32_BYTE_KEY"}
JSON
```

`GET /admin/v1/buckets`, `DELETE /admin/v1/buckets/{name}`, and
`POST /admin/v1/config/reload` use the same bearer token. Replicas check the config object's ETag
every minute. Rotation creates a new managed bucket with a new key, then uses a standard S3 copy
from the old client-facing bucket to the new one; the proxy injects old source and new destination
keys automatically.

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

Set the `CONFIG_*` and `ADMIN_TOKEN` values in your environment, provision the dedicated config
bucket, then run `docker compose up --build`. Generate the managed config encryption key with
`openssl rand -base64 32` and keep it outside the config bucket.

The Docker image serves HTTPS on both published ports by default. For local testing with its
self-signed certificate, use `curl -k https://localhost:9090/readyz` or AWS CLI with
`--no-verify-ssl --endpoint-url https://localhost:8080`. Mount trusted certificate files and set
`SSECS3PROXY_TLS_CERT_FILE` / `SSECS3PROXY_TLS_KEY_FILE` to replace the generated certificate.
When using custom certificate files in Docker, also set `SSECS3PROXY_TLS_SELF_SIGNED=false`.

## Garage integration tests

The opt-in integration suite uses Testcontainers and `aws-sdk-go-v2` to start a disposable
`dxflrs/garage:v2.6.0` container and run the Go proxy in-process. Tests run in parallel against
unique buckets and cover PUT/HEAD/GET/list, CopyObject, multipart operations, UploadPartCopy,
range and metadata requests, special-character keys, presigned URLs, bad credentials, PASSTHROUGH
SSE-C for the legacy test fixture, managed direct/proxy parity, cross-key rotation copies, admin
authorization/redaction, encrypted persistence, batch/single deletes, and direct Garage encryption
checks.

Requirements: Docker and Go.

```sh
go test -v -race -tags=integration ./...
```

Unit tests remain the default:

```sh
go test ./...
```

See [`tests/integration/README.md`](tests/integration/README.md) for harness details and coverage.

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
            - {name: SSECS3PROXY_CONFIG_ENDPOINT, value: "http://garage.garage:3900"}
            - {name: SSECS3PROXY_CONFIG_BUCKET, value: ssecs3proxy-config}
            - {name: SSECS3PROXY_CONFIG_OBJECT, value: managed-config.json}
            - {name: SSECS3PROXY_CONFIG_REGION, value: garage}
          envFrom: [{secretRef: {name: ssecs3proxy-bootstrap}}]
```
