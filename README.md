# ssecs3proxy

A stateless S3 reverse proxy that transparently adds one deployment-wide **SSE-C** key to requests
from S3 clients. Clients use the same upstream access-key ID and secret they would use directly
against GarageHQ, MinIO, or another SigV4-compatible backend, but omit SSE-C headers.

The proxy verifies the client signature, injects the configured key where required, and re-signs
the request with the same identity. Replicas share no mutable state and need only identical
environment configuration.

```text
S3 client (no SSE-C)         ssecs3proxy                          S3 backend
┌──────────────────┐ SigV4  ┌──────────────────────────┐ SigV4  ┌─────────────┐
│ Longhorn, etc.   │───────►│ 1. verify client SigV4   │───────►│ GarageHQ /  │
│ (upstream creds) │        │ 2. classify operation    │ same   │ MinIO       │
└──────────────────┘◄───────│ 3. inject global SSE-C   │ creds  │ ciphertext  │
                            │ 4. re-sign, stream body  │        └─────────────┘
                            └──────────────────────────┘
```

Bodies are streamed and never buffered. Use TLS on both hops: client-to-proxy TLS protects object
bodies and SigV4 requests in transit, while proxy-to-backend TLS protects object bodies and the
raw AES-256 SSE-C key injected by the proxy. The proxy rejects client-supplied SSE-C inputs, so those
key headers cross only the proxy-to-backend connection.

## SSE-C policy

The configured key is injected for `PutObject`, `GetObject`, `HeadObject`, `CopyObject`,
`SelectObjectContent` (`POST /<bucket>/<key>?select`), `CreateMultipartUpload`, `UploadPart`, and
`UploadPartCopy`. Copies receive the same key for the destination and copy source. Client-supplied
SSE-C destination or copy-source inputs are rejected with `InvalidRequest`, whether supplied as HTTP
headers or as presigned URL query parameters; there is no passthrough mode.

No SSE-C headers are added for bucket lifecycle/configuration, listing, delete, completion, or
metadata operations. Normal bucket creation and `ListBuckets` are forwarded subject to the upstream
credential's permissions. Unknown operations are rejected with `NotImplemented` before forwarding.

## Security boundary

Clients possess the upstream secret because they sign requests with it. If clients can reach Garage
or MinIO directly, they can bypass the proxy and issue requests without SSE-C. If transparent SSE-C
is a security requirement, network-isolate the backend or enforce the requirement in backend policy;
the proxy alone cannot prevent direct access from a client that knows the backend endpoint.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `SSECS3PROXY_LISTEN_ADDR` | `:8080` | S3 listener |
| `SSECS3PROXY_ADMIN_ADDR` | `:9090` | Health/readiness/metrics listener |
| `SSECS3PROXY_TLS_SELF_SIGNED` | `false` (binary and Docker image) | Generate an ephemeral self-signed certificate for the S3 listener |
| `SSECS3PROXY_TLS_CERT_FILE` | – | PEM certificate; set with `TLS_KEY_FILE` |
| `SSECS3PROXY_TLS_KEY_FILE` | – | PEM private key paired with `TLS_CERT_FILE` |
| `SSECS3PROXY_UPSTREAM_ENDPOINT` | – | Upstream S3 endpoint, for example `http://garage:3900` |
| `SSECS3PROXY_UPSTREAM_REGION` | `us-east-1` | SigV4 region used for upstream requests |
| `SSECS3PROXY_UPSTREAM_ACCESS_KEY_ID` | – | Upstream access-key ID clients use against both proxy and backend |
| `SSECS3PROXY_UPSTREAM_SECRET_ACCESS_KEY` | – | Upstream secret clients use to sign requests |
| `SSECS3PROXY_SSEC_KEY_BASE64` | – | Base64 of one 32-byte SSE-C key |
| `SSECS3PROXY_VIRTUAL_HOST_DOMAINS` | – | Comma-separated base domains enabling virtual-hosted addressing |
| `SSECS3PROXY_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |
| `SSECS3PROXY_LOG_FORMAT` | `json` | `json` or `text` |
| `SSECS3PROXY_ENABLE_METRICS` | `true` | Serve Prometheus `/metrics` on the admin port |

The process fails fast on invalid configuration. The SSE-C key must decode to exactly 32 bytes.
Secrets and keys are never logged.

## Logging

Logs are written to stdout in JSON format by default. Set `SSECS3PROXY_LOG_FORMAT=text` for
human-readable text, or `SSECS3PROXY_LOG_LEVEL=debug` for debug-level diagnostics. Startup logs record
listener addresses and the upstream endpoint/region; completed S3 requests include method, escaped
path, operation, status, latency, payload mode, bucket/key, and SSE-C injection state. Payload modes
are `unsigned`, `streaming`, `sha256`, or `none`; credentials, SSE-C keys, and their values are not logged.

## Client use

Clients point an ordinary S3 client at the proxy and use the same upstream credentials they would use
against Garage/MinIO. Do not configure client-side SSE-C options.

For a deployment with `SSECS3PROXY_TLS_SELF_SIGNED=true`:

```sh
export AWS_REQUEST_CHECKSUM_CALCULATION=when_required
export AWS_RESPONSE_CHECKSUM_VALIDATION=when_required

aws --no-verify-ssl --endpoint-url https://localhost:8080 \
  s3api list-buckets

aws --no-verify-ssl --endpoint-url https://localhost:8080 \
  s3 cp local.bin s3://backups/local.bin
```

For trusted deployments, omit `--no-verify-ssl` and use a valid TLS certificate.

## Rotation

Rotation is an explicit client-side migration:

1. Deploy a new stateless proxy with a new `SSECS3PROXY_SSEC_KEY_BASE64`.
2. Create a destination bucket.
3. Have an authorized migration client use the old key for source copy/read operations and the new
   key for destination copy/write operations directly against the upstream service. Large objects
   can use multipart copy.
4. Verify object counts and checksums, then switch normal clients to the new proxy and bucket.
5. Retain the old deployment/data for rollback before retiring it.

The proxy itself does not retain historical keys or coordinate migration. Every replica of one
deployment uses one current key for every bucket.

## Limitations

`aws-chunked` streaming payload signatures (`STREAMING-…`) are not supported and return 501. Set:

```sh
export AWS_REQUEST_CHECKSUM_CALCULATION=when_required
export AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
```

## Docker

```sh
export SSECS3PROXY_SSEC_KEY_BASE64="$(openssl rand -base64 32)"
docker compose up --build
```

`docker-compose.yml` assumes local MinIO test credentials. Replace all example credentials and
values for production. The image serves HTTP by default. Set `SSECS3PROXY_TLS_SELF_SIGNED=true` to enable an ephemeral TLS
certificate on the S3 port. The admin port remains plain HTTP for cluster-local probes and
Prometheus scraping. Explicit `SSECS3PROXY_TLS_CERT_FILE` / `SSECS3PROXY_TLS_KEY_FILE` take
precedence over the self-signed flag. For local testing with self-signed TLS, use:

```sh
curl -k https://localhost:8080/
curl http://localhost:9090/readyz
```

The generated certificate is created at process start and is valid for one year, so long-lived
non-container deployments should recycle the process periodically to renew it. Explicit
`SSECS3PROXY_TLS_CERT_FILE` / `SSECS3PROXY_TLS_KEY_FILE` values are also loaded once at process start;
there is no hot reload. Restart the process or roll the pods after certificate renewal. To use trusted
certificate files instead, set `SSECS3PROXY_TLS_CERT_FILE` and `SSECS3PROXY_TLS_KEY_FILE`.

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
            - {name: SSECS3PROXY_UPSTREAM_ENDPOINT, value: "http://garage.garage:3900"}
            - {name: SSECS3PROXY_UPSTREAM_REGION, value: garage}
          envFrom: [{secretRef: {name: ssecs3proxy-secrets}}]
          livenessProbe: {httpGet: {path: /healthz, port: admin, scheme: HTTP}}
          readinessProbe: {httpGet: {path: /readyz, port: admin, scheme: HTTP}}
---
apiVersion: v1
kind: Service
metadata: {name: ssecs3proxy}
spec:
  selector: {app: ssecs3proxy}
  ports: [{name: s3, port: 80, targetPort: s3}]
```

The secret should contain `SSECS3PROXY_UPSTREAM_ACCESS_KEY_ID`,
`SSECS3PROXY_UPSTREAM_SECRET_ACCESS_KEY`, and `SSECS3PROXY_SSEC_KEY_BASE64`.

## Image publication

Container images are published to Docker Hub on merges to `main`:

```sh
docker pull binbashing/ssecs3proxy:latest
```

Immutable merge-SHA tags are also published. Pushing a Git tag publishes that tag and updates
`latest`.

## Garage integration tests

The opt-in suite starts `dxflrs/garage:v2.6.0` with Testcontainers and verifies direct/proxy parity,
bucket operations, global-key injection, copy and multipart copy, SSE-C rejection, ranges,
metadata, presigned URLs, bad credentials, and direct no-key read failures.

```sh
cd tests/integration
go test -v -race -tags=integration ./...
```

## Ceph s3-tests

The isolated Ceph conformance harness starts Ceph RGW `quay.io/ceph/ceph:v21` (Ceph v21 / Umbrella)
with the DBStore backend and runs the allowlisted archived `s3-tests` subset through `ssecs3proxy` in front of RGW. Set `DISCOVER_RGW=1`
to run the allowlist directly against RGW:

```sh
./tests/s3tests/run.sh
```

See `tests/s3tests/README.md` for prerequisites, discovery, allowlisting, and direct RGW re-baselining.

## Disaster recovery

Read directly from the backend using its credentials and the deployment's SSE-C key:

```sh
base64 --decode key.b64 > key.bin
aws --endpoint-url http://garage:3900 s3api get-object \
  --bucket my-bucket --key path/to/object \
  --sse-customer-algorithm AES256 --sse-customer-key fileb://key.bin out.bin
```

Decode only into a binary file; shell variables cannot safely preserve arbitrary 32-byte keys.

## Development

```sh
go vet ./... && go test -race ./...
```

Layout: `cmd/ssecs3proxy` (entrypoint), `internal/config`, `internal/s3op` (operation
classification), `internal/sigv4` (inbound verification), `internal/proxy` (reverse proxy).

License: MIT.
