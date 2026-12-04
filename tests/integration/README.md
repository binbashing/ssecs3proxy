# Garage integration test

This opt-in integration test launches a disposable single-node Garage cluster and
runs the AWS CLI client against `ssecs3proxy` over Docker Compose.

## What it verifies

- Plain PUT, HEAD, GET, list, copy, and delete operations
- SSE-C injection and direct key-required reads from Garage
- Multipart create, upload, list-parts, complete, and abort flows
- UploadPartCopy
- Range reads and custom metadata
- Nested keys and keys containing spaces or plus signs
- Prefix listing with spaces
- Batch delete and single-object delete behavior
- Bad SigV4 credentials and presigned URLs
- Client-supplied PASSTHROUGH SSE-C keys
- Proxy `/readyz` and `/metrics` endpoints
- Secret hygiene in proxy logs

## Prerequisites

- Docker with Docker Compose
- `curl` on the host
- Permission to build and run containers

Run the complete test from the repository root:

```sh
sh tests/integration/run.sh
```

## Runner flow

`run.sh`:

1. Starts the disposable Garage service.
2. Waits for a node, applies a layout, and creates an integration credential and bucket.
3. Builds and starts the proxy.
4. Waits for `/readyz` before starting the AWS CLI client.
5. Runs `client-test.sh`.
6. Checks proxy logs for test secrets.
7. Removes containers, networks, and Garage volumes.

If the client or any Docker service fails, the runner prints Compose logs and tears down the test environment.

## Client script

`client-test.sh` runs inside the AWS CLI container. It receives these environment variables:

| Variable | Purpose |
|---|---|
| `PROXY_ENDPOINT` | ssecs3proxy S3 listener |
| `GARAGE_ENDPOINT` | Direct Garage endpoint |
| `UPSTREAM_ACCESS_KEY_ID` | Garage access key |
| `UPSTREAM_SECRET_ACCESS_KEY` | Garage secret key |
| `CUSTOMER_KEY_BASE64` | 32-byte customer key, shared with the proxy |

The script uses proxy credentials for normal operations and upstream credentials only for direct
Garage encryption checks. Direct checks confirm that encrypted objects are unavailable without an
SSE-C key and remain readable with the same customer key.

## AWS checksum compatibility

The Compose client sets:

```text
AWS_REQUEST_CHECKSUM_CALCULATION=when_required
AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
```

This avoids `STREAMING-UNSIGNED-PAYLOAD-TRAILER` behavior in newer AWS CLI and SDK clients, because
this integration target currently exercises regular payload signatures.

## Debugging

To keep the environment running after a failure, inspect `run.sh` temporarily or run its Compose
commands manually with project `ssecs3proxy-integration`. Generated resources use this compose file:

```sh
docker compose -p ssecs3proxy-integration \
  -f tests/integration/compose.yaml ps
```

Useful test endpoints after startup:

- `http://127.0.0.1:18080` — proxy S3 listener
- `http://127.0.0.1:19090/healthz` — liveness
- `http://127.0.0.1:19090/readyz` — readiness
- `http://127.0.0.1:19090/metrics` — Prometheus metrics
