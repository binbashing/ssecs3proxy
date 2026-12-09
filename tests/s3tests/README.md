# Ceph s3-tests against ssecs3proxy

This directory runs a curated subset of the archived Ceph standalone `s3-tests`
checkout, pinned to commit `5b39871`, against `ssecs3proxy` in front of standalone
Ceph RGW `quay.io/ceph/ceph:v21` (Ceph v21 / Umbrella) using the DBStore backend.

## Prerequisites

- Docker with Compose v2
- An `x86-64-v3`-capable CPU (or an `arm64` host/runtime with the matching Ceph image architecture)
- Network access to pull the Ceph, Python, and GitHub sources

## Run

```sh
./tests/s3tests/run.sh
```

The script creates an isolated Compose project, initializes the ephemeral DBStore
and test user, starts RGW, starts the proxy, executes the exact allowlisted pytest
nodes, verifies direct-RGW access is protected by SSE-C, checks proxy logs for
secret leakage, and tears down containers and volumes.

`rgw_crypt_require_ssl = false` permits Ceph SSE-C headers over plain HTTP on the
isolated Compose network. Production deployments should use TLS as described in
the project root README.

## Why an allowlist

Ceph `s3-tests` covers many features outside this proxy's supported scope: ACLs,
policies, versioning, object lock, lifecycle, tagging, STS/IAM, multi-user
isolation, client-supplied SSE-C/SSE-KMS, and plaintext-MD5 ETag assertions.
The exact-node allowlist keeps CI focused on operations the standalone DBStore
backend and `ssecs3proxy` support.

## Re-baseline directly against RGW

Run the allowlisted nodes directly against `http://rgw:8000`:

```sh
DISCOVER_RGW=1 ./tests/s3tests/run.sh
```

The runner rewrites the host and port in a temporary config. Remove tests that
fail DBStore natively. Then run the normal command to catch proxy-only failures:

```sh
./tests/s3tests/run.sh
```

Fix genuine SigV4, canonicalization, header, or operation-classification bugs in
`internal/` with Go unit regressions. Exclude only intentional SSE-C differences
and unsupported DBStore behavior, and document those exclusions in `allowlist.txt`.
