# Stateless Single-Identity Proxy Plan

## Status

Implemented replacement design. This plan supersedes
`docs/managed-bucket-proxy-plan.md` and replaces the managed-bucket runtime with a
stateless deployment-wide configuration model.

## Goal

For one proxy deployment, these two workflows should produce the same S3 object
behavior:

1. A client calls the upstream S3-compatible service directly with the upstream
   access-key ID and secret, and supplies the deployment's SSE-C key.
2. The same client calls the proxy with the same access-key ID and secret, but
   does not send SSE-C headers.

The proxy verifies the client's SigV4 request, injects the configured SSE-C key,
and re-signs the modified request with the same upstream identity. The client
changes only the endpoint. Bucket names, keys, methods, query parameters,
responses, and supported S3 semantics otherwise remain unchanged.

## Deployment Configuration

Keep one immutable runtime configuration per deployment:

- `SSECS3PROXY_UPSTREAM_ENDPOINT`
- `SSECS3PROXY_UPSTREAM_REGION`
- `SSECS3PROXY_UPSTREAM_ACCESS_KEY_ID`
- `SSECS3PROXY_UPSTREAM_SECRET_ACCESS_KEY`
- `SSECS3PROXY_SSEC_KEY_BASE64`

Continue the existing listener, TLS, logging, metrics, and virtual-hosted
addressing settings. The client uses the upstream access-key ID and secret when
signing requests sent to the proxy. Separate proxy credentials are not needed.

Validate at startup that the endpoint is an HTTP(S) URL, credentials and region
are present, and the SSE-C key decodes to exactly 32 bytes. Fail fast on invalid
configuration. Secrets and the SSE-C key remain in process memory and should be
distributed through the deployment's secret mechanism.

## Request Policy

- Use the deployment's upstream credentials to verify every inbound SigV4
  request.
- Remove the inbound signature only after verification, inject required SSE-C
  headers, and sign the outbound request with the same access-key ID and secret.
- Always use the same SSE-C key for every applicable object in every bucket.
- Reject client-supplied destination or copy-source SSE-C headers rather than
  pass them through or silently replace them.
- Fail closed for unclassified operations that could affect object data.
- Preserve normal non-encrypted S3 operations, including bucket creation,
  listing, deletion, policy/configuration operations, and object deletion.
- Preserve same-bucket and cross-bucket `CopyObject` and multipart-copy behavior;
  because one proxy key is global, inject it for both source and destination.
- Preserve presigned URLs, path-style and configured virtual-hosted addressing,
  response status/body/headers, query encoding, metadata, ranges, and streaming.

## Authentication And Enforcement Boundary

The client has the upstream access-key secret because SigV4 signing happens on
the client. Therefore, backend reachability must be controlled if encryption is
a security requirement. If a client can call the upstream service directly, the
proxy cannot prevent it from omitting SSE-C or selecting another key. Deployments
must network-isolate the upstream service, enforce a backend policy that rejects
unapproved encryption behavior, or treat the proxy as a convenience rather than
a security boundary.

## Rotation

Create a new proxy deployment with a new SSE-C key and a new destination
bucket. An authorized migration client that has both keys may perform rotation
directly against the upstream service:

- Use the old SSE-C key for copy-source headers or reads.
- Use the new SSE-C key for destination headers or writes.
- Use multipart copy for large objects when required.
- Verify object counts and checksums.
- Switch clients to the new endpoint/bucket, retain the old data for rollback,
  and retire it after validation.

The proxy itself does not rotate keys, coordinate migrations, or carry historical
keys. Every replica of one deployment uses the same current key.

## Removal Scope

Remove the managed-bucket implementation introduced in phases 1-7:

- `internal/managedconfig`.
- Managed config object encryption, storage, ETag polling, and `Manager`.
- Admin bearer-token API and `/admin/v1/*` routes.
- Config-bucket bootstrap configuration and dependencies.
- Managed per-bucket route types and configuration-source interfaces.
- Managed-bucket integration fixtures and documentation.
- `docs/managed-bucket-proxy-plan.md` and any managed-mode deployment examples.

Keep and simplify the useful behavior already implemented: same-identity
verification/re-signing, global SSE-C rejection/injection, fail-closed
classification, copy/multipart-copy correctness, TLS, metrics, readiness, and
streaming response behavior.

## Implementation Phases

1. [Complete] Revert the runtime's managed-mode bootstrap to one upstream endpoint,
   credentials, region, and one SSE-C key. Add strict environment validation and
   update `config` unit tests. Keep the existing TLS and listener settings.
2. [Complete] Simplify `proxy.New` to one global route. Remove managed route selection,
   bucket mapping, bucket-specific credentials, and per-source/destination
   key lookup. Always verify and sign with the single upstream identity.
3. [Complete] Restore normal bucket-level and bucket creation behavior. Retain fail-closed
   handling for object operations the classifier cannot safely identify, but do
   not require every request to resolve to a preconfigured bucket.
4. [Complete] Finalize copy behavior: reject client SSE-C headers, inject the same global
   key for destination and copy source, preserve the original copy source, and
   cover `CopyObject` plus `UploadPartCopy`.
5. [Complete] Remove `internal/managedconfig`, the admin API, config-object dependencies,
   managed poller/bootstrap code, and now-unused modules. Ensure the build has no
   state-management dependency.
6. [Complete] Update unit tests and the Garage integration suite. The central integration
   test must prove direct Garage with credentials plus SSE-C and proxy use with
   the same credentials and no SSE-C have identical put/get/head/list/copy
   behavior. Add tests for bucket creation/listing, cross-bucket copy,
   multipart copy, unknown operations, and client-supplied SSE-C rejection.
7. [Complete] Update README, Compose, Kubernetes examples, disaster recovery, security
   guidance, and `docs` so the stateless model is unambiguous. Remove all managed
   environment variables and endpoints.
8. Run formatting, imports, vet, unit race tests, the coverage gate, the full
   Garage integration suite, Compose validation, and a Docker image build.

## Acceptance Tests

- The same Garage access key and secret work directly with SSE-C and through the
  proxy without SSE-C.
- A direct object and a proxy-written object are cross-readable through the two
  paths with the same key.
- Direct reads without the key fail for both objects.
- Bucket creation, listing, object listing, deletion, metadata, and range requests
  behave like direct Garage calls.
- Same-bucket, cross-bucket, and multipart copies work without client SSE-C
  headers and remain encrypted.
- Client-supplied SSE-C headers and unclassified object operations are rejected
  before forwarding.
- Replicas require no shared mutable state and may be started with identical
  environment variables.
- No config object, admin API, polling loop, or bucket registry exists in the
  final implementation.

## Delivery

Implement in small, reviewable commits. Keep the Git history intact rather than
rewriting the prior work; remove managed-mode code explicitly. Use Garage
integration behavior as the authority for SigV4 and SSE-C semantics. Perform a
security review of credential verification, header injection, cross-bucket copy,
and logging before merging.
