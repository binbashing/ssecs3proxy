# Managed-Bucket Proxy Plan

## Status

Implemented across phases 1-7. The binary uses managed-bucket configuration and
does not support the previous global-credential runtime mode. The legacy internal
constructors remain for focused unit fixtures only.

## Goal

For a configured bucket, the S3 object experience should be equivalent in these
two cases:

1. A client calls Garage directly, signs with its Garage credentials, and
   supplies the bucket's SSE-C key.
2. The same client calls the proxy, signs with the same Garage credentials, and
   omits SSE-C headers.

The proxy injects the configured key, signs the modified upstream request with
the configured Garage identity, and Garage sees that same identity. The proxy
provides S3-level behavioral transparency; the client necessarily uses the
proxy endpoint in the second case.

## Bucket Policy

- Each managed bucket has exactly one configured SSE-C key.
- The proxy always injects that key on operations that require SSE-C.
- Client-supplied SSE-C headers are rejected rather than passed through or
  silently replaced.
- Requests that cannot be classified safely are rejected; they are not forwarded
  without encryption handling.
- Rotation creates a new upstream bucket with a new key. A standard S3
  cross-bucket copy moves objects from the old bucket to the new one; clients do
  not need to supply either SSE-C key to the proxy. The proxy resolves the
  source and destination bucket configurations and injects the old key for the
  source and the new key for the destination. After validation, clients switch
  to the new bucket.
- Existing objects and old bucket versions remain encrypted with their original
  key until copied or retired. Rotation is not an in-place key replacement.

## Configuration Storage

Store one versioned JSON configuration object in a dedicated Garage config
bucket. Each managed-bucket entry contains:

- Client-facing bucket name.
- Upstream endpoint, bucket name, and signing region.
- Garage access-key ID and encrypted secret key.
- Encrypted SSE-C key.

The admin API accepts JSON with the secret values over HTTPS, encrypts secret
fields before persistence, and never returns plaintext secrets. Use AES-256-GCM
with a new nonce per secret and associated data bound to schema version, bucket
name, and field name. The encryption key is supplied to the process through an
environment variable and is never stored in the config bucket.

Separate bootstrap credentials, supplied outside the stored document, allow the
proxy to read and update the config object. At startup, the proxy fetches,
decrypts, and validates configuration; it fails closed if configuration is
missing, corrupt, or inaccessible. Decrypted configuration remains in memory.

Assume one writer and infrequent changes. Replicas check the config object's
ETag (or equivalent version) every minute and refresh their in-memory snapshot
when it changes. Writes should use conditional updates when supported by the
selected Garage version to avoid lost updates. If conditional writes are not
supported, document and enforce the single-writer operational rule.

## Admin API

Expose management routes on the admin listener, separate from the S3 listener:

- `PUT /admin/v1/buckets/{name}` creates or replaces a managed-bucket entry.
- `GET /admin/v1/buckets` lists bucket configuration with secrets redacted.
- `DELETE /admin/v1/buckets/{name}` removes an entry.
- `POST /admin/v1/config/reload` triggers an immediate config-object refresh.

Require an environment-provided bearer token, TLS, and private-network access.
Validate request size, JSON schema version, names, endpoint URLs, credentials,
and key material. Persist the encrypted object before publishing the new
in-memory snapshot; return no secret material in responses or errors.

## Request Processing

1. Parse the client-facing bucket and resolve its configuration.
2. Verify the client's SigV4 request using that configured Garage identity.
3. Classify the S3 operation and reject unknown or unsupported operations.
4. Reject client-provided SSE-C destination or copy-source headers.
5. For encrypted object operations, inject the configured key. For copy and
   multipart-copy operations, resolve both source and destination bucket
   entries and inject each bucket's key in the corresponding headers.
6. Map the client-facing bucket/path to the configured upstream bucket and
   re-sign the modified request with Garage credentials.
7. Stream the upstream response back to the client and record redacted
   operational metrics.

For cross-bucket copy, the Garage identity used to sign the request must have
read permission on the source bucket and write permission on the destination
bucket. Validate this constraint in integration tests and document it for
operators.

## Delivery Approach

Use MAI Code 2 for implementation in small, independently testable phases:
configuration schema and encryption first, then config-object storage and the
admin API, then per-bucket request handling, followed by copy/rotation support
and end-to-end tests. Each phase should pass its focused tests before work
continues to the next.

Because encryption, credential verification, SigV4 rewriting, and authorization
are security-sensitive, have a stronger model or a human reviewer inspect those
designs and the final implementation. Use Garage integration results as the
behavioral authority rather than relying on model-generated assumptions.

Planning estimate: approximately 60-110 standard-model Copilot credits, plus
20-30 credits of iteration headroom. MAI Code 2's stated 50% discount may reduce
applicable usage cost, but actual credits depend on model billing, repository
context, and debugging iterations; confirm against the account's current usage
rules.

## Implementation Phases

1. [Complete] Define schema types, strict validation, AES-GCM envelope encoding, and unit
   tests for round trips, malformed data, tampering, nonce handling, and
   associated-data binding.
2. [Complete] Implement the Garage config-object store with bootstrap configuration,
   startup loading, ETag polling at one-minute intervals, serialized updates,
   and safe snapshot replacement.
3. [Complete] Implement authenticated admin API routes for bucket create/update/list/delete
   and reload, with redaction, request limits, and API tests.
4. [Complete] Refactor request authentication and routing to select per-bucket Garage
   credentials, enforce fail-closed classification, reject client SSE-C
   headers, inject configured keys, map buckets, and re-sign upstream requests.
5. [Complete] Implement cross-bucket `CopyObject` and multipart-copy handling with separate
   source and destination bucket keys.
6. [Complete] Add Garage integration coverage for the direct-versus-proxy acceptance goal,
   same-identity authorization, no-key direct read failure, SSE-C rejection,
   cross-bucket rotation copies, multipart copies, unknown operations, admin
   authorization, encrypted persistence, and replica refresh.
7. [Complete] Update deployment examples and user documentation, run formatting, vet, unit
   race tests, integration tests, and the coverage gate. Do not retain a legacy
   global-credential configuration mode; this is a deliberate model change.

## Acceptance Tests

- Direct PUT with Garage credentials and the configured SSE-C key succeeds.
- Proxy PUT with the same credentials and no SSE-C headers succeeds.
- Each object can be read through the other path with equivalent bytes.
- Direct reads without the SSE-C key fail for both objects.
- Standard cross-bucket copy through the proxy needs no client SSE-C headers;
  the destination object is encrypted with the destination bucket's key.
- Client-supplied SSE-C headers and unknown operations are rejected before
  forwarding.
- Admin API never returns secrets; persisted secret fields are ciphertext and
  fail authentication if modified.
- A config object update is observed by replicas within one minute.