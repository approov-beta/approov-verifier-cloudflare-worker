# Durable Object backend configuration proposal

Date: 2 December 2026

Store each customer's complete Approov backend configuration as one encrypted snapshot in a SQLite-backed Durable Object. Upload the configuration manually in the first version. Automatic polling is a future extension. Keep the encryption key in one Worker Secret, separate from the stored snapshot.

This is a proposal for review. The branch currently implements partitioned configuration with optional ARC mappings in Workers KV; it does not yet implement this Durable Object design. That existing prototype is an alternative for comparison, rather than the implementation described here.

## Purpose and scope

The backend export contains API policies, pass/fail keysets, default account keys, ARC encoding secrets and ARC code mappings. Storing the whole export avoids splitting it across environment bindings and allows subsequent updates without redeploying configuration variables.

The initial scope is authenticated manual upload, full validation, atomic activation and internal configuration reads. There is no scheduled polling, Approov download API integration or customer polling credential in the initial implementation. The existing verifier's policy checks remain authoritative.

Use one object per customer account and environment. A customer-owned installation can use one object for its account. A shared installation must derive the object identity from authenticated customer identity, rather than accepting an arbitrary object name supplied by a caller. Keep different customers in separate objects, following Cloudflare's per-entity coordination guidance. [Durable Objects rules](https://developers.cloudflare.com/durable-objects/best-practices/rules-of-durable-objects/)

## Storage and secret protection

Cloudflare automatically encrypts Durable Object data at rest and protects network transfers with TLS. These protections do not turn a stored JSON field into a Worker Secret. Authorized operators can inspect SQL data through Data Studio; Worker Secret values are hidden from Wrangler and the dashboard after creation. [Data security](https://developers.cloudflare.com/durable-objects/reference/data-security/), [Data Studio](https://developers.cloudflare.com/durable-objects/observability/data-studio/), [Worker Secrets](https://developers.cloudflare.com/workers/configuration/secrets/)

To meet the requirement that configuration secrets remain protected from database-only inspection, this proposal adds authenticated application encryption. Encrypt the entire configuration, rather than maintaining a second public configuration representation. No Workers KV, R2 or D1 configuration store is needed.

| Item | Storage |
|---|---|
| Complete configuration, including all sensitive fields and ARC labels | One encrypted snapshot in Durable Object storage |
| Snapshot version, encryption key ID, nonce, schema version and update timestamp | Durable Object envelope metadata |
| Encryption key | One Worker Secret per independently managed encryption domain |
| Upload authorization credential | Worker Secret or an existing authenticated management service |
| Future Approov polling API credential | Outside initial scope; use a dedicated secret binding when introduced |

The small encryption-key and management-authorization secrets are deliberate exceptions to “Durable Objects only”: Durable Objects are the only configuration database. Storing the decryption key alongside its ciphertext would not provide the intended protection against database access.

Use AES-256-GCM with a fresh random 96-bit nonce for every encryption operation and a 128-bit authentication tag. Bind account, environment, format version and configuration revision as authenticated additional data. Never reuse a nonce with the same key. Never return plaintext configuration or credentials from a public inspection endpoint. These cryptographic choices are engineering requirements proposed here, not a Cloudflare-mandated storage format.

Encryption protects database contents from readers who cannot access the application key. It does not protect against compromised verifier code or an operator able to deploy code that reads the Worker Secret. Configuration must exist in plaintext in trusted runtime memory while it is validated and used.

Cloudflare recommends SQLite-backed objects and supports both SQL and key/value APIs on that backend. One complete configuration can be a single stored value; this is independent of Workers KV. The Worker entrypoint and exported Durable Object class may also share one source module, although keeping the existing verifier modules separate improves maintainability. [Storage API](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/), [Worker and object example](https://developers.cloudflare.com/durable-objects/get-started/)

## Proposed upload contract

The following management API is proposed; it is not an existing Approov or Cloudflare endpoint.

```http
PUT /admin/configuration
Authorization: Bearer <upload credential>
Content-Type: application/json
If-Match: "17"

<complete Approov backend configuration JSON>
```

Successful response:

```json
{"version":18,"status":"active","updatedAt":"2026-12-02T12:00:00Z"}
```

The timestamp and revision are illustrative. A separate create-only precondition must be used for the first upload. An update with a stale revision returns a conflict/precondition failure and leaves the active configuration unchanged. No credential belongs in a query string.

The authenticated upload path must:

1. Resolve the authorized account and environment and enforce a bounded request body. Start with a configurable 1 MiB plaintext application limit, independently checked against the deployed runtime's storage limits and encryption overhead.
2. Reject malformed JSON, duplicate object properties and unsupported schema versions. Explicitly normalize supported legacy export fields, without silently changing key policy or enabling default account secrets.
3. Apply existing JWK, API assignment, ARC secret and verification-policy validators to the complete candidate.
4. Require all previously accepted ARC codes and labels to remain identical. New codes may be added. For this account's initial import, preserve code 69 as supplied; do not substitute the repository's differing label.
5. Encrypt the candidate with a fresh nonce and the account-bound envelope metadata.
6. Recheck the expected active revision and commit the encrypted snapshot, revision and required ARC history state atomically. Never hold a storage transaction across network calls or asynchronous encryption work.
7. Update any in-memory state only after durable persistence succeeds. Return metadata only.

Concurrent uploads may perform validation against an earlier revision, so the final revision check is required even when the object is single-threaded. A failed validation, encryption or storage operation must leave the previous active snapshot usable.

One complete snapshot remains the configuration unit. Minimal revision metadata and retained encrypted history do not introduce separate API or keyset configuration fragments. All retained versions count towards storage and key-retention policy.

## Verifier integration

The existing verifier loads its backend from environment bindings synchronously at module initialization. Durable Object configuration requires an asynchronous loading path; replacing a binding name alone is insufficient.

The proposed first version uses internal Worker-to-object RPC to obtain the active snapshot or confirm a cached revision on each verification request. Decrypted, compiled verification contexts may be cached in isolate memory by account, environment and revision. A matching revision avoids retransmitting the full snapshot, but still requires an object call. In-flight requests retain one coherent context for their entire evaluation.

Before the first valid upload, verification requests return a controlled configuration-unavailable response. The authenticated upload route remains available for initialization. The Worker must not accept tokens without configuration or silently fall back to stale environment configuration. Public inspection returns initialization status, active revision and last-update time only.

Calling a remotely located object on every verification request adds latency and a per-object throughput constraint. Benchmark this before production adoption. A later bounded memory-cache interval could reduce calls, but would explicitly permit temporary use of an older revision; it must not be described as globally immediate activation. Durable Objects provide strongly consistent storage for each object, not globally replicated configuration reads from every edge location. [Storage semantics](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)

## ARC history, rollback and encryption key rotation

Append-only ARC meanings are an invariant across the account's accepted history, including rollbacks. A rollback must not allow a code introduced after the target version to disappear or change meaning. An older configuration must be reissued with the complete accepted ARC catalogue before activation if necessary. No management operation may replace the historical catalogue baseline to bypass this rule.

Retain the previous encrypted snapshot for controlled recovery. Reverting Worker code alone does not revert Durable Object data. Recovery must use an explicit, validated configuration operation and account for schema compatibility.

Each envelope records its encryption key ID. Rotation must keep the old key available until the active snapshot and retained recovery snapshots have been re-encrypted or expired. Losing the only usable key makes its snapshots unreadable. Deleting a live row must not be treated as proof that historical recovery copies are erased; retention and secret revocation are separate operational decisions.

## Future polling extension

A future authenticated Approov configuration API can feed exactly the same validation-and-activation operation. A per-account Durable Object alarm can check for changes every five or ten minutes, use a server version or conditional request where supported, and download only changed configurations.

Alarms support at-least-once execution, so refresh operations must be idempotent and reschedule themselves. Failures retain the last valid snapshot and update safe health metadata. API authentication, conditional-download semantics, rate limits and permitted stale duration must be specified with that future API. No polling code or credential provisioning is part of this initial proposal. [Alarms API](https://developers.cloudflare.com/durable-objects/api/alarms/)

## Acceptance and validation

The Durable Object implementation must demonstrate:

- Successful manual import of the supplied disposable-account export, without logging its secrets or modifying the source file.
- Correct valid/invalid token verification and ARC decoding from the uploaded configuration.
- Ciphertext-only database inspection and authenticated-decryption failure after ciphertext, nonce or account metadata tampering.
- Rejection of unauthorized uploads, stale revisions, duplicate JSON keys, invalid configurations, changed ARC labels and removed ARC codes, including after rollback attempts.
- Recovery after object eviction, restart, failed writes and interrupted uploads.
- Isolation between customer accounts and environments, safe inspection output, and encryption-key rotation with retained snapshots.
- Measured request latency and throughput with the object in the verification path.

The current branch's 820 Worker tests with 100% coverage and 28 preflight/tooling tests validate the existing partitioned configuration prototype. They do not validate this proposed Durable Object implementation. Implementation and deployment of this design are subsequent work after review.
