# Partitioned backend configuration v1

This specification describes the inspection implementation. MUST and MUST NOT are requirements; deployment procedures distinguish implemented checks from production automation still needed.

## Selection and representation

Without `APPROOV_CONFIG_MANIFEST`, the existing `APPROOV_BACKEND_CONFIG` path remains active. Presence of the manifest selects partitioned mode. Invalid partitioned configuration MUST fail startup; it MUST NOT fall back to a stale legacy secret. Unlisted parts are ignored, allowing a rollback version to retain additional uploaded secret names.

The manifest is an object, or JSON text representing an object:

```json
{
  "version": 1,
  "sections": {
    "core": {"encoding":"objects","parts":[{"name":"APPROOV_CONFIG_CORE_001","sha256":"<64 lowercase hex characters>"}]},
    "apis": {"encoding":"objects","parts":[{"name":"APPROOV_CONFIG_APIS_001","sha256":"<64 lowercase hex characters>"}]},
    "keysets": {"encoding":"objects","parts":[]}
  }
}
```

The sections are exactly `core`, `apis`, `keysets`. Part numbering starts at 001 independently in each section and is contiguous in manifest order. Part names follow `APPROOV_CONFIG_(CORE|APIS|KEYSETS)_NNN`. `core` and `keysets` values MUST be deployed as secrets. API parts and manifest are ordinary variables. Empty API/keyset dictionaries have zero parts; a valid core is still required by backend validation.

Canonical JSON recursively sorts object property names and uses compact `JSON.stringify` representation, preserving array order. Hashes use SHA-256 over UTF-8 canonical JSON for `objects` parts, or exact UTF-8 fragment bytes for `text` parts. Duplicate JSON object keys are rejected when parsing text. Hashes detect missing, corrupted or mixed-release parts; they do not authenticate against an operator authorized to change bindings.

## Packing and reconstruction

The generator greedily packs complete top-level dictionary records into parts of at most 4,500 UTF-8 bytes. APIs are keyed by hostname. Keysets are keyed by JWK `kid` and contain `pass` and/or `fail` JWK objects. A missing/empty kid uses the existing `__default__` convention. Duplicate same-side IDs are rejected. A pass/fail pair remains together in dictionary mode. All root fields except `apis` and `arcFlagMappings` remain in core; pass/fail JWKS metadata remains there with empty key arrays.

If any single dictionary record exceeds the budget, the entire section uses `encoding:"text"`. Canonical JSON for that section is split at Unicode code-point boundaries. Its ordered fragments each fit the budget. Secret sections remain secrets. On reconstruction, fragments are concatenated and parsed as one dictionary; JSON escapes may cross fragment boundaries safely. No truncation occurs.

The reader MUST reject invalid manifests, incorrect names or digests, missing parts, oversized values, duplicate dictionary records, malformed text and invalid key-pair shapes. It restores pass/fail arrays and delegates JWK, API assignment, ARC secret and verification-policy validation to the existing backend validator. Error messages MUST NOT include binding values. Preflight may defer unavailable secret parts; deployed startup MUST require every referenced part.

The generator MUST enforce the manifest budget and a configured combined variables/secrets count (default 64). It accepts an inventory of existing variable/secret names so shared names are counted once. Deployment preparation MUST supply the complete inventory, including retained stale secret bindings. Each section descriptor additionally limits its part array to 128 entries; the manifest byte budget is tighter in practice. The finite manifest budget can reject a configuration before platform binding limits are reached. No unlimited configuration size is promised.

## Signing algorithm compatibility

Reconstruction does not filter signing keys. The existing verifier accepts only
`HS256` with `oct`, `ES256` with `EC`/`P-256`, and `RS256` with `RSA`. `ES384`,
`PS256` and every other signing algorithm outside that allowlist are unsupported.
A disallowed signing key in any exported JWKS rejects the entire configuration,
even if it is not assigned to an enabled API. This prevents silent acceptance of
only part of the supplied export. Encryption-only keys remain ignored.

Preflight and startup must identify the affected JWKS section and recognized
unsupported algorithm names, list the supported algorithms, and instruct the
operator to replace/remove unsupported keys in the account and re-export. Unknown
or missing algorithm values must be masked, and diagnostics must not expose key
IDs, key material or arbitrary export values. The allowlist is unchanged by this
error-reporting improvement. See the [README](../README.md) for the full example
and remediation steps. A successful split alone does not establish compatibility.

## ARC KV protocol

`APPROOV_ARC_MAPPINGS_KV` is the namespace binding. `APPROOV_ARC_MAPPINGS_SHA256` pins the current catalogue; `APPROOV_ARC_MAPPINGS_KEY` MUST equal `arc/catalogue/<digest>`. `APPROOV_ARC_BASELINE_SHA256` pins an immutable previous-release account baseline at the same key convention. Omitting this optional baseline retains the earlier implementation's bundled-catalogue comparison.

Both objects contain only public decimal code-string → nonempty label mappings. Each is limited to 65,536 bytes. Digest and schema validation precede use. The candidate MUST include every baseline code with an identical label. Existing labels MUST NOT be replaced, codes MUST NOT be removed, and additions MAY be made. Subsequent publishing MUST advance the baseline to the previous release, thereby protecting codes added after bootstrap. The publisher MUST NOT overwrite historical KV keys.

The loader caches successful immutable snapshots per configured context. A bounded timeout and retry backoff limit failure impact. Failure returns unavailable ARC annotations with a fixed diagnostic. No secret, keyset, token or account backend export is stored in KV. KV's platform encryption does not make values confidential to authorized namespace readers, and application encryption is unnecessary for public labels.

## Offline preparation and lab deployment

From the repository root:

```sh
node scripts/partition-config.mjs /absolute/path/export.json local-config/release --bootstrap
# Later releases: supply the previously released catalogue.json instead of --bootstrap.
# Optional fourth argument adds the lab hostname and explicitly enables default keys.
```

Outputs: `wrangler.json`, `secrets.json` (0600), `catalogue.json`, `baseline.json`, and a value-free `report.json`. The destination must be new; files are created with exclusive writes. `local-config/` is gitignored. The source is never modified. Failure may leave partial local output; use a fresh directory after correction. This command generates an isolated echo-mode lab, not a production environment migration.

Before deploying: create a separate namespace; replace the placeholder namespace ID; set a unique Worker name; regenerate with its exact hostname if live token verification is required; validate the generated configuration with its secrets file; upload the canonical baseline and candidate to their pinned keys without replacing existing entries; deploy with `--secrets-file local-config/release/secrets.json`. The lab has no configured production routes and enables hostname audience validation. Do not commit secret output, copy it into documentation or include it in command arguments.

A production publisher still needs controlled release history, complete environment merging and retained-secret inventory. These are explicit gates before production adoption, not guarantees provided by the lab generator.

## Verification requirements

Test legacy compatibility, partition round trips, existing backend validators, dictionary packing, pass/fail pairing, oversized Unicode records, missing/tampered parts, malformed manifests, duplicate records, secret deferral, binding-budget exhaustion, immutable catalogue integrity and append-only history. Validate the supplied export without displaying credentials. Dry-run the actual lab bundle with generated secrets. After deployment, inspect `/__configuration` and exercise valid/invalid tokens against the lab hostname. Report deployment separately from local checks; a dry run is not a live deployment.


The reproducible local smoke command is:

```sh
node scripts/partition-config.mjs /absolute/path/export.json local-config/smoke --bootstrap worker.local
node scripts/inspect-config.mjs local-config/smoke worker.local
```

It bundles through Wrangler, starts workerd/Miniflare, seeds a real local KV namespace with the pinned snapshots, checks the inspection endpoint, signs valid and deliberately invalid HS256 test tokens using the prepared default key, and checks ARC code 69 against the imported catalogue. It requires a test account with a default HS256 key and ARC code 69, as in the supplied export. It emits only fixed conclusions and public labels. Annotate/echo mode still returns HTTP 200 for an invalid token; the smoke test checks `tokenResult` in the annotation rather than treating HTTP 200 as successful verification.
