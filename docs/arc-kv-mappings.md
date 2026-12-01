# Store public ARC mappings in KV

Keep key material in the `APPROOV_BACKEND_CONFIG` Worker secret and optionally
store only `arcFlagMappings` in KV. The catalogue contains numeric codes and
property labels, so no application encryption is needed. ARC encoding secrets,
symmetric JWK material, and the separate account message-signing secret stay in
Worker secret bindings. Never upload the complete backend export to KV.

Existing inline configurations continue to work without changes. KV mode is
optional and requires the ARC plugin to be included in the build.

## Permanent code meanings

Once a code is published, its meaning is permanent. Never remove it, change its
label, or reuse it. Additions must first be reviewed in
[`plugins/arc/arc-flag-mappings.json`](../plugins/arc/arc-flag-mappings.json).

CI compares that file with the latest fetched `origin/main` catalogue and rejects
removals or changed labels. The split command accepts only the reviewed catalogue,
so new export definitions require a catalogue PR first. The Worker independently
requires each KV snapshot to preserve every bundled definition. A snapshot may
include additional codes; unknown decoded codes retain their numeric labels.

Require the Unit tests CI status, an up-to-date branch, and review on `main` to
serialize catalogue acceptance. These repository protection settings must be
configured by maintainers; adding a workflow does not enable them automatically.
A stale proposal must incorporate additions accepted in the meantime. Do not
revert catalogue additions when rolling back application changes.

## Split and validate an export

Export a backend configuration compatible with the current Worker, then run:

```shell
approov secret -getBackendConfig approov-config.json
npm run arc:catalogue -- split approov-config.json local-config
```

The command checks catalogue definitions, rejects duplicate JSON properties, and
creates these files with owner-only read/write permissions:

| File | Contents |
|---|---|
| `local-config/approov-config.runtime.json` | Compact backend JSON with mappings removed; still contains secrets. |
| `local-config/approov-secrets.json` | The same JSON wrapped as `APPROOV_BACKEND_CONFIG`, for preflight. |
| `local-config/arc-mappings.json` | Public catalogue only. |
| `local-config/arc-mappings.manifest.json` | Content-addressed KV key and SHA-256 digest. |

Inputs are preserved and existing output files are never overwritten. Use a new
output directory for each release. The command prints sizes, the public object
key, and its digest, never secret values. It rejects a remaining secret over
5,000 UTF-8 bytes. It checks catalogue structure; full Worker key and policy
validation is performed by the preflight command below.

`local-config/` and generated secret filenames are git-ignored. Keep any other
output directory outside source control. Catalogue publication artifacts contain
public data, but export and runtime secret files must remain private.

## Configure and publish

Create a dedicated namespace:

```shell
npx wrangler kv namespace create APPROOV_ARC_MAPPINGS_KV
```

In the existing `[vars]` section of `wrangler.toml`, add the key and digest printed
by the split command. Add the namespace table outside `[vars]`:

```toml
# Add inside the existing [vars] table:
APPROOV_ARC_MAPPINGS_KEY = "arc/catalogue/<sha256>"
APPROOV_ARC_MAPPINGS_SHA256 = "<sha256>"

# Add as a top-level array table, outside [vars]:
[[kv_namespaces]]
binding = "APPROOV_ARC_MAPPINGS_KV"
id = "<namespace-id>"
```

All three settings are required together. The object key must be exactly
`arc/catalogue/` followed by its digest. Inline `arcFlagMappings` and a KV source
cannot be configured simultaneously. The existing required
`APPROOV_BACKEND_CONFIG` secret is retained.

Publish only the public file, using the exact key from the manifest:

```shell
npx wrangler kv key put "arc/catalogue/<sha256>" --binding APPROOV_ARC_MAPPINGS_KV --path local-config/arc-mappings.json --remote
npm run validate:config -- --secrets-file local-config/approov-secrets.json
npm run deploy -- --secrets-file local-config/approov-secrets.json
```

Preflight validates local settings, key material, and served hostnames; it does
not fetch or attest to the remote KV contents. `--secrets-file` uploads the reduced
secret with the new Worker version and prevents the wrapper from validating the
unsplit export left beside `wrangler.toml`. Pre-publish the catalogue, verify
the uploaded bytes, and exercise a preview before production promotion. A
successful read in one region does not establish global availability.

For local development, seed the same file with `--local` instead of `--remote`,
and put the reduced `APPROOV_BACKEND_CONFIG` value in `.dev.vars`. Named Wrangler
environments need their own vars, secrets, and namespace binding. Pass `--env`
consistently to validation, KV operations, and deployment.

## Publication and failure behavior

Each snapshot uses its SHA-256 digest as its KV key. Publish complete catalogues
as new objects, not individual code updates or a mutable `latest` object. Reusing
the same bytes gives the same key; never overwrite a published object with other
bytes, expire it, or delete it during the rollback window. Historical catalogue
definitions remain in the reviewed repository even after storage cleanup.

KV is not a write-once store: administrators and writers can replace or delete
values. Restrict write credentials to a serialized release process and restrict
direct namespace administration. The pinned digest detects substitution, and
the Worker rejects snapshots that remove or relabel bundled codes, but neither
mechanism prevents an administrator from causing an availability failure.

The plugin loads a snapshot during request evaluation, not module startup. It
streams at most 64 KiB, checks the digest, validates the catalogue, and caches the
immutable result per configured context. Concurrent first loads share one read.
A load has a 750 ms timeout; failed loads retry after a 1 second backoff.

On missing, invalid, delayed, oversized, or unavailable KV data, ARC annotation
is `null` and logs report `UNAVAILABLE` without including contents. There is no
silent fallback to bundled labels. Token verification and configured enforcement
continue independently, following the existing annotation-only plugin contract.
If downstream policy requires ARC labels, account for this unavailable outcome.

KV propagation and negative lookup caching can delay new snapshots. Existing
isolates retain their pinned catalogue; advancing the pin requires deployment.
For code rollback, retain the newest compatible catalogue pin where possible.
An older Worker may not recognize newer codes, but it must not reinterpret them.

## Export compatibility

Moving mappings does not transform an older backend export format. The current
Worker expects default/pass/fail JWKS and current/pending/previous ARC secret
fields. An older export with only `arcEncodingSecret` and no pass/fail keysets
needs a compatible fresh export or a separately implemented migration. The split
tool deliberately does not enable default-account-secret acceptance or change
API registration and verification policy.

Even spelling corrections count as a label change. For example, replacing
code 69's existing `root-without-exposed` label with `root-without-xposed` is
rejected. Resolve differences in an export before publishing; the splitter must
not silently rename established meanings. A new code must be reviewed as an
addition to the catalogue before the split command accepts it.
