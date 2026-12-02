# Proposal: bounded configuration dictionaries and public ARC snapshots

Status: implementation for inspection on `proposal/partitioned-backend-config`. No replacement PR is open. Production rollout requires discussion. The previous ARC-only PR is closed.

## Problem and recommendation

Moving ARC labels out of the backend secret helps the supplied account, but does not solve growth in API policies and verification keysets. Replace the single large secret with bounded dictionaries, grouped by meaning. Keep secret material in Worker secrets, and put only public ARC code-to-label definitions in KV. No application encryption is needed for these public labels.

Cloudflare supports JSON variables and encrypted text secrets. Its documented limit is 5 KB per variable or secret and 64 combined variables/secrets on Free, 128 on Paid. This proposal uses a conservative 4,500 UTF-8 byte budget for every generated value, including its manifest. Grouping by API and key ID is our engineering choice, rather than a layout mandated by Cloudflare.

| Content | Location | Example binding |
|---|---|---|
| Hostname → API policy | JSON variable dictionary | `APPROOV_CONFIG_APIS_001` |
| Key ID → pass/fail JWK pair | JSON-text secret dictionary | `APPROOV_CONFIG_KEYSETS_001` |
| Default account keys, ARC secrets, remaining export metadata | JSON-text secret dictionary | `APPROOV_CONFIG_CORE_001` |
| Versioned part names and SHA-256 hashes | JSON variable | `APPROOV_CONFIG_MANIFEST` |
| Public ARC code → label dictionary | Immutable KV entry | `arc/catalogue/<sha256>` |

We deliberately keep all keyset JWKs in secrets, including public verification keys. This simple classification also protects symmetric keys and future key formats. Unknown root fields stay in the secret core. API comments and hostnames are ordinary configuration visible to authorized configuration readers; accounts needing those private can keep the legacy secret pending a private-API variant.

The Worker reconstructs the existing backend object at startup and runs its existing validators. Token verification does not depend on KV availability. An unavailable, corrupted or non-additive ARC catalogue produces unavailable ARC annotation, never different verification decisions or silently substituted labels.

## Worked example (illustrative values only)

Input:

```json
{
  "currentArcEncodingSecret": "<secret>",
  "defaultPassJWKS": {"keys": ["<default-account JWK>"]},
  "passJWKS": {"keys": [{"kid":"payments","kty":"oct","k":"<secret>","alg":"HS256"}]},
  "failJWKS": {"keys": []},
  "apis": {"api.example.com":{"kid":"payments","isPassKeyPresent":true,"isFailKeyPresent":false}},
  "arcFlagMappings": {"0":"pass","1":"fail"}
}
```

`APPROOV_CONFIG_APIS_001` is the `apis` dictionary. `APPROOV_CONFIG_KEYSETS_001` is a secret containing:

```json
{"payments":{"pass":{"kid":"payments","kty":"oct","k":"<secret>","alg":"HS256"}}}
```

`APPROOV_CONFIG_CORE_001` contains the remaining fields, with empty pass/fail key arrays. The mappings become a public, hash-addressed KV object. A manifest records the exact part names and hashes. Examples contain placeholders, not usable keys or complete deployable configuration.

For the supplied development export, offline generation measured:

| Item | UTF-8 bytes |
|---|---:|
| Original compact full export | 4,075 |
| ARC catalogue moved to KV | 1,959 |
| Normalized core secret | 388 |
| API dictionary variable (10 APIs) | 1,754 |
| Manifest variable | 372 |

The core becomes 90.5% smaller than the compact original secret. Overall storage increases because the manifest and descriptors add overhead; the benefit is bounded values, clearer secret placement and controlled growth. These numbers precede addition of the lab's own hostname. The supplied account has no named keysets, so a synthetic large-keyset test is also required.

## ARC history and initial import

Existing codes MUST NOT be removed or relabelled. New codes MAY be added. Each account starts with an explicit imported baseline. Both baseline and candidate are immutable, digest-pinned KV snapshots. The Worker checks the candidate against the baseline; publishing tools compare the next candidate against the immediately previous release as well. Always comparing only the initial baseline would fail to protect later additions.

The supplied export has 84 entries. Code 69 says `root-without-xposed`; the repository's bundled catalogue says `root-without-exposed`. The isolated import preserves the account export exactly. It does not change the bundled catalogue. `--bootstrap` is an explicit initial-baseline choice and MUST NOT be reused for subsequent releases. When retiring a release, retain its catalogue and configuration for rollback.

This prototype's CLI checks a supplied baseline file offline. It does not provide a production release registry or prevent an authorized operator deliberately replacing the baseline pin. Production automation must obtain and advance the previous-release baseline from controlled release state, rather than trusting an arbitrary local filename.

## Inspection deployment

Use a separate Worker and KV namespace, with no production routes. The example entrypoint replies in echo mode and exposes `/__configuration`, which shows only part names, encodings and storage classes. Other paths exercise the normal verifier. It is not a forwarding proxy.

The import explicitly normalizes legacy `arcEncodingSecret` to `currentArcEncodingSecret` and supplies empty missing pass/fail JWKS containers. Adding the inspection hostname and enabling default-account verification are explicit lab-only choices; the original export remains untouched. The normal generated configuration leaves default-account acceptance disabled unless a lab hostname is supplied.

The deployment command must upload code, variables and secret parts together using Wrangler's `deploy --secrets-file`. Upload both KV snapshots first, then deploy their exact hashes. A new snapshot absent from some KV locations temporarily disables ARC annotation. It cannot make a partially assembled secret configuration valid.

## Constraints and decision points

Account limits of 25 APIs and 10 JWKS keys do not alone define a byte maximum. Key algorithm/length, pass/fail pairs, hostname lengths, comments, key IDs, ARC history and other fields also matter. Registrations, device lists and signing certificates do not contribute to this export unless the export actually includes them.

The generator measures actual values and rejects exhausted budgets. A binding budget includes all other variables/secrets and old retained secret parts; a KV namespace binding is a separate resource binding, not an environment-variable value. The prototype uses a deliberately small lab settings set. A production deployment must merge the selected environment's full settings and inventory retained secrets before calculating the total.

Questions to settle before a PR: whether API metadata can be ordinary variables for every customer; who controls the previous-release baseline; how old secret parts are cleaned up after rollback retention; and whether to retain whole-section text fragmentation or reject unusually large individual records.

Sources: [Cloudflare variables](https://developers.cloudflare.com/workers/configuration/environment-variables/), [secrets](https://developers.cloudflare.com/workers/configuration/secrets/), [limits](https://developers.cloudflare.com/workers/platform/limits/), [KV consistency](https://developers.cloudflare.com/kv/concepts/how-kv-works/).
