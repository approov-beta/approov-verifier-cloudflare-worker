# Inspection validation — 2 December 2026

Branch: `proposal/partitioned-backend-config`. No new PR opened.

| Check | Result |
|---|---|
| Worker suite | 831 tests passed |
| Coverage | 100% statements, branches, functions and lines |
| Preflight, tooling and generator tests | 29 passed |
| Dependency-audit policy tests | 28 passed |
| ESLint | Passed |
| Dependency audit | Passed; zero vulnerable entries |
| Vendored code integrity | Passed |
| Generated lab deployment dry run | Passed; secrets shown as hidden |
| Actual generated lab startup under local workerd | Passed |
| Original small account's valid signed HS256 token | `PASS` |
| Deliberately incorrect signing key | Verification did not pass |
| Echo token redaction | Passed |
| Local KV and account ARC code 69 | Imported label preserved and decoded |
| Live Cloudflare deployment | Pending: CLI login expired and refresh failed |

`npm test`, `npm run test:preflight`, `npm run test:audit`, `npm run lint`, `npm run audit`, and `npm run check:vendor` reproduce the automated checks. Worker tests require permission to open local loopback sockets. Coverage thresholds were retained at 100%; they were not lowered.

The local smoke command is documented in the specification. It executes the actual Wrangler bundle, with the supplied account export partitioned into local secret/variable bindings and the public catalogue seeded into a local KV namespace. It checks annotations in echo mode; a token verification failure is an annotation, not an HTTP rejection in that mode. Source credentials and generated JWTs are not printed or committed.

The sample lab adds only a test hostname in the generated copy, enables explicit default-account verification, and requires hostname audience validation. It leaves the original export untouched. The lab reports only binding names, storage classes and encoding at `/__configuration`.

A newly reported advisory affected the existing `ws` override and therefore development tooling. Updating that override from 8.21.0 to 8.23.0 restored a clean full dependency audit. See [the advisory](https://github.com/advisories/GHSA-37g9-w4hg-h9qr). Build output under ignored `local-config/` is excluded from lint alongside other generated bundles.

To unblock deployment, run `npx wrangler login` from this checkout. Once authenticated, the remaining steps are to create the isolated KV namespace, obtain the actual workers.dev hostname, regenerate its lab settings, upload the pinned public snapshots, deploy code and secret parts together, and perform live HTTP checks. No live URL is claimed by this report.


## Unsupported signing algorithm diagnostics

The full account export supplied later contains unused ES384 and PS256 signing
keys. Both legacy and partitioned configuration validation now report those
algorithms explicitly in both `passJWKS` and `failJWKS`, list the supported
HS256/ES256/RS256 set, explain that unused signing keys still reject the entire
export, and instruct the operator to update the account and export again. The
source export was left unchanged and no deployment was performed.

Eleven Worker regression cases cover diagnostics in all three JWKS sections,
aggregation and deduplication, unused keys, partitioned configuration, masked
unknown/missing algorithm values, encryption-only entries, sanitized malformed
keys and request rejection without forwarding. An additional preflight integration
test confirms the actionable error stops deployment before Wrangler is invoked.
The full Worker suite retains 100% coverage in all four categories; lint passes.
Supported algorithms and rejection policy remain unchanged. Detailed configuration
errors are emitted by preflight/startup; HTTP clients still receive a generic 500
if the request handler is called with invalid bindings.
