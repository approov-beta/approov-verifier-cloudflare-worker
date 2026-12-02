import { readFile, writeFile, mkdir, chmod } from 'node:fs/promises'
import { resolve } from 'node:path'
import { partitionBackend, partDigest } from '../src/config/partitions.mjs'
import { canonicalJson, parseUniqueJson } from '../src/utils/json.mjs'
import { parseCatalogue, assertAdditiveCatalogue } from '../plugins/arc/catalogue.js'

// Explicit offline preparation. Never deploys, uploads secrets, or overwrites a baseline.
const [source, directory, baselinePath, hostname] = process.argv.slice(2)
try {
  if (!source || !directory || !baselinePath) throw new Error('Usage: node scripts/partition-config.mjs EXPORT OUTPUT BASELINE|--bootstrap [LAB_HOSTNAME]')
  const backend = parseUniqueJson(await readFile(source, 'utf8'))
  if (backend.arcEncodingSecret !== undefined) {
    if (backend.currentArcEncodingSecret !== undefined) throw new Error('Ambiguous legacy ARC secret')
    backend.currentArcEncodingSecret = backend.arcEncodingSecret
    delete backend.arcEncodingSecret
  }
  backend.passJWKS ??= { keys: [] }
  backend.failJWKS ??= { keys: [] }
  const catalogue = parseCatalogue(canonicalJson(backend.arcFlagMappings))
  const baseline = baselinePath === '--bootstrap' ? catalogue : parseCatalogue(await readFile(baselinePath, 'utf8'))
  assertAdditiveCatalogue(baseline, catalogue)
  if (hostname) backend.apis[hostname] = { kid: '', isPassKeyPresent: true, isFailKeyPresent: false, comment: 'Isolated inspection Worker only' }
  const vars = {
    API_DOMAIN: 'postman-echo.com',
    APPROOV_MODE: 'annotate',
    APPROOV_ACCEPT_DEFAULT_ACCOUNT_SECRET: hostname ? 'true' : 'false',
    APPROOV_TOKEN_AUDIENCE_FROM_HOST: 'true',
    APPROOV_ECHO_MODE: 'true',
    APPROOV_DEBUG: 'false',
    APPROOV_ARC_MAPPINGS_KEY: `arc/catalogue/${partDigest(canonicalJson(catalogue))}`,
    APPROOV_ARC_MAPPINGS_SHA256: partDigest(canonicalJson(catalogue)),
    APPROOV_ARC_BASELINE_SHA256: partDigest(canonicalJson(baseline))
  }
  const generated = partitionBackend(backend, { existingNames: Object.keys(vars) })
  const config = {
    name: 'approov-config-inspection',
    main: resolve('examples/configuration-lab.js'),
    compatibility_date: '2025-12-15',
    compatibility_flags: ['nodejs_compat'],
    workers_dev: true,
    vars: { ...vars, ...generated.vars },
    secrets: { required: Object.keys(generated.secrets) },
    kv_namespaces: [{ binding: 'APPROOV_ARC_MAPPINGS_KV', id: 'REPLACE_WITH_ISOLATED_NAMESPACE_ID' }]
  }
  await mkdir(directory, { recursive: true, mode: 0o700 })
  const save = async (name, data, secret = false) => {
    const path = resolve(directory, name)
    await writeFile(path, JSON.stringify(data, null, secret ? 0 : 2) + '\n', { mode: secret ? 0o600 : 0o644, flag: 'wx' })
    if (secret) await chmod(path, 0o600)
  }
  await save('wrangler.json', config)
  await save('secrets.json', generated.secrets, true)
  // Canonical bytes are the exact bytes pinned in the configuration.
  await writeFile(resolve(directory, 'catalogue.json'), canonicalJson(catalogue), { flag: 'wx' })
  await writeFile(resolve(directory, 'baseline.json'), canonicalJson(baseline), { flag: 'wx' })
  const report = { apiCount: Object.keys(backend.apis).length, keysetCount: backend.passJWKS.keys.length + backend.failJWKS.keys.length, arcCodes: Object.keys(catalogue).length, totalBindings: generated.totalBindings, parts: generated.report, bootstrap: baselinePath === '--bootstrap', labHostnameAdded: Boolean(hostname) }
  await save('report.json', report)
  console.log(JSON.stringify(report, null, 2))
} catch (error) {
  // Source parsing errors can contain credentials; keep diagnostics fixed.
  console.error(error.message.startsWith('Usage:') ? error.message : 'Configuration preparation failed; check source, baseline, output directory and size budgets. No deployment was attempted.')
  process.exitCode = 1
}
