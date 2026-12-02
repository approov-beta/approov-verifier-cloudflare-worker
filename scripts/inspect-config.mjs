// Run the actual inspection entrypoint locally against a prepared release.
// Tokens and key material stay in this process and are never printed.
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { spawnSync } from 'node:child_process'
import { Miniflare } from 'miniflare'
import jwt from 'jsonwebtoken'
import crypto from 'node:crypto'

const directory = resolve(process.argv[2])
const hostname = process.argv[3] || 'worker.local'
const config = JSON.parse(await readFile(resolve(directory, 'wrangler.json'), 'utf8'))
const secrets = JSON.parse(await readFile(resolve(directory, 'secrets.json'), 'utf8'))
const { readBackendConfig } = await import('../src/config/partitions.mjs')
const bindings = { ...config.vars, ...secrets }
const errors = []
const backend = JSON.parse(readBackendConfig(bindings, errors))
assert.deepEqual(errors, [])
const require = createRequire(import.meta.url)
const cli = resolve(require.resolve('wrangler/package.json'), '..', 'bin/wrangler.js')
const output = resolve(directory, 'smoke-bundle')
const built = spawnSync(process.execPath, [cli, 'deploy', '--dry-run', '--config', resolve(directory, 'wrangler.json'), '--secrets-file', resolve(directory, 'secrets.json'), '--outdir', output], { encoding: 'utf8' })
assert.equal(built.status, 0, built.stderr)
const script = await readFile(resolve(output, 'configuration-lab.js'), 'utf8')
const worker = new Miniflare({ modules: true, script, compatibilityDate: config.compatibility_date, compatibilityFlags: config.compatibility_flags, bindings, kvNamespaces: ['APPROOV_ARC_MAPPINGS_KV'] })
try {
  await worker.ready
  const kv = await worker.getKVNamespace('APPROOV_ARC_MAPPINGS_KV')
  await kv.put(config.vars.APPROOV_ARC_MAPPINGS_KEY, await readFile(resolve(directory, 'catalogue.json'), 'utf8'))
  await kv.put(`arc/catalogue/${config.vars.APPROOV_ARC_BASELINE_SHA256}`, await readFile(resolve(directory, 'baseline.json'), 'utf8'))
  const inspection = await worker.dispatchFetch(`https://${hostname}/__configuration`)
  assert.equal(inspection.status, 200)
  const summary = await inspection.json()
  assert.equal(summary.format, 1)
  const defaultKey = backend.defaultPassJWKS.keys.find(key => key.alg === 'HS256')
  const secret = Buffer.from(defaultKey.k, 'base64url')
  const hmac = crypto.createHmac('sha256', backend.currentArcEncodingSecret).update('AAAAA').digest()
  let base = 0
  const arc = 'AAAAA' + [0, 31, 63, 69, 69].map((code, i) => {
    const symbol = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[(code - base) ^ (hmac[i] & 31)]
    if ((code & 31) === 31) base += 32
    return symbol
  }).join('')
  const payload = { aud: hostname, exp: Math.floor(Date.now() / 1000) + 300, arc }
  const valid = jwt.sign(payload, secret, { algorithm: 'HS256', keyid: defaultKey.kid })
  const invalid = jwt.sign(payload, Buffer.from('deliberately-wrong-test-key'), { algorithm: 'HS256', keyid: defaultKey.kid })
  const outcomes = []
  for (const token of [valid, invalid]) {
    const response = await worker.dispatchFetch(`https://${hostname}/inspect`, { headers: { 'Approov-Token': token } })
    assert.equal(response.status, 200)
    const echo = await response.json()
    const result = JSON.parse(Buffer.from(echo.headers['approov-result'], 'base64').toString())
    outcomes.push(result)
    assert(!JSON.stringify(echo).includes(token))
  }
  // Emit only fixed conclusions after checking actual verifier output.
  assert.equal(outcomes[0].tokenResult, 'PASS')
  const catalogue = JSON.parse(await readFile(resolve(directory, 'catalogue.json'), 'utf8'))
  assert.deepEqual(outcomes[0].arcProperties, ['pass', catalogue['69'], catalogue['69']])
  assert.notEqual(outcomes[1].tokenResult, 'PASS')
  console.log(JSON.stringify({ startup: 'passed', inspection: 'passed', validToken: 'PASS', invalidToken: 'rejected', tokenRedaction: 'passed', arc: outcomes[0].arcProperties }, null, 2))
} finally {
  await worker.dispose()
}
