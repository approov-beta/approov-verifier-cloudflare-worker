import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, writeFileSync, statSync, rmSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { splitBackendConfig } from '../scripts/arc-catalogue.mjs'

const folder = mkdtempSync(join(tmpdir(), 'approov-catalogue-'))
after(() => rmSync(folder, { recursive: true, force: true }))
const reviewedText = readFileSync(new URL('../plugins/arc/arc-flag-mappings.json', import.meta.url), 'utf8')
const reviewed = JSON.parse(reviewedText)
const secret = 'PRIVATE-TEST-CREDENTIAL'
const source = (mappings = reviewed) => JSON.stringify({ arcFlagMappings: mappings, currentArcEncodingSecret: secret })
const cli = (...args) => spawnSync(process.execPath, ['scripts/arc-catalogue.mjs', ...args], { encoding: 'utf8' })

test('split separates public labels from secrets and creates stable content addressing', () => {
  const result = splitBackendConfig(source(), reviewedText)
  assert.equal(JSON.parse(result.secret).currentArcEncodingSecret, secret)
  assert.equal(Object.hasOwn(JSON.parse(result.secret), 'arcFlagMappings'), false)
  assert.deepEqual(JSON.parse(result.catalogue), reviewed)
  assert.equal(result.catalogue.includes(secret), false)
  assert.equal(result.digest, createHash('sha256').update(result.catalogue).digest('hex'))
  assert.equal(result.key, `arc/catalogue/${result.digest}`)
  assert.deepEqual(splitBackendConfig(source(), reviewedText), result)
})

test('split rejects changed, removed and unreviewed codes, duplicates and oversized secrets', () => {
  for (const value of [
    source({ ...reviewed, 1: 'renamed' }), source({ 1: reviewed[1] }),
    source({ ...reviewed, 1000: 'not-reviewed' }),
    '{"arcFlagMappings":{"1":"debug","\\u0031":"renamed"}}',
    source().replace(secret, 's'.repeat(5001)), 'null', '[]', 'true',
    JSON.stringify({ currentArcEncodingSecret: secret })
  ]) assert.throws(() => splitBackendConfig(value, reviewedText))
  const next = { ...reviewed, 1000: 'reviewed-addition' }
  assert.deepEqual(JSON.parse(splitBackendConfig(source(next), JSON.stringify(next)).catalogue), next)
})

test('CLI writes protected files, preserves input, and never prints credentials', () => {
  const input = join(folder, 'input.json')
  const output = join(folder, 'split')
  writeFileSync(input, source())
  const result = cli('split', input, output)
  assert.equal(result.status, 0, result.stderr)
  assert.ok(!result.stdout.includes(secret))
  assert.ok(!result.stderr.includes(secret))
  assert.equal(readFileSync(input, 'utf8'), source())
  assert.equal(statSync(join(output, 'approov-config.runtime.json')).mode & 0o777, 0o600)
  const bindings = JSON.parse(readFileSync(join(output, 'approov-secrets.json'), 'utf8'))
  assert.equal(JSON.parse(bindings.APPROOV_BACKEND_CONFIG).currentArcEncodingSecret, secret)
  const manifest = JSON.parse(readFileSync(join(output, 'arc-mappings.manifest.json'), 'utf8'))
  const mappings = readFileSync(join(output, 'arc-mappings.json'), 'utf8')
  assert.equal(manifest.sha256, createHash('sha256').update(mappings).digest('hex'))
  // Existing outputs are never overwritten, even on accidental republication.
  assert.equal(cli('split', input, output).status, 1)
})

test('CLI rejects invalid inputs and exposes only fixed diagnostics', () => {
  const invalid = join(folder, 'invalid.json')
  writeFileSync(invalid, `{${secret}`)
  const output = join(folder, 'invalid-output')
  for (const args of [[], ['unknown'], ['split', invalid, output], ['check', invalid, invalid], ['check-git', 'invalid-ref'], ['split', invalid, output, 'extra']]) {
    const result = cli(...args)
    assert.equal(result.status, 1)
    assert.ok(!result.stdout.includes(secret))
    assert.ok(!result.stderr.includes(secret))
  }
  assert.equal(existsSync(output), false)
  const huge = join(folder, 'huge.json')
  writeFileSync(huge, ' '.repeat(1048577))
  assert.equal(cli('split', huge, output).status, 1)
})

test('publication checks reject stale candidates against the latest accepted catalogue', () => {
  const baseline = join(folder, 'baseline.json')
  const candidate = join(folder, 'candidate.json')
  writeFileSync(baseline, JSON.stringify({ ...reviewed, 1000: 'already-accepted' }))
  writeFileSync(candidate, JSON.stringify({ ...reviewed, 1001: 'stale-addition' }))
  assert.equal(cli('check', baseline, candidate).status, 1)
  writeFileSync(candidate, JSON.stringify({ ...reviewed, 1000: 'already-accepted', 1001: 'new-addition' }))
  assert.equal(cli('check', baseline, candidate).status, 0)
  assert.equal(cli('check', candidate, candidate).status, 0)
  assert.equal(cli('check-git', 'origin/main').status, 0)
})

test('preflight recognizes a configured namespace and validates split secret files', async () => {
  const { validateConfig } = await import('../scripts/preflight.mjs')
  const { makeEnv } = await import('./fixtures.js')
  const result = splitBackendConfig(JSON.stringify({ ...JSON.parse(makeEnv().APPROOV_BACKEND_CONFIG), arcFlagMappings: reviewed }), reviewedText)
  const config = join(folder, 'wrangler.json')
  const secrets = join(folder, 'secrets.json')
  writeFileSync(config, JSON.stringify({
    name: 'approov-kv-preflight',
    main: resolve('src/index.js'),
    compatibility_date: '2025-12-15',
    compatibility_flags: ['nodejs_compat'],
    vars: { APPROOV_MODE: 'annotate', API_DOMAIN: 'upstream.example.com', APPROOV_ARC_MAPPINGS_KEY: result.key, APPROOV_ARC_MAPPINGS_SHA256: result.digest },
    kv_namespaces: [{ binding: 'APPROOV_ARC_MAPPINGS_KV', id: '0123456789abcdef0123456789abcdef' }]
  }))
  writeFileSync(secrets, JSON.stringify({ APPROOV_BACKEND_CONFIG: result.secret }))
  const context = validateConfig(['--config', config, '--secrets-file', secrets])
  assert.equal(context.isValid, true)
  assert.equal(typeof context.pluginConfig.arc.loadMappings, 'function')
  const build = spawnSync(process.execPath, [
    'scripts/wrangler.mjs', 'deploy', '--dry-run', '--outdir', join(folder, 'kv-build'),
    '--config', config, '--secrets-file', secrets
  ], { encoding: 'utf8', timeout: 30000 })
  assert.equal(build.status, 0, build.stderr)
  assert.match(build.stdout, /APPROOV_ARC_MAPPINGS_KV/)
  assert.ok(!build.stdout.includes(result.secret))
})
