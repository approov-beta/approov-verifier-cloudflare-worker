import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, readFileSync, statSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { spawnSync } from 'node:child_process'
import { makeBackendConfig } from './fixtures.js'
import { validateConfig } from '../scripts/preflight.mjs'

test('partition CLI protects secrets, preserves input, validates its output and enforces history', () => {
  const folder = mkdtempSync(join(tmpdir(), 'partition-cli-'))
  const source = join(folder, 'input.json')
  const backend = JSON.parse(makeBackendConfig())
  backend.arcEncodingSecret = backend.currentArcEncodingSecret
  delete backend.currentArcEncodingSecret
  backend.arcFlagMappings = { 0: 'pass', 69: 'account spelling' }
  const raw = JSON.stringify(backend)
  writeFileSync(source, raw)
  const run = (...args) => spawnSync(process.execPath, ['scripts/partition-config.mjs', ...args], { encoding: 'utf8' })
  try {
    const output = join(folder, 'first')
    const result = run(source, output, '--bootstrap', 'worker.local')
    assert.equal(result.status, 0, result.stderr)
    assert(!result.stdout.includes(backend.arcEncodingSecret))
    assert.equal(readFileSync(source, 'utf8'), raw)
    assert.equal(statSync(join(output, 'secrets.json')).mode & 0o777, 0o600)
    assert.equal(validateConfig(['--config', join(output, 'wrangler.json'), '--secrets-file', join(output, 'secrets.json')]).isValid, true)
    const baseline = join(output, 'catalogue.json')
    backend.arcFlagMappings[86] = 'added'
    writeFileSync(source, JSON.stringify(backend))
    assert.equal(run(source, join(folder, 'second'), baseline).status, 0)
    backend.arcFlagMappings[69] = 'changed'
    writeFileSync(source, JSON.stringify(backend))
    const rejected = run(source, join(folder, 'third'), baseline)
    assert.equal(rejected.status, 1)
    assert(!rejected.stderr.includes(backend.arcEncodingSecret))
    assert.equal(run(source, output, '--bootstrap').status, 1)
    assert.equal(run().status, 1)
  } finally {
    rmSync(folder, { recursive: true, force: true })
  }
})
