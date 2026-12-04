// Imported by preflight.test.mjs so CI runs these in Node, outside Vitest.
// They cover the deployment path: packing the backend export, validating the
// packed form, and handing it to Wrangler in a private secrets file.
import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import jwt from 'jsonwebtoken'
import { Miniflare } from 'miniflare'
import { describeUpload, inspectConfig, validateConfig } from '../scripts/preflight.mjs'
import { run, withSecretsFile } from '../scripts/wrangler.mjs'
import { MAX_PARTS, PART_BYTES, packBackendConfig } from '../src/config/backend-config.mjs'
import { BACKEND_CONFIG, FUTURE_EXP, PASS_PRIVATE_KEY, failJwk, makeBackendConfig, passJwk, signEs256 } from './fixtures.js'

const root = mkdtempSync(join(tmpdir(), 'approov-upload-'))
after(() => rmSync(root, { recursive: true, force: true }))
const main = resolve('src/index.js')
const baseConfig = { name: 'approov-upload-test', main, compatibility_date: '2025-12-15', compatibility_flags: ['nodejs_compat'], vars: { APPROOV_MODE: 'annotate', API_DOMAIN: 'origin.example.com' } }

// Each case gets its own folder, so one export never leaks into another case.
const project = (name, settings = {}) => {
  const folder = join(root, name)
  mkdirSync(folder)
  const configPath = join(folder, 'wrangler.json')
  writeFileSync(configPath, JSON.stringify({ ...baseConfig, ...settings }))
  return { folder, configPath, exportPath: join(folder, 'approov-config.json') }
}

// A large export: 25 APIs and 10 keysets.
const largeConfig = (extra = {}) => {
  const kids = Array.from({ length: 10 }, (_, i) => `keyset-${i}`)
  const apis = { ...BACKEND_CONFIG.apis }
  for (let i = 0; i < 24; i++) {
    apis[`api-${i}.example.com`] = { kid: kids[i % 10], isPassKeyPresent: true, isFailKeyPresent: true, comment: 'API uses key ID present in both pass and fail key sets' }
  }
  return {
    ...BACKEND_CONFIG,
    passJWKS: { keys: [passJwk, ...kids.map(kid => ({ ...passJwk, kid }))] },
    failJWKS: { keys: [failJwk, ...kids.map(kid => ({ ...failJwk, kid }))] },
    apis,
    ...extra
  }
}
const pretty = (config) => JSON.stringify(config, null, 2) + '\n'
const partNames = (secrets) => Object.keys(secrets).filter(name => /^APPROOV_BACKEND_CONFIG_\d+$/.test(name))
const joined = (secrets) => partNames(secrets).map(name => secrets[name]).join('')

// A stand-in for the Wrangler CLI: it records its arguments and the secrets
// file it was given, while that file still exists.
const stubCli = join(root, 'stub-cli.mjs')
writeFileSync(stubCli, `
  import { readFileSync, statSync, writeFileSync } from 'node:fs'
  const args = process.argv.slice(2)
  const at = args.indexOf('--secrets-file')
  const file = at < 0 ? null : args[at + 1]
  writeFileSync(process.env.APPROOV_TEST_RECORD, JSON.stringify({
    args,
    file,
    secrets: file ? JSON.parse(readFileSync(file, 'utf8')) : null,
    mode: file ? statSync(file).mode & 0o777 : null
  }))
  process.exitCode = Number(process.env.APPROOV_TEST_EXIT || 0)
`)
const runStub = async (t, args, exit = 0) => {
  const record = join(root, `record-${crypto.randomUUID()}.json`)
  process.env.APPROOV_TEST_RECORD = record
  process.env.APPROOV_TEST_EXIT = String(exit)
  const log = t.mock.method(console, 'log', () => {})
  try {
    const code = await run(args, { cli: stubCli })
    return { code, record: existsSync(record) ? JSON.parse(readFileSync(record, 'utf8')) : null, output: log.mock.calls.map(call => call.arguments.join(' ')) }
  } finally {
    log.mock.restore()
    delete process.env.APPROOV_TEST_RECORD
    delete process.env.APPROOV_TEST_EXIT
  }
}

test('a small export beside the Wrangler file is uploaded as one compact secret', () => {
  const { configPath, exportPath } = project('small')
  writeFileSync(exportPath, pretty(BACKEND_CONFIG))
  const { context, upload } = inspectConfig(['deploy', '--config', configPath])
  assert.equal(context.isValid, true)
  assert.deepEqual(Object.keys(upload.secrets), ['APPROOV_BACKEND_CONFIG'])
  assert.deepEqual(JSON.parse(upload.secrets.APPROOV_BACKEND_CONFIG), BACKEND_CONFIG)
  assert.equal(upload.parts, 0)
  assert.equal(upload.bytes, upload.secrets.APPROOV_BACKEND_CONFIG.length)
  assert.ok(upload.bytes < readFileSync(exportPath).length)
  assert.equal(describeUpload(upload), `Approov backend configuration from approov-config.json: ${upload.bytes} bytes in one secret`)
  assert.equal(validateConfig(['deploy', '--config', configPath]).isValid, true)
})

test('a large export is validated in the packed form that is uploaded', () => {
  const { configPath, exportPath } = project('large')
  const config = largeConfig()
  writeFileSync(exportPath, pretty(config))
  const { context, upload } = inspectConfig(['deploy', '--config', configPath])
  assert.equal(context.isValid, true)
  assert.equal(context.approovApiPolicies.size, 25)
  assert.equal(context.approovTokenPassKeys.size, 11)
  assert.ok(upload.parts > 1)
  assert.equal(partNames(upload.secrets).length, upload.parts)
  for (const value of Object.values(upload.secrets)) assert.ok(Buffer.byteLength(value) <= PART_BYTES)
  assert.deepEqual(JSON.parse(joined(upload.secrets)), config)
  assert.deepEqual(JSON.parse(upload.secrets.APPROOV_BACKEND_CONFIG), {
    approovBackendConfigParts: upload.parts,
    sha256: crypto.createHash('sha256').update(joined(upload.secrets)).digest('hex')
  })
  assert.equal(describeUpload(upload), `Approov backend configuration from approov-config.json: ${upload.bytes.toLocaleString('en-US')} bytes in ${upload.parts} secret parts (APPROOV_BACKEND_CONFIG_1 to _${upload.parts})`)
})

test('a large export with RSA-4096 keys deploys and verifies tokens', { timeout: 120000 }, async () => {
  const jwkOf = (publicKey, kid) => ({ ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' })
  const pass = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 })
  const fail = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 })
  const kids = Array.from({ length: 10 }, (_, i) => `rsa-${i}`)
  const apis = {}
  for (let i = 0; i < 25; i++) {
    apis[`api-${i}.example.com`] = { kid: kids[i % 10], isPassKeyPresent: true, isFailKeyPresent: true, comment: 'API uses key ID present in both pass and fail key sets' }
  }
  const config = {
    arcEncodingSecret: 'unit-test-arc-secret',
    pendingARCEncodingSecret: 'pending-arc-secret',
    previousARCEncodingSecrets: Array.from({ length: 10 }, (_, i) => ({ ARCEncodingSecret: `previous-arc-secret-${i}`, Timestamp: 1767225600 + i })),
    defaultPassJWKS: { keys: [BACKEND_CONFIG.defaultPassJWKS.keys[0], { alg: 'A256GCMKW', k: 'c'.repeat(43), kid: '_A256GCMKW', kty: 'oct', use: 'enc' }] },
    passJWKS: { keys: kids.map(kid => jwkOf(pass.publicKey, kid)) },
    failJWKS: { keys: kids.map(kid => jwkOf(fail.publicKey, kid)) },
    arcFlagMappings: JSON.parse(readFileSync(resolve('plugins/arc/arc-flag-mappings.json'), 'utf8')),
    apis
  }
  const { folder, configPath, exportPath } = project('rsa-4096')
  writeFileSync(exportPath, pretty(config))
  const { context, upload } = inspectConfig(['deploy', '--config', configPath])
  assert.equal(context.isValid, true)
  assert.equal(context.pluginConfig.arc.secrets.length, 12, 'the ARC secrets of a backend-named export are read')
  assert.ok(upload.bytes > 20000, `expected a realistic worst case, got ${upload.bytes} bytes`)
  assert.equal(upload.parts, Math.ceil(upload.bytes / PART_BYTES))
  assert.ok(upload.parts <= 8)
  assert.deepEqual(JSON.parse(joined(upload.secrets)), config)

  // Run the real bundle with exactly the secrets the deployment would upload.
  const require = createRequire(import.meta.url)
  const cli = join(resolve(require.resolve('wrangler/package.json'), '..'), 'bin/wrangler.js')
  const built = spawnSync(process.execPath, [cli, 'deploy', '--dry-run', '--config', configPath, '--outdir', join(folder, 'bundle')], { encoding: 'utf8' })
  assert.equal(built.status, 0, built.stderr)
  const worker = new Miniflare({
    modules: true,
    script: readFileSync(join(folder, 'bundle', 'index.js'), 'utf8'),
    compatibilityDate: '2025-12-15',
    compatibilityFlags: ['nodejs_compat'],
    bindings: { ...baseConfig.vars, APPROOV_ECHO_MODE: 'true', ...upload.secrets }
  })
  try {
    await worker.ready
    const result = async (hostname, token) => {
      const response = await worker.dispatchFetch(`https://${hostname}/resource`, { headers: { 'Approov-Token': token } })
      assert.equal(response.status, 200)
      const echoed = Object.fromEntries(Object.entries((await response.json()).headers).map(([name, value]) => [name.toLowerCase(), value]))
      return JSON.parse(Buffer.from(String(echoed['approov-result']), 'base64').toString('utf8')).tokenResult
    }
    const sign = (key, kid) => jwt.sign({ exp: FUTURE_EXP, ip: '1.2.3.4' }, key.privateKey, { algorithm: 'RS256', header: { kid }, noTimestamp: true })
    assert.equal(await result('api-24.example.com', sign(pass, 'rsa-4')), 'PASS')
    assert.equal(await result('api-7.example.com', sign(pass, 'rsa-7')), 'PASS')
    assert.equal(await result('api-7.example.com', sign(fail, 'rsa-7')), 'FAIL')
    assert.notEqual(await result('api-7.example.com', sign(crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }), 'rsa-7')), 'PASS')
  } finally {
    await worker.dispose()
  }

  // The same bundle refuses to start when one part is missing or stale.
  for (const damage of [
    secrets => { delete secrets.APPROOV_BACKEND_CONFIG_3 },
    secrets => { secrets.APPROOV_BACKEND_CONFIG_3 = packBackendConfig(pretty({ ...config, currentArcEncodingSecret: 'another-export' })).secrets.APPROOV_BACKEND_CONFIG_1 }
  ]) {
    const secrets = { ...upload.secrets }
    damage(secrets)
    const broken = new Miniflare({
      modules: true,
      script: readFileSync(join(folder, 'bundle', 'index.js'), 'utf8'),
      compatibilityDate: '2025-12-15',
      compatibilityFlags: ['nodejs_compat'],
      bindings: { ...baseConfig.vars, ...secrets }
    })
    try { await assert.rejects(broken.ready) } finally {
      try { await broken.dispose() } catch { /* expected after refused startup */ }
    }
  }
})

test('an ES256 token verifies on the real bundle configured from parts', { timeout: 60000 }, async () => {
  const { folder, configPath, exportPath } = project('bundle-es256')
  writeFileSync(exportPath, pretty(largeConfig()))
  const { upload } = inspectConfig(['deploy', '--config', configPath])
  assert.ok(upload.parts > 1)
  const require = createRequire(import.meta.url)
  const cli = join(resolve(require.resolve('wrangler/package.json'), '..'), 'bin/wrangler.js')
  const built = spawnSync(process.execPath, [cli, 'deploy', '--dry-run', '--config', configPath, '--outdir', join(folder, 'bundle')], { encoding: 'utf8' })
  assert.equal(built.status, 0, built.stderr)
  const worker = new Miniflare({
    modules: true,
    script: readFileSync(join(folder, 'bundle', 'index.js'), 'utf8'),
    compatibilityDate: '2025-12-15',
    compatibilityFlags: ['nodejs_compat'],
    bindings: { ...baseConfig.vars, APPROOV_ECHO_MODE: 'true', ...upload.secrets }
  })
  try {
    await worker.ready
    const response = await worker.dispatchFetch('https://worker.local/resource', { headers: { 'Approov-Token': signEs256(PASS_PRIVATE_KEY, { exp: FUTURE_EXP }) } })
    const echoed = Object.fromEntries(Object.entries((await response.json()).headers).map(([name, value]) => [name.toLowerCase(), value]))
    assert.equal(JSON.parse(Buffer.from(String(echoed['approov-result']), 'base64').toString('utf8')).tokenResult, 'PASS')
  } finally {
    await worker.dispose()
  }
})

test('development and plain variables leave the export unpacked', () => {
  const { folder, configPath, exportPath } = project('untouched', { secrets: { required: ['APPROOV_BACKEND_CONFIG'] } })
  writeFileSync(exportPath, pretty(largeConfig()))
  writeFileSync(join(folder, '.dev.vars'), `APPROOV_BACKEND_CONFIG='${makeBackendConfig()}'\n`)
  const development = inspectConfig(['dev', '--config', configPath], { development: true })
  assert.equal(development.upload, null)
  assert.equal(development.context.approovApiPolicies.size, 1)
  rmSync(join(folder, '.dev.vars'))
  // Without .dev.vars the export is still validated for `npm start`, unpacked.
  const fallback = inspectConfig(['dev', '--config', configPath], { development: true })
  assert.equal(fallback.upload, null)
  assert.equal(fallback.context.approovApiPolicies.size, 25)

  const variable = inspectConfig(['deploy', '--config', configPath, '--var', `APPROOV_BACKEND_CONFIG:${makeBackendConfig()}`])
  assert.equal(variable.upload, null)
  assert.equal(variable.context.approovApiPolicies.size, 1)
})

test('without any export the deployment keeps the secrets already on Cloudflare', async t => {
  const { configPath } = project('no-export')
  assert.equal(inspectConfig(['deploy', '--config', configPath]).upload, null)
  const args = ['deploy', '--config', configPath, '--tag', 'v1']
  const { code, record, output } = await runStub(t, args)
  assert.equal(code, 0)
  assert.deepEqual(record.args, args)
  assert.deepEqual(output, [])
})

test('an export in a supplied secrets file is packed and its other secrets are kept', () => {
  const { folder, configPath, exportPath } = project('secrets-file')
  // The supplied file wins over an export beside the Wrangler file.
  writeFileSync(exportPath, pretty(BACKEND_CONFIG))
  const config = largeConfig()
  for (const [name, content] of [
    ['secrets.json', JSON.stringify({ APPROOV_BACKEND_CONFIG: pretty(config), APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET: 'account-secret', APPROOV_BACKEND_CONFIG_9: 'stale' })],
    ['secrets.env', `APPROOV_BACKEND_CONFIG='${JSON.stringify(config)}'\nAPPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET=account-secret\nAPPROOV_BACKEND_CONFIG_9=stale\n`]
  ]) {
    const file = join(folder, name)
    writeFileSync(file, content)
    const { context, upload } = inspectConfig(['deploy', '--config', configPath, '--secrets-file', file])
    assert.equal(context.isValid, true)
    assert.equal(context.approovApiPolicies.size, 25)
    assert.equal(upload.source, file)
    assert.equal(upload.secrets.APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET, 'account-secret')
    assert.equal(upload.secrets.APPROOV_BACKEND_CONFIG_9, 'stale')
    assert.deepEqual(JSON.parse(Array.from({ length: upload.parts }, (_, i) => upload.secrets[`APPROOV_BACKEND_CONFIG_${i + 1}`]).join('')), config)
  }

  // Other secrets only: the export beside the Wrangler file is added to them.
  const other = join(folder, 'other.json')
  writeFileSync(other, JSON.stringify({ APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET: 'account-secret' }))
  const merged = inspectConfig(['deploy', '--config', configPath, '--secrets-file', other]).upload
  assert.equal(merged.source, 'approov-config.json')
  assert.deepEqual(Object.keys(merged.secrets), ['APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET', 'APPROOV_BACKEND_CONFIG'])
})

test('dotenv uploads preserve literal dollar values without importing process secrets', async t => {
  const reference = 'APPROOV_UPLOAD_TEST_REFERENCE'
  const previous = process.env[reference]
  const previousInclude = process.env.CLOUDFLARE_INCLUDE_PROCESS_ENV
  process.env[reference] = 'must-not-expand-or-upload'
  try {
    for (const [embedded, includeProcess] of [[true, 'false'], [false, 'false'], [true, 'true'], [false, 'true']]) {
      process.env.CLOUDFLARE_INCLUDE_PROCESS_ENV = includeProcess
      const { folder, configPath, exportPath } = project(`literal-dotenv-${embedded}-${includeProcess}`)
      const config = largeConfig({ note: `literal $${reference} and \${${reference}}` })
      const expected = {
        UPSTREAM_SINGLE: 'prefix$APPROOV_UPLOAD_TEST_REFERENCE',
        UPSTREAM_DOUBLE: `prefix\${${reference}}`,
        UPSTREAM_BARE: 'prefix$APPROOV_UPLOAD_TEST_REFERENCE',
        UPSTREAM_UNSET: 'prefix$APPROOV_UPLOAD_TEST_REFERENCE_UNSET',
        EMPTY_SECRET: ''
      }
      const file = join(folder, 'literal.env')
      writeFileSync(file, [
        ...(embedded ? [`APPROOV_BACKEND_CONFIG='${JSON.stringify(config)}'`] : []),
        `UPSTREAM_SINGLE='${expected.UPSTREAM_SINGLE}'`,
        `UPSTREAM_DOUBLE="${expected.UPSTREAM_DOUBLE}"`,
        `UPSTREAM_BARE=${expected.UPSTREAM_BARE}`,
        `UPSTREAM_UNSET='${expected.UPSTREAM_UNSET}'`,
        'EMPTY_SECRET='
      ].join('\n'))
      if (!embedded) writeFileSync(exportPath, pretty(config))
      const args = ['deploy', '--config', configPath, '--secrets-file', file]
      const { upload } = inspectConfig(args)
      assert.equal(Object.hasOwn(upload.secrets, reference), false)
      const { record } = await runStub(t, args)
      for (const [name, value] of Object.entries(expected)) assert.equal(record.secrets[name], value)
      assert.deepEqual(JSON.parse(joined(record.secrets)), config)
      assert.deepEqual(Object.keys(record.secrets).sort(), [...Object.keys(expected), 'APPROOV_BACKEND_CONFIG', ...partNames(record.secrets)].sort())
    }
  } finally {
    if (previous === undefined) delete process.env[reference]
    else process.env[reference] = previous
    if (previousInclude === undefined) delete process.env.CLOUDFLARE_INCLUDE_PROCESS_ENV
    else process.env.CLOUDFLARE_INCLUDE_PROCESS_ENV = previousInclude
  }
})

test('empty or malformed dotenv input stops the upload before invoking Wrangler', async t => {
  for (const [name, content] of [['empty', ''], ['malformed', 'not a secrets file']]) {
    const { folder, configPath, exportPath } = project(`invalid-dotenv-${name}`)
    writeFileSync(exportPath, pretty(BACKEND_CONFIG))
    const file = join(folder, 'secrets.env')
    writeFileSync(file, content)
    await assert.rejects(runStub(t, ['deploy', '--config', configPath, '--secrets-file', file]), /must contain JSON or dotenv secrets/)
  }
})

test('a secrets file that is already packed is validated and passed through', async t => {
  const { folder, configPath } = project('prepacked')
  const packed = packBackendConfig(pretty(largeConfig())).secrets
  const file = join(folder, 'packed.json')
  writeFileSync(file, JSON.stringify(packed))
  const { context, upload } = inspectConfig(['deploy', '--config', configPath, '--secrets-file', file])
  assert.equal(context.isValid, true)
  assert.equal(context.approovApiPolicies.size, 25)
  assert.equal(upload, null)
  const args = ['deploy', '--config', configPath, '--secrets-file', file]
  assert.deepEqual((await runStub(t, args)).record.args, args)

  const { APPROOV_BACKEND_CONFIG_2: removed, ...incomplete } = packed
  writeFileSync(file, JSON.stringify(incomplete))
  assert.throws(() => inspectConfig(['deploy', '--config', configPath, '--secrets-file', file]), error => {
    assert.match(error.message, /part 2 of \d+ \(env\.APPROOV_BACKEND_CONFIG_2\) is missing/)
    assert.doesNotMatch(error.message, new RegExp(BACKEND_CONFIG.defaultPassJWKS.keys[0].k))
    return true
  })
  assert.ok(removed)
})

test('Windows encodings of the export are read correctly', () => {
  const config = largeConfig({ note: 'café 中 😀' })
  for (const [name, bytes] of [
    ['utf8-bom', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(pretty(config), 'utf8')])],
    ['utf16le-bom', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(pretty(config), 'utf16le')])],
    ['crlf', Buffer.from(pretty(config).replace(/\n/g, '\r\n'), 'utf8')]
  ]) {
    const { configPath, exportPath } = project(name)
    writeFileSync(exportPath, bytes)
    const { context, upload } = inspectConfig(['deploy', '--config', configPath])
    assert.equal(context.isValid, true, name)
    assert.deepEqual(JSON.parse(joined(upload.secrets)), config, name)
    assert.match(joined(upload.secrets), /^[\x21-\x7e]+$/, name)
  }
})

test('a broken or oversized export stops the deployment without exposing its content', async t => {
  const broken = project('broken')
  writeFileSync(broken.exportPath, '{"defaultPassJWKS": PRIVATE-SECRET')
  const oversized = project('oversized')
  writeFileSync(oversized.exportPath, pretty(largeConfig({ padding: 'PRIVATE-SECRET'.repeat(MAX_PARTS * PART_BYTES / 14) })))
  const unverifiable = project('unverifiable')
  writeFileSync(unverifiable.exportPath, pretty(largeConfig({ passJWKS: { keys: [] } })))

  for (const [paths, expected] of [
    [broken, /invalid env\.APPROOV_BACKEND_CONFIG: expected valid JSON/],
    [oversized, /the backend configuration needs \d+ secrets and the limit is 32/],
    [unverifiable, /references a key missing from passJWKS/]
  ]) {
    assert.throws(() => inspectConfig(['deploy', '--config', paths.configPath]), error => {
      assert.match(error.message, /^Invalid Approov configuration:/)
      assert.match(error.message, expected)
      assert.doesNotMatch(error.message, /PRIVATE-SECRET/)
      return true
    })
    // The wrapper never reaches Wrangler.
    await assert.rejects(runStub(t, ['deploy', '--config', paths.configPath]), expected)
    const child = spawnSync(process.execPath, ['scripts/wrangler.mjs', 'deploy', '--dry-run', '--config', paths.configPath], { encoding: 'utf8' })
    assert.equal(child.status, 1)
    assert.match(child.stderr, expected)
    assert.doesNotMatch(child.stdout + child.stderr, /PRIVATE-SECRET|Total Upload/)
  }
})

test('the wrapper hands Wrangler one private secrets file and removes it afterwards', { skip: process.platform === 'win32' && 'file modes differ on Windows' }, async t => {
  const { folder, configPath, exportPath } = project('wrapper')
  const config = largeConfig()
  writeFileSync(exportPath, pretty(config))
  const own = join(folder, 'own.json')
  writeFileSync(own, JSON.stringify({ APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET: 'account-secret' }))
  const before = readdirSync(tmpdir()).filter(name => name.startsWith('approov-secrets-'))
  const exitListeners = process.listenerCount('exit')

  for (const [args, kept, other] of [
    [['deploy', '--config', configPath, '--tag', 'v1'], ['deploy', '--config', configPath, '--tag', 'v1'], false],
    [['versions', 'upload', '--config', configPath], ['versions', 'upload', '--config', configPath], false],
    [['deploy', '--secrets-file', own, '--config', configPath], ['deploy', '--config', configPath], true],
    [['deploy', '--config', configPath, `--secrets-file=${own}`, '--dry-run'], ['deploy', '--config', configPath, '--dry-run'], true]
  ]) {
    const { code, record, output } = await runStub(t, args)
    assert.equal(code, 0)
    assert.deepEqual(record.args, [...kept, '--secrets-file', record.file])
    assert.equal(record.mode, 0o600)
    assert.deepEqual(JSON.parse(joined(record.secrets)), config)
    assert.equal(record.secrets.APPROOV_ACCOUNT_MESSAGE_SIGNING_SECRET, other ? 'account-secret' : undefined)
    assert.equal(existsSync(record.file), false, 'the secrets file must not outlive Wrangler')
    assert.equal(existsSync(resolve(record.file, '..')), false)
    assert.equal(output.length, 1)
    assert.match(output[0], /^Approov backend configuration from approov-config\.json: [\d,]+ bytes in \d secret parts/)
    assert.doesNotMatch(output[0], new RegExp(BACKEND_CONFIG.defaultPassJWKS.keys[0].k))
  }

  // Commands that upload nothing run unchanged, and so does development.
  for (const args of [['tail', '--config', configPath], ['deployments', 'list', '--config', configPath], ['versions', 'list', '--config', configPath]]) {
    assert.deepEqual((await runStub(t, args)).record.args, args)
  }

  // A failing or interrupted Wrangler still leaves no secrets behind.
  const failed = await runStub(t, ['deploy', '--config', configPath], 7)
  assert.equal(failed.code, 7)
  assert.equal(existsSync(failed.record.file), false)
  assert.deepEqual(readdirSync(tmpdir()).filter(name => name.startsWith('approov-secrets-')), before)
  assert.equal(process.listenerCount('exit'), exitListeners)
})

test('secrets file arguments are replaced in both spellings', () => {
  assert.deepEqual(withSecretsFile(['deploy'], 'new.json'), ['deploy', '--secrets-file', 'new.json'])
  assert.deepEqual(withSecretsFile(['deploy', '--secrets-file', 'old.json', '--tag', 'v1'], 'new.json'), ['deploy', '--tag', 'v1', '--secrets-file', 'new.json'])
  assert.deepEqual(withSecretsFile(['deploy', '--secrets-file=old.json', '--var', 'A:1'], 'new.json'), ['deploy', '--var', 'A:1', '--secrets-file', 'new.json'])
})

test('the real Wrangler accepts the generated secrets file and the commands report the upload', () => {
  const { folder, configPath, exportPath } = project('real-wrangler')
  writeFileSync(exportPath, pretty(largeConfig()))
  const temp = join(folder, 'tmp')
  mkdirSync(temp)
  const env = { ...process.env, TMPDIR: temp, TMP: temp, TEMP: temp }
  const deployed = spawnSync(process.execPath, ['scripts/wrangler.mjs', 'deploy', '--dry-run', '--config', configPath, '--outdir', join(folder, 'out')], { encoding: 'utf8', env })
  assert.equal(deployed.status, 0, deployed.stderr)
  assert.match(deployed.stdout, /Approov backend configuration from approov-config\.json: [\d,]+ bytes in \d secret parts \(APPROOV_BACKEND_CONFIG_1 to _\d\)/)
  assert.match(deployed.stdout, /dry-run/i)
  assert.doesNotMatch(deployed.stdout + deployed.stderr, new RegExp(BACKEND_CONFIG.defaultPassJWKS.keys[0].k))
  assert.deepEqual(readdirSync(temp).filter(name => name.startsWith('approov-secrets-')), [])

  const validated = spawnSync(process.execPath, ['scripts/validate-config.js', '--config', configPath], { encoding: 'utf8', env })
  assert.equal(validated.status, 0, validated.stderr)
  assert.match(validated.stdout, /bytes in \d secret parts[^\n]*\nApproov configuration is valid\n$/)
})
