import { afterEach, describe, expect, it, vi } from 'vitest'
import { env } from 'cloudflare:workers'
import crypto from 'node:crypto'
import reviewed from './arc-flag-mappings.json'
import { canonicalCatalogue, MAX_CATALOGUE_BYTES } from './catalogue.js'
import { createMappingLoader, MAPPING_LOAD_TIMEOUT_MS, MAPPING_RETRY_DELAY_MS } from './kv-mappings.js'
import arcPlugin from './index.js'
import { establishContext } from '../../src/config/context.js'
import { evaluateApproovToken } from '../../src/approov/evaluate.js'
import { handleRequest } from '../../src/worker/handle-request.js'
import { BACKEND_CONFIG, FUTURE_EXP, PASS_PRIVATE_KEY, FAIL_PRIVATE_KEY, makeEnv, signEs256 } from '../../test/fixtures.js'

const text = canonicalCatalogue(reviewed)
const digest = crypto.createHash('sha256').update(text).digest('hex')
const key = `arc/catalogue/${digest}`
const stream = value => new Response(value).body
const kvEnv = (namespace) => ({
  APPROOV_ARC_MAPPINGS_KV: namespace,
  APPROOV_ARC_MAPPINGS_KEY: key,
  APPROOV_ARC_MAPPINGS_SHA256: digest
})
const backend = () => {
  const value = { ...BACKEND_CONFIG }
  delete value.arcFlagMappings
  return JSON.stringify(value)
}
// Encodes the same stable PASS ARC used by the existing decoder tests.
const arc = () => {
  const hmac = crypto.createHmac('sha256', BACKEND_CONFIG.currentArcEncodingSecret).update('AAAAA').digest()
  let base = 0
  return 'AAAAA' + [0, 1, 31, 32, 63, 64].map((code, i) => {
    const char = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[(code - base) ^ (hmac[i] & 31)]
    if ((code & 31) === 31) base += 32
    return char
  }).join('')
}

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('KV ARC catalogue', () => {
  it('shares concurrent loads, streams multiple chunks, freezes and caches the result', async () => {
    const bytes = new TextEncoder().encode(text)
    const namespace = {
      get: vi.fn(async () => new ReadableStream({
        start (controller) {
          controller.enqueue(bytes.slice(0, 20))
          controller.enqueue(bytes.slice(20))
          controller.close()
        }
      }))
    }
    const load = createMappingLoader(namespace, key, digest)
    const [a, b] = await Promise.all([load(), load()])
    expect(a).toEqual(reviewed)
    expect(a).toBe(b)
    expect(await load()).toBe(a)
    expect(Object.isFrozen(a)).toBe(true)
    expect(namespace.get).toHaveBeenCalledExactlyOnceWith(key, { type: 'stream' })
  })

  it('reads a real local KV binding without uploading secrets', async () => {
    await env.ARC_TEST_KV.put(key, text)
    expect(await createMappingLoader(env.ARC_TEST_KV, key, digest)()).toEqual(reviewed)
  })

  it.each([
    ['missing', () => null],
    ['read failure', () => { throw new Error('PRIVATE-CONTENT') }],
    ['changed bytes', () => stream(text + ' ')],
    ['oversized', () => stream('x'.repeat(MAX_CATALOGUE_BYTES + 1))],
    ['invalid JSON', () => stream('{PRIVATE-CONTENT')],
    ['empty stream', () => stream('')]
  ])('returns unavailable for %s without leaking underlying values', async (_name, result) => {
    const logs = vi.spyOn(console, 'error').mockImplementation(() => {})
    expect(await createMappingLoader({ get: vi.fn(result) }, key, digest)()).toBeNull()
    expect(JSON.stringify(logs.mock.calls)).not.toContain('PRIVATE-CONTENT')
    expect(logs).toHaveBeenCalledWith('approov: ARC catalogue unavailable', { status: 'UNAVAILABLE' })
  })

  it.each([
    '{broken', '{"1":"debug","1":"debug"}', '{"1":"debug"}',
    JSON.stringify({ ...reviewed, 1: 'renamed' }),
    JSON.stringify({ ...reviewed, 100: false })
  ])('rejects authenticated but invalid or non-additive catalogues', async value => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const sha = crypto.createHash('sha256').update(value).digest('hex')
    expect(await createMappingLoader({ get: async () => stream(value) }, `arc/catalogue/${sha}`, sha)()).toBeNull()
  })

  it('accepts additional codes and keeps environments isolated', async () => {
    const value = canonicalCatalogue({ ...reviewed, 100: 'additional-property' })
    const sha = crypto.createHash('sha256').update(value).digest('hex')
    const a = createMappingLoader({ get: async () => stream(value) }, `arc/catalogue/${sha}`, sha)
    const b = createMappingLoader({ get: async () => stream(text) }, key, digest)
    expect((await a())[100]).toBe('additional-property')
    expect((await b())[100]).toBeUndefined()
  })

  it('backs off after failures then retries successfully', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const clock = vi.spyOn(Date, 'now').mockReturnValue(100)
    const namespace = { get: vi.fn().mockResolvedValueOnce(null).mockImplementation(async () => stream(text)) }
    const load = createMappingLoader(namespace, key, digest)
    expect(await load()).toBeNull()
    expect(await load()).toBeNull()
    expect(namespace.get).toHaveBeenCalledTimes(1)
    clock.mockReturnValue(100 + MAPPING_RETRY_DELAY_MS)
    expect(await load()).toEqual(reviewed)
    expect(namespace.get).toHaveBeenCalledTimes(2)
  })

  it('bounds a hanging KV lookup and cancels a stream that arrives after timeout', async () => {
    vi.useFakeTimers()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    let resolveLookup
    const namespace = { get: () => new Promise(resolve => { resolveLookup = resolve }) }
    const load = createMappingLoader(namespace, key, digest)
    const waiting = load()
    await vi.advanceTimersByTimeAsync(MAPPING_LOAD_TIMEOUT_MS)
    expect(await waiting).toBeNull()
    const cancel = vi.fn()
    resolveLookup(new ReadableStream({ cancel }))
    await vi.advanceTimersByTimeAsync(0)
    expect(cancel).toHaveBeenCalledOnce()
  })

  it('cancels a hanging stream and tolerates cancellation errors', async () => {
    vi.useFakeTimers()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const cancel = vi.fn(() => { throw new Error('PRIVATE-CONTENT') })
    const waiting = createMappingLoader({ get: async () => new ReadableStream({ cancel }) }, key, digest)()
    await vi.advanceTimersByTimeAsync(MAPPING_LOAD_TIMEOUT_MS)
    expect(await waiting).toBeNull()
    expect(cancel).toHaveBeenCalledOnce()
  })

  it('validates settings at startup without KV I/O and preserves token verification', async () => {
    const namespace = { get: vi.fn(async () => stream(text)) }
    const ctx = establishContext(makeEnv({ ...kvEnv(namespace), APPROOV_BACKEND_CONFIG: backend() }))
    expect(ctx.errors).toEqual([])
    expect(namespace.get).not.toHaveBeenCalled()
    const token = signEs256(PASS_PRIVATE_KEY, { exp: FUTURE_EXP, arc: arc() })
    const result = await evaluateApproovToken(ctx, new Request('https://worker.local/', { headers: { 'Approov-Token': token } }))
    expect(result.tokenResult).toBe('PASS')
    expect(result.arcProperties).toContain('debug')
  })

  it('rejects incomplete sources, invalid bindings and conflicting inline mappings', () => {
    for (const settings of [
      { APPROOV_ARC_MAPPINGS_KEY: key },
      { ...kvEnv({}), APPROOV_ARC_MAPPINGS_SHA256: 1 },
      { ...kvEnv(null) },
      { ...kvEnv({ get () {} }), APPROOV_ARC_MAPPINGS_SHA256: 'wrong' },
      { ...kvEnv({ get () {} }), APPROOV_ARC_MAPPINGS_KEY: 'latest' }
    ]) {
      expect(establishContext(makeEnv({ ...settings, APPROOV_BACKEND_CONFIG: backend() })).isValid).toBe(false)
    }
    const ctx = establishContext(makeEnv(kvEnv({ get () {} })))
    expect(ctx.errors.join(' ')).toContain('both')
    const errors = []
    arcPlugin.configure(kvEnv({ get () {} }), errors)
    expect(errors).toEqual([])
  })

  it('does not fall back to bundled labels or change token enforcement on KV failure', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.stubGlobal('fetch', vi.fn(async () => new Response('upstream')))
    const namespace = { get: vi.fn(async () => null) }
    for (const mode of ['annotate', 'block']) {
      const bindings = makeEnv({ ...kvEnv(namespace), APPROOV_BACKEND_CONFIG: backend(), APPROOV_MODE: mode, APPROOV_ECHO_MODE: 'true' })
      const ctx = establishContext(bindings)
      const token = signEs256(PASS_PRIVATE_KEY, { exp: FUTURE_EXP, arc: arc() })
      const request = () => new Request('https://worker.local/', { headers: { 'Approov-Token': token } })
      const result = await evaluateApproovToken(ctx, request())
      expect(result.tokenResult).toBe('PASS')
      expect(result.arcProperties).toBeNull()
      expect((await handleRequest(request(), bindings)).status).toBe(200)
      const fail = signEs256(FAIL_PRIVATE_KEY, { exp: FUTURE_EXP, arc: arc() })
      const failed = await handleRequest(new Request('https://worker.local/', { headers: { 'Approov-Token': fail } }), bindings)
      expect(failed.status).toBe(mode === 'block' ? 403 : 200)
    }
  })
})

it('uses an explicit account baseline and rejects relabels, removals and unavailable baselines', async () => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  const original = canonicalCatalogue({ 0: 'account-pass', 69: 'root-without-xposed' })
  const originalSha = crypto.createHash('sha256').update(original).digest('hex')
  const candidate = canonicalCatalogue({ 0: 'account-pass', 69: 'root-without-xposed', 86: 'new-code' })
  const sha = crypto.createHash('sha256').update(candidate).digest('hex')
  const namespace = { get: async name => stream(name.endsWith(originalSha) ? original : candidate) }
  const errors = []
  const config = arcPlugin.configure({ APPROOV_ARC_MAPPINGS_KV: namespace, APPROOV_ARC_MAPPINGS_KEY: `arc/catalogue/${sha}`, APPROOV_ARC_MAPPINGS_SHA256: sha, APPROOV_ARC_BASELINE_SHA256: originalSha }, errors, { backendConfig: JSON.parse(backend()) })
  expect(errors).toEqual([])
  expect((await config.loadMappings())[69]).toBe('root-without-xposed')
  expect(await createMappingLoader(namespace, key, sha, async () => null)()).toBeNull()
  for (const value of [canonicalCatalogue({ 0: 'changed', 69: 'root-without-xposed' }), canonicalCatalogue({ 0: 'account-pass' })]) {
    const changedSha = crypto.createHash('sha256').update(value).digest('hex')
    expect(await createMappingLoader({ get: async () => stream(value) }, key, changedSha, async () => JSON.parse(original))()).toBeNull()
  }
  for (const baseline of [2, 'invalid']) {
    const errors = []
    arcPlugin.configure({ ...kvEnv(namespace), APPROOV_ARC_BASELINE_SHA256: baseline }, errors)
    expect(errors).toContain('ARC baseline requires a SHA-256 digest')
  }
})
