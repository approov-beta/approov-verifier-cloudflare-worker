/**
 * A backend export larger than one Cloudflare secret is uploaded as numbered
 * secret parts. These tests cover the packer the deployment tooling uses and
 * the reader the Worker uses, in the Workers runtime.
 */
import crypto from 'node:crypto'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  MAX_PARTS, PART_BYTES, POINTER_FIELD, compactJson, isPartsPointer, joinBackendConfigParts, packBackendConfig, partName
} from '../src/config/backend-config.mjs'
import { establishContext } from '../src/config/context.js'
import { validateWorkerConfig } from '../src/config/schema.mjs'
import { handleRequest } from '../src/worker/handle-request.js'
import { BACKEND_CONFIG, FUTURE_EXP, PASS_PRIVATE_KEY, failJwk, makeEnv, passJwk, signEs256 } from './fixtures.js'

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals() })

const sha256 = (text) => crypto.createHash('sha256').update(text, 'utf8').digest('hex')

// An account at the default limits: 25 APIs and 10 keysets.
const largeConfig = () => {
  const kids = Array.from({ length: 10 }, (_, i) => `keyset-${i}`)
  const apis = { ...BACKEND_CONFIG.apis }
  for (let i = 0; i < 24; i++) {
    apis[`api-${i}.example.com`] = {
      kid: kids[i % kids.length],
      isPassKeyPresent: true,
      isFailKeyPresent: true,
      comment: 'API uses key ID present in both pass and fail key sets'
    }
  }
  return {
    ...BACKEND_CONFIG,
    passJWKS: { keys: [passJwk, ...kids.map(kid => ({ ...passJwk, kid }))] },
    failJWKS: { keys: [failJwk, ...kids.map(kid => ({ ...failJwk, kid }))] },
    apis
  }
}

const packedEnv = (config = largeConfig(), partBytes) =>
  makeEnv(packBackendConfig(JSON.stringify(config, null, 2), partBytes).secrets)

const join = (env) => {
  const errors = []
  const config = joinBackendConfigParts(env, JSON.parse(env.APPROOV_BACKEND_CONFIG), errors)
  return { config, errors }
}

// Deterministic random values, so a failure can be reproduced.
const random = (seed) => () => {
  seed = (seed + 0x6D2B79F5) | 0
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296
}
const AWKWARD = [' ', '  ', '\t', '\n', '\r', '"', '\\', '/', "'", '$', '#', '=', '\u0000', '\u007f', '\u00a0', 'é', '中', '\u2028', '\ufeff', '😀', '\ud83d', '\ude00', '\\u0020', '{', '}']
const randomString = (next) => {
  let text = ''
  for (let length = Math.floor(next() * 40); length > 0; length--) {
    text += next() < 0.4 ? AWKWARD[Math.floor(next() * AWKWARD.length)] : String.fromCharCode(33 + Math.floor(next() * 94))
  }
  return text
}
const randomValue = (next, depth = 0) => {
  const pick = next()
  if (depth > 3 || pick < 0.45) return randomString(next)
  if (pick < 0.55) return [null, true, false, 0, -1.5, 1e21, 123456789.25][Math.floor(next() * 7)]
  if (pick < 0.7) return Array.from({ length: Math.floor(next() * 5) }, () => randomValue(next, depth + 1))
  return Object.fromEntries(Array.from({ length: Math.floor(next() * 6) }, () => [randomString(next), randomValue(next, depth + 1)]))
}

describe('packing the backend export', () => {
  it('keeps a small export in one secret, as compact JSON', () => {
    const text = JSON.stringify(BACKEND_CONFIG, null, 2)
    const packed = packBackendConfig(text)
    expect(Object.keys(packed.secrets)).toEqual(['APPROOV_BACKEND_CONFIG'])
    expect(packed.parts).toBe(0)
    expect(packed.bytes).toBe(packed.secrets.APPROOV_BACKEND_CONFIG.length)
    expect(packed.bytes).toBeLessThan(text.length)
    expect(JSON.parse(packed.secrets.APPROOV_BACKEND_CONFIG)).toEqual(BACKEND_CONFIG)
  })

  it('switches to parts one byte above the limit', () => {
    const exact = compactJson({ a: '' }).length
    const fits = packBackendConfig(JSON.stringify({ a: 'x'.repeat(PART_BYTES - exact) }))
    expect(fits.bytes).toBe(PART_BYTES)
    expect(fits.parts).toBe(0)

    const over = packBackendConfig(JSON.stringify({ a: 'x'.repeat(PART_BYTES - exact + 1) }))
    expect(over.bytes).toBe(PART_BYTES + 1)
    expect(over.parts).toBe(2)
    expect(Object.keys(over.secrets)).toEqual(['APPROOV_BACKEND_CONFIG', 'APPROOV_BACKEND_CONFIG_1', 'APPROOV_BACKEND_CONFIG_2'])
    expect(over.secrets.APPROOV_BACKEND_CONFIG_1.length).toBe(PART_BYTES)
    expect(over.secrets.APPROOV_BACKEND_CONFIG_2.length).toBe(1)
  })

  it('splits a large export into parts that each fit one secret', () => {
    const config = largeConfig()
    const packed = packBackendConfig(JSON.stringify(config, null, 2))
    expect(packed.parts).toBe(Math.ceil(packed.bytes / PART_BYTES))
    expect(packed.parts).toBeGreaterThan(1)
    const names = Object.keys(packed.secrets)
    expect(names).toEqual(['APPROOV_BACKEND_CONFIG', ...Array.from({ length: packed.parts }, (_, i) => partName(i + 1))])
    for (const value of Object.values(packed.secrets)) {
      expect(new TextEncoder().encode(value).length).toBeLessThanOrEqual(PART_BYTES)
    }
    const joined = names.slice(1).map(name => packed.secrets[name]).join('')
    expect(JSON.parse(packed.secrets.APPROOV_BACKEND_CONFIG)).toEqual({ [POINTER_FIELD]: packed.parts, sha256: sha256(joined) })
    expect(JSON.parse(joined)).toEqual(config)
  })

  it('writes only visible ASCII, so no part can be trimmed, blank, or cut inside a character', () => {
    const config = { comment: '  leading and trailing  ', tab: '\t', emoji: '😀', lone: '\ud83d', text: 'é中\u2028\ufeff\u007f', spaces: ' '.repeat(50) }
    const compact = compactJson(config)
    expect(compact).toMatch(/^[\x21-\x7e]+$/)
    expect(JSON.parse(compact)).toEqual(config)

    // 17 is not a multiple of 6, so parts end inside \uXXXX escapes.
    const packed = packBackendConfig(JSON.stringify(config), 17)
    expect(packed.parts).toBeGreaterThan(20)
    for (const value of Object.values(packed.secrets)) expect(value).toMatch(/^[\x21-\x7e]+$/)
    expect(join(packed.secrets)).toEqual({ config, errors: [] })
  })

  it('rejects text that is not JSON and an export beyond the part limit', () => {
    expect(() => packBackendConfig('PRIVATE-SECRET')).toThrow(SyntaxError)
    expect(() => packBackendConfig('')).toThrow(SyntaxError)
    expect(packBackendConfig(JSON.stringify('x'.repeat(MAX_PARTS * 10 - 2)), 10).parts).toBe(MAX_PARTS)
    expect(() => packBackendConfig(JSON.stringify('PRIVATE'.repeat(MAX_PARTS * 2)), 10))
      .toThrow(`the backend configuration needs ${Math.ceil((MAX_PARTS * 14 + 2) / 10)} secrets and the limit is ${MAX_PARTS}`)
  })

  it('round-trips random exports at random part sizes', () => {
    const next = random(20261202)
    for (let run = 0; run < 400; run++) {
      const value = randomValue(next)
      const text = JSON.stringify(value, null, run % 3)
      const expected = JSON.parse(text)
      const partBytes = 1 + Math.floor(next() * 300)
      let packed
      try { packed = packBackendConfig(text, partBytes) } catch (err) {
        expect(err.message).toContain('the limit is')
        continue
      }
      if (packed.parts === 0) {
        expect(JSON.parse(packed.secrets.APPROOV_BACKEND_CONFIG)).toEqual(expected)
      } else {
        expect(join(packed.secrets)).toEqual({ config: expected, errors: [] })
      }
    }
  })
})

describe('reading the backend export in the Worker', () => {
  it.each([null, undefined, 'text', 7, [], [{ [POINTER_FIELD]: 2 }], {}, BACKEND_CONFIG])('does not treat %j as a parts pointer', value => {
    expect(isPartsPointer(value)).toBe(false)
  })

  it('builds the same context from parts as from one secret', () => {
    const config = largeConfig()
    const single = establishContext(makeEnv({ APPROOV_BACKEND_CONFIG: JSON.stringify(config) }))
    const env = packedEnv(config)
    expect(Object.keys(env).filter(name => name.startsWith('APPROOV_BACKEND_CONFIG_')).length).toBeGreaterThan(1)
    for (const context of [establishContext(env), establishContext(env, { preflight: true })]) {
      expect(context.errors).toEqual([])
      expect(context.isValid).toBe(true)
      expect([...context.approovApiPolicies]).toEqual([...single.approovApiPolicies])
      expect([...context.approovTokenPassKeys.keys()]).toEqual([...single.approovTokenPassKeys.keys()])
      expect([...context.approovTokenFailKeys.keys()]).toEqual([...single.approovTokenFailKeys.keys()])
      expect(context.pluginConfig).toEqual(single.pluginConfig)
    }
  })

  it('verifies a token on a deployment configured from parts', async () => {
    const forwarded = []
    vi.stubGlobal('fetch', vi.fn(async (input, init) => {
      forwarded.push(input instanceof Request ? input : new Request(input, init))
      return new Response('ok')
    }))
    const request = (token) => new Request('https://worker.local/resource', { headers: { 'Approov-Token': token } })
    const env = packedEnv()

    expect((await handleRequest(request(signEs256(PASS_PRIVATE_KEY, { exp: FUTURE_EXP })), env)).status).toBe(200)
    expect((await handleRequest(request('not-a-token'), env)).status).toBe(200)
    const results = forwarded.map(sent => JSON.parse(atob(sent.headers.get('Approov-Result'))).tokenResult)
    expect(results[0]).toBe('PASS')
    expect(results[1]).not.toBe('PASS')
  })

  it('ignores parts left over from an older, larger export', () => {
    const env = packedEnv()
    const count = JSON.parse(env.APPROOV_BACKEND_CONFIG)[POINTER_FIELD]
    env[partName(count + 1)] = 'stale-part'
    env[partName(count + 5)] = 'stale-part'
    expect(establishContext(env).errors).toEqual([])

    const small = makeEnv({ [partName(1)]: 'stale-part', [partName(2)]: 'stale-part' })
    expect(establishContext(small).errors).toEqual([])
  })

  it('accepts whitespace an upload added around a part', () => {
    const env = packedEnv()
    env[partName(1)] = `\n${env[partName(1)]}\r\n`
    env[partName(2)] = ` ${env[partName(2)]}\t`
    expect(join(env).errors).toEqual([])
    expect(establishContext(env).isValid).toBe(true)
  })

  it.each([
    ['is absent', (env) => { delete env[partName(2)] }],
    ['is empty', (env) => { env[partName(2)] = '' }],
    ['is blank', (env) => { env[partName(2)] = ' \n' }],
    ['is not a string', (env) => { env[partName(2)] = 42 }]
  ])('refuses to start when a part %s', (_, damage) => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {})
    const env = packedEnv()
    const count = JSON.parse(env.APPROOV_BACKEND_CONFIG)[POINTER_FIELD]
    damage(env)
    const context = establishContext(env)
    expect(context.isValid).toBe(false)
    expect(context.errors).toContain(`invalid env.APPROOV_BACKEND_CONFIG: part 2 of ${count} (env.APPROOV_BACKEND_CONFIG_2) is missing; upload the backend configuration again with "npm run deploy"`)
    expect(context.approovApiPolicies.size).toBe(0)
    errors.mockRestore()
  })

  it('answers 500 and forwards nothing when a part is missing', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    const env = packedEnv()
    delete env[partName(1)]
    const response = await handleRequest(new Request('https://worker.local/resource', {
      headers: { 'Approov-Token': signEs256(PASS_PRIVATE_KEY, { exp: FUTURE_EXP }) }
    }), env)
    expect(response.status).toBe(500)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it.each([
    ['two parts are swapped', (env) => { [env[partName(1)], env[partName(2)]] = [env[partName(2)], env[partName(1)]] }],
    ['one character changed', (env) => { env[partName(1)] = env[partName(1)].replace('worker.local', 'worker.locaI') }],
    ['one part comes from another upload', (env) => { env[partName(2)] = packedEnv({ ...largeConfig(), currentArcEncodingSecret: 'other' })[partName(2)].replace(/.$/, 'x') }],
    ['one part is cut short', (env) => { env[partName(1)] = env[partName(1)].slice(0, -1) }],
    ['the pointer names another export', (env) => { env.APPROOV_BACKEND_CONFIG = JSON.stringify({ [POINTER_FIELD]: 2, sha256: sha256('other') }) }]
  ])('refuses to start when %s', (_, damage) => {
    const env = packedEnv()
    const count = JSON.parse(env.APPROOV_BACKEND_CONFIG)[POINTER_FIELD]
    damage(env)
    const expectedCount = JSON.parse(env.APPROOV_BACKEND_CONFIG)[POINTER_FIELD]
    expect(count).toBeGreaterThanOrEqual(expectedCount)
    const { config, errors } = join(env)
    expect(config).toBeNull()
    expect(errors).toEqual([`invalid env.APPROOV_BACKEND_CONFIG: the ${expectedCount} parts do not match the recorded SHA-256, so they come from different uploads; upload the backend configuration again with "npm run deploy"`])
    expect(establishContext(env).isValid).toBe(false)
  })

  it.each([
    { [POINTER_FIELD]: 2 },
    { [POINTER_FIELD]: 2, sha256: 'a'.repeat(64), extra: true },
    { [POINTER_FIELD]: 1, sha256: 'a'.repeat(64) },
    { [POINTER_FIELD]: 0, sha256: 'a'.repeat(64) },
    { [POINTER_FIELD]: -2, sha256: 'a'.repeat(64) },
    { [POINTER_FIELD]: 2.5, sha256: 'a'.repeat(64) },
    { [POINTER_FIELD]: '2', sha256: 'a'.repeat(64) },
    { [POINTER_FIELD]: null, sha256: 'a'.repeat(64) },
    { [POINTER_FIELD]: MAX_PARTS + 1, sha256: 'a'.repeat(64) },
    { [POINTER_FIELD]: 1e9, sha256: 'a'.repeat(64) },
    { [POINTER_FIELD]: 2, sha256: 'A'.repeat(64) },
    { [POINTER_FIELD]: 2, sha256: 'a'.repeat(63) },
    { [POINTER_FIELD]: 2, sha256: 42 },
    { [POINTER_FIELD]: 2, sha256: null }
  ])('refuses the malformed pointer %j', pointer => {
    expect(isPartsPointer(pointer)).toBe(true)
    const env = makeEnv({ APPROOV_BACKEND_CONFIG: JSON.stringify(pointer), [partName(1)]: '{}', [partName(2)]: '{}' })
    const { config, errors } = join(env)
    expect(config).toBeNull()
    expect(errors).toEqual(['invalid env.APPROOV_BACKEND_CONFIG: the parts pointer is malformed; upload the backend configuration again with "npm run deploy"'])
    expect(establishContext(env).isValid).toBe(false)
  })

  it('refuses parts that match their checksum but are not JSON', () => {
    const env = makeEnv({
      APPROOV_BACKEND_CONFIG: JSON.stringify({ [POINTER_FIELD]: 2, sha256: sha256('{"apis":PRIVATE') }),
      [partName(1)]: '{"apis":',
      [partName(2)]: 'PRIVATE'
    })
    const { config, errors } = join(env)
    expect(config).toBeNull()
    expect(errors).toEqual(['invalid env.APPROOV_BACKEND_CONFIG: the joined parts are not valid JSON; upload the backend configuration again with "npm run deploy"'])
  })

  it('never puts configuration values in a startup error', () => {
    const env = packedEnv()
    const secret = BACKEND_CONFIG.defaultPassJWKS.keys[0].k
    expect(Object.values(env).join('')).toContain(secret)
    env[partName(1)] = env[partName(1)].slice(1)
    const message = establishContext(env).errors.join('\n')
    expect(message).toContain('do not match the recorded SHA-256')
    for (const value of [secret, BACKEND_CONFIG.currentArcEncodingSecret, passJwk.x, JSON.parse(env.APPROOV_BACKEND_CONFIG).sha256]) {
      expect(message).not.toContain(value)
    }
  })
})

describe('part names in the configuration schema', () => {
  it.each(['APPROOV_BACKEND_CONFIG_1', 'APPROOV_BACKEND_CONFIG_9', 'APPROOV_BACKEND_CONFIG_10', 'APPROOV_BACKEND_CONFIG_99'])('accepts %s', name => {
    expect(validateWorkerConfig({ APPROOV_MODE: 'annotate', [name]: 'part' })).toEqual([])
  })

  it.each(['APPROOV_BACKEND_CONFIG_0', 'APPROOV_BACKEND_CONFIG_01', 'APPROOV_BACKEND_CONFIG_100', 'APPROOV_BACKEND_CONFIG_', 'APPROOV_BACKEND_CONFIG_A', 'APPROOV_BACKEND_CONFIG_1_2', 'APPROOV_BACKEND_CONFIG_1 '])('rejects %s as unknown', name => {
    expect(validateWorkerConfig({ APPROOV_MODE: 'annotate', [name]: 'part' })).toEqual([`unknown configuration field env.${name}`])
  })

  it.each(['', '  ', null, 7, {}])('rejects the part value %j', value => {
    expect(validateWorkerConfig({ APPROOV_MODE: 'annotate', APPROOV_BACKEND_CONFIG_3: value }))
      .toEqual(['env.APPROOV_BACKEND_CONFIG_3 must be a non-empty string'])
  })

  it('does not let a plugin claim a part name', () => {
    expect(validateWorkerConfig({ APPROOV_MODE: 'annotate' }, [{ APPROOV_BACKEND_CONFIG_2: { type: 'text' } }]))
      .toEqual(['plugin configuration field APPROOV_BACKEND_CONFIG_2 conflicts with the Worker schema'])
  })
})
