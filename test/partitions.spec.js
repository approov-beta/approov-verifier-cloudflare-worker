import { describe, it, expect } from 'vitest'
import { partitionBackend, readBackendConfig, partDigest, PART_BYTES } from '../src/config/partitions.mjs'
import { validateWorkerConfig } from '../src/config/schema.mjs'
import { canonicalJson } from '../src/utils/json.mjs'
import { BACKEND_CONFIG, makeEnv } from './fixtures.js'
import { establishContext } from '../src/config/context.js'

const prepare = (backend = structuredClone(BACKEND_CONFIG)) => {
  const output = partitionBackend(backend)
  return { output, env: { ...output.vars, ...output.secrets } }
}
const read = env => { const errors = []; const text = readBackendConfig(env, errors); return { text, errors } }
const bad = env => expect(read(env).errors).toHaveLength(1)
const replace = (env, section, value, encoding = 'objects') => {
  const descriptor = env.APPROOV_CONFIG_MANIFEST.sections[section]
  descriptor.encoding = encoding
  const name = `APPROOV_CONFIG_${section.toUpperCase()}_001`
  const text = typeof value === 'string' ? value : canonicalJson(value)
  env[name] = value
  descriptor.parts = [{ name, sha256: partDigest(text) }]
}

describe('partitioned backend', () => {
  it('round trips the real backend shape and validates existing context', () => {
    const { env, output } = prepare()
    const expected = structuredClone(BACKEND_CONFIG)
    delete expected.arcFlagMappings
    expect(JSON.parse(read(env).text)).toEqual(expected)
    expect(output.report.every(part => part.bytes <= PART_BYTES)).toBe(true)
    expect(Object.keys(output.secrets).every(name => !name.includes('APIS'))).toBe(true)
    expect(establishContext({ ...makeEnv(), ...env }).errors).toEqual([])
    env.APPROOV_BACKEND_CONFIG = 'ignored stale secret'
    expect(read(env).errors).toEqual([])
  })
  it('uses UTF8 fragments for an oversized record without losing characters', () => {
    const backend = structuredClone(BACKEND_CONFIG)
    backend.apis = { example: { comment: '🔐'.repeat(3000) } }
    backend.currentArcEncodingSecret = 'x'.repeat(10000)
    const { env } = prepare(backend)
    expect(env.APPROOV_CONFIG_MANIFEST.sections.apis.encoding).toBe('text')
    expect(JSON.parse(read(env).text).apis).toEqual(backend.apis)
    expect(readBackendConfig({ ...env, APPROOV_CONFIG_CORE_001: undefined }, [], { preflight: true })).toBe('')
  })
  it('packs large keysets and APIs into bounded dictionary pages', () => {
    const backend = structuredClone(BACKEND_CONFIG)
    backend.apis = Object.fromEntries(Array.from({ length: 25 }, (_, i) => [`api${i}.example.com`, { comment: 'x'.repeat(220) }]))
    backend.passJWKS.keys = Array.from({ length: 10 }, (_, i) => ({ kid: `key${i}`, kty: 'RSA', n: 'x'.repeat(683) }))
    backend.failJWKS.keys = Array.from({ length: 10 }, (_, i) => ({ kid: `key${i}`, kty: 'RSA', n: 'y'.repeat(683) }))
    const { env } = prepare(backend)
    expect(env.APPROOV_CONFIG_MANIFEST.sections.keysets.parts.length).toBeGreaterThan(1)
    expect(JSON.parse(read(env).text).passJWKS).toEqual(backend.passJWKS)
    expect(JSON.parse(read(env).text).apis).toEqual(backend.apis)
  })
  it('rejects malformed generator inputs and exhausted binding budgets', () => {
    expect(() => partitionBackend({ apis: null })).toThrow()
    expect(() => partitionBackend({ apis: {} })).toThrow()
    expect(() => partitionBackend({ ...BACKEND_CONFIG, passJWKS: { keys: [null] } })).toThrow()
    expect(() => partitionBackend({ ...BACKEND_CONFIG, passJWKS: { keys: [{}, {}] } })).toThrow()
    expect(() => partitionBackend(BACKEND_CONFIG, { existingNames: ['extra'], limit: 1 })).toThrow()
    const large = { ...BACKEND_CONFIG, apis: Object.fromEntries(Array.from({ length: 60 }, (_, i) => [i, 'x'.repeat(4400)])) }
    expect(() => partitionBackend(large)).toThrow('manifest')
    const { env } = prepare({ ...BACKEND_CONFIG, passJWKS: { keys: [{}, { kid: 'abc' }] }, failJWKS: { keys: [] } })
    expect(read(env).errors).toEqual([])
  })
  it('preserves legacy behavior', () => {
    expect(read({ APPROOV_BACKEND_CONFIG: '  {} ' }).text).toBe('{}')
    expect(read({}).text).toBe('')
  })
  it('rejects malformed manifests and descriptors', () => {
    for (const manifest of [null, [], 2, '{', { version: 2 }, { version: 1, sections: [] }, { version: 1, sections: {} }, { version: 1, sections: {}, extra: 'x'.repeat(5000) }]) bad({ APPROOV_CONFIG_MANIFEST: manifest })
    for (const descriptor of [null, { encoding: 'bad' }, { encoding: 'objects', parts: null }, { encoding: 'objects', parts: Array(129).fill({}) }, { encoding: 'objects', parts: [null] }, { encoding: 'objects', parts: [{ name: 'wrong' }] }, { encoding: 'objects', parts: [{ name: 'APPROOV_CONFIG_CORE_001', sha256: 2 }] }, { encoding: 'objects', parts: [{ name: 'APPROOV_CONFIG_CORE_001', sha256: 'bad' }] }]) {
      const { env } = prepare(); env.APPROOV_CONFIG_MANIFEST.sections.core = descriptor; bad(env)
    }
    const { env } = prepare(); env.APPROOV_CONFIG_MANIFEST = JSON.stringify(env.APPROOV_CONFIG_MANIFEST); expect(read(env).errors).toEqual([])
  })
  it('rejects missing, tampered and duplicate records, and invalid key pairs', () => {
    for (const value of [undefined, 'invalid', 'null', '[]', '1', '{}', '{"a":1,"a":2}', 'x'.repeat(5000)]) {
      const { env } = prepare(); env.APPROOV_CONFIG_CORE_001 = value; bad(env)
    }
    for (const value of [null, {}, { kid: 3 }, { pass: null }, { fail: '[]' }, { other: {} }]) {
      const { env } = prepare(); replace(env, 'keysets', { a: value }); bad(env)
    }
    const { env } = prepare(); const descriptor = env.APPROOV_CONFIG_MANIFEST.sections.core
    const first = descriptor.parts[0]; env.APPROOV_CONFIG_CORE_002 = env[first.name]
    descriptor.parts.push({ ...first, name: 'APPROOV_CONFIG_CORE_002' }); bad(env)
    const other = prepare().env; replace(other, 'apis', {}, 'text'); bad(other)
    const validText = prepare().env; replace(validText, 'apis', JSON.stringify(BACKEND_CONFIG.apis), 'text'); expect(read(validText).errors).toEqual([])
  })
  it('defers absent secrets only during preflight', () => {
    const { env } = prepare(); delete env.APPROOV_CONFIG_CORE_001
    const errors = []; expect(readBackendConfig(env, errors, { preflight: true })).toBe(''); expect(errors).toEqual([])
    bad(env)
    const { env: apiMissing } = prepare(); delete apiMissing.APPROOV_CONFIG_APIS_001
    const other = []; readBackendConfig(apiMissing, other, { preflight: true }); expect(other).toHaveLength(1)
  })
})

it('accepts empty dictionaries and rejects invalid variable dictionary types', () => {
  const { env } = prepare({ ...BACKEND_CONFIG, apis: {}, passJWKS: { keys: [] }, failJWKS: { keys: [] } })
  expect(read(env).errors).toEqual([])
  for (const value of [null, 1, [], false]) expect(validateWorkerConfig({ APPROOV_MODE: 'annotate', APPROOV_CONFIG_MANIFEST: value }).length).toBeGreaterThan(0)
})
