import { describe, expect, it, vi, afterEach } from 'vitest'
import { establishContext } from '../src/config/context.js'
import { assertValidConfig } from '../src/config/schema.mjs'
import { partitionBackend } from '../src/config/partitions.mjs'
import { handleRequest } from '../src/worker/handle-request.js'
import { BACKEND_CONFIG, makeBackendConfig, makeEnv } from './fixtures.js'

const unsupportedKeys = [
  { use: 'sig', alg: 'PS256', kid: 'PRIVATE-KID-PS', kty: 'RSA', n: 'PRIVATE-KEY-MATERIAL' },
  { use: 'sig', alg: 'ES384', kid: 'PRIVATE-KID-ES', kty: 'EC', x: 'PRIVATE-KEY-MATERIAL' },
  { use: 'sig', alg: 'PS256', kid: 'PRIVATE-KID-REPEATED', kty: 'RSA' }
]
const expectedReason = 'unsupported signing algorithms: ES384, PS256. Supported signing algorithms: HS256, ES256, RS256. ' +
  'The entire backend configuration is rejected, even if these signing keys are not referenced by an enabled API. ' +
  'Replace or remove unsupported signing keys in the account and export the backend configuration again.'

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals() })

describe('unsupported configuration signing algorithms', () => {
  it.each(['defaultPassJWKS', 'passJWKS', 'failJWKS'])('reports every recognized unsupported algorithm in %s without exposing keys', field => {
    const ctx = establishContext(makeEnv({ APPROOV_BACKEND_CONFIG: makeBackendConfig({ [field]: { keys: [...BACKEND_CONFIG[field].keys, ...unsupportedKeys] } }) }))
    const diagnostic = `invalid ${field} in env.APPROOV_BACKEND_CONFIG: ${expectedReason}`
    expect(ctx.isValid).toBe(false)
    expect(ctx.errors).toContain(diagnostic)
    expect(() => assertValidConfig(ctx)).toThrow(diagnostic)
    expect(ctx.errors.join('\n')).not.toContain('PRIVATE-')
  })

  it('rejects unused unsupported keys in partitioned configuration as well as legacy mode', () => {
    const backend = structuredClone(BACKEND_CONFIG)
    backend.passJWKS.keys.push(...unsupportedKeys)
    backend.failJWKS.keys.push(...unsupportedKeys)
    const output = partitionBackend(backend)
    const ctx = establishContext({ ...makeEnv(), ...output.vars, ...output.secrets })
    expect(ctx.isValid).toBe(false)
    for (const field of ['passJWKS', 'failJWKS']) expect(ctx.errors).toContain(`invalid ${field} in env.APPROOV_BACKEND_CONFIG: ${expectedReason}`)
    // The only enabled API still uses the original, supported key ID.
    expect(backend.apis['worker.local'].kid).toBe('__default__')
  })

  it.each([undefined, null, 123, {}, 'PRIVATE-ALGORITHM\nPRIVATE-KEY-MATERIAL'])('masks unrecognized or missing algorithm values (%j)', alg => {
    const ctx = establishContext(makeEnv({ APPROOV_BACKEND_CONFIG: makeBackendConfig({ passJWKS: { keys: [{ use: 'sig', alg, kid: 'PRIVATE-KID', k: 'PRIVATE-KEY-MATERIAL' }] } }) }))
    expect(ctx.errors.join('\n')).toContain('unsupported signing algorithms: (unrecognized or missing algorithm)')
    expect(ctx.errors.join('\n')).not.toContain('PRIVATE-')
  })

  it('keeps encryption-only keys exempt from the signing allowlist', () => {
    const ctx = establishContext(makeEnv({ APPROOV_BACKEND_CONFIG: makeBackendConfig({ passJWKS: { keys: [...BACKEND_CONFIG.passJWKS.keys, { use: 'enc', alg: 'PS256' }, { alg: 'A256GCMKW' }] } }) }))
    expect(ctx.isValid).toBe(true)
  })

  it('does not expose malformed JWK data or forward requests with invalid configuration', async () => {
    const logger = vi.spyOn(console, 'error').mockImplementation(() => {})
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    const env = makeEnv({ APPROOV_BACKEND_CONFIG: makeBackendConfig({ passJWKS: { keys: [...BACKEND_CONFIG.passJWKS.keys, ...unsupportedKeys] } }) })
    const response = await handleRequest(new Request('https://worker.local/'), env)
    expect(response.status).toBe(500)
    expect(fetch).not.toHaveBeenCalled()
    expect(JSON.stringify(logger.mock.calls)).not.toContain('ES384')
    expect(JSON.stringify(logger.mock.calls)).not.toContain('PRIVATE-')
    expect(await response.text()).not.toContain('PRIVATE-')
    const malformed = establishContext(makeEnv({ APPROOV_BACKEND_CONFIG: makeBackendConfig({ passJWKS: { keys: [{ use: 'sig', alg: 'ES256', kty: 'EC', crv: 'P-256', x: 'PRIVATE-INVALID-POINT', y: 'PRIVATE-INVALID-POINT', kid: 'PRIVATE-KID' }] } }) }))
    expect(malformed.errors).toContain('invalid passJWKS in env.APPROOV_BACKEND_CONFIG: invalid signing key set')
    expect(malformed.errors.join('\n')).not.toContain('PRIVATE-')
  })
})
