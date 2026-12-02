import crypto from 'node:crypto'
import { canonicalJson, parseUniqueJson } from '../utils/json.mjs'

export const PART_BYTES = 4500
export const PART_NAME = /^APPROOV_CONFIG_(CORE|APIS|KEYSETS)_\d{3}$/
const sections = ['core', 'apis', 'keysets']
const byteSize = text => Buffer.byteLength(text, 'utf8')
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const object = value => {
  const parsed = typeof value === 'string' ? parseUniqueJson(value) : value
  if (!isObject(parsed)) throw new Error('Expected configuration dictionary')
  return parsed
}
export const partDigest = value => crypto.createHash('sha256').update(value).digest('hex')
const nameFor = (section, index) => `APPROOV_CONFIG_${section.toUpperCase()}_${String(index + 1).padStart(3, '0')}`

// Keep complete records together where possible. A section containing a single
// oversized record uses explicit UTF-8 text fragments instead of truncation.
const pagesFor = (value) => {
  const pages = []
  let page = {}
  for (const [key, entry] of Object.entries(value)) {
    const one = { [key]: entry }
    if (byteSize(canonicalJson(one)) > PART_BYTES) {
      const chunks = []
      let chunk = ''
      let bytes = 0
      for (const char of canonicalJson(value)) {
        const length = byteSize(char)
        if (bytes + length > PART_BYTES) { chunks.push(chunk); chunk = ''; bytes = 0 }
        chunk += char
        bytes += length
      }
      chunks.push(chunk)
      return { encoding: 'text', pages: chunks }
    }
    if (byteSize(canonicalJson({ ...page, [key]: entry })) > PART_BYTES) {
      pages.push(page)
      page = {}
    }
    page = { ...page, [key]: entry }
  }
  if (Object.keys(page).length) pages.push(page)
  return { encoding: 'objects', pages }
}

export const partitionBackend = (backend, { existingNames = [], limit = 64 } = {}) => {
  const apis = object(backend.apis)
  const core = { ...backend }
  delete core.apis
  delete core.arcFlagMappings
  const keysets = Object.create(null)
  for (const side of ['pass', 'fail']) {
    const field = `${side}JWKS`
    if (!Array.isArray(backend[field]?.keys)) throw new Error('Expected pass and fail JWKS')
    core[field] = { ...backend[field], keys: [] }
    for (const jwk of backend[field].keys) {
      if (!isObject(jwk)) throw new Error('Expected JWK dictionary')
      const kid = typeof jwk.kid === 'string' && jwk.kid.trim() ? jwk.kid : '__default__'
      if (!Object.hasOwn(keysets, kid)) keysets[kid] = {}
      if (Object.hasOwn(keysets[kid], side)) throw new Error('Duplicate keyset key ID')
      keysets[kid][side] = jwk
    }
  }
  const vars = {}
  const secrets = {}
  const manifest = { version: 1, sections: {} }
  const report = []
  for (const [section, value] of Object.entries({ core, apis, keysets })) {
    const { encoding, pages } = pagesFor(value)
    const parts = pages.map((page, index) => {
      const name = nameFor(section, index)
      const text = encoding === 'objects' ? canonicalJson(page) : page
      const secret = section !== 'apis'
      if (secret) secrets[name] = text
      else vars[name] = page
      report.push({ name, storage: secret ? 'secret' : 'variable', bytes: byteSize(text) })
      return { name, sha256: partDigest(text) }
    })
    manifest.sections[section] = { encoding, parts }
  }
  if (byteSize(canonicalJson(manifest)) > PART_BYTES) throw new Error('Configuration manifest exceeds binding budget')
  vars.APPROOV_CONFIG_MANIFEST = manifest
  report.push({ name: 'APPROOV_CONFIG_MANIFEST', storage: 'variable', bytes: byteSize(canonicalJson(manifest)) })
  const names = new Set([...existingNames, ...Object.keys(vars), ...Object.keys(secrets)])
  if (names.size > limit) throw new Error('Configuration exceeds total binding budget')
  return { vars, secrets, report, totalBindings: names.size }
}

// A manifest explicitly selects partitioned mode. Unlisted bindings from an
// older release are ignored so additive secret uploads can be rolled back.
export const readBackendConfig = (env, errors, { preflight = false } = {}) => {
  if (env.APPROOV_CONFIG_MANIFEST === undefined) {
    return typeof env.APPROOV_BACKEND_CONFIG === 'string' ? env.APPROOV_BACKEND_CONFIG.trim() : ''
  }
  try {
    const manifest = object(env.APPROOV_CONFIG_MANIFEST)
    if (byteSize(canonicalJson(manifest)) > PART_BYTES || manifest.version !== 1 || !isObject(manifest.sections) ||
        Object.keys(manifest.sections).sort().join(',') !== 'apis,core,keysets') {
      throw new Error('Unsupported manifest')
    }
    const values = {}
    let missingSecret = false
    for (const section of sections) {
      const descriptor = manifest.sections[section]
      if (!isObject(descriptor) || !['objects', 'text'].includes(descriptor.encoding) ||
          !Array.isArray(descriptor.parts) || descriptor.parts.length > 128) throw new Error('Invalid section')
      const merged = Object.create(null)
      const fragments = []
      for (const [index, part] of descriptor.parts.entries()) {
        if (!isObject(part) || part.name !== nameFor(section, index) ||
            typeof part.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(part.sha256)) throw new Error('Invalid part descriptor')
        const raw = env[part.name]
        if (raw === undefined && preflight && section !== 'apis') { missingSecret = true; continue }
        const value = descriptor.encoding === 'objects' ? object(raw) : raw
        if (typeof value !== 'string' && descriptor.encoding === 'text') throw new Error('Missing text part')
        const text = descriptor.encoding === 'objects' ? canonicalJson(value) : value
        if (byteSize(text) > PART_BYTES || partDigest(text) !== part.sha256) throw new Error('Invalid part contents')
        if (descriptor.encoding === 'text') fragments.push(text)
        else {
          for (const [key, item] of Object.entries(value)) {
            if (Object.hasOwn(merged, key)) throw new Error('Duplicate partition record')
            merged[key] = item
          }
        }
      }
      values[section] = descriptor.encoding === 'text' ? (missingSecret && section !== 'apis' ? {} : object(fragments.join(''))) : merged
    }
    if (missingSecret) return ''
    const backend = { ...values.core, apis: values.apis }
    for (const side of ['pass', 'fail']) {
      const keys = []
      for (const pair of Object.values(values.keysets)) {
        if (!isObject(pair) || Object.keys(pair).length === 0 || Object.keys(pair).some(key => !['pass', 'fail'].includes(key))) throw new Error('Invalid key pair')
        if (Object.hasOwn(pair, side)) keys.push(object(pair[side]))
      }
      backend[`${side}JWKS`] = { ...object(values.core[`${side}JWKS`]), keys }
    }
    return canonicalJson(backend)
  } catch {
    errors.push('Invalid partitioned backend configuration: check manifest, required parts, sizes and integrity')
    return ''
  }
}
