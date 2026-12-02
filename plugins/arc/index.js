/**
 * Approov ARC decoding plugin.
 *
 * Drop-in plugin that decodes the obfuscated `arc` token claim into semantic
 * property labels and surfaces them as `arcProperties` in the Approov-Result
 * payload. Runs for any decoded token (PASS or FAIL) that carries an `arc`
 * claim; a decode failure leaves `arcProperties` as null (logged, never fatal).
 *
 * Config comes from the parsed `APPROOV_BACKEND_CONFIG` blob passed in via
 * `shared.backendConfig`. A missing ARC
 * encoding secret disables ARC decoding with a startup warning — plugins are
 * annotation-only, so it never blocks the worker from serving requests.
 *
 * Self-contained: depends only on the host plugin-kit plus its own decoder.
 *
 * @module plugins/arc
 */
import { logDebug, logError, logWarn } from '../../src/plugin-kit.js'
import { arcDecode } from './decode.js'

// The backend export names its ARC secrets differently from the documented
// export. Both spellings are read, the documented one first.
//
//   documented: currentArcEncodingSecret, pendingArcEncodingSecret,
//               previousArcEncodingSecrets: [{ secret, timestamp }]
//   backend:    arcEncodingSecret, pendingARCEncodingSecret,
//               previousARCEncodingSecrets: [{ ARCEncodingSecret, Timestamp }]
//
// The backend names are what `approov secret -getBackendConfig` writes today
// (checked against a real export on 2026-12-02). Its Timestamp is a number of
// Unix seconds, and an entry with an empty secret arrives without that field.
const CURRENT_FIELDS = Object.freeze(['currentArcEncodingSecret', 'arcEncodingSecret'])
const PENDING_FIELDS = Object.freeze(['pendingArcEncodingSecret', 'pendingARCEncodingSecret'])
const PREVIOUS_FIELDS = Object.freeze([
  Object.freeze({ list: 'previousArcEncodingSecrets', secret: 'secret', timestamp: 'timestamp', backend: false }),
  Object.freeze({ list: 'previousARCEncodingSecrets', secret: 'ARCEncodingSecret', timestamp: 'Timestamp', backend: true })
])

/**
 * Resolve every ARC encoding secret exported for a rotation window.
 *
 * @param {Object|null} backendConfig Parsed APPROOV_BACKEND_CONFIG, if any.
 * @param {String[]} errors Mutable startup error list.
 * @returns {ReadonlyArray<*>} Ordered current, pending, then previous candidates.
 */
const resolveEncodingSecrets = (backendConfig, errors) => {
  const candidates = []
  const seen = new Set()

  const addSecret = (value, source, timestamp = null) => {
    if (value === undefined || value === null || value === '') return
    if (typeof value !== 'string') {
      errors.push(`invalid ${source}: ARC encoding secret must be a string`)
      return
    }
    if (seen.has(value)) return
    seen.add(value)
    candidates.push(Object.freeze({ secret: value, source, timestamp }))
  }

  for (const field of CURRENT_FIELDS) addSecret(backendConfig?.[field], field)
  for (const field of PENDING_FIELDS) addSecret(backendConfig?.[field], field)

  for (const shape of PREVIOUS_FIELDS) {
    const previous = backendConfig?.[shape.list]
    if (previous === undefined || previous === null) continue
    if (!Array.isArray(previous)) {
      errors.push(`invalid ${shape.list}: expected an array`)
      continue
    }
    for (const [index, entry] of previous.entries()) {
      const source = `${shape.list}[${index}]`
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        errors.push(`invalid ${source}: expected an object`)
        continue
      }
      const timestamp = entry[shape.timestamp]
      const unixSeconds = shape.backend && Number.isFinite(timestamp)
      if (timestamp !== undefined && typeof timestamp !== 'string' && !unixSeconds) {
        errors.push(`invalid ${source}.${shape.timestamp}: expected a ${shape.backend ? 'number or a string' : 'string'}`)
        continue
      }
      const secret = entry[shape.secret]
      // An empty secret is left out of a backend entry. That is not an error.
      if (shape.backend && (secret === undefined || secret === '')) continue
      if (typeof secret !== 'string' || secret.length === 0) {
        errors.push(`invalid ${source}.${shape.secret}: expected a non-empty string`)
        continue
      }
      addSecret(secret, source, unixSeconds ? new Date(timestamp * 1000).toISOString() : (timestamp || null))
    }
  }

  return Object.freeze(candidates)
}

/**
 * Parse ARC flag mappings from backend config.
 *
 * @param {Object|null} backendConfig Parsed APPROOV_BACKEND_CONFIG, if any.
 * @param {String[]} errors Mutable startup error list.
 * @returns {Object|null} Frozen `{ [code]: label }` map or null.
 */
const parseFlagMappings = (backendConfig, errors) => {
  const parsed = backendConfig?.arcFlagMappings
  if (!parsed) return null

  try {
    return Object.freeze(Object.fromEntries(
      Object.entries(parsed).map(([key, value]) => [parseInt(key, 10), String(value)])
    ))
  } catch (err) {
    errors.push(`invalid ARC flag mappings: ${err.message}`)
    return null
  }
}

export default {
  id: 'arc',
  resultKey: 'arcProperties',

  summarize (result) {
    return { status: result === null ? 'UNAVAILABLE' : 'DECODED', properties: result }
  },

  configure (_env, errors, shared = {}) {
    const backendConfig = shared.backendConfig ?? null

    const secrets = resolveEncodingSecrets(backendConfig, errors)
    if (secrets.length === 0 && !shared.deferSecrets) {
      // Annotation-only plugin: degrade to disabled rather than failing the
      // whole worker's startup over a missing decode secret.
      logWarn('no ARC encoding secrets are available in APPROOV_BACKEND_CONFIG; ARC decoding is disabled')
    }

    const flagMappings = parseFlagMappings(backendConfig, errors)

    return { secrets, flagMappings }
  },

  async evaluate ({ ctx, config, tokenVerification }) {
    const arcRaw = tokenVerification && tokenVerification.decoded && tokenVerification.decoded.arc
    if (!arcRaw || !config || !config.secrets || config.secrets.length === 0) {
      return null
    }

    // A decoded payload is only retained after verification with the pass or
    // fail key, so its stable status is the signed ARC security flag.
    const expectedSecurityFlag = tokenVerification.status.toLowerCase()

    let rejectedForSecurityFlag = 0
    const variants = new Map()

    for (const candidate of config.secrets) {
      try {
        const arcProperties = arcDecode(arcRaw, candidate.secret, config.flagMappings)

        // ARC has no authentication tag, so a wrong rotation secret can still
        // produce a structurally valid decode. The JWT signature independently
        // establishes PASS/FAIL; reject any ARC interpretation that contradicts
        // that signed outcome before considering the candidate a match.
        if (arcProperties[0] !== expectedSecurityFlag) {
          rejectedForSecurityFlag++
          continue
        }

        const key = JSON.stringify(arcProperties)
        const variant = variants.get(key)
        if (variant) {
          variant.candidates.push(candidate)
        } else {
          variants.set(key, { arcProperties, candidates: [candidate] })
        }
      } catch { /* try the remaining rotation secrets */ }
    }

    if (variants.size === 1) {
      const selected = variants.values().next().value
      logDebug(ctx, 'arc decoded', {
        status: 'DECODED',
        propertyCount: selected.arcProperties.length
      })
      return selected.arcProperties
    }

    if (variants.size > 1) {
      logError('ARC decoding is ambiguous across rotation secrets', {
        candidatesTried: config.secrets.length,
        matchingCandidates: Array.from(variants.values())
          .reduce((total, variant) => total + variant.candidates.length, 0),
        distinctResults: variants.size,
        rejectedForSecurityFlag
      })
      return null
    }

    logError('ARC decoding error', {
      status: 'UNAVAILABLE',
      candidatesTried: config.secrets.length,
      rejectedForSecurityFlag
    })
    return null
  }
}
