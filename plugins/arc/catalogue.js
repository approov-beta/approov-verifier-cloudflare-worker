// Shared by the Worker and local publication tooling. No secrets belong here.
import { parseUniqueJson } from '../../src/plugin-kit.js'

export const MAX_CATALOGUE_BYTES = 65536
export { parseUniqueJson }

export const validateCatalogue = (value) => {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length === 0) {
    throw new Error('ARC catalogue must be a non-empty object')
  }
  for (const [code, label] of Object.entries(value)) {
    if (!/^(0|[1-9]\d*)$/.test(code) || !Number.isSafeInteger(Number(code)) ||
        typeof label !== 'string' || label.trim() === '' || label.length > 256) {
      throw new Error('Invalid ARC catalogue entry')
    }
  }
  return Object.freeze(value)
}

export const parseCatalogue = (text) => {
  if (new TextEncoder().encode(text).byteLength > MAX_CATALOGUE_BYTES) {
    throw new Error('ARC catalogue exceeds size limit')
  }
  return validateCatalogue(parseUniqueJson(text))
}

export const assertAdditiveCatalogue = (baseline, candidate) => {
  validateCatalogue(baseline)
  validateCatalogue(candidate)
  for (const [code, label] of Object.entries(baseline)) {
    if (!Object.hasOwn(candidate, code) || candidate[code] !== label) {
      throw new Error('ARC codes cannot be removed or relabelled')
    }
  }
}

export const canonicalCatalogue = (value) => JSON.stringify(Object.fromEntries(
  Object.entries(validateCatalogue(value)).sort(([a], [b]) => Number(a) - Number(b))
))
