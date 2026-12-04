// Shared by the deployment tooling and the Worker. Errors never include values.
//
// Cloudflare limits one secret to 5 KB (5,120 bytes), and an Approov backend
// export is usually larger. The deployment tooling therefore uploads the export in one of two
// shapes, and the Worker reads both:
//
//   small:  APPROOV_BACKEND_CONFIG     = the export as compact JSON
//   large:  APPROOV_BACKEND_CONFIG     = {"approovBackendConfigParts":N,"sha256":"..."}
//           APPROOV_BACKEND_CONFIG_1..N = the compact JSON cut into N pieces
//
// All pieces are secrets and are uploaded with the code in one deployment.
import { createHash } from 'node:crypto'

// Largest value stored in one secret. Cloudflare rejects a secret over 5,120
// bytes (measured on 2026-12-02), so this leaves a margin of 620 bytes.
export const PART_BYTES = 4500
// 32 parts hold 144 KB, several times the largest account export, and leave
// room for other settings within Cloudflare's 64 variables on the Free plan.
export const MAX_PARTS = 32
export const POINTER_FIELD = 'approovBackendConfigParts'

export const partName = (number) => `APPROOV_BACKEND_CONFIG_${number}`

const sha256 = (text) => createHash('sha256').update(text, 'utf8').digest('hex')

/**
 * Serialise a value as JSON that contains only visible ASCII characters.
 *
 * JSON.stringify leaves spaces and non-ASCII characters inside strings as they
 * are. Escaping them means one character is always one byte, so a part can end
 * anywhere, and no part can start, end, or consist of whitespace that an
 * upload path might trim.
 *
 * @param {*} value Parsed JSON value.
 * @returns {String} Compact JSON using characters 0x21 to 0x7E only.
 */
export const compactJson = (value) => JSON.stringify(value)
  .replace(/[^\x21-\x7e]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`)

/**
 * Tell whether a parsed APPROOV_BACKEND_CONFIG value points at parts.
 *
 * @param {*} value Parsed JSON value.
 * @returns {Boolean} True for a parts pointer, false for a backend export.
 */
export const isPartsPointer = (value) =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value) && Object.hasOwn(value, POINTER_FIELD)

/**
 * Turn a backend export into the secrets to upload.
 *
 * @param {String} text JSON text of the export.
 * @param {Number} [partBytes] Largest size of one secret.
 * @returns {{secrets: Object, bytes: Number, parts: Number}} Secret names and
 *   values, the size of the compact export, and the number of parts (0 when
 *   the export fits in APPROOV_BACKEND_CONFIG itself).
 * @throws {SyntaxError} When the text is not JSON.
 * @throws {Error} When the export would need more than MAX_PARTS parts.
 */
export const packBackendConfig = (text, partBytes = PART_BYTES) => {
  const compact = compactJson(JSON.parse(text))
  const bytes = compact.length
  if (bytes <= partBytes) return { secrets: { APPROOV_BACKEND_CONFIG: compact }, bytes, parts: 0 }

  const count = Math.ceil(bytes / partBytes)
  if (count > MAX_PARTS) {
    throw new Error(`the backend configuration needs ${count} secrets and the limit is ${MAX_PARTS}`)
  }
  const secrets = {
    APPROOV_BACKEND_CONFIG: JSON.stringify({ [POINTER_FIELD]: count, sha256: sha256(compact) })
  }
  for (let number = 1; number <= count; number++) {
    secrets[partName(number)] = compact.slice((number - 1) * partBytes, number * partBytes)
  }
  return { secrets, bytes, parts: count }
}

/**
 * Rebuild the backend export from its parts.
 *
 * A failure adds one startup error and returns null, so the Worker refuses to
 * start instead of running with an incomplete or mixed configuration.
 *
 * @param {*} env Worker environment bindings.
 * @param {Object} pointer Parsed APPROOV_BACKEND_CONFIG parts pointer.
 * @param {String[]} errors Startup error list to append to.
 * @returns {*} Parsed backend export, or null.
 */
export const joinBackendConfigParts = (env, pointer, errors) => {
  const fail = (reason) => {
    errors.push(`invalid env.APPROOV_BACKEND_CONFIG: ${reason}; upload the backend configuration again with "npm run deploy"`)
    return null
  }

  const count = pointer[POINTER_FIELD]
  if (Object.keys(pointer).length !== 2 || !Number.isInteger(count) || count < 2 || count > MAX_PARTS ||
    typeof pointer.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(pointer.sha256)) {
    return fail('the parts pointer is malformed')
  }

  let text = ''
  for (let number = 1; number <= count; number++) {
    const part = env[partName(number)]
    // Parts hold no whitespace, so trimming only removes what an upload added.
    if (typeof part !== 'string' || part.trim() === '') {
      return fail(`part ${number} of ${count} (env.${partName(number)}) is missing`)
    }
    text += part.trim()
  }
  if (sha256(text) !== pointer.sha256) {
    return fail(`the ${count} parts do not match the recorded SHA-256, so they come from different uploads`)
  }
  try {
    return JSON.parse(text)
  } catch {
    return fail('the joined parts are not valid JSON')
  }
}
