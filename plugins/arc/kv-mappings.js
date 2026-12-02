import { logError } from '../../src/plugin-kit.js'
import { MAX_CATALOGUE_BYTES, parseCatalogue, assertAdditiveCatalogue } from './catalogue.js'
import reviewedCatalogue from './arc-flag-mappings.json'

export const MAPPING_LOAD_TIMEOUT_MS = 750
export const MAPPING_RETRY_DELAY_MS = 1000

// One closure per configured context: immutable release data, no request state.
// Successful loads remain cached; failures retry after a short bounded backoff.
export const createMappingLoader = (namespace, key, digest, baseline = reviewedCatalogue) => {
  let cached = null
  let pending = null
  let retryAt = 0
  return async () => {
    if (cached) return cached
    if (pending) return await pending
    if (Date.now() < retryAt) return null

    let reader
    let timer
    let expired = false
    const load = async () => {
      const stream = await namespace.get(key, { type: 'stream' })
      if (!stream) throw new Error('Missing ARC catalogue')
      if (expired) {
        await stream.cancel()
        return null
      }
      reader = stream.getReader()
      const chunks = []
      let size = 0
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        size += value.byteLength
        if (size > MAX_CATALOGUE_BYTES) throw new Error('ARC catalogue exceeds size limit')
        chunks.push(value)
      }
      const bytes = new Uint8Array(size)
      let offset = 0
      for (const chunk of chunks) {
        bytes.set(chunk, offset)
        offset += chunk.byteLength
      }
      const actual = Buffer.from(await crypto.subtle.digest('SHA-256', bytes)).toString('hex')
      if (actual !== digest) throw new Error('ARC catalogue digest mismatch')
      const mappings = parseCatalogue(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
      const previous = typeof baseline === 'function' ? await baseline() : baseline
      if (typeof baseline === 'function' && !previous) throw new Error('Baseline unavailable')
      if (previous) assertAdditiveCatalogue(previous, mappings)
      return mappings
    }
    const timeout = new Promise((_resolve, reject) => {
      timer = setTimeout(() => {
        expired = true
        reject(new Error('ARC catalogue load timed out'))
      }, MAPPING_LOAD_TIMEOUT_MS)
    })
    pending = Promise.race([load(), timeout]).then(value => {
      cached = value
      return value
    }, () => {
      retryAt = Date.now() + MAPPING_RETRY_DELAY_MS
      // Neither KV contents nor underlying exception messages reach logs.
      logError('ARC catalogue unavailable', { status: 'UNAVAILABLE' })
      return null
    }).finally(() => {
      clearTimeout(timer)
      if (reader) reader.cancel().catch(() => {})
      pending = null
    })
    return await pending
  }
}
