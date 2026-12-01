import { mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  assertAdditiveCatalogue, canonicalCatalogue, parseCatalogue, parseUniqueJson
} from '../plugins/arc/catalogue.js'

const cataloguePath = 'plugins/arc/arc-flag-mappings.json'
const root = fileURLToPath(new URL('../', import.meta.url))
const readLimited = (file) => {
  if (statSync(file).size > 1048576) throw new Error('Input exceeds 1 MiB limit')
  return readFileSync(file, 'utf8')
}

export const splitBackendConfig = (text, reviewedText) => {
  const backend = parseUniqueJson(text)
  if (!backend || typeof backend !== 'object' || Array.isArray(backend)) {
    throw new Error('Backend configuration must be an object')
  }
  const reviewed = parseCatalogue(reviewedText)
  const mappings = backend.arcFlagMappings
  assertAdditiveCatalogue(reviewed, mappings)
  const catalogue = canonicalCatalogue(mappings)
  // New definitions must first become part of the reviewed repository catalogue.
  if (catalogue !== canonicalCatalogue(reviewed)) {
    throw new Error('Add new ARC codes to the reviewed catalogue before splitting')
  }
  delete backend.arcFlagMappings
  const secret = JSON.stringify(backend)
  if (Buffer.byteLength(secret) > 5000) throw new Error('Remaining backend secret exceeds 5000 bytes')
  const digest = createHash('sha256').update(catalogue).digest('hex')
  return { secret, catalogue, digest, key: `arc/catalogue/${digest}` }
}

export const run = (args) => {
  const [command, first, second, ...extra] = args
  if (command === 'split' && first && second && extra.length === 0) {
    const result = splitBackendConfig(readLimited(first), readLimited(resolve(root, cataloguePath)))
    mkdirSync(second, { recursive: true, mode: 0o700 })
    const write = (name, value) => writeFileSync(resolve(second, name), value, { mode: 0o600, flag: 'wx' })
    write('approov-config.runtime.json', result.secret)
    write('approov-secrets.json', JSON.stringify({ APPROOV_BACKEND_CONFIG: result.secret }))
    write('arc-mappings.json', result.catalogue)
    write('arc-mappings.manifest.json', JSON.stringify({ key: result.key, sha256: result.digest }, null, 2))
    console.log(`Backend secret: ${Buffer.byteLength(result.secret)} bytes; public mappings: ${Buffer.byteLength(result.catalogue)} bytes`)
    console.log(`APPROOV_ARC_MAPPINGS_KEY=${result.key}\nAPPROOV_ARC_MAPPINGS_SHA256=${result.digest}`)
  } else if (command === 'check' && first && second && extra.length === 0) {
    assertAdditiveCatalogue(parseCatalogue(readLimited(first)), parseCatalogue(readLimited(second)))
    console.log('ARC catalogue preserves every existing code and meaning.')
  } else if (command === 'check-git' && first && !second) {
    const baseline = execFileSync('git', ['show', `${first}:${cataloguePath}`], { cwd: root, encoding: 'utf8' })
    assertAdditiveCatalogue(parseCatalogue(baseline), parseCatalogue(readLimited(resolve(root, cataloguePath))))
    console.log('ARC catalogue preserves every existing code and meaning.')
  } else {
    throw new Error('Usage: arc-catalogue.mjs split <backend-export> <new-output-directory> | check <baseline> <candidate> | check-git <baseline-ref>')
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    run(process.argv.slice(2))
  } catch {
    // Input may contain credentials. Do not print parser or file error contents.
    console.error('ARC catalogue command failed. Check input format, append-only definitions, secret size and output paths.')
    process.exitCode = 1
  }
}
