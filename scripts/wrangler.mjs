import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { constants, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describeUpload, inspectConfig } from './preflight.mjs'

// Keep the wrapper alive until Wrangler finishes its own descendant cleanup.
// Supervisors often signal only this PID, unlike a terminal's process group.
export const runChild = (command, args) => new Promise((resolve, reject) => {
  const child = spawn(command, args, { stdio: 'inherit' })
  const handlers = new Map(['SIGINT', 'SIGTERM'].map(signal => [signal, () => child.kill(signal)]))
  const cleanup = () => {
    for (const [signal, handler] of handlers) process.off(signal, handler)
  }
  for (const [signal, handler] of handlers) process.on(signal, handler)
  child.once('error', err => {
    cleanup()
    reject(err)
  })
  child.once('close', (code, signal) => {
    cleanup()
    resolve(code ?? (signal ? 128 + constants.signals[signal] : 1))
  })
})

// The commands that upload a Worker version, and so accept --secrets-file.
const uploadsVersion = (args) => args[0] === 'deploy' || (args[0] === 'versions' && args[1] === 'upload')

// Point Wrangler at our secrets file instead of any the caller supplied; ours
// already holds the caller's entries.
export const withSecretsFile = (args, file) => {
  const kept = []
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--secrets-file') i++
    else if (!args[i].startsWith('--secrets-file=')) kept.push(args[i])
  }
  return [...kept, '--secrets-file', file]
}

/**
 * Validate the configuration, then run Wrangler.
 *
 * A deployment also uploads the backend export: it goes to Wrangler in a
 * private temporary secrets file, so the secrets and the code land in one
 * version. The file is removed when Wrangler stops.
 *
 * @param {String[]} args Wrangler arguments.
 * @param {Object} [options]
 * @param {String} [options.cli] Wrangler entry script, replaceable in tests.
 * @returns {Promise<Number>} Wrangler's exit code.
 */
export const run = async (args, { cli } = {}) => {
  const { upload } = inspectConfig(args, { development: args[0] === 'dev' })
  if (!cli) {
    const require = createRequire(import.meta.url)
    cli = resolve(dirname(require.resolve('wrangler/package.json')), 'bin/wrangler.js')
  }
  if (!upload || !uploadsVersion(args)) return runChild(process.execPath, [cli, ...args])

  // mkdtemp creates the folder for this user only (mode 0700).
  const folder = mkdtempSync(join(tmpdir(), 'approov-secrets-'))
  const remove = () => rmSync(folder, { recursive: true, force: true })
  process.once('exit', remove)
  try {
    const file = join(folder, 'secrets.json')
    writeFileSync(file, JSON.stringify(upload.secrets), { mode: 0o600 })
    console.log(describeUpload(upload))
    return await runChild(process.execPath, [cli, ...withSecretsFile(args, file)])
  } finally {
    remove()
    process.off('exit', remove)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = await run(process.argv.slice(2))
  } catch (err) {
    console.error(err.message)
    process.exitCode = 1
  }
}
