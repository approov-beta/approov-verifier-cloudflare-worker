import { existsSync, readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { unstable_readConfig as readConfig, unstable_getVarsForDev as getVarsForDev } from 'wrangler'
import { build } from 'esbuild'
import { fileURLToPath } from 'node:url'
import { parse as parseDotenv } from 'dotenv'
import { assertValidConfig } from '../src/config/schema.mjs'
import { isPartsPointer, packBackendConfig } from '../src/config/backend-config.mjs'
import { generatePluginRegistry } from './generate-plugins.mjs'

// Bundle the same runtime validator in memory, including plugin JSON imports.
const bundle = await build({
  entryPoints: [fileURLToPath(new URL('../src/config/context.js', import.meta.url))],
  bundle: true,
  write: false,
  format: 'esm',
  platform: 'node',
  external: ['node:*'],
  plugins: [{
    name: 'current-plugin-registry',
    setup (compiler) {
      compiler.onLoad({ filter: /plugins\.generated\.js$/ }, () => ({
        contents: generatePluginRegistry().content,
        loader: 'js',
        resolveDir: fileURLToPath(new URL('../src', import.meta.url))
      }))
    }
  }]
})
const { establishContext } = await import(`data:text/javascript;base64,${Buffer.from(bundle.outputFiles[0].text).toString('base64')}`)

// A route pattern is "host/path". A wildcard host names no single API domain.
const routeHostname = (route) => {
  const pattern = typeof route === 'string' ? route : route?.pattern
  const host = String(pattern || '').replace(/^[a-z]+:\/\//i, '').split('/')[0].toLowerCase()
  return host && !host.includes('*') ? host : null
}

// The hostnames this deployment serves, as far as the Wrangler file tells.
// The workers.dev subdomain is not in that file, so registered names of the
// form <name>.<subdomain>.workers.dev are matched instead.
const servedHostnames = (config, registered) => {
  const routes = [config.route, ...(config.routes || [])].filter(Boolean)
  const hosts = new Set(routes.map(routeHostname).filter(Boolean))
  if (config.workers_dev ?? routes.length === 0) {
    for (const host of registered) {
      if (host.startsWith(`${config.name}.`) && host.endsWith('.workers.dev') && host.split('.').length === 4) hosts.add(host)
    }
  }
  return [...hosts]
}

// The Worker fails closed with a 500 for a hostname it cannot verify. Report
// that before deployment, with the command that fixes it.
const assertServedHostnames = (config, context) => {
  const policies = context.approovApiPolicies
  if (policies.size === 0) return // no backend export to check against
  const problems = []
  for (const host of servedHostnames(config, policies.keys())) {
    const policy = policies.get(host)
    if (!policy) {
      problems.push(`"${host}" is not registered with Approov: it is missing from APPROOV_BACKEND_CONFIG.apis`)
    } else if (!policy.isPassKeyPresent) {
      problems.push(`"${host}" has Approov tokens disabled`)
    } else if (!policy.kid && !context.approovAcceptDefaultAccountSecret) {
      problems.push(`"${host}" has no keyset key, so it uses the default account secret, which the Worker refuses`)
    }
  }
  if (problems.length) {
    throw new Error(`Invalid Approov configuration:\n${problems.join('\n')}\n` +
      'The Worker would return 500 for every request to these hostnames.\n' +
      'Fix: approov api -add <hostname> -keySetKID <kid>, then export the backend configuration again and upload it.')
  }
}

// Preserve Wrangler's arguments for execution; extract only binding inputs.
export const configArguments = (argv) => {
  const args = { vars: {}, envFiles: [] }
  for (let i = 0; i < argv.length; i++) {
    const [flag, inline] = argv[i].split(/=(.*)/s)
    const take = () => inline === undefined ? argv[++i] : inline
    const takeMany = () => {
      const entries = [take()]
      while (argv[i + 1] && !argv[i + 1].startsWith('-')) entries.push(argv[++i])
      return entries
    }
    if (['--config', '-c'].includes(flag)) args.config = take()
    else if (['--env', '-e'].includes(flag)) args.env = take()
    else if (flag === '--env-file') args.envFiles.push(...takeMany())
    else if (flag === '--secrets-file') args.secretsFile = take()
    else if (flag === '--cwd') args.cwd = take()
    else if (flag === '--var') {
      for (const entry of takeMany()) {
        const colon = entry?.indexOf(':') ?? -1
        if (colon <= 0) throw new Error('--var must use NAME:value')
        args.vars[entry.slice(0, colon)] = entry.slice(colon + 1)
      }
    }
  }
  return args
}

// Read a text file whatever a Windows shell did to its encoding. PowerShell 5.1
// redirection writes UTF-16LE with a byte order mark.
const readText = (file) => {
  const bytes = readFileSync(file)
  const text = bytes[0] === 0xff && bytes[1] === 0xfe ? bytes.toString('utf16le') : bytes.toString('utf8')
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text
}

// Secrets files are JSON or dotenv, as Wrangler accepts them.
const readSecretsFile = (file) => {
  const text = readFileSync(file, 'utf8')
  try {
    const secrets = JSON.parse(text)
    if (secrets && typeof secrets === 'object' && !Array.isArray(secrets)) return secrets
  } catch { /* not JSON: read it as dotenv below */ }
  // Match Wrangler's upload parser: no $ expansion or process.env inheritance.
  // The development loader does both, so must never supply deployment secrets.
  const secrets = parseDotenv(text)
  if (Object.keys(secrets).length === 0) throw new Error('The supplied secrets file must contain JSON or dotenv secrets')
  return secrets
}

const parsesAsPartsPointer = (text) => {
  try { return isPartsPointer(JSON.parse(text)) } catch { return false }
}

/**
 * Validate the configuration a Wrangler command would use.
 *
 * For a deployment, the backend export is also packed into the secrets that
 * fit Cloudflare's size limit, and validation runs on that packed form, so
 * what is checked is exactly what is uploaded.
 *
 * @param {String[]} argv Wrangler arguments.
 * @param {Object} [options]
 * @param {Boolean} [options.development] True for `wrangler dev`.
 * @returns {{context: Object, upload: Object|null}} The validated context, and
 *   the secrets file content to upload with its source and size, or null when
 *   this command has no backend export to upload.
 */
export const inspectConfig = (argv, { development = false } = {}) => {
  const args = configArguments(argv)
  const oldCwd = process.cwd()
  try {
    if (args.cwd) process.chdir(resolve(args.cwd))
    const config = readConfig({ config: args.config, env: args.env }, { hideWarnings: true })
    // Wrangler resolves explicit CLI env files from its effective command
    // directory. getVarsForDev instead resolves relative paths beside config.
    const envFiles = args.envFiles.map(file => resolve(file))
    let bindings = { ...config.vars }
    if (development) {
      bindings = Object.fromEntries(Object.entries(getVarsForDev(
        config.configPath, envFiles.length ? envFiles : undefined,
        bindings, args.env, true, config.secrets
      )).map(([name, binding]) => [name, binding.value]))
    }
    let fileSecrets = null
    if (args.secretsFile) {
      fileSecrets = readSecretsFile(resolve(args.secretsFile))
      bindings = { ...bindings, ...fileSecrets }
    }
    Object.assign(bindings, args.vars)
    for (const dataset of config.analytics_engine_datasets || []) {
      bindings[dataset.binding] = { writeDataPoint () {} }
    }

    // The export to upload: the one in the supplied secrets file, else the
    // approov-config.json beside the Wrangler file. A value set as a plain
    // variable is left alone.
    const exportPath = resolve(dirname(config.configPath || 'wrangler.toml'), 'approov-config.json')
    let source = null
    if (fileSecrets && Object.hasOwn(fileSecrets, 'APPROOV_BACKEND_CONFIG')) {
      if (bindings.APPROOV_BACKEND_CONFIG === fileSecrets.APPROOV_BACKEND_CONFIG) source = args.secretsFile
    } else if (!Object.hasOwn(bindings, 'APPROOV_BACKEND_CONFIG') && existsSync(exportPath)) {
      bindings.APPROOV_BACKEND_CONFIG = readText(exportPath)
      source = 'approov-config.json'
    }

    let upload = null
    const text = bindings.APPROOV_BACKEND_CONFIG
    if (source && !development && typeof text === 'string' && !parsesAsPartsPointer(text)) {
      let packed = null
      try { packed = packBackendConfig(text) } catch (err) {
        // Invalid JSON is reported by the validator below, without the value.
        if (!(err instanceof SyntaxError)) throw new Error(`Invalid Approov configuration:\n${err.message}`)
      }
      if (packed) {
        bindings = { ...bindings, ...packed.secrets }
        upload = { secrets: { ...fileSecrets, ...packed.secrets }, source, parts: packed.parts, bytes: packed.bytes }
      }
    }

    const context = establishContext(bindings, { preflight: !development })
    assertValidConfig(context)
    assertServedHostnames(config, context)
    return { context, upload }
  } finally {
    process.chdir(oldCwd)
  }
}

export const validateConfig = (argv, options) => inspectConfig(argv, options).context

// One line for the operator: what will be uploaded, never its content.
export const describeUpload = (upload) => {
  const size = `${upload.bytes.toLocaleString('en-US')} bytes`
  return upload.parts
    ? `Approov backend configuration from ${upload.source}: ${size} in ${upload.parts} secret parts (APPROOV_BACKEND_CONFIG_1 to _${upload.parts})`
    : `Approov backend configuration from ${upload.source}: ${size} in one secret`
}
