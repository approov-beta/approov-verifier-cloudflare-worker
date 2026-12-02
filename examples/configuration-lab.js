import worker from '../src/index.js'

// Lab only: no values, hashes, hostnames, credentials or tokens are exposed.
export default {
  async fetch (request, env) {
    if (new URL(request.url).pathname === '/__configuration') {
      const manifest = env.APPROOV_CONFIG_MANIFEST
      return Response.json({
        format: manifest.version,
        sections: Object.fromEntries(Object.entries(manifest.sections).map(([name, section]) => [name, {
          encoding: section.encoding,
          parts: section.parts.map(part => ({ name: part.name, storage: name === 'apis' ? 'variable' : 'secret' }))
        }])),
        echoMode: true,
        arcSource: 'KV with pinned immutable baseline'
      })
    }
    return await worker.fetch(request, env)
  }
}
