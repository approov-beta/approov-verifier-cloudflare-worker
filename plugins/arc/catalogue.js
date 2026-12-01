// Shared by the Worker and local publication tooling. No secrets belong here.
export const MAX_CATALOGUE_BYTES = 65536

// JSON.parse silently accepts duplicate properties. Check the original tokens
// too, including escaped property names, before any publication can lose them.
export const parseUniqueJson = (text) => {
  const value = JSON.parse(text)
  const stack = []
  const tokens = text.match(/"(?:\\.|[^"\\])*"|[{}[\]:,]|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null/g)
  for (const token of tokens) {
    if (token === '{') stack.push({ keys: new Set(), key: true })
    else if (token === '[') stack.push(null)
    else if (token === '}' || token === ']') stack.pop()
    else {
      const frame = stack[stack.length - 1]
      if (frame && token === ',') frame.key = true
      else if (frame && frame.key && token.startsWith('"')) {
        const key = JSON.parse(token)
        if (frame.keys.has(key)) throw new Error('Duplicate JSON property')
        frame.keys.add(key)
        frame.key = false
      }
    }
  }
  return value
}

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
