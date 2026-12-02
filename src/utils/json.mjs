// Reject duplicate properties before JSON.parse can discard an earlier value.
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

// The same canonical representation is used for generated JSON vars and JSON
// text secrets. Arrays keep their order; dictionary property order is immaterial.
export const canonicalJson = value => JSON.stringify(value, (_key, item) =>
  item && typeof item === 'object' && !Array.isArray(item)
    ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]]))
    : item
)
