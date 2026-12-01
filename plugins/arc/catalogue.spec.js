import { describe, expect, it } from 'vitest'
import {
  MAX_CATALOGUE_BYTES, parseUniqueJson, parseCatalogue, validateCatalogue,
  assertAdditiveCatalogue, canonicalCatalogue
} from './catalogue.js'

describe('ARC catalogue publication rules', () => {
  it('parses nested export JSON without confusing labels, arrays or escaped quotes with keys', () => {
    const value = { root: [true, false, null, 1.5, { a: 'quote " and { : ,' }], mappings: { 1: 'debug' } }
    expect(parseUniqueJson(JSON.stringify(value))).toEqual(value)
    expect(parseUniqueJson('null')).toBeNull()
    expect(parseUniqueJson('[]')).toEqual([])
    expect(() => parseUniqueJson('{broken')).toThrow()
  })

  it.each([
    '{"1":"debug","1":"other"}',
    '{"1":"debug","\\u0031":"other"}',
    '{"arcFlagMappings":{"1":"debug","1":"other"}}',
    '{"a":[],"a":false}'
  ])('rejects duplicate properties before they disappear (%s)', text => {
    expect(() => parseUniqueJson(text)).toThrow('Duplicate JSON property')
  })

  it.each([
    null, true, 7, 'label', [], {}, { '01': 'label' }, { '-1': 'label' },
    { 9007199254740992: 'label' }, { 1: 4 }, { 1: '' }, { 1: ' ' },
    { 1: 'x'.repeat(257) }
  ])('rejects invalid catalogues (%j)', value => {
    expect(() => validateCatalogue(value)).toThrow()
  })

  it('freezes validated catalogues and produces stable bytes independent of key order', () => {
    const value = parseCatalogue('{"10":"ten","0":"zero","2":"two"}')
    expect(Object.isFrozen(value)).toBe(true)
    expect(canonicalCatalogue(value)).toBe('{"0":"zero","2":"two","10":"ten"}')
  })

  it('bounds the encoded size, including multibyte labels', () => {
    expect(() => parseCatalogue(' '.repeat(MAX_CATALOGUE_BYTES + 1))).toThrow('size limit')
    expect(() => parseCatalogue(JSON.stringify({ 1: 'é'.repeat(MAX_CATALOGUE_BYTES) }))).toThrow('size limit')
  })

  it('allows only additions or identical republication', () => {
    const baseline = { 1: 'debug', 2: 'scan-fail' }
    expect(() => assertAdditiveCatalogue(baseline, { ...baseline })).not.toThrow()
    expect(() => assertAdditiveCatalogue(baseline, { ...baseline, 3: 'new' })).not.toThrow()
    expect(() => assertAdditiveCatalogue(baseline, { 1: 'debug' })).toThrow('removed or relabelled')
    expect(() => assertAdditiveCatalogue(baseline, { ...baseline, 1: 'renamed' })).toThrow('removed or relabelled')
    // A stale branch cannot replace the newly accepted code 3 with code 4.
    expect(() => assertAdditiveCatalogue({ ...baseline, 3: 'accepted' }, { ...baseline, 4: 'stale' })).toThrow()
  })

  it('treats spelling corrections as a forbidden change to an existing code', () => {
    expect(() => assertAdditiveCatalogue(
      { 69: 'root-without-exposed' },
      { 69: 'root-without-xposed', 86: 'additional-code' }
    )).toThrow('removed or relabelled')
  })
})
