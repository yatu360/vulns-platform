import { expect, test } from 'vitest'

import { parseApiBaseUrl } from './config'

test('defaults to the local backend when unset or blank', () => {
  expect(parseApiBaseUrl(undefined)).toBe('http://localhost:8000')
  expect(parseApiBaseUrl('')).toBe('http://localhost:8000')
})

test('strips trailing slashes', () => {
  expect(parseApiBaseUrl('https://api.example.com/v1/')).toBe('https://api.example.com/v1')
})

test('rejects values that are not http(s) URLs', () => {
  expect(() => parseApiBaseUrl('localhost:8000')).toThrow('VITE_API_BASE_URL')
})
