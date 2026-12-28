const DEFAULT_API_BASE_URL = 'http://localhost:8000'

/** Validates the configured URL and strips trailing slashes so paths can be appended. */
export function parseApiBaseUrl(value: string | undefined): string {
  const url = value?.trim() || DEFAULT_API_BASE_URL
  if (!/^https?:\/\//.test(url) || !URL.canParse(url)) {
    throw new Error(`VITE_API_BASE_URL must be an http(s) URL, got "${url}"`)
  }
  return url.replace(/\/+$/, '')
}

export const apiBaseUrl = parseApiBaseUrl(import.meta.env.VITE_API_BASE_URL)
