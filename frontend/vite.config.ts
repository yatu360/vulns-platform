import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [react()],
  // Share the repo-root .env with the backend. Only VITE_* variables reach the browser.
  envDir: '..',
  test: {
    environment: 'jsdom',
  },
})
