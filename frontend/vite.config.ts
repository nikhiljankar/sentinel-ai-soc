import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

declare const process: { env: Record<string, string | undefined> }

// The dev server proxies API calls to the backend. Override the target with
// SENTINEL_API_PROXY (for example the isolated end-to-end test server).
const apiTarget = process.env.SENTINEL_API_PROXY ?? 'http://127.0.0.1:8000'

export default defineConfig({
  plugins: [react()],
  server: { proxy: { '/api': apiTarget } },
})
