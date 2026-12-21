import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Same origin in development, so the refresh cookie (SameSite=Strict, Path=/api/auth) works.
  server: { proxy: { '/api': 'http://127.0.0.1:3000' } },
})
