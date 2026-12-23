import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Same origin in development, so the refresh cookie (SameSite=Strict, Path=/api/auth) works.
  server: {
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:3000',
        // Node holds response headers until the first body write, which on an idle event stream
        // is the gateway's 15s heartbeat. Send them as soon as the proxy has set them.
        configure: (proxy) =>
          proxy.on('proxyRes', (upstream, _req, res) => {
            if (upstream.headers['content-type']?.startsWith('text/event-stream')) setImmediate(() => res.flushHeaders())
          }),
      },
    },
  },
})
