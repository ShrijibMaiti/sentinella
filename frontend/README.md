# Sentinella frontend

The public landing page and the operator console (`/app`, lazy-loaded). Spec: `sentinella-frontend.md`.

```sh
npm ci
npm run dev     # http://localhost:5173, with /api forwarded to the gateway on 127.0.0.1:3000
npm test
npm run lint
npm run build
```

Product and design context for design work lives in `PRODUCT.md` and `.impeccable/`.
