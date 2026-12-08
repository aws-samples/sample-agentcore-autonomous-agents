// SPDX-License-Identifier: MIT-0
/**
 * Vite build and dev server for the agent-forge dashboard.
 *
 * In production this bundle is static package data inside the CLI distribution, served by
 * `forge dashboard` from 127.0.0.1 together with `/api/*` and `/local-config` (CONTRACT §8.1).
 * `npm run dev` reproduces that shape by proxying those two paths to a `forge dashboard` the
 * developer is already running, so the SPA's code is identical in both: same-origin relative
 * paths, one local token, no absolute API URL anywhere.
 *
 * Two non-default choices:
 *
 * 1. `modulePreload.polyfill` is off. The polyfill is injected as an *inline* <script>, and the
 *    bundle must contain no inline script or style — both so the local server can serve it under
 *    a strict `script-src 'self'` CSP, and because an inline-script-free bundle is trivial to
 *    audit for "does this page execute anything the build did not produce". The build targets
 *    browsers with native ES modules, so the polyfill buys nothing.
 * 2. `assetsInlineLimit: 0`. Nothing is turned into a `data:` URI, so every byte the page loads
 *    is a file on disk that can be diffed and hashed.
 */
import react from '@vitejs/plugin-react';
import { defineConfig, type ProxyOptions } from 'vite';

/** The dev server's own port. */
const DEV_PORT = 5173;

/**
 * Where a locally running `forge dashboard` is expected to be listening.
 *
 * `forge dashboard` binds an **ephemeral** port by default (§8.2 requirement 5), so for
 * development it has to be pinned: `forge dashboard --port 8765`. Override with
 * `FORGE_DASHBOARD_PORT` if 8765 is taken. See web/README.md.
 */
const PROXY_PORT = Number.parseInt(process.env.FORGE_DASHBOARD_PORT ?? '', 10) || 8765;
const PROXY_TARGET = `http://127.0.0.1:${PROXY_PORT}`;

/**
 * Forward one path prefix to `forge dashboard`.
 *
 * Both rewrites exist to satisfy the proxy's own anti-DNS-rebinding and anti-CSRF checks, which
 * the dev server would otherwise trip over:
 *
 *   * `changeOrigin` rewrites `Host` from `localhost:5173` to `127.0.0.1:<port>`, which is what
 *     §8.2 requirement 3 demands the server validate exactly.
 *   * The `Origin` header is rewritten to the proxy's own origin, because §8.2 requirement 4
 *     makes it refuse a foreign `Origin` — and `http://localhost:5173` is foreign. This is a
 *     *development-only* loosening performed outside the browser; nothing about the deployed
 *     setup changes, since there the page and the API share one origin.
 *
 * The `X-Forge-Local-Token` header the SPA sets is passed through untouched.
 */
function toLocalServer(): ProxyOptions {
  return {
    target: PROXY_TARGET,
    changeOrigin: true,
    configure: (proxy) => {
      proxy.on('proxyReq', (proxyReq) => {
        proxyReq.setHeader('origin', PROXY_TARGET);
      });
    },
  };
}

export default defineConfig({
  plugins: [react()],
  build: {
    target: 'es2022',
    outDir: 'dist',
    sourcemap: false,
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
  },
  server: {
    port: DEV_PORT,
    strictPort: true,
    proxy: {
      '/api': toLocalServer(),
      '/local-config': toLocalServer(),
    },
  },
});
