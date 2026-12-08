# agent-forge dashboard

The product-owner view of the platform: what the agents are working on, what one job did, and
whether the whole thing is paying off. Three views, as specified in
[`docs/CONTRACT.md`](../docs/CONTRACT.md) §8:

| Route | View | What it shows |
|---|---|---|
| `/` | Pipeline board | Every job as a card in a column per status, with harness, repo, elapsed time and task progress. Auto-refreshes while the tab is visible. |
| `/jobs/<jobId>` | Job detail | The job record, a live event tail, the pull request, token/cost usage, artifact links, and a cancel button. |
| `/insights` | Insights | Jobs per day, success rate, median duration, cost by harness — computed in the browser from one page of `GET /jobs`. |

React + TypeScript + Vite, no UI framework, no chart library, no state library, no auth library.

## Nothing here is hosted

This bundle is **not** deployed anywhere. There is no S3 site, no CloudFront distribution and no
public URL. `forge dashboard` serves it from `127.0.0.1` on the operator's own machine and
proxies the API alongside it, signing each upstream call with SigV4 from the operator's AWS
credentials (§8.1):

| Route | Served by `forge dashboard` |
|---|---|
| `GET /` | `index.html` from this bundle, shipped as package data inside the CLI |
| `GET /assets/*` | the hashed JS and CSS from this bundle |
| `GET /local-config` | `{stage, region, app, apiUrl}` — public wiring, no secrets |
| `ANY /api/*` | forwarded to the stage's API Gateway, SigV4-signed |

So the SPA only ever uses **same-origin relative paths**. There is no absolute API URL in the
bundle, no `Authorization` header, no AWS SDK, and no build-time configuration — one build works
against every stage because the proxy decides which stage it is pointed at.

### The launch token

The local server is an unauthenticated listener that holds AWS credentials, so §8.2 requires a
per-launch token. The CLI mints 32 bytes, opens `http://127.0.0.1:<port>/?t=<token>`, and
compares it with `secrets.compare_digest` on every request. The browser's half of that contract
is all in [`src/localToken.ts`](src/localToken.ts):

1. Read `?t=` from `window.location.search` once, before the first render and before the first
   request.
2. Keep it in a module-level variable, **in memory only** — see the banner in that file for why
   persisting it is forbidden rather than merely discouraged.
3. Erase it from the visible URL with `history.replaceState`, so it is not in the address bar, a
   copied link, the Back button's history, or `document.referrer`. (`index.html` also sets
   `<meta name="referrer" content="no-referrer">` for the same reason.)
4. Send it as `X-Forge-Local-Token` on every `/api/*` and `/local-config` request.
5. If it is absent — a reload, a bookmark, a hand-typed URL — render the "open this with
   `forge dashboard`" screen and fire **no** requests. A `403` is reported as
   *"the local session expired — restart `forge dashboard`"*: there is deliberately no
   re-authentication path, because a per-launch in-memory token has nothing to refresh from.

## Develop against a running `forge dashboard`

`npm run dev` has no API of its own; it proxies `/api` and `/local-config` to a `forge dashboard`
you start yourself. Start the CLI first, pinning the port — it binds an **ephemeral** port by
default (§8.2 requirement 5), so there would be nothing for the dev server to find:

```sh
# Terminal 1 — the signing proxy. Prints a URL with the launch token in it.
forge dashboard --stage dev --port 8765

# Terminal 2 — the dev server with HMR.
cd web
npm install
npm run dev                     # http://localhost:5173
```

Then open the dev server **with the token** from terminal 1's URL:

```
http://localhost:5173/?t=<the token forge dashboard printed>
```

Without `?t=` you get the explanatory screen, which is the correct behaviour and not a
misconfigured proxy.

| | Value | Override |
|---|---|---|
| Dev server | `http://localhost:5173` | `server.port` in `vite.config.ts` |
| Proxy target | `http://127.0.0.1:8765` | `FORGE_DASHBOARD_PORT=9000 npm run dev` |

The dev proxy rewrites two request headers, and `vite.config.ts` says why: `Host` becomes
`127.0.0.1:8765` (`changeOrigin`) and `Origin` becomes the proxy's own origin, because the server
validates both exactly (§8.2 requirements 3 and 4) and `localhost:5173` is foreign to it. Those
rewrites happen in Node, outside the browser, and are development-only — in a real launch the
page and the API already share one origin. `X-Forge-Local-Token` is passed through untouched.

## Build

```sh
cd web
npm install
npm run build      # `tsc --noEmit`, then `vite build` into web/dist/
```

`npm run typecheck` runs the types alone. `npm run preview` serves `dist/` on its own, which is
only useful for checking the no-token screen — there is no proxy behind it.

### `web/dist` must be copied into the CLI package

The bundle is **package data inside the CLI distribution**, not something fetched at runtime, and
`forge dashboard` refuses to start a half-working server if it is missing (§8.1). The copy is not
automatic, so it is an explicit step before packaging or installing the CLI:

```sh
cd web && npm install && npm run build
rm -rf ../cli/forge_cli/web
cp -R dist ../cli/forge_cli/web          # <- ships inside the wheel

cd .. && pipx install ./cli              # or: pipx install --force ./cli
```

`cli/forge_cli/web/` is a build output and is gitignored; `pipx install ./cli` with nothing there
produces a CLI whose `forge dashboard` fails with an instruction to run `npm run build` in
`web/`. If you change anything under `web/src`, rebuild **and re-copy** before reinstalling — an
installed CLI keeps serving the bundle it was packaged with.

## Verify the token rules

Four checks, all of which should be empty. They are cheap enough to run by hand and are the
reason `src/localToken.ts` describes the storage APIs rather than naming them:

```sh
cd web
grep -ri "localStorage\|sessionStorage\|document.cookie" src/   # token is never persisted
grep -ri "oidc\|cognito" src/ package.json                      # no browser-side auth at all
grep -rn "https://" src/                                        # no absolute API URL
grep -n "<script[^>]*>[^<]" dist/index.html                     # no inline script body
```

## Notes for reviewers

* **Polling** — both polling views stop completely when the tab is hidden (Page Visibility API)
  and back off exponentially on consecutive failures. The event tail is incremental
  (`?since=<lastSeq>`), and it stops for good one pass after the job reaches a terminal status.
* **Writes** — read-only except for `POST /jobs/{jobId}/cancel`, which is also the only mutation
  the proxy forwards at all, so that is the ceiling on what a leaked token could achieve. Jobs
  are submitted with `forge run`.
* **Accessibility** — status is always a glyph *and* a text label *and* a border style, never hue
  alone; progress bars carry `role="progressbar"` with real `aria-value*`; charts are inline SVG
  with `role="img"`, carry their values as text, and use a hatch pattern as a second channel; the
  stylesheet supports light and dark via `prefers-color-scheme` and honours
  `prefers-reduced-motion`.
* **No inline script or style** — not in `index.html` and not in the build output, which is why
  `build.modulePreload.polyfill` is off and `assetsInlineLimit` is `0` in `vite.config.ts`. The
  local server can therefore serve the bundle under `script-src 'self'; style-src 'self'` with no
  nonce.
* **TypeScript strict**, `noUncheckedIndexedAccess`, no `any` anywhere in `src/`.

## Layout

```
src/
  main.tsx            bootstrap: capture the token, read /local-config, mount
  App.tsx             shell, header, 60-line History API router
  api.ts              typed client for CONTRACT §6 over /api/* + /local-config loader
  localToken.ts       the per-launch token: capture, strip from URL, in-memory custody
  types.ts            the wire shapes of §2, plus status presentation metadata
  styles.css          the whole stylesheet
  views/Board.tsx     pipeline board
  views/JobDetail.tsx job record, live event tail, cancel
  views/Insights.tsx  aggregates and inline-SVG charts
```
