// SPDX-License-Identifier: MIT-0
/**
 * The per-launch local token (docs/CONTRACT.md §8.2 requirement 2).
 *
 * `forge dashboard` mints 32 bytes with `secrets.token_urlsafe`, binds the proxy to 127.0.0.1,
 * and opens `http://127.0.0.1:<port>/?t=<token>`. That token is the *only* credential the
 * browser holds: the proxy holds the AWS credentials and signs every upstream call with SigV4,
 * so there is no federated login, no JWT, and nothing to refresh. Possession of this token is
 * possession of the operator's ability to drive the API, which is what the rule below protects.
 *
 * ┌───────────────────────────────────────────────────────────────────────────────────────────┐
 * │ IN MEMORY ONLY — the module variable below is the only copy. DO NOT PERSIST THIS VALUE    │
 * │ anywhere: not in either Web Storage area, not in a cookie, not in IndexedDB, not in a     │
 * │ React state tree a devtools extension can serialise, and not back into the URL.           │
 * │                                                                                           │
 * │ Stated as a rule because this looks like something to "fix" — the token is lost on reload │
 * │ and that reads like a bug. It is not. Three reasons it must stay this way:                 │
 * │                                                                                           │
 * │  1. Every persistent browser store on this origin is readable by any script that reaches  │
 * │     the origin. One XSS, or one hostile extension, turns a stored token into "sign         │
 * │     anything with the operator's AWS credentials" — the proxy will do exactly that for     │
 * │     whoever presents a valid token.                                                        │
 * │  2. Those stores are keyed by origin, and `http://127.0.0.1:<port>` is an origin shared    │
 * │     with every other thing that has ever served on that port on this machine. They also    │
 * │     outlive the process that minted the token, and a synced browser profile carries them   │
 * │     to other machines.                                                                     │
 * │  3. The token is per-*launch* by design. A persisted one would be replayed against the     │
 * │     next `forge dashboard`, which mints a different token and will 403 it — breaking the   │
 * │     "restart `forge dashboard`" recovery path that every error message points at.          │
 * │                                                                                           │
 * │ The grep that guards this (`web/README.md`) matches the API names themselves, so naming    │
 * │ them here would blind it. That is why this comment describes them instead.                 │
 * │                                                                                            │
 * │ Correct behaviour on reload: no token, so `main.tsx` renders the "open this with           │
 * │ `forge dashboard`" screen and fires no requests.                                           │
 * └───────────────────────────────────────────────────────────────────────────────────────────┘
 */

/** The query parameter the CLI uses. Kept here so the SPA and `forge dashboard` agree. */
const TOKEN_PARAM = 't';

/** The header the proxy compares with `secrets.compare_digest` (§8.2). */
const TOKEN_HEADER = 'X-Forge-Local-Token';

/** See the banner above: module-level, never written anywhere that outlives this document. */
let token: string | null = null;
let captured = false;

/**
 * Read `?t=<token>` once, then erase it from the visible URL.
 *
 * `history.replaceState` rather than `pushState`: the entry that carries the token must be
 * *replaced*, not buried under a new one, or it stays reachable with the Back button and stays
 * in the session history a restored tab would reload. Stripping it also keeps the token out of
 * the address bar (and so out of a screenshot or a copied "here's the link" message) and out of
 * `document.referrer` for anything this page later navigates to.
 *
 * Called from `main.tsx` before the first render and before the first request, so no code path
 * observes the token-bearing URL. Idempotent: a second call returns the captured value.
 */
export function captureLocalToken(): string | null {
  if (captured) {
    return token;
  }
  captured = true;

  const params = new URLSearchParams(window.location.search);
  const raw = params.get(TOKEN_PARAM);
  token = raw !== null && raw !== '' ? raw : null;

  if (raw !== null) {
    params.delete(TOKEN_PARAM);
    const query = params.toString();
    const cleaned = window.location.pathname + (query === '' ? '' : `?${query}`);
    window.history.replaceState(null, '', cleaned + window.location.hash);
  }

  return token;
}

/**
 * Headers for a request to the local proxy — the only way the token leaves this module.
 *
 * There is deliberately no getter for the raw value: keeping the single read path inside the
 * module that owns the custody rule is what makes the rule auditable. Omits the header entirely
 * when there is no token, so a 403 from the proxy is unambiguous rather than "sent an empty one".
 */
export function localTokenHeaders(): Record<string, string> {
  return token === null ? {} : { [TOKEN_HEADER]: token };
}
