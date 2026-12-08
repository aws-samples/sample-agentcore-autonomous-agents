# ADR-0006 — The dashboard runs on localhost; AWS credentials are the only identity

- Status: accepted
- Date: 2026-10-23
- Supersedes the hosted-dashboard and Cognito decisions embedded in ADR-0004's stack layout

## Context

The first build served the dashboard as a static site (S3 + CloudFront + OAC) behind a Cognito
user pool, with the HTTP API using a Cognito JWT authorizer and the CLI doing a password login
into a token store.

Three problems with that, in increasing order of importance:

1. **It put a website on the public internet** that has to be owned, patched, and monitored,
   purely to display internal job status to a handful of people who all have AWS access.
2. **It ran a second identity system.** Cognito was invite-only with no federation, so an
   operator hand-created every user and every user held a password — a parallel directory
   alongside the IAM Identity Center the organisation already runs.
3. **It was redundant.** The CLI already needs AWS credentials to read its SSM discovery
   parameters, so a caller is *already* authenticated to AWS before anything happens. Requiring
   a Cognito password on top added a credential without adding a security property.

A fourth, smaller problem was self-inflicted: the API's CORS origin and the Cognito callback URL
had to be known before CloudFront existed, so a stage deployed without `-c dashboardDomain=...`
produced a dashboard URL that failed CORS.

## Decision

**Remove the hosted dashboard and Cognito entirely.**

- The HTTP API uses **IAM authorization** (`AWS_IAM`). Callers sign with SigV4 using ordinary AWS
  credentials — in practice obtained from Identity Center with `aws sso login`. CORS is disabled,
  because no browser calls the API directly.
- `forge dashboard` serves the dashboard from the operator's own machine: a server bound to
  `127.0.0.1` that serves the prebuilt bundle (shipped as package data inside the CLI) and
  proxies `/api/*` upstream, signing each request with the caller's credentials.
- `createdBy` on a job becomes the caller's IAM principal ARN.
- Authorization is IAM policy. A managed policy is published per stage granting
  `execute-api:Invoke` on the API and `ssm:GetParameters` on the discovery path; an
  administrator attaches it to a permission set. **Being able to assume that role is being able
  to use the platform.** There is no user management code at all.
- `forge login`, the token store, and `web/src/auth.ts` are deleted.

## Rationale

1. **Zero identity integration code.** This is the part worth emphasising: adopting Identity
   Center here required writing *nothing*. By deleting our own identity system and deferring to
   the AWS credential chain, we inherit Identity Center's MFA, session lifetimes, joiners and
   leavers for free. The alternative — federating Cognito to Identity Center via SAML — would
   have been more code than removing Cognito.
2. **The browser never holds a credential.** A local signing proxy is what makes this possible:
   SigV4 in a browser would require handing the page AWS credentials (via a Cognito identity
   pool or worse). Instead the page talks only to `127.0.0.1` and holds nothing but a
   per-launch token.
3. **CORS disappears** rather than being configured, along with the ordering problem it created.
4. **Smaller attack surface by construction.** Deleted: an internet-facing CloudFront
   distribution, two S3 buckets, a user directory holding password hashes, a hosted-UI domain,
   and a JWT validation path. Nothing replaced them on the public internet.
5. **One authorization language.** Who may run jobs is an IAM question, answered with the same
   tooling and review process as every other permission in the account.

## Consequences

- **Everyone who wants the dashboard needs AWS credentials and the CLI.** There is no shareable
  link. Accepted explicitly: the product owner confirmed that everyone who will look at job
  status has AWS access. If that ever changes, a read-only hosted view is a new decision, not a
  configuration change — the static bundle still builds, so it is recoverable work, but the
  Cognito/CloudFront layer would have to be rebuilt.
- **No always-on view**, so no surface for alerting or for a wall display. Notifications would
  have to come from CloudWatch or the job events directly.
- **The local server is the new sensitive component.** It is an unauthenticated listener that
  holds AWS credentials and will sign what it accepts, so it is strictly more dangerous than the
  static site it replaces if built carelessly. The mitigations are requirements in
  `docs/CONTRACT.md` §8.2 and are enforced by tests: bind `127.0.0.1` only and never
  `0.0.0.0`; a per-launch token held in memory on both ends; exact `Host` validation to defeat
  DNS rebinding; rejection of a foreign `Origin`; no CORS headers; an ephemeral port; a bounded
  path allowlist for proxying. Read routes dominate and `cancel` is the only reachable mutation,
  which bounds the damage a successful CSRF could do.
- **The bundle ships inside the CLI**, so `web/dist` must be copied to `cli/forge_cli/web/`
  before packaging. A missing bundle fails `forge dashboard` with build instructions rather than
  starting a half-working server.
- `dashboardDomain` is gone from the context surface; one fewer thing to get right per account.
- An expired SSO session now surfaces as a CLI error, so the error message must name
  `aws sso login --profile <profile>` rather than reporting a bare 403.

## Alternatives rejected

- **Federate Cognito to Identity Center via SAML/OIDC.** The conventional enterprise answer, and
  what was recommended before this option surfaced. Rejected: it keeps the hosted website and the
  Cognito layer in order to reach an identity provider the CLI can already use directly. More
  moving parts than deletion, for the same end state.
- **Keep the hosted dashboard behind a context flag, defaulting off.** Rejected as carrying two
  authentication paths — and therefore two sets of tests and two failure modes — to serve a
  shareable URL nobody currently needs.
- **Cognito identity pool so the browser can sign SigV4 itself.** Removes the proxy, but hands
  the page temporary AWS credentials, which is a worse place for them than a local process, and
  keeps Cognito.
- **A local server that reads DynamoDB directly, skipping the API.** Fewer hops, but it would
  duplicate the API's query, pagination, and status-transition logic in a second
  implementation, and would need far broader IAM than `execute-api:Invoke`.
