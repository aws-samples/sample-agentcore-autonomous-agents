# ADR-0008 — GitHub App installation tokens as the preferred git credential

- Status: accepted
- Date: 2026-10-27

## Context

ADR-0005 boundary 2 says the job's git credential "is scoped to push branches and open pull
requests" — and admits in the same breath that this is *a property of the token an operator
provisions*, not something the platform can enforce. With a personal access token that is the
best available: a classic PAT's scopes are account-wide, a fine-grained PAT's permissions cannot
even be enumerated over the API (`forge configure` says so honestly and asks the operator to
check by hand), the token lives until someone rotates it, and every commit is attributed to
whichever account minted it.

Meanwhile the thing actually holding this credential is an autonomous agent with its approval
prompts disabled. The PAT is the widest-scoped, longest-lived secret in the platform, guarded by
the narrowest mechanical checks.

GitHub Apps exist for exactly this shape of problem.

## Decision

The git secret (CONTRACT §4.4) gains a second, **preferred** shape:

```json
{"provider":"github-app","appId":"...","installationId":"...","privateKey":"-----BEGIN RSA PRIVATE KEY-----\n..."}
```

The git credential broker (`lambdas/broker/handler.py`; originally `container/forge/github_app.py`
inside the container, moved out by ADR-0011) signs a short-lived RS256 app JWT with the stored key
and mints an installation token per job, with the request body restricting the token to **the one
repository the job targets**. Downstream nothing changes: an installation token authenticates
exactly like a PAT (`x-access-token` basic-auth for git, `Bearer` for the REST API), so the
askpass helper, the redaction, and the PR calls are shared between the modes.
`forge configure --git` offers App mode first, collects the private key as a **file path** (never
argv, never echoed), and validates with `GET /app` + `GET /app/installations/{id}` before
storing. The PAT shape keeps working byte-identically as the legacy mode.

### The re-mint before push and PR

GitHub caps an installation token at one hour; a job may legally run eight (CONTRACT §4.1).
Holding the clone-time token across the harness run would make every long job fail at its final,
most valuable step. So `Workspace` carries a `refresh_token` callable (`None` in PAT mode) and
calls it immediately before `push` and `open_pull_request` — after branch validation, so a
refused branch never costs a mint. A mint is one cheap API call; paying it twice per job deletes
the expiry failure mode instead of managing it.

## Rationale

ADR-0005's own standard is that the controls that work are the ones that do not depend on
anyone's cooperation. App mode converts boundary 2 from operator diligence into mechanism, on
five axes:

1. **Installation scoping.** The App is installed on an explicit repository list; nothing
   outside it is reachable no matter what the key leaks into. A classic PAT reaches everything
   its account can.
2. **Per-job, single-repository tokens.** The token a job holds is narrowed further than the
   installation — to the one repository it was dispatched against. A compromised or confused
   job cannot touch sibling repositories the App covers.
3. **One-hour expiry.** A token that escapes in a transcript or a log is dead within the hour,
   without anyone noticing or rotating anything. The private key — the durable secret — never
   leaves Secrets Manager and the minting call.
4. **Bot attribution.** Commits and PRs arrive as `agent-forge[bot]`, not as a human's account,
   so review (ADR-0005 boundary 4) always knows it is looking at agent output.
5. **Revocation is an uninstall.** Killing the credential is one click on the installation page,
   visible in the org's audit log — versus finding which PAT, on whose account, is in the
   secret.

## Consequences

- The container grows its first crypto dependency: `PyJWT[crypto]` (pulling `cryptography`,
  pinned to a release with manylinux aarch64 wheels — the image is ARM64-only and must not
  compile it from source).
- A mint is a network call on the push/PR path. It is also a precise, actionable failure (401 =
  key/appId mismatch; 404/422 = "install the App on owner/repo"), where an expired token would
  have been a generic git authentication error.
- `forge configure --check` judges the App shape on `appId`/`installationId`/`privateKey`; a
  leftover placeholder `token` from before a switch is inert and does not count against
  readiness.
- The scope-refusal logic for PATs (§9.1 rule 5) is untouched: App mode has no `x-oauth-scopes`
  to inspect, so `configure` instead proves the key/App/installation triplet live and reminds
  the operator the App should hold only Contents, Pull requests and Commit statuses write
  (plus Checks read for the review loop, §6.2).
- PAT mode remains for GitHub Enterprise setups where creating an App is organisationally hard,
  and as the no-new-concepts path. It is documented as legacy, not deprecated.

## Alternatives rejected

- **Keep PATs and tighten the scope checks.** Impossible to finish: fine-grained PAT permissions
  are not enumerable over the API, so the check can never be more than advice.
- **Mint once per job and hold the token for the whole run.** Fails every job longer than an
  hour at the push — the worst possible moment, after the compute was spent.
- **A background thread refreshing the token on a timer.** More machinery for a worse result:
  it keeps a live token around during the hours-long window when nothing needs one, and a timer
  that dies quietly still kills the push.
- **GitHub Actions-style OIDC federation.** There is no GitHub-side workload identity to
  federate here; the container runs in AgentCore, not in GitHub's compute.
