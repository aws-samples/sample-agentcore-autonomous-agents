# The `forge` CLI

`forge` submits and supervises autonomous development jobs on a deployment of this sample. It is
the same API the dashboard uses (`docs/CONTRACT.md` §6), so anything you can see you can
script.

## Install

```bash
# From the repository root. Builds the dashboard into the package, then pipx-installs it:
./scripts/build-dashboard.sh --install
# Or, without the dashboard:
pipx install ./cli
# For development, from cli/:
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
```

Requires Python 3.12+.

## Configure

**There is no `forge login`.** The API authorizes with IAM (`docs/CONTRACT.md` §6), so `forge`
signs every call with SigV4 using your ordinary AWS credentials — the same credentials it uses
to read the one discovery parameter it needs, `/<app>/<stage>/api-url`. That is the whole
identity story: nothing to log in to, no password, no token on disk.

```bash
aws sso login --profile forge-dev        # the only sign-in there is
AWS_PROFILE=forge-dev forge harnesses
```

Authorization is IAM policy. Each stage publishes a managed policy at
`/<app>/<stage>/user-policy-arn` granting exactly `execute-api:Invoke` on the API plus
`ssm:GetParameters` on the discovery path; an administrator attaches it to your role or
Identity Center permission set. Being able to assume that role *is* being able to use the
platform, which is why a rejected call names both possibilities — expired credentials, or that
policy never attached — instead of reporting a bare `403`.

The resolved API URL is cached in `~/.forge/config.json` for an hour so routine commands are a
single HTTP call. The cache holds non-secret identifiers only; no credential is ever written
there.

| Flag | Env var | Default | Meaning |
|---|---|---|---|
| `--app` | `FORGE_APP` | `agent-forge` | App name used in resource and SSM names |
| `--stage` | `FORGE_STAGE` | `dev` | Deployment stage |
| `--region` | `FORGE_REGION` | profile/`AWS_REGION` | Region holding the stack, and the region the signature is scoped to |
| `--profile` | `AWS_PROFILE` | default chain | Profile used for discovery *and* for signing |
| `--refresh` | — | off | Re-read SSM, ignoring the cache |
| — | `FORGE_API_URL` | — | Point at an API directly and skip SSM entirely. Requests are still signed |
| — | `FORGE_CONFIG_TTL` | `3600` | Cache TTL in seconds; `0` disables the cache |

## Initial setup (operators): `forge configure`

CDK creates the git and harness secrets with every credential-shaped key set to the literal
`REPLACE_ME` (`docs/CONTRACT.md` §9), so a deploy succeeds while jobs are still unrunnable.
`forge configure` closes that gap. It is an **operator** command run once per account: your own
AWS credentials already authenticate *you* to the platform (§6), and `configure` authenticates
*the platform* to git and the model vendors.

```bash
forge configure --check                 # read-only readiness report; exit 1 if incomplete
forge configure                         # walk everything missing, prompting for each
forge configure --git                   # just the git credentials (GitHub App or PAT)
forge configure --harness codex         # just one harness key (--harness is repeatable)
forge configure --yes                   # also replace credentials already configured
forge configure --from-env              # non-interactive, for CI
```

Plus the usual `--app`, `--stage`, `--region`, `--profile`, `--json`.

**There is deliberately no `--token` or `--api-key` option.** A flag would put the credential in
your shell history and in `ps` output, so a value can only arrive by one of three routes:

| Route | When |
|---|---|
| No-echo prompt (`getpass`) | Interactive terminal — the default |
| `--from-env` | CI. Reads the variables below and skips any that is unset, saying which |
| stdin | `cat token.txt \| forge configure --git` — one value, so one target (PAT mode) |

| Secret | Variable |
|---|---|
| Git token (PAT mode) | `FORGE_GIT_TOKEN` |
| Git App id (App mode) | `FORGE_GIT_APP_ID` |
| Git installation id (App mode) | `FORGE_GIT_INSTALLATION_ID` |
| Git App private key (App mode) | `FORGE_GIT_APP_PRIVATE_KEY_FILE` — a **file path** to the `.pem` |
| Codex | `FORGE_CODEX_API_KEY` |
| Kiro | `FORGE_KIRO_API_KEY` |
| Git identity (optional, any mode) | `FORGE_GIT_USER_NAME`, `FORGE_GIT_USER_EMAIL`, `FORGE_GIT_PROVIDER` |

### Git: GitHub App mode is preferred

`--git` supports two modes (CONTRACT §4.4, ADR-0008). **GitHub App** is the recommended one and
the interactive default: create an App with repository permissions *Contents: read and write*,
*Pull requests: read and write* and *Commit statuses: read and write* (plus *Checks: read-only*
for the review loop), install it on the repositories agents should work on, and give `configure`
the App id, the installation id, and the **path** to the downloaded private key `.pem` — the key
is read from disk, never typed, echoed, or passed on argv. Step-by-step instructions are in the
root README under "Provision the credentials". With it stored, each job mints its own
installation token scoped to the single repository it targets, tokens expire after an hour (the
container re-mints just before push/PR), commits arrive as `<app-name>[bot]`, and revoking the
agent is uninstalling the App.

In `--from-env`, exporting all three `FORGE_GIT_APP_*` variables selects App mode (and wins if
`FORGE_GIT_TOKEN` is also set); exporting only some of them is an error, not a silent fallback.
A **personal access token** remains fully supported as the legacy mode — interactive operators
choose it at the mode question, CI exports `FORGE_GIT_TOKEN`, and piping a value on stdin is
always the PAT path.

A credential value is never printed, logged, or put in an error message — not truncated, not
masked with a visible prefix. Targets are discovered from SSM (`/<app>/<stage>/harnesses`,
`/git-secret-arn`, `/harness-secret-arn/<harness>`), so you never need to know a secret's
physical name and a rename in CDK cannot leave the CLI writing to the wrong place.

### What is validated before anything is stored

`--no-validate` skips all of these for a restricted network. A network or timeout failure is
"could not verify", which prompts whether to store anyway — and stores with a warning under
`--yes` or `--from-env`, where there is nobody to ask.

| Credential | Check | Verdicts |
|---|---|---|
| Git (GitHub App) | parse the `.pem`, then `GET /app` and `GET /app/installations/{id}` with a signed app JWT | an unparseable or non-RSA key is refused before any network call; 401 on `/app` = App id and key do not match; 404 on the installation = wrong id or App not installed there. 200 on both reports the App slug and the installation's account |
| Git (GitHub PAT) | `GET /user` | 200 reports the authenticated `login`, so you can confirm it is the bot account and not your own, then inspects `x-oauth-scopes` (below). 401 = invalid; 403/429 = could not verify |
| Codex | `GET /v1/models` | 200 = valid, and it consumes no model quota. 401 = invalid; 403/429 = could not verify |
| Kiro | none exists | There is no documented public endpoint for a `KIRO_API_KEY`, so the CLI checks only that the value is present and is not `REPLACE_ME` — and tells you plainly that the key cannot be verified until a job runs |

**A git token carrying `admin:org`, `admin:enterprise`, `admin:repo_hook`, `delete_repo`,
`site_admin`, or `workflow` is refused**, nothing is written, and there is no override flag:
a job's token may push branches and open pull requests, nothing more. This is the one place
security invariant 4 / ADR-0005 boundary 2 is mechanically enforced rather than documented.
A broad `repo` scope warns rather than refusing. A fine-grained token carries no scope header
at all, so the CLI confirms liveness, says plainly that the permissions could not be verified
automatically, and recommends the set it wants: Contents and Pull requests, read and write, on
the target repositories only.

### Readiness and idempotence

Re-running is safe, and only the credential field is replaced: the git secret's `userName` /
`userEmail` / `provider` — and anything else you set by hand — are read, merged, and written
back. After a successful write the secret is tagged `forge:credential-state=configured` (§9.3),
which is what `GET /harnesses` reports. That flag is advisory: a credential rotated in the
console will not update it. If tagging fails the write still succeeded, and the CLI says the
readiness flag may be stale rather than claiming a failure.

`forge configure --check` is the authoritative answer. It runs with your credentials, inspects
the actual values, makes no writes, and exits `1` if anything a job needs is still a
placeholder. `claude` always reports configured-by-design — it authenticates to Bedrock with
its runtime's IAM role and has no secret at all, which is also why `--harness claude` is
rejected with that explanation rather than an obscure failure.

```bash
forge configure --check --json | jq -r '.items[] | select(.configured == false) | .credential'
```

Exit codes are the shared ones below: `0` everything configured, `1` incomplete or a
write/validation failure, `2` a usage error or a stage that is not deployed, `3` an AWS
credential problem — where the message names the exact IAM action and resource you are
missing.

## Usage

```bash
# What can this stage run?
forge harnesses

# Submit a job; prints the job id on stdout so it is easy to capture
JOB=$(forge run "Implement the tasks in .kiro/specs/foo/tasks.md" \
        --harness claude --repo acme/widgets --spec .kiro/specs/foo)

# Submit and block until it is done, with a progress bar
forge run "Fix the flaky test in tests/test_api.py" \
      --harness codex --repo acme/widgets --base main --watch

forge status "$JOB"                 # one job: progress, PR, tokens, cost
forge list --status RUNNING         # the board, newest first
forge list --harness codex --limit 50
forge logs "$JOB"                   # the whole event log
forge logs "$JOB" --follow          # tail it live
forge logs "$JOB" --follow --since 42   # resume after event 42
forge cancel "$JOB"

forge dashboard                     # the board, in a browser, served from localhost
```

`run` options: `--harness` (required), `--repo` (required), `--base`, `--spec`, `--model`,
`--resume`, `--session-key`, `--no-pr`, `--watch`, `--max-duration`, `--timeout`, `--env
KEY=VALUE`.

`--harness` is validated against `GET /harnesses` before anything is submitted, so a typo or a
harness that this stage did not deploy fails immediately with the list of real options.

## The dashboard: `forge dashboard`

```bash
forge dashboard                       # ephemeral port, opens your browser
forge dashboard --port 8731           # pin the port
forge dashboard --no-browser          # just print the URL (remote shell, WSL, headless)
```

The dashboard is served **from your own machine** (`docs/CONTRACT.md` §8). Nothing is hosted:
no S3 site, no CloudFront, no Cognito. The local server does two jobs — it serves the prebuilt
SPA, and it proxies the SPA's API calls, signing each one with your credentials, because a
browser can neither compute a SigV4 signature nor be trusted to hold AWS credentials.

| Route | Behaviour |
|---|---|
| `GET /` | `index.html` from the bundle inside this package |
| `GET /assets/*` | Static bundle assets |
| `GET /local-config` | `{stage, region, app, apiUrl}` — no secrets, so the SPA needs no build-time config |
| `ANY /api/*` | Forwarded to the stage's API, SigV4-signed |

This is a listener that holds AWS credentials and will sign what it accepts, so it is locked
down by design (§8.2), and the tests assert each of these:

* **Binds `127.0.0.1` only.** No flag, env var, or parameter can change the address.
* **A per-launch token**, 32 bytes from `secrets.token_urlsafe`, never written to disk. It is
  required as `X-Forge-Local-Token` on `/api/*` and `/local-config`, compared with
  `secrets.compare_digest`; anything else gets `403`. The URL printed at startup carries it in
  the query string, and the SPA keeps it in memory only — never `localStorage`.
* **The `Host` header is validated** against `127.0.0.1:<port>` / `localhost:<port>`. This is
  the DNS-rebinding defence: a hostile page can point its own domain at 127.0.0.1, but it
  cannot forge `Host`.
* **A foreign `Origin` is refused, and no CORS header is ever emitted** — in particular never
  `Access-Control-Allow-Origin: *`. A preflight is not answered at all.
* **An ephemeral port by default**, so nothing is predictable to a page guessing ports.
* **A bounded route allowlist**, not a URL forwarder: the upstream URL is built from the
  discovered API base plus the request path, and absolute URLs, `..` segments and anything
  outside §6's routes are refused before a signature is computed.
* **The token, the `Authorization` header and your credentials are never logged.** Access-log
  lines carry method, path and status — no query strings.

Ctrl-C stops it cleanly (exit `130`, no traceback). The only mutation reachable through the
proxy is `POST /jobs/{id}/cancel`, which bounds what a successful CSRF could achieve even if
the token leaked.

### Where the bundle comes from

The SPA ships as **package data inside this distribution**, at `forge_cli/web/` — it is never
fetched at runtime, so `forge dashboard` on a plane serves the same files as in the office and
no code is downloaded into your browser from the internet.

```bash
cd web && npm install && npm run build     # the Vite build, landing in cli/forge_cli/web/
cd ../cli && pip install -e .              # or: pipx reinstall sample-agentcore-autonomous-agents-cli
```

The build output (`index.html` plus hashed `assets/*`) belongs in `cli/forge_cli/web/`; that
placement is owned by `web/`, and the CLI only ever *reads* from there. `pyproject.toml`'s
`[tool.setuptools.package-data]` (`web/*`, `web/**/*`) plus `include-package-data = true` is
what then carries those files into the wheel, so `pipx install ./cli` after a
dashboard build already contains the dashboard. If the directory is absent or has no `index.html`,
`forge dashboard` exits `2` and prints the two commands above instead of starting a
half-working server.

### Machine-readable output

Every command takes `--json`. Human-facing commentary goes to stderr, so stdout stays a clean
document you can pipe into `jq`:

```bash
forge list --status RUNNING --json | jq -r '.items[] | "\(.jobId) \(.repo)"'
forge status "$JOB" --json | jq -r '.result.prUrl'
```

With `--watch --json` (or `logs --follow --json`) each event is one JSON object per line
(NDJSON) and the final line is the complete job record.

## Exit codes

`run --watch` is designed to be a CI gate: it blocks until the job reaches a terminal status
and fails the build unless the job succeeded.

| Code | Meaning |
|---|---|
| `0` | Success — the command worked and, with `--watch`, the job `SUCCEEDED` |
| `1` | The job did not succeed (`FAILED` / `CANCELLED`), the command hit an API error, or `configure` found a stage incomplete |
| `2` | Usage or configuration error — bad flags, unknown harness, malformed `--repo`, a stage that is not deployed, or `dashboard` with no bundle |
| `3` | AWS credential error — none found, expired (`aws sso login`), the signed request was rejected with 401/403, or (for `configure`) your credentials cannot reach SSM / Secrets Manager |
| `4` | Timeout — the job ended `TIMED_OUT`, or `--watch`/`--follow` exceeded `--timeout` |
| `130` | Interrupted with Ctrl-C (128 + SIGINT) |

Ctrl-C never prints a traceback. Interrupting a `--watch` leaves the job running and prints the
command that resumes watching from the last event it saw.

## CI usage

GitHub Actions, gating a merge on an agent job:

```yaml
jobs:
  agent-task:
    runs-on: ubuntu-latest
    permissions:
      id-token: write          # for the OIDC role used to read SSM
      contents: read
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ secrets.FORGE_CI_ROLE_ARN }}
          aws-region: eu-west-1

      # Install from this repository. The CLI is not published to PyPI, so never
      # `pipx install sample-agentcore-autonomous-agents-cli` by name: someone else could register it.
      - run: pipx install "git+https://github.com/aws-samples/sample-agentcore-autonomous-agents.git#subdirectory=cli"

      # No sign-in step: the OIDC role above is the identity, and `forge` signs every call
      # with it. The role needs the stage's managed user policy attached
      # (/<app>/<stage>/user-policy-arn).

      - name: Run the agent job and fail the build if it does not succeed
        env:
          FORGE_STAGE: dev
          SPEC: foo
        run: |
          set -o pipefail
          forge run "Implement the tasks in .kiro/specs/${SPEC}/tasks.md" \
            --harness claude \
            --repo "${GITHUB_REPOSITORY}" \
            --base "${GITHUB_REF_NAME}" \
            --spec ".kiro/specs/${SPEC}" \
            --max-duration 7200 \
            --watch --json | tee forge.ndjson

      - name: Publish the PR link
        if: always()
        run: tail -1 forge.ndjson | jq -r '.result.prUrl // "no PR"'
```

Notes for CI:

* `--max-duration` bounds the job server-side; `--timeout` bounds the *watch* client-side and
  exits `4`, so a stuck container can never hang a runner indefinitely.
* `--watch` exits `1` on `FAILED`/`CANCELLED` and `4` on `TIMED_OUT`, which is exactly the
  "fail the build" behaviour you want with no `jq` parsing of the status.
* There is no credential to put in a GitHub secret: `configure-aws-credentials` already
  established the only identity involved. If the job fails with exit `3`, the role is missing
  `execute-api:Invoke` — attach the stage's managed user policy to it.
* If the runner's role can invoke the API but cannot read SSM, set `FORGE_API_URL` to skip
  discovery. Requests are still signed; this skips discovery, not authorization.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check .
.venv/bin/mypy forge_cli
.venv/bin/pytest
```

The tests mock the API and the GitHub/OpenAI validation calls at httpx's transport layer with
`respx`, and stand up SSM plus Secrets Manager with `moto` for `configure` — so the suite needs
no AWS account and no network. Signing is tested against the real `botocore.auth.SigV4Auth`
with static example credentials, so the assertion is on an actual
`Authorization: AWS4-HMAC-SHA256 ...` header and on the fact that it covers the request body.

`tests/test_dashboard.py` does **not** mock the server: every test binds a real socket on an
ephemeral loopback port and talks to it, several of them writing the request bytes by hand, so
the bind address, the `Host`/`Origin` checks and the traversal refusals are genuinely
exercised rather than asserted against a stub. `FORGE_HOME` is redirected to a tmpdir and the
AWS environment is overridden per test, so your real `~/.forge` and your real account are never
touched.
