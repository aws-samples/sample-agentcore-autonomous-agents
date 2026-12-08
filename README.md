# Amazon Bedrock AgentCore — Autonomous agents

> **Sample code.** This repository demonstrates how to run autonomous coding agents as managed
> jobs on Amazon Bedrock AgentCore Runtime. It exists to show the patterns — accept-and-detach
> jobs, one least-privilege runtime per agent, session checkpointing, IAM-only authorization —
> not to be a product. Review IAM scope, networking, and data handling before using any of it
> beyond demonstration and learning.

**In one sentence:** you type a coding task in your terminal, a coding agent (Claude Code,
OpenAI Codex, or Kiro — your choice, per task) does the work on a cloud container in your own
AWS account, and the result comes back as a GitHub pull request for you to review. Your laptop
does nothing but submit the task — close the lid, submit ten tasks at once, it doesn't matter.

```mermaid
flowchart LR
    subgraph laptop["Your laptop"]
        CLI["forge CLI /<br/>localhost dashboard"]
    end
    subgraph aws["Your AWS account"]
        API["HTTP API<br/>(IAM-authorized)"]
        DDB[("Jobs table<br/>(DynamoDB)")]
        DISP["Dispatcher<br/>(Lambda)"]
        subgraph rt["AgentCore Runtime — one per agent"]
            direction LR
            C["Claude Code"]
            X["Codex"]
            K["Kiro"]
        end
        S3[("Artifacts<br/>(S3)")]
    end
    GH["GitHub"]
    CLI -- "1 - submit task" --> API
    API --> DDB
    API --> DISP
    DISP -- "2 - start job" --> rt
    rt -- "3 - clone repo" --> GH
    rt -- "4 - status, cost, events" --> DDB
    rt -- "transcript, diff, logs" --> S3
    rt -- "5 - push branch, open PR" --> GH
```

**Getting started is four steps** (details in the [Quick start](#quick-start) below and the
[User Guide](docs/USER_GUIDE.md)):

1. Clone this repo.
2. Deploy it into your AWS account: `cdk deploy --all` (everything is CDK; no account IDs or
   regions are hardcoded, so it deploys into any account unchanged —
   [ADR-0001](docs/adr/0001-context-driven-configuration.md)).
3. Install the CLI: `./scripts/build-dashboard.sh --install`.
4. Connect it to GitHub once: `forge configure --git`.

Then there are **two ways to use it**. Directly from your terminal:

```bash
forge run "Fix the flaky date test in tests/test_utils.py" \
  --harness claude --repo myorg/my-repo --watch
# ...watches the job, prints the pull request URL when it finishes
```

Or let your **local AI assistant** drive it for you: copy the skill in
[skills/forge-delegation/](skills/) into Claude Code or Kiro (one `cp`, instructions in
[skills/README.md](skills/README.md)), and then just ask your assistant in plain language:

> *"Delegate to a cloud agent: add input validation to the webhook handler in
> myorg/sales-agent, watch it, and give me the PR link."*

The assistant submits the job, polls it, triages failures, and reports the pull request —
the skill teaches it when to delegate, how to fan out parallel jobs, and the guardrails
(it never merges; neither does the platform).

---

## What this sample demonstrates — and what it isn't

The design properties the sample demonstrates:

- Everything runs in your AWS account. Jobs clone, edit, commit, and push inside
  infrastructure you deploy; the only external calls are model invocations (Bedrock) and git
  operations against your repository host.
- The harness is a per-job parameter (`--harness claude|codex|kiro`), one adapter module per
  harness. Identical briefs on different harnesses produce comparable job records (cost,
  duration, CI verdict), so harnesses can be measured against each other on your own
  repositories.
- Authentication is AWS IAM only. There are no user accounts, logins, or seats, and nothing is
  hosted on the public internet; the dashboard is served from localhost by the CLI.
- Cost is metered per job: `usage.costUsd` on the job record, `--max-budget` enforced for
  claude jobs. There is no subscription. In measured use, ~98% of spend is model inference and
  ~2% is AgentCore compute and storage.
- The only durable output of a job is a pull request on a `forge/*` branch; the deployed
  stack never merges code. Job records carry machine-readable fields (`result.outcome`, `needsAttention`, `ci`)
  intended to be read by a script or an orchestrating agent — the [skills/](skills/) directory
  contains instructions for using Claude Code or Kiro as that orchestrator.

Limits, as of today:

- This is sample code, not an open source product: no releases, no roadmap, no compatibility
  promises, no support or SLA. You deploy and operate what you learn from (CDK); there is no
  hosted version.
- GitHub only; no GitLab or Bitbucket.
- Model availability depends on what Bedrock serves in your region.
- The `codex` and `kiro` harnesses send repository content and prompts to their vendor APIs
  (OpenAI, Kiro) over the internet; only `claude` keeps inference in-account via Bedrock. For a
  repository whose source must not leave your AWS boundary, deploy `-c harnesses=claude`.
- The job sandbox cannot run every repository's full verification suite (no Docker daemon,
  bounded disk), so a job's SUCCEEDED status means the agent finished — the repository's own
  CI result, copied onto the job record, is the signal that the change is actually green.

---

## How it works

The diagram above is the whole data path: the CLI signs requests with your AWS credentials
(SigV4), the API records jobs in DynamoDB, a dispatcher Lambda invokes the AgentCore Runtime
for the chosen harness (an ARM64 container, 2 vCPU / 8 GB, answering `/ping` and
`/invocations`), and the container clones the repo, runs the harness, pushes a `forge/*`
branch, and opens the PR. S3 holds the audit trail: transcript, diff, logs, session
checkpoints, and dependency caches. Nothing is on the public internet: no hosted site, no user
directory.

Four design decisions drive everything else:

**One runtime per harness, not one runtime that switches.** The execution role is a property of
the runtime, so this is the only way to give each harness least privilege — the Claude runtime
gets `bedrock:InvokeModel`, the Codex and Kiro runtimes do not. Adding a fourth harness is one
adapter module plus one construct instantiation. See [ADR-0002](docs/adr/0002-one-runtime-per-harness.md).

**Jobs accept-and-detach.** `InvokeAgentRuntime` times out at 15 minutes and a real job runs for
hours, so the container returns `202` in seconds, keeps working on a background thread, and
reports `HealthyBusy` from `/ping` to keep its session alive. Status lives in DynamoDB, never in
an open connection. See [ADR-0004](docs/adr/0004-agentcore-runtime-accept-and-detach.md).

**Git is the source of truth; S3 holds everything else.** Each job clones fresh and its only
durable code output is a `forge/*` branch and a PR. S3 carries harness session state (so a
follow-up job can resume context), dependency caches, and the audit trail. S3 is never the live
workspace. See [ADR-0003](docs/adr/0003-git-source-of-truth-s3-for-state.md).

**AWS credentials are the only identity.** The API uses IAM authorization, so `forge` signs with
whatever the AWS credential chain resolves — in practice an Identity Center session from
`aws sso login`. There is no Cognito, no password, no `forge login`, and no user management code:
being able to assume a role carrying the stage's managed policy *is* being able to use the
platform. The dashboard runs on `127.0.0.1` via `forge dashboard`, which serves the bundle and
signs API calls on the browser's behalf, so the browser never holds an AWS credential and there
is no website to host. See [ADR-0006](docs/adr/0006-localhost-dashboard-and-iam-auth.md).

---

## Quick start

### 1. Prerequisites

- An AWS account, and credentials for it in your shell
- The AWS CDK CLI (`npm install -g aws-cdk`, or use `npx aws-cdk@latest` everywhere `cdk`
  appears below)
- Docker with buildx (images are built locally for ARM64 and pushed by CDK)
- Python 3.12+, Node 22+, and [pipx](https://pipx.pypa.io/) for the CLI install step
- Bedrock model access enabled in the region, if you intend to run the `claude` harness

### 2. Clone this repo

```bash
git clone https://github.com/aws-samples/sample-agentcore-autonomous-agents.git
cd sample-agentcore-autonomous-agents
```

### 3. Deploy

Run these from inside the cloned folder. They create the platform in your AWS account: the API,
the jobs table, one agent runtime per harness, and empty secrets for the credentials you add in
step 5.

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"   # the CDK libraries
cdk bootstrap aws://<account>/<region>                        # once per account and region
cdk deploy --all                                              # creates everything
.venv/bin/python scripts/require_mmdsv2.py --stage dev        # security setting CDK can't set
```

Run the last command again after any later deploy that recreates a runtime. To change what is
deployed (stage name, which harnesses, budgets), see [Configuration options](#configuration-options).

### 4. Install the CLI

```bash
./scripts/build-dashboard.sh --install
```

### 5. Connect GitHub

Agents push branches and open pull requests through a GitHub App that you create and control.

1. GitHub → **Settings → Developer settings → GitHub Apps → New GitHub App**. Any name and
   homepage URL. Untick **Webhook → Active** (step 7 turns it on).
2. **Repository permissions**: Contents *Read and write*, Pull requests *Read and write*,
   Commit statuses *Read and write*. Leave everything else at *No access*.
3. **Where can this GitHub App be installed?** → *Only on this account*. Click **Create GitHub App**.
   Note the **App ID** shown on the General page.
4. General page → **Private keys → Generate a private key**. A `.pem` file downloads; keep it
   outside any repository.
5. Left menu → **Install App** → **Install** on your account → *Only select repositories* → pick
   the repositories agents may work on. The **Installation ID** is the number at the end of the
   resulting URL (`github.com/settings/installations/<id>`).
6. Store the App in the platform:

   ```bash
   forge configure          # asks for the App ID, Installation ID and .pem path
   forge configure --check  # confirms everything is in place
   ```

`forge configure` also asks for an OpenAI key if you deployed the `codex` harness and a Kiro key
for `kiro`. The `claude` harness needs no key; it uses Bedrock in your account. CI setup,
personal-access-token mode and credential rotation are in the
[User Guide §3.2](docs/USER_GUIDE.md#32-provision-credentials--forge-configure).

### 6. Run your first job

```bash
forge harnesses   # shows what's deployed and which harnesses have credentials
forge run "Add a unit test for the date parser" --harness claude --repo myorg/myrepo --watch
```

`forge` uses your normal AWS credentials; if they have expired it tells you which
`aws sso login` to run. When the job finishes it prints the pull request URL. To let other
people submit jobs, see [User Guide §3.3](docs/USER_GUIDE.md#33-grant-users-access).

### 7. Optional: automatic pull request review

Jobs work without this. Turn it on when you want each `forge/*` pull request reviewed
automatically, review comments sent back to the agent, and CI results copied onto the job.

1. Point the GitHub App at this platform:

   ```bash
   forge configure --webhook
   ```

   This fills in the App's webhook URL and secret. Re-run it after any deploy that recreated
   the Api stack.
2. GitHub → **Settings → Developer settings → GitHub Apps → Edit** your App → **General** →
   **Webhook**: tick **Active**. **Save changes**.
3. **Permissions & events** tab → **Repository permissions**: add **Checks** *Read-only*.
4. Same tab → **Subscribe to events**: tick **Pull request**, **Pull request review**,
   **Issue comment**, **Check suite**. **Save changes**.
5. GitHub → **Settings → Applications → Installed GitHub Apps → Configure** your App → accept the
   new permissions.
6. Check it: `forge configure --check` reports the webhook URL and subscriptions. Open or
   comment on a pull request; App → **Advanced → Recent Deliveries** should show a `200` or
   `202`.

---

## Configuration options

Pass any of these to `cdk deploy` as `-c name=value` (for example
`cdk deploy --all -c stage=test -c harnesses=claude`). All are optional; see `infra/config.py`.

| Context | Default | Purpose |
|---|---|---|
| `appName` | `agent-forge` | Resource name prefix |
| `stage` | `dev` | Stage name, so several copies can coexist in one account. A stage named `prod` keeps its jobs table and artifacts bucket when the stack is deleted (RETAIN); every other stage deletes them |
| `harnesses` | `claude,codex,kiro` | Which harness runtimes to deploy |
| `sandboxAccount` | — | Disposable account agents may deploy into (never production). When set, each runtime role may assume that account's `<app>-<stage>-sandbox-agent` role and jobs get `forge-sandbox-creds`; when unset, agents have no AWS deploy target at all. Setup: [sandbox/README.md](sandbox/README.md) |
| `adminPrincipals` | — | Comma-separated principal-ARN prefixes that may cancel any job, not only their own |
| `maxJobDurationSec` | `10800` | Session ceiling, max `28800` (8 h) |
| `logRetentionDays` | `90` | CloudWatch retention |
| `defaultMaxBudgetUsd` | `10` | Spend cap applied to jobs submitted without `--max-budget` (claude-enforced) |
| `maxBudgetCeilingUsd` | `50` | Most any caller may request with `--max-budget` |
| `allowedRepos` | — | Comma-separated `owner/*` or `owner/name` globs. When set, `POST /jobs` and the webhook refuse any other repository, bounding a submitter's reach to the stage on top of where the GitHub App is installed. Unset means allow-all: a correctly signed webhook delivery naming any repository will start a job, which then fails within seconds at the per-repo token mint if the App is not installed there — so the App installation list is the hard boundary and this is the cheap first-line filter |
| `vpcEgress` | `false` | Run the harness microVMs in a VPC with **HTTPS-only** egress through a NAT and VPC Flow Logs, instead of AgentCore's open public network. Blocks plain-HTTP, SSH and arbitrary-port egress; does **not** allowlist destinations (add AWS Network Firewall in front of the NAT for that). Costs NAT + endpoint hours |
| `sessionScopedIam` | `true` | Confine each job's runtime session to its own DynamoDB items and `jobs/<id>/` prefix via AgentCore session context keys ([ADR-0012](docs/adr/0012-session-scoped-iam.md)). Set `false` only to diagnose an AccessDenied on every job after a change to the runner's data access |
| `auditTableEvents` | `true` | With `auditTrail`, also log DynamoDB item-level data events on the jobs table. Set `false` if `CreateTrail` fails with "The AWS::DynamoDB::Table data resource type is not supported" (seen in some accounts/regions); the S3 and management selectors still deploy |
| `auditTrail` | `false` | Adds a CloudTrail (own encrypted bucket + log group) with **data events** on the jobs table and `jobs/*` artifacts, plus alarms on the stage notifications topic when a runtime role attempts to read the git secret (never legitimate since ADR-0011) or assumes the sandbox role. Data events are billed per event |

---

## Running jobs

```bash
forge run "<task>" --harness claude|codex|kiro --repo owner/name [options]
    --base main              # branch to start from
    --spec .kiro/specs/foo   # point the harness at a spec directory
    --model <id>             # override the harness's default model
    --resume                 # continue the previous session for this repo
    --session-key <key>      # name the session thread explicitly
    --no-pr                  # push the branch but don't open a PR
    --watch                  # tail until done; exits non-zero on failure (CI-friendly)

forge list --status RUNNING
forge status <jobId>
forge logs <jobId> --follow
forge cancel <jobId>
```

Because `--watch` exits non-zero when a job fails, a GitHub Actions step can gate on it:

```yaml
# Issue text is untrusted input: route it through env, never ${{ }} inside run:,
# or anyone who can open an issue can inject commands into the runner.
- env:
    TASK: ${{ github.event.issue.body }}
  run: forge run "$TASK" --harness claude --repo "$GITHUB_REPOSITORY" --watch
```

### One repository, three harnesses

Put your house rules in **`AGENTS.md`** at the repository root. All three harnesses read it —
Codex natively, Kiro as always-on steering, Claude Code in place of `CLAUDE.md`. That one file
is what lets the same repository be driven by any harness without maintaining three copies of
your conventions. Harness-specific additions go in files only that harness reads
(`.claude/rules/*.md`, `.kiro/steering/*.md` with front matter, nested `AGENTS.md`).

Keep root `AGENTS.md` lean: Codex caps total project docs at 32 KiB, and a fat root file starves
nested ones.

### The dashboard

```bash
forge dashboard            # opens http://127.0.0.1:<port>/?t=<token>
forge dashboard --port 7399 --no-browser
```

Runs on your own machine. Three views: a pipeline board of jobs by status, a per-job event
timeline with live tail and the linked PR, and an insights page with success rate, duration, and
cost by harness. Read-only apart from cancelling a job.

It serves the prebuilt bundle and proxies `/api/*` upstream, signing each call with your AWS
credentials, so the browser never holds one and there is no CORS to configure. Because it is a
local listener that *will* sign what it accepts, it binds `127.0.0.1` only, requires a
per-launch token held in memory on both ends, validates the `Host` header to defeat DNS
rebinding, and refuses a foreign `Origin`. Those are tested properties, not conventions —
see [CONTRACT §8.2](docs/CONTRACT.md) and [ADR-0006](docs/adr/0006-localhost-dashboard-and-iam-auth.md).

The bundle ships inside the CLI package, so it has to be built before the CLI is installed:

```bash
./scripts/build-dashboard.sh --install     # build web/dist, copy into the package, reinstall
```

It's a build step, not a committed artifact — otherwise a stale bundle would ship silently
whenever someone edits `web/src` and forgets to rebuild. If it's missing, `forge dashboard` exits
with that instruction rather than starting a half-working server.

---

## What constrains an autonomous agent

Inside its container the agent runs with approval prompts disabled — there is nobody to answer
them. The controls that matter are the ones that do not depend on the agent cooperating:

1. **Its only output is a `forge/*` branch and a PR.** `workspace.py` refuses to push to
   `main`, `master`, `develop`, `trunk`, `release`, or anything outside `forge/*`. Pushes use
   `--force-with-lease`.
2. **The git token is scoped to branches and PRs**, never merge — and the credential that mints
   it never enters the job. No runtime role can read the git secret; the container asks a broker
   Lambda for a one-hour token for its own live job and repository
   ([ADR-0011](docs/adr/0011-git-credential-broker.md)).
3. **No harness runtime holds credentials for your production account.** Agents deploy only into
   the separate `sandboxAccount`. Each job's session reaches only its own job record and
   artifacts, its harness's session cache, and its own vendor-key secret
   ([ADR-0012](docs/adr/0012-session-scoped-iam.md)).
4. **Nothing in this system merges a PR.** Review is the gate.

Full reasoning, including why permission prompts are treated as a UX affordance rather than a
security control, is in [ADR-0005](docs/adr/0005-autonomy-boundaries.md).

Every job's transcript, diff, event log, and token usage is retained, so an unsupervised run is
reconstructable after the fact. That is what makes "nobody is watching" acceptable.

---

## How harnesses plug in

Each harness is one adapter module in `container/harness/` behind a five-method interface
(`container/harness/base.py`), plus one Dockerfile and one entry in `infra/config.py`. The
dispatcher and the CLI read the deployed harness list from SSM, so nothing else in the platform
knows which harnesses exist.

---

## Operating limits

Inherited from AgentCore Runtime, verified 2026-10-23:

| Limit | Value |
|---|---|
| Synchronous invoke timeout | 15 min (hence accept-and-detach) |
| Max job duration | 8 h (microVM `maxLifetime`) |
| Compute per job | 2 vCPU / 8 GB, not adjustable |
| Container image | ARM64 only, ≤ 2 GB |
| Active sessions per account | 5,000 (us-east-1/us-west-2), 2,500 elsewhere — adjustable |
| New session creation rate | 25 TPS — adjustable |

A job that needs more than 2 vCPU / 8 GB, or more than 8 hours, should be split into several
jobs. That is also better practice: smaller jobs produce reviewable PRs.

### Image sizes and pinning the harness CLIs

The 2 GB image ceiling is the limit that actually binds, so each harness CLI is installed from
its **native single-binary distribution** rather than via npm — npm required `nodejs` + `npm`
from apt in the final image and cost around a gigabyte of transitive packages. Measured
2026-10-24:

| Image | via npm | native | headroom |
|---|---|---|---|
| claude | 1.87 GB | **1.23 GB** | 770 MB |
| codex | 1.59 GB | **1.19 GB** | 810 MB |
| kiro | 677 MB | **866 MB** | 1.1 GB |

Kiro grew because it gained Node, which it previously lacked. Node is present in all three
images — from the official tarball, not apt — because a *job* may need to run `npm test` on the
repository it was given, and which harness you pick must not change what a job can build.

Pin the CLI versions before relying on reproducible job behaviour; the defaults track upstream,
so a vendor release can change how jobs behave with no change in this repository:

```bash
# in container/Dockerfile.{claude,codex,kiro}, or as --build-arg
CLAUDE_CODE_VERSION=2.1.311          # or `stable` (the default) / `latest`
CODEX_ARCHIVE_URL=https://github.com/openai/codex/releases/download/<tag>/codex-aarch64-unknown-linux-musl.tar.gz
KIRO_ARCHIVE_URL=https://desktop-release.q.us-east-1.amazonaws.com/latest/kirocli-aarch64-linux.zip
NODE_VERSION=22.22.2
```

A pinned URL still trusts the download channel. Each Dockerfile also takes an optional checksum
that makes the build **fail** if the artefact does not match — empty by default so a first build
works, and the build prints a warning to stderr when a checksum is unset:

```bash
CODEX_ARCHIVE_SHA256=<from the GitHub release's published checksums>
KIRO_ARCHIVE_SHA256=<sha256 of the versioned zip you inspected>
CLAUDE_CODE_SHA256=<the linux-arm64 checksum in downloads.claude.ai/claude-code-releases/<version>/manifest.json>
```

The Claude binary is always checked against its release manifest; `CLAUDE_CODE_SHA256` adds a
check that does not trust the download channel.

Set the pin and the checksum together; a checksum against `latest` fails on the next vendor
release, which is exactly the signal it exists to give.

### AWS documentation lookup (the docs-only MCP tier)

All three images bake in one MCP server — `awslabs.aws-documentation-mcp-server`, pinned in each
Dockerfile — so agents look up **current** AWS APIs instead of trusting training data that
predates them. It searches and reads public AWS documentation over HTTPS and **holds no AWS
credentials**: it is a reference, not a capability, which is why it clears the [ADR-0005](docs/adr/0005-autonomy-boundaries.md) line that
an API-access MCP server (anything that signs AWS requests) deliberately does not — that tier is
deferred until the sandbox account exists. See [ADR-0007](docs/adr/0007-docs-mcp-tier.md).

Each harness is wired through its own config, all naming the same binary in `/app/.venv`:
Claude Code via `--mcp-config /etc/forge/mcp-aws-docs.json --strict-mcp-config` (strict, so a
cloned repo's `.mcp.json` cannot add servers the image didn't bake), Codex via
`[mcp_servers.aws_docs]` in its baked `config.toml` (`required = false` — a broken docs server
degrades a job, never blocks it), Kiro via the same JSON baked at `/state/kiro/settings/mcp.json`.
It is installed into `/app/.venv` at build time so job startup fetches nothing; the server plus
its dependency tree costs about 130 MB per image (claude measured 1.23 GB → 1.36 GB).

To disable it, remove the config entry for that harness — delete the `COPY
config/mcp-aws-docs.json` line (claude/kiro) or the `[mcp_servers.aws_docs]` block (codex) — and
rebuild; for claude also drop the `--mcp-config` flags in `container/harness/claude.py` and
update the adapter tests. The pip install can stay or go; without a config nothing launches it.

## Repository layout

```
app.py                     CDK entry point; wires the four stacks
infra/
  config.py                Context-driven configuration (ADR-0001)
  constructs/
    harness_runtime.py     One AgentCore Runtime + least-privilege role per harness
  stacks/                  storage, secrets, runtime, api
container/
  server.py                /ping + /invocations — the accept-and-detach contract
  forge/                   Harness-agnostic job lifecycle: runner, git, S3, DynamoDB, secrets
  harness/                 One adapter per harness; base.py is the seam
  Dockerfile.{claude,codex,kiro}
lambdas/
  api/                     Job API handlers
  dispatcher/              Job → InvokeAgentRuntime handoff
cli/                       The `forge` command, incl. the localhost dashboard server
web/                       React dashboard; built, then shipped inside the CLI package
docs/
  CONTRACT.md              Interface spec — the source of truth for all components
  adr/                     Architecture decisions and their reasoning
tests/unit/                Contract, security-invariant, and synth tests
```

`docs/CONTRACT.md` is the spec every component implements against. Change it first, then the
implementations.

---

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for how to report a security
issue, and [SECURITY.md](SECURITY.md) for what a deployment of this sample exposes.

## License

This sample code is made available under the MIT-0 license. See the [LICENSE](LICENSE) file.
Third-party software it downloads when you build or deploy it, including the two proprietary
harness CLIs (Claude Code and Kiro CLI), is listed with its licenses in
[THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES).
