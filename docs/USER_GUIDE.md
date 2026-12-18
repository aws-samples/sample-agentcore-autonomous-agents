# User Guide

This sample runs autonomous development jobs in your AWS account. Its resources and its CLI
use the default name prefix `agent-forge` (CDK context `appName`), which is why that name
appears in commands and paths below. You describe a task, pick a coding harness — **Claude
Code**, **Codex**, or **Kiro** — and the platform clones the target
repository in an isolated environment, lets the agent work, and delivers the result as a
**pull request**. Nothing an agent does can reach your code except through a PR you review.

This guide covers everything a user or operator needs day to day. Architecture and design
reasoning live in [`docs/CONTRACT.md`](CONTRACT.md) and [`docs/adr/`](adr/).

---

## 1. Prerequisites

### 1.1 For every user

| Requirement | Why |
|---|---|
| AWS credentials for the platform's account | They ARE your identity — there is no separate login. In practice: an IAM Identity Center user and `aws sso login`. |
| The stage's **user policy** attached to your role | A managed policy named `<app>-<stage>-user-access` (e.g. `agent-forge-dev-user-access`). An administrator attaches it to your Identity Center permission set. Without it every command fails with a 403. |
| Python 3.12+ and `pipx` (or a venv) | To install the `forge` CLI. |
| macOS/Linux note | Keep your working folders **outside** `~/Documents` on macOS — the OS privacy gate can block tooling there. |

### 1.2 For the operator (once per account)

| Requirement | Why |
|---|---|
| An AWS account, CDK-bootstrapped (`cdk bootstrap`) | Hosts the platform. The default bootstrap already allows everything the deploy needs. If you bootstrapped with a restricted `--cloudformation-execution-policies`, include `iam:CreateServiceLinkedRole`: AgentCore creates a service-linked role on first deploy. |
| Docker (or colima) with ARM64 support | The harness images are built locally at deploy time. |
| Node 22+, Python 3.12+ | CDK and the build. |
| Bedrock model access enabled in the region | The `claude` harness authenticates to Bedrock with IAM — no vendor key. |
| Git credentials for the agents | A **GitHub App** (preferred) or a fine-grained PAT — see §3.2. |
| Vendor API keys, only for the harnesses you use | Codex: an OpenAI key. Kiro: a `KIRO_API_KEY` from app.kiro.dev (Pro-tier subscription; admin must enable key generation). Claude: none. |

---

## 2. Installation

```bash
git clone https://github.com/aws-samples/sample-agentcore-autonomous-agents.git
cd sample-agentcore-autonomous-agents

# Build the dashboard bundle into the CLI package, then install the CLI:
./scripts/build-dashboard.sh --install
#   — or, without the dashboard:
pipx install ./cli
```

Verify:

```bash
aws sso login --profile <your-profile>
AWS_PROFILE=<your-profile> forge harnesses --stage dev
```

If that prints the harness table, you're connected. The CLI discovers everything (API URL,
secrets wiring) from SSM Parameter Store using your AWS credentials — there is nothing else to
configure. Set `FORGE_APP`/`FORGE_STAGE`/`AWS_PROFILE` in your shell to avoid repeating flags.

> **There is no `forge login`.** Your AWS session is your session. When credentials expire, any
> command tells you the exact `aws sso login` to run.

---

## 3. Configuration (operator)

### 3.1 Deploy the platform

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
cdk deploy --all -c stage=dev
.venv/bin/python scripts/require_mmdsv2.py --stage dev
```

The last command enforces MMDSv2 on every runtime (CDK cannot set it). Re-run it after any
deploy that recreated a runtime; add `--check` to only report, exiting 1 if a runtime is not
enforced.

Useful context values (all optional; see `infra/config.py`):

| Context | Default | Purpose |
|---|---|---|
| `appName` | `agent-forge` | Resource-name prefix; lets several copies coexist |
| `stage` | `dev` | Stage name. `prod` keeps the jobs table and artifacts bucket on stack deletion (RETAIN) |
| `harnesses` | `claude,codex,kiro` | Which harness runtimes to deploy |
| `adminPrincipals` | — | ARN prefixes allowed to cancel anyone's job (§4.6) |
| `sandboxAccount` | — | Account agents may deploy test resources into (§7) |
| `maxJobDurationSec` | `10800` | Job ceiling; max 28800 (8 h) |
| `logRetentionDays` | `90` | CloudWatch retention |
| `defaultMaxBudgetUsd` | `10` | Spend cap applied to jobs submitted without `--max-budget` (claude-enforced) |
| `maxBudgetCeilingUsd` | `50` | Most any caller may request with `--max-budget` |

> `adminPrincipals` and `sandboxAccount` must be passed on **every** deploy or they reset —
> pin them in `cdk.json`.

### 3.2 Provision credentials — `forge configure`

CDK creates the git and vendor secrets **empty**. `forge configure` fills them, validates them
against the vendor first, and never accepts a secret on the command line (no `--token` flag
exists; values arrive via a no-echo prompt, environment variables, or a file path).

```bash
# Interactive — walks every unconfigured credential for the stage:
forge configure --stage dev

# Read-only readiness report (exit 1 if anything is missing). Also reports whether the
# webhook secret is provisioned:
forge configure --check --stage dev

# Probe the stored git credential against a specific repo BEFORE spending a job on it —
# read (a real ls-remote), write, and PR permission:
forge configure --check --repo myorg/sales-agent --stage dev

# Target one credential:
forge configure --git --stage dev

# Provision ONLY the GitHub webhook secret (§6.2), leaving a working git credential alone.
# Prints the value once — paste it into the GitHub webhook. Add --yes to rotate an existing one:
forge configure --webhook --stage dev
forge configure --harness kiro --stage dev

# Non-interactive (CI), GitHub App mode: the key travels as a file path, never as a value
FORGE_GIT_APP_ID=123456 FORGE_GIT_INSTALLATION_ID=789 \
FORGE_GIT_APP_PRIVATE_KEY_FILE=./forge-app.pem \
FORGE_CODEX_API_KEY=... forge configure --from-env --stage dev

# Non-interactive (CI), PAT mode:
FORGE_GIT_TOKEN=ghp_... FORGE_KIRO_API_KEY=... forge configure --from-env --stage dev
```

**Git, GitHub App mode (preferred).** Create a GitHub App (Settings → Developer settings →
GitHub Apps → New): permissions **Contents: Read & write** and **Pull requests: Read & write**,
no webhook. Install it on every repository agents may touch. Then:

```bash
forge configure --git --stage dev
# choose "GitHub App"; supply App ID, Installation ID, and the downloaded .pem BY FILE PATH
```

Each job then runs on a **one-hour token restricted to that job's single repository** — a
compromised job cannot reach sibling repos, and revocation is "uninstall the App from the repo".

**Git, PAT mode (legacy).** A fine-grained token scoped to **Contents + Pull requests
(read/write)** on the target repos only. `forge configure` **refuses** a token carrying
dangerous scopes (`admin:org`, `delete_repo`, `workflow`, …).

**Vendor keys.** Codex keys are verified against a free endpoint; Kiro keys cannot be verified
up front (no public endpoint exists) — the first job is the real test.

### 3.3 Grant users access

Attach the managed policy whose ARN is published at SSM `/agent-forge/<stage>/user-policy-arn`
to an Identity Center permission set. That is the entire user-management story: being able to
assume a role carrying the policy **is** being able to use the platform. Offboarding = remove
the assignment.

---

## 4. Everyday commands

Every command accepts `--app`, `--stage`, `--region`, `--profile`, and `--json` (machine-readable
output). Set `FORGE_STAGE`/`AWS_PROFILE` once and omit them below.

### 4.1 `forge run` — submit a job

```bash
forge run "<task>" --harness claude|codex|kiro --repo owner/name [options]
```

| Option | Meaning |
|---|---|
| `--base <ref>` | Branch the job starts from (default `main`) |
| `--spec <dir>` | Spec directory given to the harness as context, e.g. `.kiro/specs/foo` |
| `--model <id>` | Override the harness's default model |
| `--resume` | Continue the previous session's context for this repo (§6) |
| `--session-key <key>` | Name the session thread (default: the repo) |
| `--no-pr` | Push the branch but don't open a PR |
| `--watch` | Tail events until done; **exit non-zero unless SUCCEEDED** (CI-friendly) |
| `--max-duration <sec>` | Server-side budget (≤ 28800) |
| `--max-budget <usd>` | Per-job spend cap in USD (0.01–stage ceiling, default ceiling 50); omitted → the stage default (10) applies, so no job is unbounded. Enforced for the claude harness, advisory for others |
| `--timeout <sec>` | Client-side watch budget (exit 4) |
| `--env KEY=VALUE` | Extra env for the job's container; repeatable |
| `--brief <name>` | Run `.forge/briefs/<name>.md` from the target repo (at `--base`) as the prompt; the positional prompt becomes the summary/PR title |
| `--var key=value` | Substitute `{{key}}` in the brief; repeatable, needs `--brief` |
| `--notify <email\|arn>` | Subscribe the target to this job's terminal notification (email needs the SNS confirmation click; SQS/Lambda ARNs also accepted) |

Examples:

```bash
# Simple task, watch to completion:
forge run "Add input validation to the webhook handler" \
  --harness claude --repo myorg/sales-agent --watch

# Kiro against an existing spec:
forge run "Implement the tasks in .kiro/specs/opportunity-intelligence/tasks.md" \
  --harness kiro --repo myorg/sales-agent --spec .kiro/specs/opportunity-intelligence --watch

# Fire-and-forget (check later with status/logs):
forge run "Upgrade pydantic to v2 across the codebase" --harness claude --repo myorg/api

# From a feature branch, no PR:
forge run "Fix the failing date tests" --harness codex --repo myorg/api \
  --base feature/billing --no-pr --watch
```

What a job does, always: clone `--base` fresh → agent works in an isolated microVM (2 vCPU /
8 GB, 8 h max) → the platform commits, pushes a **`forge/<id>` branch**, and opens a PR. Agents
cannot push to `main` — that is enforced in code, not convention. Merging (and anything a
pipeline does after merge) is yours.

### 4.2 `forge status` — one job

```bash
forge status 3a47b220-8a88-470b-9cb2-32c16243c1a7
```

Shows status, branch, PR link, commit, files changed, token/cost usage, timestamps. The cost
line reports this job's own spend; for a resumed job it also shows the session total in
parentheses (`$1.05 (session $4.53)`) — the per-job number is what to sum when accounting, and
`--max-budget` caps the per-job number, not the session total.

### 4.3 `forge list` — browse jobs

```bash
forge list                          # latest jobs, newest first
forge list --status RUNNING
forge list --harness kiro --limit 50
forge list --repo myorg/sales-agent --cursor <from-previous-page>
forge list --repo myorg/sales-agent --open-prs   # open forge/* PRs + newest job per branch
```

The table shows an **outcome** column when the agent reported one (§4.5 of the contract):
`no_change_needed`, `blocked`, or a review verdict. `--open-prs` is the view that resolves a
refused `--resume` (see §6).

### 4.4 `forge logs` — the event timeline

```bash
forge logs <jobId>                  # one page of events
forge logs <jobId> --follow        # live tail until the job is terminal
forge logs <jobId> --since 12      # resume after event 12
forge logs <jobId> --verbose       # include each tool call's command/path (160 chars)
```

Typical timeline: `JOB_ACCEPTED → WORKSPACE_READY → HARNESS_STARTED → TOOL_USED… →
HARNESS_FINISHED → COMMIT_PUSHED → PR_OPENED` (or `PR_UPDATED` on a resumed branch). A
`HEARTBEAT` every ~2 minutes during silence means a long tool call (e.g. a full test run) is
still running — it is not a hang. `OUTCOME_REPORTED` carries the agent's own verdict.

### 4.4a `forge plan` — fan out independent jobs

```bash
forge plan myplan.yaml --dry-run     # validate and print, submit nothing
forge plan myplan.yaml               # submit; prints a plan id
forge list --plan <planId>           # the group's current state
```

A plan file carries `defaults:` plus a `jobs:` list; see
[`examples/plan.example.yaml`](../examples/plan.example.yaml). Each job gets its **own**
session key unless the file names one, so concurrent fan-out jobs never share a resume thread.
Unknown keys and duplicate session keys are refused rather than ignored. The plan id is
recorded locally under `$FORGE_HOME/plans/` — the jobs themselves are ordinary independent
jobs, so a plan is purely how one operator tracks a batch.

### 4.5 `forge harnesses` — what's available

```bash
forge harnesses
```

Shows each harness: deployed?, **credentials set?**, default model. `forge run` refuses a
harness whose credentials are missing — fix with `forge configure --harness <name>`.

### 4.6 `forge cancel`

```bash
forge cancel <jobId>
```

Only the job's **submitter** may cancel it (`403 NOT_JOB_OWNER` otherwise). Principals matching
an `adminPrincipals` prefix may cancel anyone's. Cancelling a finished job returns
`409 ILLEGAL_TRANSITION`.

### 4.7 `forge dashboard` — the local web view

```bash
forge dashboard                 # starts on 127.0.0.1, opens your browser
forge dashboard --port 7399 --no-browser
```

Three views: a **pipeline board** (jobs by status), **job detail** (live event tail, PR link,
artifacts, cost), and **insights** (success rate, duration, cost by harness). Read-only except
cancel.

Nothing is hosted on the internet: the dashboard runs on your machine and signs API calls with
your credentials. The printed URL contains a per-launch token held in memory — a browser
**reload ends the session by design**; re-run `forge dashboard`.

---

## 5. Preparing a repository for agents

- **`AGENTS.md` at the repo root** is read by all three harnesses — put your house rules and
  the exact test command there. If a repo has none, the platform generates a minimal one for
  the job (never committed to your PR). Keep it lean: Codex caps project docs at 32 KiB.
- **Kiro-specific**: `.kiro/steering/` and `.kiro/specs/` are picked up natively, exactly as in
  the Kiro IDE.
- **Git access**: the repo must be covered by the GitHub App installation (or PAT scope).
- Agents are instructed to run the repository's documented test suite before finishing and to
  state the result in their summary — documenting the command is what makes that reliable.

---

### 5.1 Teach your local assistant to delegate (optional)

If you drive development with Claude Code or Kiro on your laptop, install the
[`forge-delegation` skill](../skills/README.md). Your local assistant then knows when and how
to hand tasks to cloud agents — submit, poll, triage, report the PR — so a prompt like
*"delegate these three specs to cloud agents and give me the PRs"* just works.

## 6. Session resumption — follow-up jobs with memory

Each job's harness session is checkpointed. A later job with `--resume` restores it, so the
agent remembers the earlier conversation:

```bash
forge run "Implement the user-profile endpoint from the spec" \
  --harness claude --repo myorg/api --watch

# Review PR, leave comments, then:
forge run "Address the review comments on the PR you opened for the user-profile endpoint" \
  --harness claude --repo myorg/api --resume --watch
```

Sessions are keyed per repo by default; use `--session-key feature-x` to keep independent
threads on one repo. Resumed context is re-sent to the model, so resumed jobs cost more.
Cost reporting stays per job on resume: `costUsd` is the job's own increment and
`sessionCostUsd` the running session total, and `--max-budget` bounds the increment.

With **several** open forge PRs on one repo, a bare `--resume` is refused
(`RESUME_AMBIGUOUS`) rather than guessed: the error lists the candidate threads, and
`forge list --repo <r> --open-prs` shows the same view. Name the thread with `--session-key`.

---

## 6a. Reviews and the automated review loop

**`forge review`** starts an independent review of a pull request:

```bash
forge review --pr 7 --repo myorg/sales-agent --watch
```

The reviewer runs a **fresh** session (never the author's), on a model chosen to **differ**
from the author job's (override with `--model`), judges the diff against the author's brief
and a rubric (`--rubric <path-in-repo>`, else the default: does it do what was asked and
nothing else; what could break; are security-governed paths touched — globs from
`.forge/review-paths.txt`; were tests run). The verdict lands as a GitHub PR review, a
`forge/review` commit status on the head SHA, and `result.outcome` on the job. A missing or
malformed verdict **fails closed** to `request_changes`. Forge never merges.

**`forge/review` is advisory.** The reviewer is a model reading the diff, and the diff's content
can influence its verdict. If you add the status to branch protection, also require an approving
review from a person; do not let `forge/review` alone allow a merge.

**The commit status needs App mode.** Writing a commit status requires `statuses: write` on a
GitHub App (or `repo:status` on a classic PAT, which `forge configure` refuses as over-scoped).
In PAT mode the verdict is still recorded and posted on the PR, but no status check is created —
`forge status --json` then shows `result.outcome.details.commitStatusSet: false` with a
`commitStatusReason`, the job log carries an `ERROR` event, and the PR comment says the verdict
gates nothing mechanically. Use App mode if you intend branch protection to enforce reviews.

**Webhook — the loop without a laptop.** Point a GitHub webhook (repo or App settings) at the
stage's ingress and the loop runs itself:

- Payload URL: the `webhook-url` SSM parameter (`aws ssm get-parameter --name
  /<app>/<stage>/webhook-url --query Parameter.Value --output text`)
- Content type `application/json`; events: `pull_request`, `pull_request_review`,
  `issue_comment`; secret: shown once by `forge configure --git` when it provisions it.

Then: a forge PR opening (or gaining commits) triggers a review job per head SHA; a
`changes_requested` review or a comment containing **`@forge address`** resumes the author
session with the feedback verbatim. Forge's own comments are ignored, and after
`webhookLoopLimit` rounds per PR (default 2) the ingress stops and publishes `LOOP_EXHAUSTED`
instead — a human looks, then deletes the `LOOP#` marker item or raises the limit.

**Notifications.** Every terminal job, review verdict, and `LOOP_EXHAUSTED` publishes to the
stage's SNS topic (`notifications-topic-arn` in SSM): jobId, repo, branch, PR URL, outcome,
costs, and the first 500 characters of the summary. `forge run --notify you@example.com`
subscribes you to one job; for a channel-wide feed, subscribe email/SQS directly or point AWS
Chatbot at the topic for Slack.

---

## 7. Sandbox testing — letting agents deploy to verify (optional)

Without configuration, agents hold **no** deployable AWS credentials — they verify work with
the repo's own test suite only. To enable real deploy-and-verify, an operator activates the
**sandbox account**: a dedicated, disposable AWS account that is the blast-radius boundary.

Activation (full runbook in [`sandbox/README.md`](../sandbox/README.md)):

```bash
# 1. In the NEW sandbox account (after cdk bootstrap there):
cdk deploy -a "python3 sandbox/app.py" -c platformAccount=<platform-acct> -c budgetEmail=you@example.com

# 2. In the platform account:
cdk deploy AgentForgeDevRuntime -c stage=dev -c sandboxAccount=<sandbox-acct> ...
```

Agents then get instructions to obtain one-hour sandbox credentials via
`eval "$(forge-sandbox-creds)"`, must name stacks `agenttest-*`, and should destroy what they
create. Guardrails: only the harness roles can assume in; a monthly **budget alert**; a
**nightly sweep** deletes `agenttest-*` stacks older than 24 h. Agents can never deploy to any
other account.

```bash
forge run "Deploy the stack to the sandbox with an agenttest- prefix, run the integration
test against the deployed table, destroy the stack, and open a PR with any fixes" \
  --harness claude --repo myorg/api --watch
```

---

## 8. Results and artifacts

| Where | What |
|---|---|
| The **PR** | The only durable code output. Its body names the task, harness, job id, and token cost, and warns the change is unreviewed agent work. |
| `forge status` / dashboard | Outcome, usage, links. |
| S3 `jobs/<jobId>/` | The audit trail: `harness.jsonl` (full transcript), `diff.patch`, `result.json`. The dashboard's job view and `forge status <jobId> --artifacts` presign links on request (15-min expiry; they embed credentials, so keep them out of logs). |

Cost figures: Claude jobs show real USD (typical small task: $0.12–0.25). Codex shows tokens
only. Kiro shows tokens with **$0** — it bills subscription credits, which GitHub-the-platform
cannot price; the zero means "unpriced", not "free".

Model tiers (Claude): mechanical work → `us.anthropic.claude-haiku-5-5`, standard work → the
platform default, now `us.anthropic.claude-sonnet-5-5` (omit `--model`), complex work →
`us.anthropic.claude-fable-5-1`. Pair each tier with a `--max-budget` cap — enforced for claude
jobs, which stop (and report FAILED) at the cap.

---

## 9. Troubleshooting

**Exit codes** (CI-relevant): `0` success · `1` job failed or API refusal · `2` usage/config
error (incl. missing dashboard bundle) · `3` AWS credential problem · `4` timeout · `130` Ctrl-C.

| Symptom | Cause → fix |
|---|---|
| `aws auth error … HTTP 403` | Expired SSO session → the message names the `aws sso login` to run. If credentials are fresh: your role lacks the stage's user policy (§3.3). |
| `Harness 'x' is deployed but its credentials are not set up` | Run `forge configure --harness x`. |
| `403 NOT_JOB_OWNER` on cancel | You didn't submit that job; ask the submitter or an admin. |
| Job FAILED with `NoChanges` | The harness finished without producing a diff — check `forge logs` and the transcript; often the prompt asked for something already true. |
| PR missing but branch pushed | Git credential lacks Pull-requests write (PAT) or the App isn't installed on that repo. The branch is safe; fix the credential and open the PR manually or re-run. |
| Dashboard tab says "open with forge dashboard" after reload | By design — per-launch token. Re-run `forge dashboard`. |
| `command not found: forge` | Install via §2, or call the venv binary `cli/.venv/bin/forge`. |
| Many jobs slow simultaneously | Bedrock token-per-minute throttling (~50 concurrent Claude jobs by default) — request a quota increase or spread harnesses. |

**Where to look, in order**: `forge logs <id>` → the PR diff → `jobs/<id>/harness.jsonl` in the
artifacts bucket (the agent's full transcript) → CloudWatch logs for the runtime.

---

## 10. Operating limits

| Limit | Value |
|---|---|
| Compute per job | 2 vCPU / 8 GB (fixed) |
| Max job duration | 8 h |
| Job launch rate | 25/s |
| Concurrent Claude jobs before Bedrock throttling | ~50 (quota-adjustable) |
| Harness image size ceiling | 2 GB |

Split anything bigger into smaller jobs — smaller jobs also make reviewable PRs.
