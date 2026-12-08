# agent-forge — Interface Contract

Single source of truth for the interfaces between components. Every component (CDK stacks,
container, API Lambdas, CLI, dashboard) implements against THIS document. Change this file
first, then the implementations.

Terminology: a **job** is one autonomous development task (e.g. "implement spec X") executed by
one **harness** (`claude` | `codex` | `kiro`) inside one AgentCore Runtime session.

---

## 0. Design invariant — forge produces changes; it never ships them

Forge's entire output is a branch, a pull request, and an honest record of what happened. It
**never decides whether a change may ship and never deploys one**:

- Forge holds **GitHub credentials only**. It must never hold, assume, or be granted AWS
  credentials for a target product's accounts. (The ADR-0009 sandbox is the sole, deliberate
  exception: a disposable account that is part of forge's own deployment, never a product's.)
- Merge policy, risk tiering, CI gates, deployment pipelines, evals, and SLO alarms live in the
  **target repository** and in the **product's own AWS accounts**. They are not forge features
  and must not be built into forge, even if a job prompt asks for them.
- The reviewer job type (§4.6) renders a verdict as a PR review and a commit status — inputs to
  the target repo's own branch protection. Forge **never merges a pull request**.

Tests assert this invariant alongside §10.

---

## 1. Naming and configuration

All resources are prefixed with the app name and stage so multiple copies coexist in one account.

| Token | Meaning | Example |
|---|---|---|
| `<app>` | App name, CDK context `appName`, default `agent-forge` | `agent-forge` |
| `<stage>` | Deployment stage, CDK context `stage`, default `dev` | `dev`, `prod` |
| `<harness>` | One of `claude`, `codex`, `kiro` | `claude` |

Physical names: `<app>-<stage>-<purpose>` (e.g. `agent-forge-dev-jobs`). No account IDs or
region names are ever hardcoded — everything resolves from CDK context or `CDK_DEFAULT_*`.

SSM Parameter Store publishes the deployed wiring so the CLI and dashboard can discover it
without hardcoded ARNs:

| Parameter | Value |
|---|---|
| `/<app>/<stage>/api-url` | API Gateway base URL |
| `/<app>/<stage>/jobs-table` | DynamoDB table name |
| `/<app>/<stage>/artifacts-bucket` | S3 bucket name |
| `/<app>/<stage>/harnesses` | Comma-separated harnesses enabled in this stage |
| `/<app>/<stage>/runtime-arn/<harness>` | AgentCore Runtime ARN for that harness |
| `/<app>/<stage>/git-secret-arn` | Secrets Manager ARN of the git credentials |
| `/<app>/<stage>/webhook-secret-arn` | Secrets Manager ARN of the §6.2 webhook HMAC secret |
| `/<app>/<stage>/harness-secret-arn/<harness>` | Secrets Manager ARN of that harness's API key |
| `/<app>/<stage>/user-policy-arn` | Managed IAM policy granting a human the right to use this stage |
| `/<app>/<stage>/notifications-topic-arn` | SNS topic publishing job/review notifications (§6.3) |
| `/<app>/<stage>/webhook-url` | Public URL of the GitHub webhook ingress (§6.2) |

---

## 2. Job record (DynamoDB)

Table `<app>-<stage>-jobs`. Billing: on-demand. Encryption: AWS-managed KMS. PITR: on.

- Partition key: `pk` (string) — `JOB#<jobId>`
- Sort key: `sk` (string) — `META` for the job record, `EVENT#<zeroPaddedSeq>` for events
- GSI `gsi1` — pk `gsi1pk` (string) = `STATUS#<status>`, sk `gsi1sk` (string) = `<createdAt>`
  (list jobs by status, newest first)
- GSI `gsi2` — pk `gsi2pk` (string) = `REPO#<repo>`, sk `gsi2sk` (string) = `<createdAt>`
- TTL attribute: `ttl` (number, epoch seconds) — set on EVENT items only, 90 days

### 2.1 Job META item

`jobId` is a UUIDv4 string. All timestamps are ISO 8601 UTC with `Z` suffix.

| Attribute | Type | Notes |
|---|---|---|
| `pk` | S | `JOB#<jobId>` |
| `sk` | S | `META` |
| `jobId` | S | UUIDv4 |
| `status` | S | See status enum below |
| `harness` | S | `claude` \| `codex` \| `kiro` |
| `model` | S | Optional model override passed to the harness |
| `prompt` | S | The task instruction given to the harness |
| `repo` | S | `owner/name` of the target git repository |
| `baseRef` | S | Branch/ref the job starts from, default `main` |
| `workBranch` | S | Branch the harness pushes to: `forge/<jobId-short>` |
| `specPath` | S | Optional path to a spec dir (e.g. `.kiro/specs/foo`) given as context |
| `jobType` | S | `author` (default) \| `review` (§4.6). Absent means `author` |
| `reviewPr` | N | Review jobs only: the pull-request number under review |
| `authorModel` | S | Review jobs only: the model the reviewed PR's author job used, recorded when the reviewer model is chosen |
| `sessionKey` | S | The resume-thread key the job ran under (defaults to `<repo>`), recorded so a webhook-triggered resume can continue the right chain |
| `triggeredBy` | S | `webhook:github` when the job was started by the webhook ingress (§6.2); absent for CLI submissions |
| `createdAt` | S | ISO 8601 |
| `startedAt` | S | ISO 8601, set when the container begins work |
| `finishedAt` | S | ISO 8601, set on terminal status |
| `createdBy` | S | IAM principal ARN that submitted the job, from `requestContext.authorizer.iam.userArn`; the literal `unknown` when the request carried no identity |
| `runtimeSessionId` | S | AgentCore session id (≥33 chars) |
| `runtimeArn` | S | Which runtime executed it |
| `progress` | M | `{ "totalTasks": N, "completedTasks": N, "currentTask": "..." }` |
| `result` | M | `{ "prUrl": "...", "commitSha": "...", "filesChanged": N, "summary": "...", "outcome": {...} \| null }` — `outcome` is the agent's structured self-report (§4.5): `{status, summary, details}` where `status` is `success` \| `no_change_needed` \| `blocked` for author jobs (synthesised `success` when a committing job wrote no file, so it is populated on every author terminal record) and the review verdict for review jobs, and `details` carries type-specific fields (review: `confidence`, `findings`) |
| `needsAttention` | BOOL | One-field triage, written with the terminal status: `true` when a human or orchestrator must act — the job `FAILED`/`TIMED_OUT`, its outcome is `blocked` (including the SUCCEEDED-with-blocked shape), or (set later by §6.2 rule 4) its repo CI concluded red. `CANCELLED` and `no_change_needed` stay `false`. A green CI suite never clears a `true` the job itself wrote |
| `ci` | M | The repo's own CI verdict for the pushed head, copied from GitHub by §6.2 rule 4: `{ "sha": "...", "conclusion": "...", "app": "<app slug>", "completedAt": "..." }`. Absent until a `check_suite` completes. Per-SHA sticky failure: a later green suite from another app does not overwrite a red one for the same sha; a new sha starts clean |
| `usage` | M | `{ "inputTokens": N, "outputTokens": N, "cacheReadInputTokens": N, "cacheCreationInputTokens": N, "costUsd": "1.23", "sessionCostUsd": "4.53", "durationSec": N }` — `cacheReadInputTokens` is the slice of `inputTokens` served from prompt cache and `cacheCreationInputTokens` the slice written to it (each 0 when the harness reports none). `costUsd` is **this job's** spend; `sessionCostUsd` is the cumulative spend of the whole resumed session the job belongs to (equal to `costUsd` for an unresumed job). The split exists because claude's final `result` line reports a session-cumulative `total_cost_usd`: a resumed job inherits every prior turn's cost, so without subtracting the prior cumulative (stored in the session manifest, §3) a four-job session's per-job reports summed to $11.57 against $4.53 actually spent (found 2026-10-28) |
| `error` | M | `{ "code": "...", "message": "...", "retryable": bool }` |
| `artifactPrefix` | S | S3 key prefix for this job's artifacts |
| `attempt` | N | 1-based attempt counter |
| `cancelRequestedAt` | S | Set by `POST /jobs/{id}/cancel` on a RUNNING job. See below. |
| `eventSeq` | N | Highest event sequence issued for this job. See below. |
| `ttl` | N | Absent on META items (job records are retained) |

Two attributes carry cross-component meaning and must not be repurposed:

**`cancelRequestedAt`** is how a cancel reaches a running container. The API cannot set a
terminal status on a RUNNING job — the container owns that (§4.2) — so it records this
timestamp instead, and the container polls for it and stops cleanly. A PENDING or DISPATCHING
job is cancelled outright to `CANCELLED` and never acquires this attribute. The container
therefore treats *either* `cancelRequestedAt` being present *or* `status == CANCELLED` as "stop
now".

Note for implementers: do **not** detect a cancel by querying for a `CANCEL_REQUESTED` event
with `Limit=1` plus a `FilterExpression`. DynamoDB applies `Limit` before the filter, so the one
item read is the `JOB_ACCEPTED` event at seq 1 and the filter discards it — the query is always
empty. Read the META item.

**`eventSeq`** is a counter on the META item, bumped with an atomic `ADD` in the same update
that writes an event. It is what makes §2.3's "monotonic, starts at 1" hold without a read
before every write, and it lets the cancel route issue an event while holding only
`dynamodb:UpdateItem`.

### 2.2 Status enum

Exactly these values. `gsi1pk` must be kept in sync with `status` on every write.

| Status | Terminal | Meaning |
|---|---|---|
| `PENDING` | no | Accepted by the API, not yet dispatched |
| `DISPATCHING` | no | Dispatcher is invoking the runtime |
| `RUNNING` | no | Container reported start; harness is working |
| `SUCCEEDED` | yes | Harness finished and pushed a branch/PR |
| `FAILED` | yes | Harness or infrastructure error |
| `TIMED_OUT` | yes | Exceeded `maxDurationSec` |
| `CANCELLED` | yes | Cancelled by a user |

Legal transitions: `PENDING→DISPATCHING→RUNNING→{SUCCEEDED,FAILED,TIMED_OUT,CANCELLED}`.
`PENDING`/`DISPATCHING` may also go directly to `FAILED` or `CANCELLED`. Writers MUST use a
DynamoDB conditional expression so a terminal status is never overwritten.

### 2.3 Event item

Append-only progress log, one item per event, surfaced live in the dashboard.

| Attribute | Type | Notes |
|---|---|---|
| `pk` | S | `JOB#<jobId>` |
| `sk` | S | `EVENT#<seq>` where `seq` is zero-padded to 6 digits |
| `seq` | N | Monotonic per job, starts at 1 |
| `at` | S | ISO 8601 |
| `type` | S | Event type, see below |
| `message` | S | Human-readable, ≤1024 chars, secrets redacted |
| `data` | M | Type-specific payload |
| `ttl` | N | `createdAt + 90 days` |

Event types: `JOB_ACCEPTED`, `DISPATCHED`, `WORKSPACE_READY`, `HARNESS_STARTED`,
`TASK_STARTED`, `TASK_COMPLETED`, `TOOL_USED`, `TOOL_DENIED`, `COMMIT_PUSHED`, `PR_OPENED`,
`PR_UPDATED`, `OUTCOME_REPORTED`, `HARNESS_FINISHED`, `ERROR`, `HEARTBEAT`, `CANCEL_REQUESTED`.

`OUTCOME_REPORTED` is emitted when the platform reads a `.forge/outcome.json` the agent wrote
(§4.5); its `data` carries the parsed outcome. `TOOL_USED` `data` carries `tools` plus
`toolInput` — the first tool call's salient input (command, path, or URL) truncated to 160
characters, so `forge logs --verbose` is legible without the transcript. `HEARTBEAT` is also
emitted by the runner when **the event log** has stood still for 2 minutes — measured between
reported events, not between raw stream lines, because the gap a watcher experiences is the gap
between events and a harness may chatter in lines the platform deliberately does not mirror
(claude emits `tool_progress` during a long Bash call). Its `data` carries `quietForSec` and
`harnessStreaming`: the latter distinguishes "a long tool call is in flight" from "no output at
all, possibly wedged", which is the distinction an orchestrator actually needs.

`TOOL_DENIED` means a harness tool call was refused by the harness's own permission layer —
distinct from `ERROR`: the run carries on and the job may still succeed.

`PR_UPDATED` is emitted instead of `PR_OPENED` when the job's push landed on a branch whose
pull request already existed — the resumed review-loop case. Its `data` carries `prUrl` and the
new head `commitSha`, so the loop is legible from the event log alone.

---

## 3. S3 artifact layout

Bucket with a CloudFormation-generated name — deliberately NOT `<app>-<stage>-artifacts`, which is predictable enough to squat; discover it via the §1 `artifacts-bucket` SSM parameter. Versioned, SSE-KMS, public access blocked, TLS-only policy,
lifecycle: caches expire 30 days, logs transition to IA at 30 days and expire at 365.

```
s3://<bucket>/
  jobs/<jobId>/
    request.json          # The submitted job payload, for reproducibility
    harness.jsonl         # Raw harness stream-json output (full transcript)
    result.json           # Final result object (mirrors the `result` attribute)
    diff.patch            # git diff of the work THIS job produced (see below)
  sessions/<harness>/<sessionKey>/   # Harness session state for --resume
    ...                              # Opaque tarball + manifest.json
  caches/<harness>/<repoHash>/
    deps.tar.zst          # Dependency cache (pip/npm), restored at job start
```

`sessionKey` is caller-supplied (defaults to `<repo>`), so a follow-up job can resume the
context of a previous one. `manifest.json` records
`{ harness, sessionId, createdAt, jobId, workBranch, sessionCostUsd }` — `workBranch` is the
**chain's** live branch: the branch this job pushed to, or — when the job pushed nothing — the
branch it inherited from the chain, carried forward unchanged (the key is omitted when there is
none). It is what lets a resumed job check out and continue the prior work branch (and
therefore its open PR) instead of opening a new one; a no-op job must never replace it with a
branch that was never pushed. `sessionCostUsd` is the session's cumulative spend as of this
checkpoint; the next resumed job subtracts it from the harness's session-cumulative cost report
to compute its own `costUsd`, and adds it to the harness-level budget cap so `maxBudgetUsd`
bounds the *increment* (§2.1, §4.1). When the key is absent (any manifest written before it
existed), the container recovers the baseline from the prior job's META record — its
`usage.sessionCostUsd`, else `usage.costUsd`, which for a session-cumulative harness held the
session total before the split existed — so a legacy chain heals on its first resume instead of
over-reporting once (job 514e6934, 2026-10-28).

`diff.patch` and `result.filesChanged` measure **this job's own work**: the diff from the
branch tip recorded at `WORKSPACE_READY` (the commit checked out before the harness started) to
the job's final `HEAD`, including anything the platform committed from the working tree. They
are deliberately NOT a diff against `baseRef`: on a resumed branch the shallow clone shares no
merge base with `origin/<baseRef>` (so that diff silently evaluates empty — a real review-loop
fix reported `filesChanged: 0` and a 0-byte patch, found 2026-10-28), and the honesty rule in
§4.5 keys off "this run changed nothing", which only the per-job delta can answer. The
cumulative review diff is what the pull request shows.

---

## 4. Container contract (AgentCore Runtime, HTTP protocol)

One container image per harness, built from a shared base. Image: ARM64 (Graviton) only.
Non-root user. Port **8080**.

| Endpoint | Method | Purpose |
|---|---|---|
| `/ping` | GET | Health check. `200 {"status":"Healthy"}` or `{"status":"HealthyBusy"}` while a job runs. |
| `/invocations` | POST | Start a job. Validates, ACKs, runs the harness. |

### 4.1 Invocation request body

```json
{
  "jobId": "uuid",
  "harness": "claude",
  "prompt": "Implement the tasks in .kiro/specs/foo/tasks.md",
  "repo": "owner/name",
  "baseRef": "main",
  "workBranch": "forge/ab12cd34",
  "specPath": ".kiro/specs/foo",
  "model": null,
  "maxDurationSec": 10800,
  "maxBudgetUsd": null,
  "sessionKey": "owner/name",
  "resume": false,
  "openPr": true,
  "env": {},
  "jobType": "author",
  "reviewPr": null,
  "rubricPath": null,
  "brief": null,
  "briefVars": {}
}
```

`jobType` defaults to `author`. A `review` job requires `reviewPr` (the PR number) and ignores
`openPr`/`resume` — reviews always run a **fresh** session (§4.6). `rubricPath` optionally names
a rubric file inside the target repository. `brief`, when set, names
`.forge/briefs/<brief>.md` in the target repository at `baseRef`: the container reads it after
the clone, substitutes `{{key}}` placeholders from `briefVars`, and uses the result as the
effective prompt (a missing brief file fails the job with code `BriefNotFound`). The submitted
`prompt` then serves only as the one-line summary for the record and the PR title.

Validated with Pydantic. Unknown fields rejected. `prompt` ≤ 32768 chars. `repo` must match
`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`. `maxDurationSec` ≤ 28800 (8h). `maxBudgetUsd` is a
per-job spend cap (≥ 0.01, ≤ 1000 — the floor exists because the cap renders as two decimals):
it is enforced natively by the claude harness (`--max-budget-usd`; a run that crosses the cap
stops with result subtype `error_max_budget_usd`), and advisory-only — ignored, with a
documented comment — for codex and kiro, whose CLIs expose no budget flag, so duration remains
their only cap. Platform-side cost termination for those two was considered and deliberately
**not** built (threat model M023): neither CLI emits a reliable per-event cost (kiro bills
credits, not dollars), so any in-flight estimate would be a guess that could kill a job early
without actually bounding spend. The honest bounds for codex/kiro are `maxDurationSec` and
the vendor-side spend limits on the API key the operator provisions.

The API never dispatches an unbounded job: a submission that omits `maxBudgetUsd` receives the
stage's `defaultMaxBudgetUsd` (context value, default 10), and a submission above the stage's
`maxBudgetCeilingUsd` (default 50) is rejected with `400 BUDGET_ABOVE_CEILING` before anything
is persisted or dispatched. The value in the invocation body is therefore always the RESOLVED
cap, never null.

`maxBudgetUsd` bounds **this job's** spend, including on resume. Claude's budget counter is
session-cumulative (the same counter as its `total_cost_usd` report), so for a resumed job the
container passes `--max-budget-usd` as `maxBudgetUsd` **plus** the session's prior cumulative
spend from the manifest (§3). Without the offset, a resumed session would hit the cap after a
few rounds regardless of what each round actually cost.

`env` is a caller-supplied map (≤ 32 keys) merged into the harness **subprocess** environment,
after the platform's own variables so it can never override them. It is **not a secret
channel**: its values are not validated, every command the agent runs can read them, and a
harness credential belongs in the provisioned secret (§4.4), never here. The platform does not
persist `env` to the job record — it travels only in the invocation body — and `forge run`
warns when an `--env` key name looks like a credential.

### 4.2 Invocation response — accept-and-detach, NOT stream-to-completion

`InvokeAgentRuntime` has a hard **15-minute synchronous request timeout**, while a real
development job runs for tens of minutes to hours. The container therefore MUST NOT hold the
HTTP response open for the duration of the job. Instead:

1. Validate the request, write `status=RUNNING` and a `WORKSPACE_READY` event.
2. Start the job on a background task.
3. Return `202` immediately with the accepted job:
   ```json
   {"jobId":"...","status":"RUNNING","runtimeSessionId":"...","acceptedAt":"..."}
   ```
4. Keep working after the response is sent, reporting progress to DynamoDB.

The session survives the closed response because `/ping` reports `HealthyBusy` while a job is
in flight; AgentCore only reclaims a session that has reported `Healthy` for the idle timeout
(15 min), up to `maxLifetime` (8 h ceiling). Consequences the implementation must honour:

- `/ping` MUST return `{"status":"HealthyBusy"}` for the whole time a job is running, and
  `{"status":"Healthy"}` only when idle. Getting this wrong kills jobs at the 15-minute mark.
- `/ping` MUST stay responsive, so the job must never block the event loop or the ping thread.
- If `time_of_last_update` is reported, it changes only on an actual status *transition*.
  Advancing it on every ping prevents the idle timeout from ever firing and leaks sessions.

**DynamoDB, not the HTTP response, is the job's status channel.** The container writes status
and events regardless of whether anyone is listening, so the record is correct even though the
caller disconnected seconds after submitting. The CLI and dashboard read that record; they
never hold a connection to the runtime.

Cancellation is `bedrock-agentcore:StopRuntimeSession` on the job's `runtimeSessionId`, issued
by the dispatcher. The container also polls for a `CANCEL_REQUESTED` event so it can stop
cleanly and record a reason.

### 4.3 Container environment variables

Injected by the runtime definition. **No secrets here** — the harness key is fetched at runtime
from Secrets Manager by ARN, and the git credential is fetched from the stage's credential
broker (§4.4, ADR-0011); the container holds no ARN for, and no grant on, the git secret.

| Variable | Purpose |
|---|---|
| `FORGE_HARNESS` | Which harness this image runs (baked per image) |
| `FORGE_APP` / `FORGE_STAGE` | Naming tokens |
| `FORGE_JOBS_TABLE` | DynamoDB table name |
| `FORGE_ARTIFACTS_BUCKET` | S3 bucket name |
| `FORGE_GIT_BROKER_ARN` | Lambda ARN of the git credential broker (ADR-0011) |
| `FORGE_JOB_LOOKUP_ARN` | Lambda ARN of the job lookup (cross-job reads, ADR-0012) |
| `FORGE_HARNESS_SECRET_ARN` | Secrets Manager ARN holding the harness API key (empty for Bedrock-auth) |
| `FORGE_MODEL_DEFAULT` | Default model id for this harness |
| `FORGE_HEARTBEAT_SEC` | Heartbeat interval, default 30 |
| `FORGE_SANDBOX_ROLE_ARN` | ARN of the sandbox-account agent role the job may assume via `forge-sandbox-creds`; empty when no `sandboxAccount` is configured (ADR-0009) |
| `AWS_REGION` | Injected by AgentCore |

### 4.4 Secret shapes

The git secret (`<app>-<stage>-git-credentials`, ARN at §1 `git-secret-arn`) → JSON, one of two
shapes selected by `provider`. **No harness runtime role can read it.** The only execution-plane
reader is the git credential broker (`<app>-<stage>-git-broker`, ADR-0011): the container invokes
it with `{jobId, repo}`, and the broker vends a credential only if that job is `DISPATCHING` or
`RUNNING` and its `repo` matches. The response is
`{"provider","token","expiresAt","userName","userEmail"}` — the key never leaves the broker.

**GitHub App (preferred — see §9 and ADR-0008):**

```json
{"provider":"github-app","appId":"123456","installationId":"789","privateKey":"-----BEGIN RSA PRIVATE KEY-----\n...","userName":"agent-forge[bot]","userEmail":"agent-forge[bot]@users.noreply.github.com"}
```

The container holds no long-lived git token in this mode: at job start the broker signs an RS256
app JWT with `privateKey` and mints an installation token scoped to **the one repository the job
targets**; the container asks again just before push/PR because the vendor caps the token at one
hour while a job may run eight (`lambdas/broker/handler.py`, ADR-0008). `userName`/`userEmail`
default to the values shown.

**Personal access token (legacy, still fully supported):**

`{"provider":"github","token":"...","userName":"...","userEmail":"..."}`

The §6.2 webhook secret is **not** part of this secret. It lives in its own Secrets Manager
secret (`<app>-<stage>-webhook-secret`, discovery parameter `webhook-secret-arn`), provisioned
by `forge configure --webhook` (generated when not supplied) and read only by the webhook
Lambda. Keeping it separate means the git credential's other readers — the harness runtime roles
and the read/submit Lambdas — never gain access to the HMAC secret.

`FORGE_HARNESS_SECRET_ARN` → JSON, one key per harness:
- `codex`: `{"OPENAI_API_KEY":"..."}`
- `kiro`: `{"KIRO_API_KEY":"..."}`
- `claude`: not required (uses Bedrock via the runtime's IAM role)

### 4.5 Outcome protocol — every deliberate finish says what happened

A harness exit code of 0 over a clean working tree is ambiguous: "nothing needed doing" and
"silently did nothing" are indistinguishable from outside. The generated `AGENTS.md` therefore
instructs the agent to ALWAYS write `.forge/outcome.json` in the workspace root before it
stops — `{"status": "success" | "no_change_needed" | "blocked", "reason": "<one sentence>"}` —
where `success` means it made the requested change, `no_change_needed` that the request is
already satisfied, and `blocked` that it could not be done.

When the job produced no commit: `no_change_needed` → `SUCCEEDED` with the reason as the
summary; `blocked` → `FAILED` (code `Blocked`, not retryable); `success` → `FAILED` (code
`NoChanges` — a claimed success with no diff is not one); file absent or unparseable despite a
clean harness exit → `FAILED` (code `NoChanges`), because an unexplained no-op is a failure
until a human says otherwise. When the job DID commit and no parseable outcome file exists, the
platform synthesises `{"status": "success"}` with the files-changed summary, so
`result.outcome.status` is populated on **every** terminal record and an orchestrator can
triage from that one field.

The runner reads the workspace root first and falls back to the shallowest nested
`**/.forge/outcome.json`: agents whose cwd was a subdirectory have written the file relative to
themselves, and a real verdict must not be lost to a path mistake. `**/.forge/outcome.json`
sits in `.git/info/exclude` (together with `.forge/review/`, the review inputs the platform
writes), so no copy at any depth reaches the job's commit or diff. Only those
**platform-owned** paths are excluded: the rest of `.forge/` is repo-owned — briefs (§4.1),
rubrics and `review-paths.txt` (§4.6) — and MUST stay committable, or a forge job cannot author
the very files this contract tells users to keep there.
The §2.2 status enum is unchanged.

Whenever an outcome file is present and parseable — whatever the job's diff did — the platform
surfaces it: `result.outcome` on the META record (§2.1) and an `OUTCOME_REPORTED` event, so an
orchestrator reads the agent's verdict from the record without touching the transcript.

### 4.6 Review jobs — a verdict, never a merge

A review job (`jobType: "review"`, §4.1) evaluates an existing pull request and renders a
verdict. Its distinct semantics:

- **Fresh session, independent model.** A review never resumes a session, and its inputs are
  the PR diff (fetched from the provider), the PR body, the originating author job's prompt
  (looked up as the newest job whose `workBranch` is the PR's head branch), and the repository
  checkout at the PR head. It is **never** given the author job's transcript or session state —
  independence is the point. Unless the submission names a model, the platform records the
  author job's model as `authorModel` and picks a **different** one: the stage's default model
  if the author used something else, otherwise the review fallback model
  (`FORGE_REVIEW_FALLBACK_MODEL`, default `us.anthropic.claude-opus-5-5`).
- **Rubric.** The default rubric asks: does the diff do what the brief asked and nothing else;
  what could break at runtime; which touched paths are security-governed (globs from
  `.forge/review-paths.txt` in the target repo when present); are tests present and were they
  run. `rubricPath` substitutes a repo-provided rubric file.
- **Verdict schema.** The agent writes `.forge/outcome.json`:
  `{"verdict": "approve" | "request_changes" | "blocked", "confidence": 0..1,
  "findings": [{"path", "line", "severity", "note"}], "summary": "..."}`.
  **Fail-closed:** a missing or malformed outcome is treated as `request_changes` with a summary
  saying the reviewer rendered no verdict.
- **Publication.** The platform (not the agent — it has no credentials) posts the verdict as a
  GitHub pull-request review (`APPROVE` / `REQUEST_CHANGES`; `blocked` posts as
  `REQUEST_CHANGES`) and sets commit status `forge/review` (`success` for approve, `failure`
  otherwise) on the PR's head SHA. GitHub refuses a self-review when the PR author and reviewer
  are the same identity (422); the platform then falls back to a PR comment. The verdict always
  lands in `result.outcome`.
- **The commit status needs a permission the minimum PAT scope refuses.** Writing one requires
  `statuses: write` on a GitHub App, or `repo:status` on a classic PAT — and §9.1 rule 5
  deliberately rejects a PAT carrying more than "push branches and open PRs". **The
  machine-readable gate therefore requires App mode.** When the write is refused, the platform
  says so rather than failing quietly: `result.outcome.details.commitStatusSet` is `false`,
  `commitStatusReason` names the remedy, an `ERROR` event carries the HTTP status, and the PR
  body states that the verdict "gates nothing mechanically" — because a gate that does not
  exist must never be mistaken for one that passed (found on the first live review, 2026-10-29).
- **Forge never merges.** The verdict is an input to the target repo's own branch protection
  (§0).

---

## 5. Harness adapter interface

`container/harness/base.py` defines the abstraction; one module per harness implements it.
Adding a fourth harness means adding one module and one CDK runtime instantiation — nothing
else changes.

```python
class HarnessAdapter(Protocol):
    name: str                      # "claude" | "codex" | "kiro"
    state_dir: Path                # dir to checkpoint to S3, e.g. ~/.claude

    def preflight(self) -> None:
        """Raise if the CLI is missing or misconfigured. Called once at container start."""

    def credentials_env(self, secrets: dict[str, str]) -> dict[str, str]:
        """Env vars that authenticate the CLI. Must not log values."""

    def build_command(self, job: JobSpec, workdir: Path) -> list[str]:
        """argv for a non-interactive run that emits machine-readable events."""

    def parse_event(self, line: str) -> HarnessEvent | None:
        """Map one line of the CLI's stream output to a normalised event. None = ignore."""

    def instruction_files(self, job: JobSpec) -> dict[Path, str]:
        """Files to materialise in the workspace so the harness picks up project steering
        (CLAUDE.md / AGENTS.md / .kiro/steering). Generated from the repo's canonical
        docs/steering so one repo drives all three harnesses."""
```

`HarnessEvent` is the normalised shape written to DynamoDB: `{type, message, data}` using the
event types in §2.3. Cost/token data is normalised into `usage`.

---

## 6. HTTP API

API Gateway HTTP API with **IAM authorization** (`AWS_IAM`) on every route. Callers sign requests
with SigV4 using ordinary AWS credentials; there is no Cognito, no password, and no token store.

This is the whole identity story: a caller already needs AWS credentials to read the SSM
discovery parameters, so those same credentials — in practice obtained from IAM Identity Center
with `aws sso login` — are what authorize the API. Authorization is expressed as IAM policy and
composes with Identity Center permission sets. Nothing in this platform manages users.

**CORS is disabled.** No browser calls this API directly: the dashboard is served from localhost
and reaches the API through a local signing proxy (§8), so every request arrives from a
server-side caller. Throttling enabled.

`createdBy` on a job is the caller's IAM principal ARN, taken from the request context's
`authorizer.iam` identity rather than from a JWT claim.

**Cancellation is owner-gated.** `POST /jobs/{jobId}/cancel` succeeds only when the caller's
principal ARN equals the job's `createdBy` exactly, or when it starts with one of the admin
prefixes configured with the `adminPrincipals` CDK context (delivered to the cancel Lambda only,
as `FORGE_ADMIN_PRINCIPAL_PREFIXES`). Any other caller gets `403` with code `NOT_JOB_OWNER` and a
message that never names the owner. A job whose `createdBy` is the `unknown` sentinel or the
`manual` marker names nobody, so only an admin may cancel it. Matching is an exact string match
on the full assumed-role ARN: with Identity Center the session name is the username, so one
user's ARN is stable across sessions; a user reaching the API through different tooling may carry
a different session name and lose self-cancel, which the admin override covers.

A managed IAM policy is published per stage (`/<app>/<stage>/user-policy-arn`) granting exactly
what a human needs: `execute-api:Invoke` on this API and `ssm:GetParameters` on the discovery
path. An administrator attaches it to an Identity Center permission set or a role; being able to
assume that role *is* being able to use the platform.

| Route | Purpose | Request / Response |
|---|---|---|
| `POST /jobs` | Submit a job | Body = §4.1 minus `jobId`/`workBranch` (server-generated). `201 {jobId, status}` |
| `GET /jobs` | List jobs | Query: `status`, `repo`, `harness`, `limit` (≤100), `cursor`. `200 {items:[...], cursor}` |
| `GET /jobs/{jobId}` | Job detail | `200` job META. Query: `artifacts=true` (or `1`) adds an `artifacts` map of presigned S3 links — only on request, because they embed credentials and expire in 15 min; keep them out of logs |
| `GET /jobs/{jobId}/events` | Event log | Query: `since` (seq), `limit`. `200 {items:[...], lastSeq}` |
| `POST /jobs/{jobId}/cancel` | Request cancel (submitter or admin only) | `202 {status}` — writes `CANCEL_REQUESTED` event. Any other caller: `403` `NOT_JOB_OWNER` |
| `GET /harnesses` | Available harnesses | `200 {items:[{name, deployed, defaultModel}]}` |
| `GET /config` | Dashboard bootstrap | `200 {stage, harnesses, region}` |
| `GET /prs` | Open `forge/*` pull requests on a repo | Query: `repo` (required). `200 {items:[{branch, number, url, title, lastJobId}]}` — read live from GitHub with the platform credential, joined to the newest job per branch |
| `POST /webhooks/github` | GitHub webhook ingress | **No IAM authorizer** — authenticated by `X-Hub-Signature-256` HMAC instead (§6.2). Served by its own Lambda and role |

Errors use `{"error":{"code":"...","message":"..."}}` with conventional status codes.

### 6.1 Resume ambiguity is refused, not guessed

`POST /jobs` with `resume: true` and **no** `sessionKey`, on a repo where more than one open
`forge/*` pull request exists, is rejected `409 RESUME_AMBIGUOUS` with
`error.candidates: [{branch, pr, lastJobId}]` — the caller must name the thread with
`sessionKey` (or target a single PR). Guessing was how a resume once continued the wrong chain;
with several PRs in flight the repo-default session key is genuinely ambiguous. The check reads
GitHub with the platform credential; if GitHub is unreachable the submission proceeds (the check
is a guard, not a dependency).

### 6.2 GitHub webhook ingress

`POST /webhooks/github` verifies `X-Hub-Signature-256` (HMAC-SHA256 of the raw body) against the
`webhookSecret` stored in the dedicated webhook secret (§4.4), with a constant-time compare and
**before any other secret is read** (so an unauthenticated flood cannot drive a `GetSecretValue`
on the git credential); a missing or wrong signature is `401` and nothing is processed. Rules,
in order:

1. `pull_request` `opened`/`synchronize` where the head branch matches `forge/*` → start a
   **review job** (§4.6) for that head SHA. Idempotent per SHA: a marker item
   (`pk=WEBHOOK#<repo>#<sha>`) is written with a conditional put, and a duplicate delivery is
   acknowledged without starting a second job.
2. `pull_request_review` with state `changes_requested`, or `issue_comment` containing the
   marker `@forge address`, on a PR whose head branch is `forge/*` → **resume the author
   session** for that PR: the comments are fetched from GitHub (verbatim, with author and
   timestamp) and become the prompt; the session key and harness come from the newest job on
   that branch. Comments authored by the forge git identity are ignored, which is what prevents
   author/reviewer loops from feeding themselves.
3. **Loop bound.** Webhook-triggered jobs per PR are counted (`pk=LOOP#<repo>#PR<n>`). Once the
   count reaches the stage's limit (`webhookLoopLimit` context, default 2), the ingress stops
   starting jobs for that PR, publishes a `LOOP_EXHAUSTED` notification (§6.3), **and posts the
   parked notice as a comment on the PR itself** (best effort, once) — the person deciding what
   to do with a parked PR is looking at GitHub, not at an SNS topic. The counter is per PR and
   never resets automatically — a human clearing the situation deletes the item or raises the
   limit, then may comment `@forge address` to resume.
4. `check_suite` `completed` whose head branch matches `forge/*` → copy the suite's conclusion
   onto the newest job for that branch: the `ci` map and (for a red conclusion — `failure`,
   `timed_out`, `action_required`, `startup_failure`) `needsAttention: true` on the META record
   (§2.1), plus a `CI_RESULT` event. This closes the sandbox verification gap: the container
   cannot run most repos' full suite, so GitHub's own CI on the pushed branch is the
   authoritative "is this PR actually green?" signal, and it lands on the job record where
   `forge status`/`forge wait` and the dashboard already look. Per-SHA sticky failure: for one
   sha, a red conclusion is never overwritten by a later green one from a different app.

Setup (on the GitHub App, so every installed repository delivers through one webhook):
`forge configure --webhook` provisions the secret (§9) and, in App mode, writes the §1
`webhook-url` value and the secret into the App's webhook configuration (`PATCH
/app/hook/config`, authenticated as the App), then reports any of `pull_request`,
`pull_request_review`, `issue_comment`, `check_suite` the App is not subscribed to. The operator
still does three things GitHub has no API for: tick the webhook **Active**, subscribe those
events (Permissions & events; `check_suite` needs Checks *read*), and accept the new permissions
on the existing installation. GitHub's default ("just the push event") delivers nothing this
ingress acts on. The URL is CloudFormation-generated and changes when the Api stack is destroyed
and recreated; re-running `forge configure --webhook` re-syncs it, and `forge configure --check`
reports a URL or subscription mismatch. The secret survives a redeploy: pass the existing value
as `FORGE_GIT_WEBHOOK_SECRET` when re-provisioning. In PAT mode none of this can be automated
and the secret is printed once for manual entry.

### 6.3 Notifications

One SNS topic per stage (`<app>-<stage>-notifications`, ARN published at §1
`notifications-topic-arn`). Published on: terminal job state (`SUCCEEDED`, `FAILED` with
`error.code`, `CANCELLED`), a reviewer verdict, and `LOOP_EXHAUSTED`. The message body is JSON:
`{event, jobId, repo, branch, prUrl, outcomeStatus, costUsd, sessionCostUsd, durationSec,
summary}` with `summary` truncated to 500 characters; message attributes `event`, `jobId`,
`repo`, and `status` support subscription filter policies. Terminal-state publishing is driven
by the jobs table's DynamoDB stream (a notifier Lambda), so it fires however the job ended.
`forge run --notify <email|arn>` subscribes the target to the topic filtered to that job's
`jobId` (email subscriptions require the usual SNS confirmation). A Slack channel subscribes via
AWS Chatbot pointed at the same topic.

---

## 7. CLI

Python, installed from this repository with `pipx install ./cli`. Entry point `forge`. Resolves the API URL
from SSM (`/<app>/<stage>/api-url`) and signs every API call with SigV4, both using the caller's
AWS credentials — so there is nothing to configure beyond `AWS_PROFILE` and `--stage`, and
nothing to log in to.

```
forge run "Implement .kiro/specs/foo/tasks.md" \
      --harness claude|codex|kiro \
      --repo owner/name [--base main] [--spec .kiro/specs/foo] \
      [--model <id>] [--max-budget <usd>] [--resume] [--session-key <key>] [--no-pr] [--watch] \
      [--brief <name>] [--var key=value ...] [--notify <email|arn>]
forge review --pr <n> --repo owner/name [--harness claude] [--model <id>] [--rubric <path>]
forge status <jobId> [--json]  # one job, with progress; --json includes result.outcome
forge wait <jobId> [<jobId> ...] [--plan <planId>] [--timeout <sec>] [--json]
forge list [--status RUNNING] [--harness codex] [--limit 20] [--repo owner/name --open-prs]
forge logs <jobId> [--follow] [--verbose]  # --verbose shows truncated tool inputs (§2.3)
forge cancel <jobId>
forge harnesses                # what's deployed and credentialled
forge dashboard                # serve the dashboard on localhost (§8)
forge plan <file.yaml> [--dry-run]   # fan out independent jobs; prints a plan id
forge configure                # operator: provision credentials (§9)
forge configure --check [--repo owner/name]  # --repo probes the stored git credential against
                                             # that repo: read (ls-remote), write, PR permission
forge configure --webhook [--yes]            # provision (or --yes rotate) only the §6.2
                                             # webhookSecret, leaving the git credential intact
```

`forge plan` submits a file of independent jobs, giving each its **own** session key unless
the file names one, so a fan-out can never make a later `--resume` ambiguous (§6.1). The plan
id is a CLIENT-side grouping recorded under `$FORGE_HOME/plans/` — there is deliberately no
`planId` on the job record, because the jobs are independent and a local file answers "which
ids went together" without a contract field or an index. `forge list --plan <id>` re-reads it.

`forge wait` blocks until EVERY named job (and/or every job of `--plan`) is terminal, then
prints one status table — the fan-out companion to `forge status`. Exit 0 only when every job
`SUCCEEDED` with `needsAttention` false; any failure or attention flag exits 1; `--timeout`
exits 4 naming the stragglers. Polling starts at 5s and decays to 30s so a long wave does not
hammer the API.

`forge list` shows the outcome status (§4.5) as a column when present. `--open-prs` (requires
`--repo`) lists the repo's open `forge/*` PRs via `GET /prs` — the view that disambiguates a
refused `--resume` (§6.1).

`--harness` is required and validated against `GET /harnesses`. `--watch` tails events until a
terminal status and exits non-zero if the job failed, making it CI-usable.

`forge run --model <id>` on the claude harness pre-flights the model against Bedrock with the
submitter's own credentials (one 1-token Converse call) and refuses the submit on a Bedrock
*validation* answer — bad id, model not enabled, an account policy refusal such as a data
retention mode error — so those surface before a container is paid for. The check is strictly
best-effort in every other direction: missing `bedrock:InvokeModel`, throttling, or networking
never block a submit, because the gate must not be flakier than the thing it guards.

There is **no `forge login`**. Credentials come from the standard AWS chain, so when they are
absent or expired the CLI must say so actionably — naming `aws sso login --profile <profile>`
rather than reporting a bare 403.

---

## 8. Dashboard — served from localhost by the CLI

`forge dashboard` runs the dashboard on the operator's own machine. **Nothing is hosted on the
public internet**: there is no S3 site, no CloudFront, and no Cognito. Views are unchanged:

1. **Pipeline board** — jobs as cards grouped by status, auto-refresh. Harness badge, repo,
   elapsed time, progress bar from `progress.completedTasks/totalTasks`.
2. **Job detail** — event timeline, live log tail, linked PR, token/cost usage, artifact links.
3. **Insights** — jobs per day, success rate, median duration, cost by harness.

### 8.1 The local signing proxy

A browser cannot practically sign SigV4, and must never hold AWS credentials. So the local
server does both jobs: it serves the static bundle and proxies API calls, signing each one with
the operator's credentials.

| Route | Behaviour |
|---|---|
| `GET /` | `index.html` from the bundle shipped inside the CLI package |
| `GET /assets/*` | Static bundle assets |
| `GET /local-config` | `{stage, region, app, apiUrl}` — no secrets, so the SPA needs no build-time config |
| `ANY /api/*` | Path after `/api` is forwarded to the stage's API, SigV4-signed |

The bundle is **package data inside the CLI distribution**, not fetched at runtime. If it is
missing, the command fails with an instruction to run `npm run build` in `web/` rather than
starting a half-working server.

### 8.2 Local server security requirements

This server is an unauthenticated listener that holds AWS credentials and will sign anything it
accepts. Done carelessly it is strictly worse than the hosted dashboard it replaces, so these
are requirements, not suggestions:

1. **Bind `127.0.0.1` only.** Never `0.0.0.0`, never a LAN address, and no flag may change this.
   A `0.0.0.0` bind would let anyone on the same network drive the caller's AWS API as them.
2. **Require a per-launch token.** 32 bytes from `secrets.token_urlsafe`, minted per invocation
   and never written to disk. The CLI opens `http://127.0.0.1:<port>/?t=<token>`; the SPA reads
   it from the query string, keeps it **in memory only** (never `localStorage`/`sessionStorage`,
   which a later XSS or a shared browser profile could read), strips it from the visible URL, and
   sends it as `X-Forge-Local-Token` on every `/api` and `/local-config` request. Requests
   without a valid token get `403`. Compare with `secrets.compare_digest`.
3. **Validate the `Host` header** exactly against `127.0.0.1:<port>` or `localhost:<port>`.
   This is what defeats DNS rebinding, where a hostile page resolves its own domain to 127.0.0.1
   and reaches the proxy with a foreign `Host`.
4. **Reject a foreign `Origin`.** If an `Origin` header is present and is not this server's own
   origin, refuse. Emit no permissive CORS headers — in particular never
   `Access-Control-Allow-Origin: *`.
5. **Ephemeral port by default** (bind port 0 and report what the OS assigned), so nothing is
   predictable to a page guessing ports. `--port` may pin it for convenience.
6. **Forward a bounded allowlist of paths**, not arbitrary URLs: the proxy builds the upstream
   URL from the stage's discovered API base plus the request path, and refuses absolute URLs,
   `..` segments, or any path outside the §6 routes.
7. **Never log the token, the signed `Authorization` header, or AWS credentials.**

Read paths are the overwhelming majority; `POST /jobs/{id}/cancel` is the only mutation reachable
through the proxy, which bounds what a successful CSRF could achieve even if the token leaked.

---

## 9. Credential provisioning

CDK creates the git and harness secrets **empty**, with every credential-shaped key set to the
literal `REPLACE_ME` (§4.4). A deploy therefore succeeds while jobs are still unrunnable, so the
gap between "deployed" and "usable" needs to be visible rather than discovered when a job fails.

`forge configure` is the supported way to close it. It is an **operator** command, distinct from
ordinary platform use:

| | using the platform (`forge run` …) | `forge configure` |
|---|---|---|
| Authenticates | the caller, via their own AWS credentials (SigV4, §6) | the platform, to git and the model vendors |
| Audience | every user | an operator, once per account |
| IAM needed | the stage's user policy (`execute-api:Invoke` + SSM read) | write access to the stage's secrets and KMS key |
| Writes | nothing | Secrets Manager |

(There is no `forge login` — see §7. Users authenticate with the AWS credential chain, so the
only "login" anyone performs is `aws sso login`.)

For the git credential, **GitHub App mode (§4.4) is the preferred choice** and is what
`forge configure --git` offers first: the installation bounds which repositories are reachable at
all, the container mints per-job tokens scoped to a single repository that expire after an hour,
commits are attributed to the App's bot identity, and revocation is "uninstall the App"
(ADR-0008). A PAT remains fully supported as the legacy mode.

### 9.1 Rules

1. A secret value MUST NOT be accepted as a command-line argument — it would land in shell
   history and in `ps` output. Only an interactive no-echo prompt, `--from-env`, or stdin.
2. A secret value MUST NOT be printed back, logged, or included in an error message.
3. Writes MUST be idempotent and MUST NOT require the operator to know a secret's physical
   name; targets are discovered from SSM (§1).
4. A credential MUST be validated before it is stored, where validation is possible without
   consuming paid quota. Validation failure is a hard stop; `--no-validate` skips the network
   checks entirely for restricted environments.
5. The git token MUST be rejected — not merely warned about — if it carries a scope that would
   let it do more than push branches and open pull requests (security invariant 4, ADR-0005
   boundary 2). This is the one place that invariant is mechanically enforced rather than
   documented.

### 9.2 `--from-env` variable names

| Secret | Variable |
|---|---|
| Git token (PAT mode) | `FORGE_GIT_TOKEN` |
| Git App id (App mode) | `FORGE_GIT_APP_ID` |
| Git installation id (App mode) | `FORGE_GIT_INSTALLATION_ID` |
| Git App private key (App mode) | `FORGE_GIT_APP_PRIVATE_KEY_FILE` — a **file path** to the .pem, never the key itself |
| Git webhook secret | `FORGE_GIT_WEBHOOK_SECRET` |
| Codex | `FORGE_CODEX_API_KEY` |
| Kiro | `FORGE_KIRO_API_KEY` |

Setting all three `FORGE_GIT_APP_*` variables selects App mode (preferred); setting only some of
them is an error, not a silent fallback. The key travels as a file path because a multi-line PEM
in an environment variable is both shell-hostile and a temptation to `export` it visibly.

Git identity may also be supplied with `FORGE_GIT_USER_NAME`, `FORGE_GIT_USER_EMAIL`, and
`FORGE_GIT_PROVIDER`; all three fall back to the §4.4 defaults.

### 9.3 Configured state is advertised with a tag, never by reading the value

After a successful write, `forge configure` tags the secret:

```
forge:credential-state = configured
```

`GET /harnesses` reports a `configured` boolean per harness derived **from that tag**, read with
`secretsmanager:DescribeSecret`. The API deliberately has no `GetSecretValue` on these secrets:
it is internet-facing, and letting it read a vendor API key to answer a readiness question would
trade a real security boundary for a cosmetic one.

The consequence is that `configured` is **advisory**. It reflects "someone ran `forge configure`",
not "the value in there works right now" — a credential rotated by hand in the console will not
update the tag. The authoritative check is `forge configure --check`, which runs with the
operator's credentials and inspects the actual values. Treat the API's flag as a fast-fail hint
at submission time and the CLI's as the source of truth.

A harness with `needs_api_key == false` (currently only `claude`, which authenticates to Bedrock
with its runtime role) always reports `configured: true`: it has no secret to populate.

## 10. Security invariants

These are not negotiable and tests assert them:

1. No secret values in the container's runtime definition, CDK code, or the image — Secrets
   Manager only, by ARN (§4.3). A harness that needs an API key (codex, kiro) has it fetched
   from Secrets Manager at job start and placed in the harness subprocess environment only; the
   value is never baked into the image, the CDK, or the runtime definition.
2. One IAM role per harness runtime, least privilege. The Claude runtime gets
   `bedrock:InvokeModel`; the Codex and Kiro runtimes do NOT.
3. Every runtime has an inbound authorizer, and every API route is IAM-authorized. The only
   unauthenticated listener in the system is the localhost dashboard server, which is therefore
   bound to `127.0.0.1`, token-gated, and `Host`/`Origin`-checked (§8.2).
4. The job's git token is scoped to push branches and open PRs — never to force-push or merge
   to the default branch.
   The GitHub App private key (or PAT) is never readable from inside a job: no harness runtime
   role holds a grant on the git secret; the container obtains a credential bound to its live
   job and repository from the stage's broker Lambda (§4.4, ADR-0011).
5. Agent runtimes never receive credentials for the production account of the target app. The
   target AWS account for any deploy the agent performs is a separate sandbox account.
6. S3 buckets: public access blocked, SSE-KMS, TLS-only bucket policy.
7. CloudWatch log groups: KMS-encrypted, explicit retention (never infinite).
8. Prompts and harness output may contain source code — artifacts are confidential. The bucket
   is private (invariant 6); object reads are limited to the read Lambda, which mints
   short-lived presigned links only on request (§6), and to each harness runtime session over
   **its own** `jobs/<jobId>/` prefix (the runtime session id is the job id and the role is
   conditioned on `aws:AgentCoreRuntimeSourceSid`, ADR-0012) plus its harness's shared
   `sessions/<harness>/*` and `caches/<harness>/*` prefixes. DynamoDB access is likewise
   confined to the session's own `JOB#<jobId>` items; the three cross-job reads the runner
   needs go through the read-only job lookup Lambda, bound to the caller's repository. There
   is no per-submitter read scoping on the API: any caller it authorizes can read any job's
   record and artifacts.
9. No AWS credential ever reaches a browser. The dashboard holds only a per-launch local token,
   in memory; signing happens in the local process (§8.2, ADR-0006).
10. Forge produces changes and verdicts; it never merges a pull request and never deploys (§0).
    It holds GitHub credentials only — no AWS credentials for any target product's accounts.
