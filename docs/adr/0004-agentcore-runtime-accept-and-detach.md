# ADR-0004 — AgentCore Runtime as the executor, with accept-and-detach invocation

- Status: accepted
- Date: 2026-10-23

## Context

Jobs are long-running autonomous development tasks: clone a repository, run a coding harness for
tens of minutes to hours, push a branch, open a pull request. We need a compute primitive that
runs an ARM64 container per job, scales to zero, isolates jobs from each other, and is
provisionable by CDK into any account.

AgentCore Runtime was selected by the product owner over ECS Fargate. Verified against the live
APIs and the service quotas on 2026-10-23, it has one characteristic that dominates the design:

| Property | Value |
|---|---|
| `InvokeAgentRuntime` synchronous request timeout | **15 minutes, not adjustable** |
| Asynchronous job maximum duration | 8 hours |
| Session idle timeout | 15 min default, configurable (`idleRuntimeSessionTimeout`) |
| Session maximum lifetime | 8 h on microVMs (`maxLifetime`), 14 days on capacity providers |
| Max hardware per session | 2 vCPU / 8 GB, not adjustable |
| Max image size | 2 GB |
| Architecture | Linux arm64 only — an x86 image does not start |

A job routinely outlives the 15-minute request timeout. So the naive shape — invoke the runtime
and stream until the harness finishes — cannot work.

## Decision

**Executor:** AgentCore Runtime, HTTP protocol, one runtime per harness (ADR-0002), provisioned
with the stable `aws_cdk.aws_bedrockagentcore.Runtime` L2 (requires `aws-cdk-lib>=2.274.0`).
Images are built from local Dockerfiles via `AgentRuntimeArtifact.from_asset(..., platform=LINUX_ARM64)`,
so there are no ECR repositories to manage and no separate build pipeline.

**Invocation: accept-and-detach.** `POST /invocations` validates the job, starts it on a
background thread, and returns `202` within seconds. The work continues after the response is
sent. `GET /ping` returns `HealthyBusy` for as long as any job is in flight, which is what keeps
AgentCore from reclaiming the session; it returns `Healthy` only when idle.

**Status channel: DynamoDB, not the HTTP response.** The container writes status transitions and
progress events directly to the jobs table. The CLI and dashboard read that table through the
API. Nobody holds a connection to a runtime.

**Cancellation:** `bedrock-agentcore:StopRuntimeSession` on the job's session id, plus a
`CANCEL_REQUESTED` event the container polls so it can stop cleanly and record a reason.

## Rationale

1. **It is the only shape that fits the timeout.** There is no `InvokeAgentRuntimeAsync` and no
   service-side task-status API. The documented pattern for work exceeding 15 minutes is exactly
   this: return promptly, keep working, report `HealthyBusy`, and persist results outside the
   session.
2. **Decoupling status from the connection makes the system honest.** Because DynamoDB is the
   authoritative record, a job's state is correct whether the submitter is watching, has
   disconnected, or never looked. That is a prerequisite for the product-owner dashboard being
   trustworthy rather than a view of whoever happens to be connected.
3. **Session results are not durable, so they are not relied on.** Anything held only in a
   session's memory dies with the session. Pushing a branch, writing DynamoDB, and uploading
   artifacts all happen before the job reports success.
4. **The L2 removes the usual AgentCore friction.** `from_asset` handles image build and push;
   `grant_invoke` writes the dispatcher's IAM; `metric_*` helpers expose invocation, throttle,
   error, latency and session metrics; `application_log_group` exposes logs. No custom resources
   and no L1 escape hatches are needed for this design.

## Consequences

- **`/ping` is load-bearing.** If it stops answering, or answers `Healthy` while work is in
  flight, AgentCore kills the job at the 15-minute mark. The job therefore never runs on the
  request path, and `JobTracker` counts active jobs rather than holding a boolean so a second
  job on a warm session cannot make the first one's session look idle.
- **`timeOfLastUpdate` changes only on an idle↔busy transition.** Advancing it on every ping
  would prevent the idle timeout from ever firing and leak sessions until the account's active-
  session quota (5,000 in us-east-1/us-west-2, 2,500 elsewhere) is exhausted.
- **SIGTERM is handled.** The container stops accepting work and gives an in-flight job a
  bounded window to record its own terminal status, so a reclaimed session does not leave a job
  stuck in `RUNNING` with no explanation.
- **2 vCPU / 8 GB is a hard ceiling.** A job whose build does not fit must be split; there is no
  larger instance size to escalate to on microVMs.
- **Images must stay under 2 GB and cold start scales with size.** This is a second, independent
  reason not to put all three harnesses in one image (ADR-0002 rationale 3).
- **Session creation is capped at 25 TPS** (adjustable) and the data plane at 1,000 TPS. Fine
  for a development pipeline; worth knowing before wiring a burst source to it.
- **Dispatch is at-most-once.** The dispatcher claims a job with a conditional write from
  `PENDING` to `DISPATCHING`, so a duplicate event delivery cannot start the same job twice.

## Alternatives rejected

- **ECS Fargate run-task per job.** Technically the better fit for batch-shaped work — no
  15-minute timeout to design around, full L2 support, larger task sizes — and it was the
  original recommendation. Rejected by the product owner in favour of consolidating on AgentCore,
  which the product's own agents already use. The container contract is deliberately kept thin
  (`/ping` + `/invocations` + a `JobRunner` that knows nothing about AgentCore), so the executor
  remains swappable if that trade-off is revisited.
- **Streaming to completion with `accept: text/event-stream`.** Streaming has a 60-minute
  ceiling, still below a long job, and it would make job status depend on an open connection.
- **Step Functions `waitForTaskToken` wrapping the invoke.** A documented pattern and a
  reasonable alternative, but it adds a state machine whose only job is to wait for a signal
  that DynamoDB already records. Worth adopting if jobs later need multi-step orchestration
  (e.g. fan-out across repositories), not for a single job.
- **`FilesystemConfigurations` with `SessionStorage` for the workspace.** Gives a real mounted
  filesystem, but caps at 1 GB per session — too small for a repository plus `node_modules` —
  and is L1-only in the current L2. The container's own filesystem plus git-as-truth (ADR-0003)
  covers the need.
- **Capacity providers for 14-day sessions.** Unnecessary: an 8-hour ceiling is well beyond any
  single reviewable unit of work, and a job that wants 14 hours is a job that should have been
  split.
