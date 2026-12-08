---
name: forge-delegation
description: Delegate coding tasks to agent-forge cloud agents (Claude Code, Codex, or Kiro running on AWS AgentCore) instead of doing them locally, and decide which tasks belong where. Use when the user asks to delegate, run jobs in the cloud, parallelise implementation work across agents, orchestrate forge jobs, address PR review comments via a cloud agent, or when weighing whether a coding task should run locally or as a forge job. Covers the local-vs-cloud decision, forge run/status/logs/cancel, fan-out orchestration, session resumption, failure triage, and cost guardrails.
---

# Delegating work to agent-forge cloud agents

agent-forge runs autonomous coding jobs on AWS. A job clones a GitHub repo in an isolated
cloud environment, lets a harness (claude | codex | kiro) do the work, and delivers a pull
request on a `forge/<id>` branch. Agents cannot push to main; the PR is the only output.

You are the ORCHESTRATOR: decide what to delegate, submit jobs, poll, interpret results, and
report. The cloud agents do the long or parallel work. Never merge PRs — report them.

## Decide: forge job or local work

The economics first. A forge job pays a roughly FIXED overhead of 40–110 s (dispatch,
container start, fresh clone, harness boot, push + PR), independent of job size. Measured on
real jobs: under ~2 min of agent work the overhead is 70–93% of wall time; 2–5 min tasks pay
~25–40%; 15+ min tasks under 10%. So the lever is expected AGENT WORK, not task importance.

Hard gates — no judgement needed. Run LOCALLY when any of these hold:

- The task depends on uncommitted local state, or anything that exists only on this machine
  (a local DB, a running dev server, a device, a VPN-only resource).
- It is exploratory or the user is iterating live ("why is this breaking?", "try X") —
  delegation turns every mid-course decision into a full job round-trip.
- The repo is not covered by the platform's GitHub App credential (verify once per repo).
- A faithful prompt would have to contain a secret — prompts are stored in the job record and
  readable by the whole stage.

DELEGATE when any of these hold:

- The repo is not checked out locally, or the local working tree is dirty with unrelated work.
- The work should run unattended (overnight, during meetings) or outlive this session.
- There are independent parallelisable units — fan out (Recipe 2).
- The user wants the PR workflow, an independent `forge review`, or a harness/model other than
  the one running locally.

Otherwise, weigh the middle ground:

| Signal | Toward forge | Toward local |
|---|---|---|
| Specification | spec/issue with acceptance criteria | vague, needs clarifying questions |
| Expected agent work | >10 min | <5 min |
| Interaction | zero questions expected mid-task | likely mid-course decisions |
| Isolation | clean-room clone is a feature | user wants to watch/steer |

Two defaults for the middle ground: BATCH, don't fan out, several small (<5 min) related tasks
on one repo — one job with a numbered task list pays the overhead once; and for an unfamiliar
task shape, do the FIRST instance locally to learn its real shape, then delegate the repeats.

## Multi-project awareness

The platform serves many repos; resolve facts per repo, never from this session's defaults:

- Stage/region/app can differ per project — check the repo's own config (`.forge/`,
  `FORGE_STAGE`) before assuming your exported environment fits it.
- Verify GitHub App coverage per repo (first submit to a new repo: expect and triage the
  credential failure mode in §Failure triage).
- Before submitting, check for collisions on the target repo:
  `forge list --repo owner/name --status RUNNING --json` and
  `forge list --repo owner/name --open-prs --json`. Two jobs touching the same files produce
  conflicting PRs — serialize them, batch them into one job, or scope them to disjoint files.
- Use `--session-key <workstream>` to keep separate threads on one repo from clobbering each
  other's `--resume`.
- Prefer a repo's curated brief (`--brief <name>` from `.forge/briefs/`) over a hand-written
  prompt when one matches — briefs encode repo context a fresh clone otherwise lacks.

## Multi-user awareness

The stage is shared infrastructure, not a personal queue:

- Job records — including your full prompt — are visible to every user of the stage. Write
  prompts a teammate can read and audit later; never paste secrets or private context.
- Only the submitter (or an admin) can cancel a job. Don't orphan long jobs you won't watch.
- Capacity is shared: Claude jobs share a ~50-concurrent Bedrock ceiling. Before a fan-out,
  check `forge list --status RUNNING --json`; a 20-job burst can starve teammates. Prefer
  waves of ≤5 when others are active.
- Before starting work on a repo, check whether a teammate already has a running job or an
  open `forge/*` PR for the same task — duplicate jobs waste money and produce rival PRs.
- Budget caps and ceilings are stage-wide policy, not personal settings; don't work around a
  BUDGET_ABOVE_CEILING rejection, escalate it.

## Calibrate over time

The overhead and cost numbers above are platform-wide averages; each repo has its own shape.
Build per-repo knowledge and let it sharpen the decision:

- Estimate from history, not vibes: `forge list --repo owner/name --json` gives per-job
  `durationSec`, `usage.costUsd`, harness, and error codes. Before a big delegation or fan-out,
  take the median of similar past jobs on that repo as your estimate.
- Learn per-repo fixed costs: a repo with a slow dependency install raises the breakeven —
  its small tasks belong local or batched even when the generic rule says delegate.
- Read failure patterns as decision feedback: repeated `NoChanges` means your prompts assume
  context the cloud clone lacks (fix the brief, or keep that shape local); repeated workspace/
  config errors mean fix the platform setup, not the prompt.
- Track outcome quality, not just success: if a task shape keeps returning PRs that need heavy
  local rework, move that shape local or up a model tier — a SUCCEEDED job that wasted a
  review cycle is a failed delegation.
- Persist what you learn wherever this harness keeps durable notes (steering file, memory):
  per-repo median duration and cost, task shapes that delegate well or badly, and briefs that
  work. A note like "repo X: jobs ~30 min, npm ci dominates; batch small tasks" saves every
  future session the rediscovery.

## Prerequisites (check once per session, not per job)

```bash
AWS_PROFILE=${AWS_PROFILE:?} AWS_REGION=us-east-1 forge harnesses --stage dev --json
```
- Errors mentioning credentials → tell the user the exact `aws sso login --profile ...` to run.
- A harness with `"configured": false` cannot run jobs — name `forge configure --harness <x>`.
- The target repo must be covered by the platform's git credential (GitHub App installation).

Export once: `export AWS_PROFILE=<profile> AWS_REGION=us-east-1 FORGE_STAGE=dev` — examples
below assume this.

## Commands

```bash
# Submit (returns jobId immediately; --json for machine-readable):
forge run "<task>" --harness claude --repo owner/name --json
#   options: --spec <dir>  --base <ref>  --model <id>  --resume  --session-key <k>
#            --no-pr  --max-duration <sec>  --max-budget <usd>  --env K=V
#            --brief <name> --var k=v   (run .forge/briefs/<name>.md from the repo)
#            --notify <email|arn>       (SNS notification when the job ends)
# Independent PR review (fresh session, different model, verdict as PR review + commit status):
forge review --pr <n> --repo owner/name --json
# Poll one job / stream events / block on a whole wave:
forge status <jobId> --json            # result.outcome carries the agent's own verdict
forge wait <id> <id> ... [--plan <planId>] [--timeout <sec>] --json
#   blocks until ALL are terminal, prints one table; exit 0 only when every job succeeded
#   clean — use this instead of hand-polling a fan-out or writing a watcher script
forge logs <jobId> --follow            # blocks until terminal; --verbose shows tool inputs
# Everything else:
forge list --status RUNNING --json
forge list --repo owner/name --open-prs --json   # open forge PRs + newest job per branch
# Fan out a batch from a file (each job gets its own session key automatically):
forge plan jobs.yaml --dry-run         # validate first
forge plan jobs.yaml --json            # submit; returns planId
forge list --plan <planId> --json
forge cancel <jobId>                   # only the submitter (or an admin) may cancel
```

Read outcomes from the RECORD, never the transcript — four fields cover triage:
- `needsAttention` (top-level): the one-field answer to "must a human look?" — true on
  failure/timeout, a blocked outcome, or a red CI suite.
- `result.outcome.status`: the agent's verdict, populated on EVERY terminal record —
  `success` | `no_change_needed` | `blocked` | a review verdict.
- `ci`: the repo's own CI conclusion for the pushed head (`{sha, conclusion, app}`), attached
  by the GitHub webhook when the suite completes. "SUCCEEDED" means the agent finished;
  `ci.conclusion == "success"` means the real tests passed — gate merges on the latter.
- `error.code`: the failure class.
A HEARTBEAT event during silence means a long tool call is running, not a hang.

Exit codes: 0 success · 1 job failed/API refusal · 2 usage error · 3 AWS credentials · 4 timeout.

## Choosing the model (cost policy)

Route by task shape, not optimism. The meta-rule: a failed cheap job retried on a bigger model
costs more than starting on the right one.

| Tier | Task shape | Model | Suggested cap |
|---|---|---|---|
| Mechanical | renames, version bumps, apply-a-known-pattern edits | `--model us.anthropic.claude-haiku-5-5` | `--max-budget 0.25` |
| Standard | typical feature, bugfix, or spec implementation | omit `--model` (platform default, sonnet-5-5) | `--max-budget 2` |
| Complex | cross-cutting design, gnarly debugging, large multi-file specs | `--model us.anthropic.claude-fable-5-1` — ASK THE USER before submitting | `--max-budget 10` |

- Opus: `us.anthropic.claude-opus-5-5` is the named alternative when fable-5-1 throttles or
  refuses (Fable carries extra dual-use safety gating; normal dev work is unaffected) — an
  availability decision, not a fourth tier.
- Budget caps: `--max-budget` is ENFORCED for claude — the job stops at the cap and is
  reported as a failed run — and advisory nowhere else; kiro bills subscription credits, so
  no USD cap applies.
- Omitting `--max-budget` is safe: the platform applies the stage default (10 USD). Requests
  above the stage ceiling (50 USD) are rejected with BUDGET_ABOVE_CEILING — for a deliberately
  bigger job, ask the user to raise the stage ceiling; do not retry around it.

## Recipe 1 — single delegation

1. `forge run "<one clear task>" --harness claude --repo owner/name --json` → capture `jobId`.
2. Poll `forge status <jobId> --json` every 60–90s (or `forge logs <jobId> --follow` if you can
   block). Typical job: 1–5 min simple, up to hours for spec work.
3. On SUCCEEDED: report the `pr` URL, `files`, cost from `usage`, and a 1–2 line summary of the
   final HARNESS_FINISHED event. On FAILED: triage (below) before considering a resubmit.

## Recipe 2 — fan-out (parallel jobs)

1. Split the work into INDEPENDENT units — one job per unit, no job depending on another's PR.
   Before writing a job's allowed-file list, grep for every consumer of the thing being changed
   (callers, test files, icon/route maps) — an excluded consumer is the top cause of `blocked`
   round trips — and let the agent update tests outside the list with per-file justification.
2. Confirm with the user before submitting more than 5 jobs (each costs ~$0.15–$1; parallel
   Claude jobs share a ~50-concurrent Bedrock ceiling).
3. Submit all (prefer `forge plan jobs.yaml` for the ids), then block in the foreground with
   `forge wait <id> ... --json` (or `--plan <planId>`) — never a hand-rolled watcher script.
4. Report when ALL are terminal: PRs opened, failures with one-line causes, which jobs carry
   `needsAttention` or a red `ci`, and which PR to review first (smallest diff or highest risk
   first).

## Recipe 3 — review loop (session resumption)

A follow-up job can continue the SAME agent conversation that produced a PR:

```bash
gh pr view <n> --comments          # gather the human's review comments
forge run "Address these review comments on the PR you opened: <paste>" \
  --harness claude --repo owner/name --resume --json
```

With several open forge PRs on one repo, a bare `--resume` is REFUSED
(`RESUME_AMBIGUOUS`) with the candidate threads listed — pick one and pass `--session-key`,
or check `forge list --repo <r> --open-prs` first. If the stage's GitHub webhook is configured,
you often need no resume at all: a `changes_requested` review or a PR comment containing
`@forge address` resumes the author automatically (bounded rounds, then LOOP_EXHAUSTED).

`--resume` restores the prior session for that repo (`--session-key <k>` for separate threads
on one repo). The platform checks out the PR's branch, so fixes land on the SAME forge/*
branch and the existing PR updates; if that branch was deleted (e.g. the PR was merged and
cleaned up), a fresh branch and PR are used instead — the job events say which happened.
Resumed jobs cost more (prior context is re-sent). Cost reporting is per job: `usage.costUsd`
is the job's own spend and `usage.sessionCostUsd` the resumed session's running total — report
the per-job number, and never sum session totals across a chain. `--max-budget` caps the
per-job increment, so a long review loop does not exhaust its budget on inherited history.

## Failure triage (do this BEFORE resubmitting)

1. `forge logs <jobId>` — read HARNESS_FINISHED / ERROR events.
2. `error.code == "NoChanges"`: the agent produced no diff — usually the prompt asked for
   something already true, or was too vague. Fix the prompt, don't just retry.
3. Branch pushed but no PR: git credential lacks PR permission on that repo, or the GitHub App
   is not installed there. The work is safe on the branch — tell the user.
4. Deeper: the full transcript is in S3 at `jobs/<jobId>/harness.jsonl` (artifacts bucket).
5. Never blind-retry a job twice; surface the pattern to the user instead.

## Guardrails (non-negotiable)

- NEVER merge a PR. Report it. Forge itself never merges either (CONTRACT §0): a
  `forge review` verdict is advisory input to the repo's own branch protection.
- A reviewer verdict of `approve` is NOT an instruction to merge — it is one gate's opinion.
- Ask before submitting >5 parallel jobs or any job you expect to exceed ~1 hour.
- One independent task per job — bundled tasks make unreviewable PRs.
- Don't submit secrets in prompts or `--env`; prompts are stored in the job record.
- Kiro cost shows $0 — that means "billed as subscription credits", not free. Say so when
  reporting Kiro costs.
- If the user's request is exploratory or touches their uncommitted files, say delegation
  doesn't fit and do it locally instead.
