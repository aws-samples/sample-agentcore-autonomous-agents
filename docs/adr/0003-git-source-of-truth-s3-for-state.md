# ADR-0003 — Git is the source of truth; S3 holds session state, caches, and artifacts

- Status: accepted
- Date: 2026-10-23

## Context

AgentCore Runtime containers have an ephemeral filesystem: nothing written during a job
survives it. Autonomous development jobs need a workspace, and we want follow-up jobs to build
on earlier context rather than starting cold. A naive reading — "use S3 as the storage layer" —
would mount or sync S3 as the working directory.

## Decision

Partition persistence by what each store is good at:

- **Git (remote) is the source of truth for code.** Every job clones at start and pushes a work
  branch at end. A job's only durable code output is a branch and a pull request.
- **S3 holds everything that is not code**: harness session state for resumption, dependency
  caches, raw harness transcripts, diffs, and logs.
- **DynamoDB holds job status and the event log** (see `docs/CONTRACT.md` §2).

S3 is never the live working directory.

## Rationale

1. **S3 is not a filesystem.** Git operations, build tools, and anything using rename,
   file locks, symlinks, or partial writes behave badly over an object store, including through
   Mountpoint-S3 (no atomic rename, limited write semantics). A git workspace is exactly the
   workload that exercises those semantics hardest.
2. **`git clone` already is the restore path.** Restoring a workspace snapshot from S3 buys
   nothing over cloning the authoritative remote, and introduces a way for the snapshot to drift
   from the branch the PR targets.
3. **Review is the control point.** Forcing every job's output through a branch and PR means an
   autonomous agent cannot produce an un-reviewed change, which is the safety property we
   actually want (invariant 4/5 of the contract).
4. **Session state is where ephemerality genuinely hurts, and it is small.** Checkpointing the
   harness's own session directory to `s3://.../sessions/<harness>/<sessionKey>/` and restoring
   it on `--resume` preserves accumulated context across jobs at kilobytes-to-megabytes cost,
   which is a good fit for object storage.
5. **Caches make cold starts survivable.** Dependency restoration from
   `s3://.../caches/<harness>/<repoHash>/` turns a multi-minute cold install into a download,
   and a corrupt or stale cache is always recoverable by deleting the object — it is never
   load-bearing for correctness.

## Consequences

- The container's job lifecycle is fixed: restore caches and session state → clone repo →
  run harness → push branch → open PR → upload artifacts → checkpoint session state.
- Jobs are idempotent at the branch level: a retried job targets the same `workBranch` and
  force-updates only that branch, never a shared one.
- Artifacts (`harness.jsonl`, `diff.patch`) are retained independently of the
  repository, so a failed job that pushed nothing is still fully diagnosable.
- Cache and session objects are expendable. Lifecycle rules expire caches at 30 days; a missing
  cache degrades speed only.
- Any job needing a workspace larger than the container's ephemeral disk must be split. This is
  an accepted limit, not a workaround.

## Alternatives rejected

- **Mountpoint-S3 as the workspace.** Rejected: POSIX semantics required by git and build tools
  are not met.
- **EFS as the workspace.** Workable technically, but requires VPC plumbing in every account,
  costs money while idle, and reintroduces durable mutable state that can drift from git — the
  very thing git-as-truth avoids.
- **Snapshotting the whole workspace to S3 after each job.** Rejected: large, slow, and
  encourages jobs whose output is a snapshot rather than a reviewable commit.
