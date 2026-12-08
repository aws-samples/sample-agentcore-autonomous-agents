# ADR-0012 — One job, one blast radius: session-scoped IAM and the job attestation

- Status: accepted (2026-11-13)
- Builds on: ADR-0002 (one runtime per harness), ADR-0011 (git credential broker)
- Threat model: T003, T004, T005 (M018); tightens T001's residual
  (`Tnnn` are threats and `Mnnn` mitigations in the author's threat model for this sample, which
  is maintained outside the repository; the IDs are stable cross-references, nothing more.)

## Context

ADR-0002 gives each harness one AgentCore runtime and one execution role, and ADR-0011 took
the GitHub App key out of that role's reach. What remained (T003/T004) is that the role was
scoped to the *harness*, not the *job*: a prompt-injected job on the claude runtime could
read every job's transcript under `jobs/*` and rewrite any `JOB#<id>` record, including the
`status`/`repo` fields the broker now trusts. And because the runtime roles are shared, the
broker could bind a token only to "a job that is currently running", not to the caller's own
job.

AgentCore Runtime (platform V2) adds two context keys to every session's credentials:
`aws:AgentCoreRuntimeSourceSid` (the `runtimeSessionId`) and `aws:AgentCoreRuntimeSourceArn`.
They can be used as IAM policy variables, so one role policy can confine each session to
resources named after its own session id. Two facts shape the design:

- A policy variable cannot take a substring, so the session id has to *be* the key material.
- The keys are present only in credentials loaded after the session starts; a client created
  at import time (before the microVM snapshot) carries credentials without them.

The runner also legitimately reads records of *other* jobs: the prior job of a resumed chain,
the newest job on a PR's branch (review), and the newest job with a PR on the repository
(resume recovery). A `dynamodb:LeadingKeys` condition would deny those.

## Decision

1. **The runtime session id is the job id.** The dispatcher passes the job UUID as
   `runtimeSessionId` (36 chars, inside AgentCore's 33–256 window and charset). The earlier
   `forge-<jobId>-<uuid>` form gave a retried dispatch a fresh session; a retry now reattaches,
   which is acceptable because the dispatcher's only retry is for an invoke that never started
   a session.
2. **The runtime role is confined to its session's job** (`-c sessionScopedIam`, default on):
   DynamoDB `JobRecordAccess` carries `ForAllValues:StringEquals dynamodb:LeadingKeys =
   JOB#${aws:AgentCoreRuntimeSourceSid}` and loses the index resources; S3 object access and
   `ListBucket` for job artifacts are `jobs/${aws:AgentCoreRuntimeSourceSid}/*`. The
   `sessions/<harness>/` and `caches/<harness>/` prefixes stay harness-wide: a chain of jobs
   shares them by design (CONTRACT §3).
3. **The container builds every AWS client from a fresh `boto3.Session()` inside the
   invocation** (`server._build_runner`), so the clients hold the session's own credentials.
4. **A job lookup Lambda (`<app>-<stage>-job-lookup`) serves the three cross-job reads**,
   read-only (`GetItem` on the table, `Query` on `gsi2`), and confines every answer to the
   caller's own repository as read from the caller's META record. A job cannot learn about
   jobs on repositories it was not given; a foreign job id answers as "no such job".
5. **Every platform call carries a job attestation.** At job start the runner writes an empty
   object at `jobs/<jobId>/.attest/<nonce>` (32 random bytes, URL-safe). Only the session whose
   id is `jobId` may write under that prefix, so the broker and the lookup prove the caller
   holds *that* job's credentials with one `HeadObject`. The Lambdas' roles may read
   `jobs/*/.attest/*` and nothing else under `jobs/`. The read API never links dot-prefixed
   names. With `sessionScopedIam=false` the Lambdas stop demanding it (it would prove nothing).
6. **The resume cascade verifies chain ownership (T005).** A branch named by the session
   manifest (which lives in the shared `sessions/` prefix) is continued only if the newest job
   on that branch shares this job's session key; a prior job named by the manifest lends its
   branch only if its own session key matches.

## Consequences

- A hijacked job now reaches: its own `JOB#` items, its own `jobs/<id>/` prefix, the shared
  session/cache tarballs of its harness, its own vendor key, and — through the broker — a
  one-hour token for its own repository. T001's residual drops from "another running job's
  repository" to "this job's repository", which is what the job legitimately holds anyway.
- The session/cache prefixes remain the one cross-job surface (T004 residual): a job can read
  or overwrite another chain's conversation tarball on the same harness. Moving manifests
  under `jobs/<id>/` would close it at the cost of the resume design; left as a follow-up.
- Two Lambdas sit on the job's path (broker, lookup). Each is one `GetItem`/`HeadObject` plus
  the work; the lookup is best effort from the runner's view (a refusal degrades to the
  pre-cascade fallback exactly as a failed DynamoDB read did).
- `forge-sandbox-creds` and the harness subprocess load credentials themselves after the
  session starts, so they are session-scoped too, with no code change.
- Operators see one new context flag and one new Lambda per stage. The escape hatch exists
  because a wrong IAM condition denies every job and shows only at runtime.

## Alternatives rejected

- **One execution role per job.** AgentCore binds the role to the runtime, not the session;
  and IAM role creation per job would be a control-plane write on the job path.
- **Keep direct `gsi2` queries by granting `Query` on the index unconditionally.** The index
  projects the full META item, so that would hand back exactly the cross-job read T004 names.
- **Trust the Lambda's caller identity instead of an attestation.** A Lambda invocation does
  not carry the invoker's session context keys; `sts:GetCallerIdentity` from inside the
  function reports the function's own role.
