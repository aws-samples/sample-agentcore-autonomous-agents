# ADR-0009 — The sandbox account, implemented: an sts:AssumeRole gate, a helper, and a sweep

- Status: accepted
- Date: 2026-10-27

## Context

ADR-0005 boundary 3 drew the line — "any AWS account an agent deploys into is a separate
sandbox, selected by the `sandboxAccount` context value" — but until now nothing consumed that
context value. The boundary was documentation. ADR-0007 deferred every AWS-API-facing capability
to "when the sandbox account exists", which makes this the ADR that decides what *existing*
means: what the platform account grants, what the sandbox account contains, and how an agent
actually gets from one to the other.

The sandbox account itself may not exist yet when this ships, so everything must be
account-agnostic and inert: with no `sandboxAccount` context, nothing changes at all.

## Decision

The boundary is **one `sts:AssumeRole` edge**, enforced by IAM on both sides:

1. **Platform side** (`infra/constructs/harness_runtime.py`): when `sandboxAccount` is set, each
   harness execution role gains exactly one statement — `sts:AssumeRole` on
   `arn:aws:iam::<sandboxAccount>:role/<app>-<stage>-sandbox-agent` — and the container env
   gains `FORGE_SANDBOX_ROLE_ARN` carrying that ARN (empty otherwise; CONTRACT §4.3). When
   unset, no statement exists and the deployment is byte-for-byte what it was before.
2. **Sandbox side** (`sandbox/`, a standalone CDK app deployed INTO the sandbox account): the
   `<app>-<stage>-sandbox-agent` role trusts exactly the three platform harness roles, carries
   `PowerUserAccess` plus an explicit deny on IAM/Organizations/account mutation (carve-out:
   `iam:PassRole` scoped to agent and CDK bootstrap roles, `iam:Get*`/`iam:List*`), a monthly
   budget, and a nightly 04:00 UTC sweep that deletes `agenttest-*` CloudFormation stacks older
   than `cleanupAfterHours` (default 24 h).
3. **In the container**: `forge-sandbox-creds`, a POSIX sh helper baked into all three images,
   assumes the role with the forge venv's boto3 (session name `forge-job`, 1 h) and prints
   `export AWS_*=` lines, so a job runs `eval "$(forge-sandbox-creds)"` and then uses any
   standard AWS tooling. With no sandbox configured it prints "no sandbox configured for this
   stage" to stderr and exits 1 — it never falls back to the runtime role's own credentials.
4. **Steering**: the generated `AGENTS.md` gains a "Testing your work" section; its real-AWS
   tier renders only when `FORGE_SANDBOX_ROLE_ARN` is non-empty, and instructs: sandbox only,
   `agenttest-` prefix on every stack, destroy what you created, everything is swept nightly.

## Rationale

1. **A role assumption is a boundary IAM enforces from both ends.** The platform role can reach
   exactly one ARN; the sandbox role trusts exactly three. Neither side can widen it alone, and
   neither side's compromise widens it: a confused agent in the platform account holds
   `sts:AssumeRole` on one role in one disposable account, nothing else (ADR-0005 rationale 3).
2. **The helper exists because the images have boto3 and node, but no AWS CLI.** The AWS CLI
   was deliberately never installed (≈100 MB against AgentCore's 2 GB ceiling, and ADR-0007's
   point that polished ambient-credential tooling is an invitation). The forge venv's boto3 is
   already in every image, so a 40-line sh wrapper is the whole cost of making assume-role a
   one-liner for an agent — and its stdout discipline (exports only, diagnostics to stderr)
   keeps credential values out of archived transcripts except where the agent itself evals them.
3. **`agenttest-` plus a nightly sweep is what makes "disposable" mechanical.** Agents are
   instructed to clean up, but an agent that crashed or was cancelled mid-verify leaves its
   stack behind. A name prefix gives the sweeper (and a human auditing the account) an exact,
   cheap predicate; the cron makes retention a property of the account rather than of agent
   cooperation.
4. **PowerUserAccess-with-IAM-deny is acceptable *because the account is the boundary*.** Inside
   the sandbox the agent is supposed to be able to build anything, so least-privilege-per-job is
   both impossible to predict and pointless to maintain. The deny wall protects the account's
   skeleton (its own roles, the trust edge back to the platform, Organization membership); via
   CDK's cfn-exec role an agent can still mint service roles for its stacks, which is accepted
   and recorded: a role created inside a disposable account with no external trust widens
   nothing (ADR-0005 boundary 3). The real limits are the account wall, the 1-hour session, the
   budget, and the sweep.

## Consequences

- Activation is two deploys with no code change: `sandbox/app.py` into the sandbox account, then
  the platform runtime redeployed with `-c sandboxAccount=...` (runbook: `sandbox/README.md`).
  Until both happen, `forge-sandbox-creds` fails closed with a readable message.
- **ADR-0007's mooted hardening — stripping the ambient AWS env from the Codex and Kiro
  harness processes — is now deferred permanently-ish, and deliberately.** Assuming the sandbox
  role *requires* the harness process (and the shells it spawns) to reach the container
  credential chain (`AWS_CONTAINER_CREDENTIALS_FULL_URI` et al.): that chain is what signs the
  `sts:AssumeRole` call. Sandbox capability and that hardening are therefore mutually exclusive
  per harness, and this ADR chooses the capability. The trade-off: "the runtime role is not an
  agent credential" stays observed-not-enforced for all three harnesses, bounded as before by
  the role granting only the forge's own plumbing — and now also one AssumeRole.
- The role-name convention `<app>-<stage>-sandbox-agent` is a cross-account contract spelled out
  in exactly two places (`sandbox_role_arn()` on the platform side, `sandbox_stack.py` on the
  sandbox side). Renaming it is a coordinated change to both.
- The sandbox stack trusts the three harness role ARNs by *name* (account principal narrowed
  with `aws:PrincipalArn`), so it deploys before any harness does and survives a harness role
  being deleted and recreated — literal role-ARN principals would pin to unique ids and break on
  both counts.
- Sweeping deletes stacks with the Lambda's credentials, so the sweeper carries the same
  PowerUserAccess-plus-deny as the agent; a stack whose resources include IAM roles can end up
  `DELETE_FAILED` and, after one retry, waits for a human. Accepted: rare, logged, and inside an
  account where "wait for a human" costs dollars, not availability.
- An agent CAN burn money in the sandbox (the budget notifies at 80%, it does not stop spend).
  Accepted as the price of real verification; the account's isolation caps every other risk.

## Alternatives rejected

- **Vend sandbox credentials from the platform (dispatcher mints them, passes them to the
  job).** Credentials in the invocation payload would be archived in `request.json` (CONTRACT
  §3) and would outlive their hour inside a stored artifact. The helper mints on demand, in
  memory, inside the container.
- **Install the AWS CLI in the images for `aws sts assume-role`.** ~100 MB × 3 images against a
  hard 2 GB ceiling, to duplicate what the already-present boto3 does in five lines — and a
  general-purpose CLI invites ambient-credential use the way ADR-0007 declined to.
- **Grant the runtime roles permissions in the sandbox directly (resource policies / a second
  set of cross-account grants).** Scatters the boundary across every sandbox resource type
  instead of one auditable AssumeRole edge, and makes "what can an agent reach?" a research
  project instead of two IAM statements.
- **Scope the sandbox role to an allowlist of services.** Predicting what a real verification
  deploy needs is the same unsolvable problem that produced PowerUserAccess; a wrong guess fails
  jobs confusingly, and the account boundary already caps the blast radius the allowlist would
  chase.
