# agent-forge sandbox account

> **Account separation ([ADR-0010](../docs/adr/0010-account-topology-and-docker-strategy.md)):**
> deploy this stack into a different account from the one running the platform. The platform
> account must never double as the sandbox.

The disposable AWS account agents are allowed to deploy into (ADR-0005 boundary 3, implemented
by ADR-0009). The platform account runs agent-forge; **this** account is where an agent may
actually create infrastructure to verify its work — and nothing in it is precious.

This directory is a standalone CDK app. It shares nothing with the platform app at the
repository root except naming conventions, because it deploys into a different account.

## Activation runbook (two commands)

Prerequisite: a fresh, empty AWS account (ideally its own member account in your Organization),
bootstrapped for CDK with credentials **for that account**:

```bash
cdk bootstrap   # once, in the sandbox account
```

**1. In the sandbox account** — create the agent role, the budget, and the nightly sweep:

```bash
cdk deploy -a "python3 sandbox/app.py" \
    -c platformAccount=<platform-account-id> \
    -c budgetEmail=you@example.com
```

**2. In the platform account** — redeploy the runtime so the harness roles may assume the
sandbox role and the containers learn its ARN:

```bash
cdk deploy --all -c sandboxAccount=<sandbox-account-id>   # plus your usual stage/harness context
```

Order matters only for the first activation: until step 1 exists, step 2 grants `sts:AssumeRole`
on a role that does not resolve, and `forge-sandbox-creds` fails with an STS error instead of
its clean "no sandbox configured" message.

Context values (step 1):

| Context | Default | Purpose |
|---|---|---|
| `appName` / `stage` | `agent-forge` / `dev` | Must match the platform deployment's values |
| `platformAccount` | **required** | 12-digit id of the account running agent-forge |
| `budgetEmail` | — | Where the 80%-of-budget notification goes; omit to skip notification |
| `budgetUsd` | `100` | Monthly budget ceiling (visibility, not a hard stop) |
| `cleanupAfterHours` | `24` | Minimum age before the nightly sweep deletes an agent stack |

## What this creates

- **IAM role `<app>-<stage>-sandbox-agent`** — assumable only by the platform account's three
  harness execution roles (`<app>-<stage>-runtime-{claude,codex,kiro}`; non-deployed harnesses'
  roles simply never present themselves). Permissions: `PowerUserAccess` plus an explicit deny
  on IAM/Organizations/account mutation, with a carve-out for `iam:PassRole` (scoped to
  `agenttest-*` and `cdk-*` roles) and `iam:Get*`/`iam:List*`. See the trade-off comments in
  `sandbox_stack.py` and ADR-0009 for why an agent can still end up creating service roles via
  CDK — the account, not the policy, is the boundary.
- **AWS Budget** — monthly, `budgetUsd` USD, email at 80% of actual spend when `budgetEmail`
  is set.
- **Nightly sweep** — EventBridge cron (04:00 UTC) → Lambda that deletes every CloudFormation
  stack named `agenttest-*` older than `cleanupAfterHours` (one retry for `DELETE_FAILED`).

## What agents can and cannot do here

Can: assume the role for 1-hour sessions (`eval "$(forge-sandbox-creds)"` inside a job), create
and destroy real resources under PowerUserAccess, deploy with CDK or raw CloudFormation, verify,
and tear down.

Cannot: touch IAM/Organizations/account settings directly (explicit deny), reach back into the
platform account (no credentials for it exist here), or keep anything — every `agenttest-*`
stack is swept nightly.

**The `agenttest-` convention:** agents are instructed (generated `AGENTS.md`) to prefix every
stack they create with `agenttest-` and to destroy their stacks when done. The sweep enforces
the lifecycle for whatever an agent forgot or a cancelled job left behind. Anything deployed in
this account *without* the prefix will not be swept — so don't.
