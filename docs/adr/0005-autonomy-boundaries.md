# ADR-0005 — Where an autonomous agent's freedom ends

- Status: accepted
- Date: 2026-10-23

## Context

The product requirement is to "give the agents free rein to complete the development of this
application" without a human watching. Inside the container that is exactly what happens: every
harness runs with its approval prompts disabled, because there is nobody to answer them.

| Harness | Flag used |
|---|---|
| Claude Code | `--permission-mode acceptEdits --permission-prompts none --allowedTools Bash,WebFetch,mcp__aws_docs` — the explicit allow exists because `acceptEdits` covers file edits only; without it Bash/WebFetch/MCP were silently denied (found 2026-10-28). The git token *variable* is withheld from the harness env, which closes the casual push path. It is not a hard boundary, but the reach behind it is bounded: no runtime role can read the git secret (ADR-0011), so code in the microVM can obtain only its own job's one-hour token for its own repository, and for a review job that token cannot push. Review jobs also run with `--setting-sources user` and with the PR's harness config removed from the checkout, so the reviewed PR cannot add hooks or settings. |
| Codex | `--sandbox workspace-write --ask-for-approval never` |
| Kiro | `--trust-all-tools` |

"Free rein over the code" and "free rein over the account" are different propositions, and
conflating them is how an autonomous pipeline causes an outage. This ADR records where the line
is and what enforces it, so a later change cannot erode it by accident.

## Decision

The agent is unconstrained *within its container and its repository branch*. Four boundaries
outside that are enforced by infrastructure, not by prompt instructions:

1. **The agent's only output is a branch and a pull request.** `_validate_branch` in
   `container/forge/workspace.py` refuses to push to any branch outside `forge/*`, and refuses
   the protected set (`main`, `master`, `develop`, `trunk`, `release`, `HEAD`) outright. Pushes
   use `--force-with-lease`, so a retried job can replace its own branch but never overwrite
   someone else's work.
2. **The git token is scoped to push branches and open pull requests**, never to merge or to
   force-push a default branch. This is a property of the token an operator provisions; the
   secret's description states it, and boundary 1 means the platform does not depend on it.
3. **No harness runtime holds credentials for the account running production.** Any AWS account
   an agent deploys into is a separate sandbox, selected by the `sandboxAccount` context value —
   implemented via an `sts:AssumeRole` gate: when that context is set, each runtime role may
   assume exactly one role in exactly that account, and nothing else cross-account (see
   ADR-0009). The runtime execution role otherwise grants only what the job needs: its own job's
   DynamoDB items, its own harness's S3 prefixes, its own secrets — and `bedrock:InvokeModel`
   only for the Bedrock-authenticated harness (ADR-0002 rationale 1).
4. **Review is the merge gate.** Nothing in this system merges a pull request. A human (or a
   separate, explicitly configured CI policy) does.

Permission prompts are therefore treated as a *UX affordance for interactive use*, not as a
security control. The security controls are the container boundary, the IAM role, the branch
restriction, and the token scope.

## Rationale

1. **An approval prompt with no human attached is not a control, it is a hang.** Leaving prompts
   enabled in an unattended run produces jobs that stall until they time out, which is worse
   than disabling them: it is the same risk posture with added failure modes.
2. **The controls that work are the ones that do not depend on the agent's cooperation.** A
   prompt in `AGENTS.md` saying "do not push to main" is advice to a probabilistic system. A
   function that raises on any branch outside `forge/*` is a guarantee.
3. **Least privilege is the real blast-radius limiter.** Even a fully compromised or
   catastrophically confused agent inside a Codex runtime cannot invoke a Bedrock model, read
   another harness's session state, delete a job record, or touch production — because the role
   it runs as cannot.
4. **Auditability substitutes for supervision.** Because every job's transcript, diff, event
   log, and token usage is retained (`jobs/<jobId>/` in S3, events in DynamoDB), an unsupervised
   run is still reconstructable after the fact. That is what makes "nobody is watching"
   acceptable.

## Consequences

- A harness *can* run arbitrary commands inside its container, including installing packages and
  reaching the network. That is required for real development work and is accepted.
- `danger-full-access` (Codex) and `--dangerously-skip-permissions` (Claude Code) are
  deliberately **not** used even though prompts are disabled. `workspace-write` and `acceptEdits`
  give the agent what it needs while keeping writes inside the workspace, so a path-traversal
  bug or a confused agent cannot scribble over the container's own runtime.
- Kiro has no middle ground equivalent to the other two: `--trust-tools=` takes exact internal
  tool ids that are version-specific and undocumented, so `--trust-all-tools` is used and the
  container boundary carries proportionally more of the weight for that harness.
- Adding a harness requires re-deciding its autonomy flags. The adapter is the single place that
  choice lives, and `tests/unit/test_harness_adapters.py` asserts that forbidden flags never
  appear in a built command line.
- A job that genuinely needs to deploy to AWS gets credentials for the sandbox account only.
  This is now enforced in IAM rather than merely stated: the only cross-account statement a
  runtime role can ever carry is `sts:AssumeRole` on the `sandboxAccount`'s agent role, and the
  in-container path to those credentials (`forge-sandbox-creds`) fails closed when no sandbox is
  configured (ADR-0009). If someone later needs an agent to deploy to production, that is a new
  decision requiring a new ADR — not a configuration tweak.

## Alternatives rejected

- **Keep approval prompts and route them to a human via Slack/email.** A coherent product, and
  possibly a later feature, but it contradicts the stated requirement: the point is to stop
  being the bottleneck. It also reintroduces the latency the product owner is trying to remove.
- **Run the harness in read-only mode and apply its patch separately.** Appealing, but defeats
  the agents' core loop: they need to run tests and iterate on failures, which requires writing.
- **Grant the runtime broad AWS access so agents can deploy and verify end to end.** Rejected on
  blast radius. The sandbox account gives the same capability with a boundary that holds when the
  agent is wrong.
