# ADR-0002 — One AgentCore Runtime per harness, not one multi-harness runtime

- Status: accepted
- Date: 2026-10-23

## Context

agent-forge must run autonomous development jobs on any of three coding harnesses — Claude
Code, OpenAI Codex CLI, and Kiro CLI — with the harness selected per job as a command
argument (`forge run --harness codex ...`). AgentCore Runtime is the chosen executor
(ADR-0004).

Two shapes satisfy the user-facing requirement:

**A. One runtime, one image containing all three CLIs.** `/invocations` receives
`harness: "codex"` and dispatches internally.

**B. Three runtimes, one image per harness, built from a shared base.** The control plane maps
`harness` → runtime ARN and invokes the right one.

The user-facing contract is identical either way: `--harness` is a CLI argument and the caller
never sees runtimes.

## Decision

Adopt **B — one runtime per harness**, provisioned by instantiating a single CDK construct
(`HarnessRuntime`) three times with different props.

## Rationale

1. **Least privilege is only expressible per runtime.** The execution role is a property of the
   runtime, not of a request. Claude Code authenticates to Bedrock with the runtime's IAM role
   and therefore needs `bedrock:InvokeModel`. Codex and Kiro authenticate with vendor API keys
   and need Secrets Manager reads instead. In shape A every job would carry the union of all
   three permission sets, so a Codex job would hold Bedrock model-invoke rights it never uses —
   a standing violation of security invariant 2 in `docs/CONTRACT.md`.
2. **Blast radius and independent rollout.** A broken Codex CLI release, a revoked vendor key,
   or an image regression is contained to one runtime. Shape A makes every harness share one
   deployment, one image tag, and one rollback.
3. **Image size and cold start.** Each CLI brings its own runtime stack (Node for Claude Code
   and Codex, plus the Kiro binary). One image carrying all three is materially larger, and
   AgentCore cold start scales with image size — paid on every job, for three times the content
   a given job can use.
4. **Per-harness quota and concurrency isolation.** Runtime-level concurrency limits let a burst
   of Kiro jobs not starve Claude jobs. In shape A they contend for one runtime's capacity.
5. **Cost attribution.** Per-runtime CloudWatch metrics and tags give per-harness cost and
   latency for free; shape A requires in-application attribution.

## Consequences

- Three ECR repositories, three runtime definitions, three endpoints, three roles. All generated
  from one construct, so the incremental cost is configuration, not code.
- The dispatcher needs a harness → runtime ARN lookup. Published to SSM as
  `/<app>/<stage>/runtime-arn/<harness>`, so adding a harness requires no dispatcher change.
- Adding a fourth harness is: one adapter module (§5 of the contract) plus one construct
  instantiation. Deliberately the cheapest extension path.
- A harness can be disabled per stage (CDK context `harnesses=claude,codex`) without touching
  code — useful when a vendor key is unavailable in an account.
- Shared logic (git clone/push, S3 checkpointing, DynamoDB status writes, event normalisation)
  lives in the shared base image and is built once, so the three images cannot drift on the
  parts that matter.

## Alternatives rejected

- **Shape A (single multi-harness runtime).** Rejected on least privilege and blast radius; the
  only advantage is one fewer deployment target, which the shared CDK construct already makes
  near-free.
- **One runtime per harness per repo.** Correctly isolates repo credentials too, but multiplies
  runtimes without bound. Repo scoping is handled by the git token's scope instead.
