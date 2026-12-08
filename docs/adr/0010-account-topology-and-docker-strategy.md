# ADR-0010 — The sandbox gets its own account, and the three-layer answer to "jobs need Docker"

- Status: accepted (2026-10-28)
- Builds on: ADR-0004 (AgentCore executor), ADR-0005 (autonomy boundaries), ADR-0009 (sandbox
  implementation)

## Context

Two intertwined decisions were settled together.

**Topology.** ADR-0009's sandbox needs a real AWS account. The obvious way to avoid one more
account is to let the account that runs the forge platform double as the sandbox.

**Docker.** AgentCore sessions are unprivileged microVMs: no Docker daemon, ever — a property
shared by Fargate, so it is a cost of choosing *serverless* execution, not of AgentCore
specifically. Field runs showed most development verification works without it (full pytest,
ruff/mypy, 11-stack `cdk synth`), with a real residue: CDK asset bundling with no local
fallback, and building container images.

## Decision 1 — the platform account is never the sandbox

Deploy the platform and the sandbox into two different accounts. Any existing disposable
dev/test account makes a good sandbox; the platform account should contain nothing an agent may
touch.

Inside the sandbox, agents hold PowerUser-grade permissions on the explicit theory that the
account boundary — not a permission list — is the control, and everything inside is disposable
(nightly `agenttest-*` sweep, budget cap). Co-locating would put the jobs table, artifacts
bucket, secrets, and runtimes inside an agent's blast radius, and a privileged `forge-builder`
build (which runs repo-supplied code with Docker) inside the platform's trust boundary. An agent
sandboxed into its own control plane can break the thing running it. The sweeper semantics
("delete old stacks nightly") are also incompatible with hosting anything permanent.

To wire them together, deploy the sandbox stack into the sandbox account, then deploy the
platform with `-c sandboxAccount=<sandbox-account-id>`. Pin `sandboxAccount` (and
`adminPrincipals`) in `cdk.json`, because a deploy that omits them resets them.

## Decision 2 — Docker-needing work: three layers, each making the next rarer

**Layer 1 — eliminate the need in-job (covers ~90%).**
- `cdk synth -c "aws:cdk:bundling-stacks=[]"` answers "does my CDK change synth?" with zero
  bundling — the standard agent verification recipe.
- `esbuild` in the harness images (not yet built; see Consequences): CDK's `NodejsFunction` prefers local
  esbuild over Docker when present, making Node Lambda bundling Dockerless with no repo changes.
- Python Lambda bundling goes Dockerless per-repo via the `ILocalBundling` pattern this
  repository itself uses (`pip --platform manylinux2014_aarch64`, Docker as fallback only) — a
  one-time change per target repo, and a good job to delegate to an agent.
- Docker-only constructs (e.g. the alpha `PythonFunction`) are avoided, not accommodated.

**Layer 2 — one remote-build primitive for the residue: `forge-builder`.**
A single generic CodeBuild project in the **sandbox** account — ARM, privileged (Docker
available) — that an agent invokes through its sandbox credentials with a buildspec override
("check out branch X, run command Y"). This is AWS's own pattern (their `agentcore` CLI builds
via CodeBuild for exactly this reason) and collapses every Docker-shaped need into one
mechanism instead of bespoke plumbing per use case.

**forge-builder is permanent infrastructure, not a stopgap.** Its *builds* are ephemeral
(fresh container per invocation, destroyed after); the *project* is a standing definition with
**zero idle cost**, billed per build-minute. Nothing to clean up, and the nightly sweeper never
touches it (it is part of the sandbox stack, not an `agenttest-*` stack). Expected steady
state: mostly idle, as Layer 1 spreads through target repos.

**Layer 3 — CI is the authoritative verifier.**
The merge-time pipeline runs with full Docker and is where image builds and
container-dependent tests are finally proven. Division of labour: agents need *fast feedback*
in-job (Layer 1); the PR's CI provides *final proof* before merge. "The agent could not build
the image in its microVM" is therefore not a gap — the image is built, automatically, one step
later and before anything merges.

## Rejected

- **Platform account doubling as sandbox** — see Decision 1.
- **Privileged/EC2-class executors or Docker-in-Docker** — abandons the per-job isolation that
  justified the serverless executor (ADR-0004).
- **Daemonless in-microVM builders (kaniko, rootless buildah)** — unverified in this
  environment; not recommending what has not been proven.
- **A transparent `CDK_DOCKER` shim teleporting builds to CodeBuild** — maximal magic, material
  engineering, marginal gain over Layer 2's explicit invocation.

## Consequences

- **Not built in this sample:** the forge-builder project. Adding it means a CodeBuild project
  in the sandbox stack and `codebuild:StartBuild`/`BatchGetBuilds` on the sandbox agent role,
  scoped to that project.
- The harness images ship the CDK CLI, and the generated AGENTS.md carries the
  `bundling-stacks=[]` synth recipe. **Not built:** `esbuild` in the images, so Node Lambda
  bundling still falls back to Docker and fails in-job.
- Interactive docker-compose-style debugging remains a laptop activity by design — the
  delegation skill already routes exploratory work local.
- Repos wanting fully in-job CDK verification should adopt the Layer-1 bundling patterns; this
  is itself delegable work.
