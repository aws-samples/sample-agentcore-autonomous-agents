# ADR-0007 — A docs-only MCP tier: documentation lookup yes, API access no

- Status: accepted
- Date: 2026-10-26

## Context

The harnesses ship with knowledge frozen at their training cutoff, and AWS APIs do not. An agent
asked to wire up a service it half-remembers will confidently emit a deprecated parameter or a
pre-GA API shape, and the cost lands exactly where this platform is most expensive: a plausible
PR that fails in review or, worse, in the sandbox deploy.

MCP is the obvious fix — give the agent a tool that answers from the current documentation — but
"add an MCP server" is a capability decision, not a packaging one. ADR-0005 drew the line between
free rein over the code and free rein over the account; any MCP server added to these images sits
on one side of that line or the other, and the awslabs catalogue contains both kinds.

## Decision

All three harness images carry **one** MCP server: `awslabs.aws-documentation-mcp-server`
(PyPI, pinned exactly in each Dockerfile), which searches and reads public AWS documentation
over HTTPS. It holds **no AWS credentials and takes none**: it is a reference lookup, not a
capability.

- Installed into the existing `/app/.venv` in each image's deps stage, so a job never fetches it
  at startup (`uvx`-at-runtime would put PyPI on the critical path of every job). Stdio
  transport; launched by absolute path `/app/.venv/bin/awslabs.aws-documentation-mcp-server`.
- One source of truth per harness, all naming that same command: Claude Code gets
  `--mcp-config /etc/forge/mcp-aws-docs.json --strict-mcp-config` from its adapter; Codex gets
  `[mcp_servers.aws_docs]` (with `required = false`) in its baked `config.toml`; Kiro gets the
  same JSON baked at `/state/kiro/settings/mcp.json`.
- `--strict-mcp-config` is passed deliberately: project-scoped `.mcp.json` servers from a cloned
  repository require an interactive trust approval an unattended run can never give, so strict
  mode forfeits nothing a repo could legitimately use while guaranteeing the tool surface is
  exactly what the image bakes.

**An API-access MCP server (anything that signs AWS requests) is explicitly deferred** until the
`sandboxAccount` boundary of ADR-0005 actually exists — a decision, not an omission.

## Rationale

1. **The runtime role's credentials are ambient, and ergonomics decide what ambient credentials
   get used for.** Every container already holds its runtime role's credentials — that is how
   the forge writes DynamoDB and S3, and how the Claude harness reaches Bedrock. An API-access
   MCP server would sign with those same credentials, and by making account calls a first-class
   tool it would *invite* their use for the job's own ends. Today the only thing standing between
   an agent and `boto3` is that nothing suggests it; a polished tool is a suggestion.
2. **That role is platform plumbing, not an agent credential.** It is scoped to the job's own
   DynamoDB items, its own S3 prefixes, its own secrets (ADR-0005 boundary 3). Exposing it
   through a tool would blur the one IAM distinction this design leans on: the agent develops
   *in* the account but is not a principal *of* the account. Agent-facing AWS access belongs to
   the sandbox account, with its own credentials and its own blast radius.
3. **Documentation lookup has no blast radius.** The docs server reads public web pages. Giving
   it to the agent trades nothing: no credential, no mutation, no data egress beyond the query
   text — and it removes the main reason agents invent API shapes.
4. **Degradation must be free.** The docs tier is an enhancement, so every integration is wired
   to fail soft: Codex marks the server `required = false`, and the other two harnesses carry on
   without tools from a server that dies (the Claude adapter already surfaces
   `mcp_server_errors` on the init event so an operator can see it happened).

## Consequences

- Agents can consult current AWS documentation in every harness; they still cannot call AWS APIs
  through any tool the platform hands them.
- Each image grows by the venv weight of the server and its `mcp[cli]` dependency tree
  (measured +130 MB on the claude image, 1.23 GB → 1.36 GB — still 640 MB inside the 2 GB
  ceiling).
- The pin (`awslabs.aws-documentation-mcp-server==1.2.3`) is repeated in three Dockerfiles;
  upgrade all three together or harness choice starts changing what a job can look up.
- Removing the tier is a config deletion plus rebuild, not a code change (see README).
- **Future work, same boundary** *(superseded by ADR-0009: the sandbox work landed and chose the
  opposite — assuming the sandbox role requires the harness to reach the container credential
  chain, so this hardening is deferred permanently-ish; see ADR-0009 consequences)*: the Codex
  and Kiro runtimes get no AWS-facing IAM beyond the
  forge's own plumbing, yet the container env still exposes the role's credential chain to the
  harness process. When the sandbox-account work lands, strip/deny the ambient AWS env
  (`AWS_CONTAINER_CREDENTIALS_FULL_URI` et al.) for the non-Bedrock harnesses so "the role is
  not an agent credential" is enforced rather than observed. Claude cannot get this hardening —
  it authenticates to Bedrock with that role — which is one more reason the sandbox account, not
  the runtime role, is where agent-facing AWS access must live.
- An agent that genuinely needs to *call* AWS (deploy and verify) still waits on the sandbox
  account; per ADR-0005, granting it anything else is a new ADR, not a configuration tweak.

## Alternatives rejected

- **Bundle an API-access MCP server now, rely on IAM to bound it.** The runtime role's IAM is
  scoped for the *forge's* needs, not for an agent's exploration; pointing a general AWS tool at
  it either fails constantly (confusing the agent) or quietly works where the forge needed
  access (worse). Deferred to the sandbox account where the role is *designed* to be the agent's.
- **Fetch the server at job start with `uvx`.** No pin you can trust, PyPI on every job's
  critical path, and a supply-chain pull inside the trust boundary at runtime instead of at
  image build where it is reviewed and scanned.
- **Let repositories bring their own MCP config.** For Claude Code that is exactly what
  `--strict-mcp-config` disables, and deliberately: unattended runs cannot answer trust prompts,
  so repo-supplied servers are a stall or a silent no-op today — and accepting them would hand
  the checkout control over the job's tool surface.
- **A shared docs proxy outside the container.** More moving parts to keep a static documentation
  lookup fresh; the in-image server is self-contained and versioned with the image.
