# ADR-0001 — No committed account ids; all configuration from CDK context

- Status: accepted
- Date: 2026-10-23

## Context

The requirement is that agent-forge be "redeployable, so I can deploy it in any AWS account
after it is built and proven". That rules out the common shortcut of hardcoding account ids,
region names, bucket names, or ARNs anywhere in the tree, and it rules out a `config/prod.json`
that enumerates environments the repository must know about in advance.

## Decision

Every environment-specific value resolves at synth time from, in order: CDK context
(`-c key=value`), a `CDK_DEPLOY_*` environment variable, `CDK_DEFAULT_*` (what the CLI derives
from the active credentials), then a documented default. `infra/config.py` is the single place
that performs this resolution and validates the result.

Physical resource names are always derived as `<appName>-<stage>-<purpose>`. Cross-component
wiring is published to SSM Parameter Store under `/<appName>/<stage>/...` and read back by the
CLI and dashboard, rather than being passed around as literals.

## Rationale

1. **Deploying to a new account must require zero edits.** `cdk deploy --all -c stage=prod`
   into a fresh account is the whole test. Any committed account id turns that into a code
   change, a review, and a merge.
2. **Multiple copies must coexist.** Prefixing every physical name with app and stage lets a
   dev and prod deployment live in one account during a migration without name collisions.
3. **The CLI must not need configuring.** Because the API URL is in SSM under a path derived
   from app and stage, `forge --stage prod status <id>` works with nothing but AWS credentials.
   Shipping a CLI that needs a config file per environment would undo the benefit. (As
   originally written this also covered the Cognito pool and client ids; ADR-0006 removed
   Cognito, which left discovery needing a single parameter and made the point stronger.)
4. **Validation beats discovery.** `resolve_config` rejects a malformed stage or an unknown
   harness at synth time with a message naming the fix, rather than failing mid-deploy on a
   resource-name constraint.

## Consequences

- `cdk synth` with no context produces a dev-stage, account-agnostic template; useful in CI,
  where there are no credentials.
- Stage and app names are length- and charset-constrained, because they are embedded in
  resource names with their own limits. The AgentCore runtime name is the tightest
  (`^[a-zA-Z][a-zA-Z0-9_]{0,47}$`), so `runtime_name_for` validates and raises with guidance
  rather than truncating into a silent collision.
- Removal policies key off `stage == "prod"`: data stores are retained in prod and destroyed
  elsewhere. Any stage not literally named `prod` is treated as disposable, which must be
  remembered when naming a production-like stage.
- SSM becomes a runtime dependency of the CLI. Accepted: it is one read, cached locally with a
  TTL, and the alternative is configuration files that drift.

## Alternatives rejected

- **Committed per-environment config files.** Rejected: the repository would have to know every
  account it will ever be deployed to, which is exactly the constraint we are removing.
- **CloudFormation exports for cross-stack wiring.** Rejected for the CLI/dashboard path:
  exports lock stacks together and make a stack impossible to delete while another references
  it. SSM parameters are read by name, with no coupling.
- **CDK Pipelines self-mutating deployment.** A good fit later, but it presumes a home account
  and a connected source repository — the opposite of "deploy this anywhere".
