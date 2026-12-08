#!/usr/bin/env python3
# SPDX-License-Identifier: MIT-0
"""CDK app for agent-forge — a harness-agnostic autonomous development platform.

Four stacks, split by lifecycle rather than by feature:

* ``Storage`` — the jobs table, the artifacts bucket, and their CMK. Retained in prod so the
  record of what the agents did survives teardown of everything else.
* ``Secrets`` — empty secret placeholders for git and vendor API keys. Separate because its
  resources are populated out of band by an operator, never by a deploy.
* ``Runtime`` — one AgentCore Runtime per enabled harness, plus the dispatcher (ADR-0002).
  This is the stack that changes when a harness is added, removed, or its image rebuilt.
* ``Api`` — the IAM-authorized HTTP API and the read/submit/cancel Lambdas behind it, plus the
  managed policy an administrator attaches to grant a human access.

Nothing is hosted on the public internet. The dashboard is served from the operator's machine by
``forge dashboard`` and reaches this API through a local signing proxy, so there is no site to
host and no user directory to run — AWS credentials, in practice from IAM Identity Center, are
the only identity (ADR-0006).

No account id or region is committed anywhere (ADR-0001): everything resolves from CDK context
or ``CDK_DEFAULT_*``, so this tree deploys into any account unchanged.

    cdk deploy --all                                   # dev defaults
    cdk deploy --all -c stage=prod -c harnesses=claude # prod, Claude only
"""

from __future__ import annotations

from typing import Any

import aws_cdk as cdk

from infra.config import resolve_config
from infra.stacks.api_stack import ApiStack
from infra.stacks.audit_stack import AuditStack
from infra.stacks.runtime_stack import RuntimeStack
from infra.stacks.secrets_stack import SecretsStack
from infra.stacks.storage_stack import StorageStack

app = cdk.App()
config = resolve_config(app)

# Annotated rather than inferred: every stack takes `**kwargs: Any`, and an inferred
# `dict[str, object]` makes mypy reject the splat against each stack's typed parameters.
common: dict[str, Any] = {"env": config.env, "tags": config.tags}

storage = StorageStack(app, config.stack_name("storage"), config=config, **common)

secrets = SecretsStack(app, config.stack_name("secrets"), config=config, **common)

runtime = RuntimeStack(
    app,
    config.stack_name("runtime"),
    config=config,
    jobs_table=storage.jobs_table,
    artifacts_bucket=storage.artifacts_bucket,
    data_key=storage.key,
    secrets_key=secrets.key,
    git_secret=secrets.git_secret,
    harness_secrets=dict(secrets.harness_secrets),
    # Build context for the harness images. Each harness has its own Dockerfile in here.
    container_dir="container",
    **common,
)

api = ApiStack(
    app,
    config.stack_name("api"),
    config=config,
    jobs_table=storage.jobs_table,
    artifacts_bucket=storage.artifacts_bucket,
    data_key=storage.key,
    dispatcher_function=runtime.dispatcher,
    # So `GET /harnesses` can report whether a deployed harness has had its credentials
    # provisioned, and the CLI can refuse such a job at submission rather than in the container.
    harness_secret_arns={
        harness: secrets.secret_arn_for(harness) for harness in config.harnesses
    },
    # Strings for the same cycle-avoidance reason as above. The submit/read/webhook functions
    # read the git secret for the §6.1 guard, GET /prs, and the §6.2 webhook ingress.
    git_secret_arn=secrets.git_secret.secret_arn,
    webhook_secret_arn=secrets.webhook_secret.secret_arn,
    secrets_key_arn=secrets.key.key_arn,
    **common,
)

# Explicit ordering. CDK infers most of this from the resource references above, but the
# dependency on Secrets is only expressed through ARNs read from an imported secret, which is
# not enough on its own to order the stacks on a first deploy.
runtime.add_stack_dependency(storage)
runtime.add_stack_dependency(secrets)
api.add_stack_dependency(runtime)
# The API reads harness secret ARNs for its readiness flag, which is only a one-directional
# reference — but make the ordering explicit so a first deploy cannot race it.
api.add_stack_dependency(secrets)

if config.audit_trail:
    # Opt-in (`-c auditTrail=true`): CloudTrail data events on the job stores plus credential
    # alarms (threat-model M032). Separate stack so turning it on or off never touches the
    # data plane, and because data events carry per-event cost the sample must not impose.
    audit = AuditStack(
        app,
        config.stack_name("audit"),
        config=config,
        jobs_table=storage.jobs_table,
        artifacts_bucket=storage.artifacts_bucket,
        notifications_topic=api.notifications_topic,
        git_secret_arn=secrets.git_secret.secret_arn,
        **common,
    )
    audit.add_stack_dependency(api)

app.synth()
