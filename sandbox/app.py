#!/usr/bin/env python3
# SPDX-License-Identifier: MIT-0
"""CDK app for the agent-forge SANDBOX account (ADR-0009).

This app is deployed into the disposable account agents verify real AWS changes in — a
*different* target account from the platform app at the repository root, which is why it is a
separate tiny app rather than a fifth stack in ``app.py``: one `cdk deploy` must never be able
to touch both accounts.

    # In the sandbox account (after `cdk bootstrap` there):
    cdk deploy -a "python3 sandbox/app.py" \
        -c platformAccount=<platform-account-id> \
        -c budgetEmail=you@example.com

See sandbox/README.md for the full activation runbook.
"""

from __future__ import annotations

import sys
from pathlib import Path

import aws_cdk as cdk

# `cdk -a "python3 sandbox/app.py"` runs this file by path from the repo root; unit tests import
# it as `sandbox.app`. Anchoring sys.path on this file's directory makes the sibling module
# resolve identically in both.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sandbox_stack import SandboxStack, resolve_sandbox_config  # noqa: E402

app = cdk.App()
config = resolve_sandbox_config(app)

SandboxStack(
    app,
    config.stack_name(),
    config=config,
    # The target environment comes from the ACTIVE credentials (CDK_DEFAULT_*), which must be
    # the sandbox account's. `platformAccount` context is only who to trust, never where to
    # deploy — the asymmetry is deliberate (ADR-0001 style, ADR-0009).
    env=cdk.Environment(
        account=app.node.try_get_context("account"),
        region=app.node.try_get_context("region"),
    ),
    tags={
        "Application": config.app_name,
        "Stage": config.stage,
        "ManagedBy": "cdk",
        "Purpose": "agent-sandbox",
    },
)

app.synth()
