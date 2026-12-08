#!/usr/bin/env python3
# SPDX-License-Identifier: MIT-0
"""Enforce MMDSv2 on every agent-forge AgentCore runtime of a stage (threat-model M025).

Why a script and not CDK: from 2026-06-30 AgentCore requires
``metadataConfiguration.requireMMDSV2=true`` on every runtime, but neither aws-cdk-lib nor the
live CloudFormation schema for ``AWS::BedrockAgentCore::Runtime`` exposes the property (checked
2026-11-12 with ``cloudformation describe-type``). ``UpdateAgentRuntime`` is a FULL-REPLACEMENT
update — artifact, role and network are required — so a CDK custom resource would have to
mirror the runtime's whole definition and would silently revert drift. This script instead reads
the live definition, flips the one flag, and re-submits exactly what is there.

Run it after every ``cdk deploy`` that creates or updates a runtime, with credentials that may
``bedrock-agentcore:UpdateAgentRuntime``, ``bedrock-agentcore:PassCapacityProvider`` and
``iam:PassRole`` (to bedrock-agentcore.amazonaws.com) on the stage's runtimes:

    python3 scripts/require_mmdsv2.py --stage dev [--app agent-forge] [--region us-east-1]
    python3 scripts/require_mmdsv2.py --stage dev --check   # read-only report, exit 1 if any unset

Idempotent: a runtime that already reports ``requireMMDSV2: true`` is skipped.
"""

from __future__ import annotations

import argparse
import sys

import boto3

# Fields GetAgentRuntime returns that UpdateAgentRuntime accepts. Everything else in the GET
# response (ARN, id, version, status, timestamps, workload identity) is output-only.
_UPDATABLE = (
    "description",
    "agentRuntimeArtifact",
    "roleArn",
    "networkConfiguration",
    "protocolConfiguration",
    "environmentVariables",
    "authorizerConfiguration",
    "requestHeaderConfiguration",
    "lifecycleConfiguration",
    "capacityProviderConfiguration",
    "filesystemConfigurations",
)


def _runtimes(client, app: str, stage: str) -> list[dict]:
    prefix = f"{app}_{stage}_".replace("-", "_")
    found: list[dict] = []
    paginator = client.get_paginator("list_agent_runtimes")
    for page in paginator.paginate():
        found.extend(
            r
            for r in page.get("agentRuntimes", [])
            if r["agentRuntimeName"].startswith(prefix)
        )
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--stage", required=True)
    parser.add_argument("--app", default="agent-forge")
    parser.add_argument("--region", default=None)
    parser.add_argument("--check", action="store_true", help="report only; change nothing")
    args = parser.parse_args()

    client = boto3.client("bedrock-agentcore-control", region_name=args.region)
    # An older botocore strips response members it does not know, so a pre-MMDSv2 botocore
    # would report every runtime as "NOT set" (observed with macOS system python, 2026-11-13).
    # Fail loudly instead: the shape must know the member before any report is trusted.
    update_shape = client.meta.service_model.operation_model("UpdateAgentRuntime").input_shape
    if "metadataConfiguration" not in update_shape.members:
        print(
            f"botocore {boto3.__version__} predates metadataConfiguration; run this with the "
            "project venv (.venv/bin/python) or upgrade boto3",
            file=sys.stderr,
        )
        return 2
    runtimes = _runtimes(client, args.app, args.stage)
    if not runtimes:
        print(f"no runtimes named {args.app}_{args.stage}_* found", file=sys.stderr)
        return 1

    unset = 0
    for summary in runtimes:
        rid = summary["agentRuntimeId"]
        live = client.get_agent_runtime(agentRuntimeId=rid)
        enabled = bool((live.get("metadataConfiguration") or {}).get("requireMMDSV2"))
        name = live["agentRuntimeName"]
        if enabled:
            print(f"{name}: requireMMDSV2 already true")
            continue
        unset += 1
        if args.check:
            print(f"{name}: requireMMDSV2 NOT set")
            continue
        body = {k: live[k] for k in _UPDATABLE if k in live}
        body["metadataConfiguration"] = {"requireMMDSV2": True}
        client.update_agent_runtime(agentRuntimeId=rid, **body)
        after = client.get_agent_runtime(agentRuntimeId=rid)
        ok = bool((after.get("metadataConfiguration") or {}).get("requireMMDSV2"))
        state = "set" if ok else "STILL NOT SET"
        print(f"{name}: requireMMDSV2 {state} (version {after.get('agentRuntimeVersion')})")
        if not ok:
            return 1
    return 1 if (args.check and unset) else 0


if __name__ == "__main__":
    sys.exit(main())
