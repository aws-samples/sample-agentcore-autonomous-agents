# SPDX-License-Identifier: MIT-0
"""Nightly sweep of agent-created CloudFormation stacks in the sandbox account (ADR-0009).

Deletes every stack whose name starts with ``agenttest-`` and whose creation time is older than
``CLEANUP_AFTER_HOURS``. Stacks already in ``DELETE_FAILED`` get one more ``delete_stack`` with
``RetainResources=[]`` (retain nothing — a full retry); a stack that fails again waits for a
human, which is acceptable in an account whose entire contents are disposable.

Runs on the AWS Lambda Python 3.12 runtime, which bundles boto3 — no packaging step.
"""

from __future__ import annotations

import datetime
import logging
import os
from typing import Any

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

#: The naming contract with the generated AGENTS.md: agents must prefix every stack they create.
AGENT_STACK_PREFIX = "agenttest-"


def handler(event: dict[str, Any], context: Any) -> dict[str, list[str]]:
    hours = int(os.environ.get("CLEANUP_AFTER_HOURS", "24"))
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    cloudformation = boto3.client("cloudformation")

    deleted: list[str] = []
    retried: list[str] = []
    skipped: list[str] = []
    # DescribeStacks rather than ListStacks: it returns only live stacks (ListStacks keeps
    # showing DELETE_COMPLETE ones for 90 days) and includes CreationTime and status in one call.
    for page in cloudformation.get_paginator("describe_stacks").paginate():
        for stack in page["Stacks"]:
            name = stack["StackName"]
            if not name.startswith(AGENT_STACK_PREFIX):
                continue
            if stack.get("ParentId"):
                # A nested stack is deleted by deleting its root; touching it directly fails.
                continue
            if stack["CreationTime"] >= cutoff or stack["StackStatus"] == "DELETE_IN_PROGRESS":
                skipped.append(name)
                continue
            if stack["StackStatus"] == "DELETE_FAILED":
                # One retry, retaining nothing. DeleteStack is async; next night checks on it.
                cloudformation.delete_stack(StackName=name, RetainResources=[])
                retried.append(name)
            else:
                cloudformation.delete_stack(StackName=name)
                deleted.append(name)

    result = {"deleted": deleted, "retried": retried, "skipped": skipped}
    logger.info("sandbox sweep (older than %sh): %s", hours, result)
    return result
