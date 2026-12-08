# SPDX-License-Identifier: MIT-0
"""Reap orphaned RUNNING jobs (threat-model T021).

A job is left in ``RUNNING`` with no terminal status when its AgentCore session is reclaimed or
the container is ``SIGTERM``'d mid-job — ``container/server.py`` drains and exits, it does not
self-fail. ``forge wait``, the dashboard, and orchestrating agents then block on a job that will
never finish, and success-rate metrics are skewed by a job that silently never ended.

This scheduled Lambda lists every job still in ``RUNNING`` and transitions any whose
``startedAt`` is older than the stage's maximum duration plus a grace window to ``TIMED_OUT``.
The write is conditional on the job still being ``RUNNING``, so a container that writes its own
terminal status between the query and the update always wins — the reaper only ever moves a job
that nothing else did.

The grace window matters: the container self-terminates at its own deadline
(``min(job.maxDurationSec, stage max)``), so a job is only genuinely orphaned once it has been
silent *past* the stage ceiling. Reaping earlier would race live jobs.
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

TABLE = os.environ["FORGE_JOBS_TABLE"]
STATUS_INDEX = "gsi1"
# The stage's per-session ceiling; the container never legitimately runs past it.
MAX_DURATION_SEC = int(os.environ.get("FORGE_MAX_JOB_DURATION_SEC", "10800"))
# Silence past the ceiling before a job counts as orphaned, not merely slow to write.
GRACE_SEC = int(os.environ.get("FORGE_REAPER_GRACE_SEC", "900"))

_ddb = boto3.client("dynamodb", config=Config(retries={"max_attempts": 3, "mode": "adaptive"}))


def _epoch(iso: str) -> float | None:
    """Parse an ISO-8601 UTC timestamp (``...Z``) to epoch seconds, or ``None`` if malformed."""
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return None


def _reap(job_id: str, now_iso: str) -> bool:
    """Transition one job RUNNING -> TIMED_OUT, conditional on it still being RUNNING.

    Returns ``True`` when this call made the transition, ``False`` when the condition failed
    (the job reached a terminal status first — the container won the race).
    """
    try:
        _ddb.update_item(
            TableName=TABLE,
            Key={"pk": {"S": f"JOB#{job_id}"}, "sk": {"S": "META"}},
            UpdateExpression=(
                "SET #status = :timed_out, #gsi1pk = :gsi1pk, #finishedAt = :finishedAt, "
                "#needsAttention = :true, #error = :error"
            ),
            ConditionExpression="#status = :running",
            ExpressionAttributeNames={
                "#status": "status",
                "#gsi1pk": "gsi1pk",
                "#finishedAt": "finishedAt",
                "#needsAttention": "needsAttention",
                "#error": "error",
            },
            ExpressionAttributeValues={
                ":timed_out": {"S": "TIMED_OUT"},
                ":gsi1pk": {"S": "STATUS#TIMED_OUT"},
                ":running": {"S": "RUNNING"},
                ":finishedAt": {"S": now_iso},
                ":true": {"BOOL": True},
                ":error": {
                    "M": {
                        "code": {"S": "Stalled"},
                        "message": {
                            "S": (
                                "no terminal status within maxDurationSec + grace; the "
                                "container session was reclaimed or terminated mid-job"
                            )
                        },
                        "retryable": {"BOOL": True},
                    }
                },
            },
        )
        return True
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    """Scan STATUS#RUNNING and reap anything silent past the deadline. Scheduled by EventBridge."""
    cutoff = MAX_DURATION_SEC + GRACE_SEC
    now = time.time()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    scanned = reaped = 0
    paginator = _ddb.get_paginator("query")
    for page in paginator.paginate(
        TableName=TABLE,
        IndexName=STATUS_INDEX,
        KeyConditionExpression="#g = :running",
        ExpressionAttributeNames={"#g": "gsi1pk"},
        ExpressionAttributeValues={":running": {"S": "STATUS#RUNNING"}},
    ):
        for item in page.get("Items", []):
            scanned += 1
            started = (item.get("startedAt") or item.get("createdAt") or {}).get("S")
            epoch = _epoch(started) if started else None
            if epoch is None or (now - epoch) < cutoff:
                continue
            job_id = item["jobId"]["S"]
            if _reap(job_id, now_iso):
                reaped += 1
                logger.info("reaped orphaned RUNNING job %s (age %.0fs)", job_id, now - epoch)
    logger.info("reaper scanned %d RUNNING job(s), reaped %d", scanned, reaped)
    return {"scanned": scanned, "reaped": reaped}
