# SPDX-License-Identifier: MIT-0
"""Terminal-state notifications off the jobs table's DynamoDB stream (docs/CONTRACT.md §6.3).

Stream-driven rather than published by the container so it fires however a job ended — a
container that died mid-write, an API-side cancel of a PENDING job, and a clean finish all look
the same here: a META item whose status became terminal. One SNS publish per transition, with
message attributes (`event`, `jobId`, `repo`, `status`) for subscription filter policies —
`forge run --notify` filters on `jobId`.

Stdlib + boto3 only: this function must stay too simple to break.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

TERMINAL_STATUSES = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELLED"})
SUMMARY_MAX_CHARS = 500

_sns: Any = None


def _topic_arn() -> str:
    return os.environ["FORGE_NOTIFICATIONS_TOPIC_ARN"]


def _sns_client() -> Any:
    global _sns
    if _sns is None:
        _sns = boto3.client("sns")
    return _sns


def _attr(image: dict[str, Any], name: str) -> Any:
    """One attribute out of a DynamoDB-stream image, unwrapped."""
    return _unwrap(image.get(name)) if name in image else None


def _unwrap(value: Any) -> Any:
    if not isinstance(value, dict):
        return None
    if "S" in value:
        return value["S"]
    if "N" in value:
        text = value["N"]
        return int(text) if "." not in text else float(text)
    if "BOOL" in value:
        return value["BOOL"]
    if "NULL" in value:
        return None
    if "M" in value:
        return {k: _unwrap(v) for k, v in value["M"].items()}
    if "L" in value:
        return [_unwrap(v) for v in value["L"]]
    return None


def _terminal_transition(record: dict[str, Any]) -> dict[str, Any] | None:
    """The new META image when this stream record is a non-terminal→terminal transition."""
    change = record.get("dynamodb") or {}
    keys = change.get("Keys") or {}
    if _unwrap(keys.get("sk")) != "META":
        return None
    new_image = change.get("NewImage") or {}
    new_status = _attr(new_image, "status")
    if new_status not in TERMINAL_STATUSES:
        return None
    old_status = _attr(change.get("OldImage") or {}, "status")
    if old_status == new_status:
        # A terminal record rewritten in place (e.g. a late field update) must not re-notify.
        return None
    return {k: _unwrap(v) for k, v in new_image.items()}


def _payload(job: dict[str, Any]) -> dict[str, Any]:
    raw_result = job.get("result")
    result: dict[str, Any] = raw_result if isinstance(raw_result, dict) else {}
    raw_usage = job.get("usage")
    usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
    raw_error = job.get("error")
    error: dict[str, Any] = raw_error if isinstance(raw_error, dict) else {}
    raw_outcome = result.get("outcome")
    outcome: dict[str, Any] = raw_outcome if isinstance(raw_outcome, dict) else {}
    status = str(job.get("status") or "")
    summary = str(result.get("summary") or "")
    if status == "FAILED" and error.get("code"):
        summary = f"[{error['code']}] {summary}" if summary else f"[{error['code']}]"
    is_review = job.get("jobType") == "review"
    return {
        "event": "review_verdict" if is_review else "job_terminal",
        "jobId": job.get("jobId"),
        "status": status,
        "repo": job.get("repo"),
        "branch": job.get("workBranch"),
        "prUrl": result.get("prUrl"),
        "outcomeStatus": outcome.get("status"),
        "costUsd": usage.get("costUsd"),
        "sessionCostUsd": usage.get("sessionCostUsd"),
        "durationSec": usage.get("durationSec"),
        "summary": summary[:SUMMARY_MAX_CHARS],
    }


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    published = 0
    for record in event.get("Records") or []:
        try:
            job = _terminal_transition(record)
            if job is None:
                continue
            payload = _payload(job)
            subject = (
                f"forge {payload['status']}: "
                f"{payload.get('repo') or 'unknown repo'} ({payload['event']})"
            )
            _sns_client().publish(
                TopicArn=_topic_arn(),
                Subject=subject[:100],
                Message=json.dumps(payload),
                MessageAttributes={
                    "event": {"DataType": "String", "StringValue": payload["event"]},
                    "jobId": {"DataType": "String", "StringValue": str(payload["jobId"] or "")},
                    "repo": {"DataType": "String", "StringValue": str(payload["repo"] or "")},
                    "status": {"DataType": "String", "StringValue": payload["status"]},
                },
            )
            published += 1
            # Logged on SUCCESS, not only on failure: "did this job notify?" was unanswerable
            # from these logs during the first live verification, which left SNS metrics as the
            # only evidence (found 2026-10-29).
            logger.info(
                "published %s for job %s (%s)",
                payload["event"],
                payload["jobId"],
                payload["status"],
            )
        except Exception:  # noqa: BLE001 - one bad record must not poison the batch
            logger.exception("could not publish a notification for a stream record")
    return {"published": published}
