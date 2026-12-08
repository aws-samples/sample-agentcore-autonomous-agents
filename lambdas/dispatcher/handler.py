# SPDX-License-Identifier: MIT-0
"""Hands an accepted job to the AgentCore Runtime that serves its harness.

Kept deliberately thin. The runtime's container returns within seconds (it runs the job on a
background thread and reports to DynamoDB), so this Lambda's only jobs are to pick the right
runtime ARN, mint a session id, and record that the handoff happened. Nothing here waits on the
work itself — that would hit both the Lambda timeout and the 15-minute invoke timeout.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

import boto3
from aws_lambda_powertools import Logger, Tracer
from aws_lambda_powertools.utilities.typing import LambdaContext
from botocore.config import Config
from botocore.exceptions import ClientError

logger = Logger()
tracer = Tracer()

_BOTO_CONFIG = Config(retries={"max_attempts": 3, "mode": "adaptive"})
_agentcore = boto3.client("bedrock-agentcore", config=_BOTO_CONFIG)
_dynamodb = boto3.client("dynamodb", config=_BOTO_CONFIG)

TABLE = os.environ["FORGE_JOBS_TABLE"]

# AgentCore's invoke request accepts a 33-256 character session id, but the response model
# constrains it to 1-100 characters of [a-zA-Z0-9][a-zA-Z0-9-_]*. Staying inside the
# intersection keeps both directions valid.
SESSION_ID_MAX = 100
SESSION_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{32,99}")


def _runtime_arns() -> dict[str, str]:
    """Parse the harness-to-runtime map injected by CDK.

    Passed as an environment variable rather than looked up from SSM per invocation: the mapping
    changes only at deploy time, and an SSM call per job would add latency and a failure mode
    for no benefit.
    """
    raw = os.environ.get("FORGE_RUNTIME_ARNS", "")
    mapping: dict[str, str] = {}
    for entry in raw.split(","):
        if "=" in entry:
            harness, arn = entry.split("=", 1)
            mapping[harness.strip()] = arn.strip()
    return mapping


@tracer.capture_lambda_handler
@logger.inject_lambda_context
def handler(event: dict[str, Any], context: LambdaContext) -> dict[str, Any]:
    """Dispatch one job. ``event`` is the job payload written by the API (docs/CONTRACT.md §4.1)."""
    job_id = event.get("jobId")
    harness = event.get("harness")
    if not job_id or not harness:
        # Nothing to fail against in DynamoDB without a job id, so this is a hard error that
        # belongs in the dispatcher's own logs.
        logger.error("malformed dispatch event", extra={"keys": sorted(event)})
        raise ValueError("dispatch event must include jobId and harness")

    logger.append_keys(job_id=job_id, harness=harness)

    arns = _runtime_arns()
    runtime_arn = arns.get(harness)
    if not runtime_arn:
        message = (
            f"harness {harness!r} is not deployed in this stage; available: "
            f"{sorted(arns) or 'none'}"
        )
        logger.error(message)
        _fail(job_id, "HarnessNotDeployed", message, retryable=False)
        return {"jobId": job_id, "status": "FAILED", "reason": "HarnessNotDeployed"}

    session_id = _session_id(job_id)

    try:
        _transition_to_dispatching(job_id, session_id, runtime_arn)
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            # Already dispatched or already cancelled. Returning without invoking is the whole
            # point of the condition: it makes a duplicate delivery of this event harmless.
            logger.info("job is no longer PENDING; skipping dispatch")
            return {"jobId": job_id, "status": "SKIPPED"}
        raise

    try:
        response = _agentcore.invoke_agent_runtime(
            agentRuntimeArn=runtime_arn,
            runtimeSessionId=session_id,
            contentType="application/json",
            accept="application/json",
            payload=json.dumps(event).encode(),
        )
        # Read and discard: the body is the container's 202 acknowledgement. The job's real
        # outcome arrives in DynamoDB, written by the container, long after this returns.
        body = response["response"].read()
        logger.info("dispatched", extra={"ack": body[:256].decode("utf-8", "replace")})
    except ClientError as error:
        code = error.response["Error"]["Code"]
        # RetryableConflictException and throttles are worth another attempt; the Lambda's own
        # retry_attempts=1 handles that. Everything else is terminal for this job.
        retryable = code in {
            "RetryableConflictException",
            "ThrottlingException",
            "ServiceQuotaExceededException",
            "InternalServerException",
        }
        logger.exception("invoke_agent_runtime failed", extra={"code": code})  # noqa: E501  # nosemgrep: logging-error-without-handling
        _fail(job_id, code, f"could not start the {harness} runtime: {code}", retryable=retryable)
        if retryable:
            raise
        return {"jobId": job_id, "status": "FAILED", "reason": code}

    return {"jobId": job_id, "status": "DISPATCHING", "runtimeSessionId": session_id}


def _session_id(job_id: str) -> str:
    """The runtime session id IS the job id (ADR-0012).

    Session-scoped IAM conditions the runtime role on ``aws:AgentCoreRuntimeSourceSid``, the
    session id as AgentCore vends it in the session's credentials: S3 access is limited to
    ``jobs/${sid}/*`` and DynamoDB to ``JOB#${sid}``. A policy variable cannot take a substring,
    so the session id has to be exactly the key material — the job UUID (36 chars, inside
    AgentCore's 33-256 window and ``[A-Za-z0-9_-]`` charset). The earlier
    ``forge-<jobId>-<uuid>`` form gave a retried dispatch a fresh session; a retry now reattaches
    to the job's session, which is acceptable because the dispatcher's only retry is for an
    invoke that never started a session.
    """
    if not SESSION_ID_RE.fullmatch(job_id):
        raise ValueError(
            f"job id {job_id!r} cannot serve as an AgentCore session id "
            "(need 33-100 chars of [A-Za-z0-9_-]); the API only issues UUID job ids"
        )
    return job_id


def _transition_to_dispatching(job_id: str, session_id: str, runtime_arn: str) -> None:
    """Claim the job, conditional on it still being PENDING.

    This is what makes dispatch at-most-once under duplicate event delivery.
    """
    _dynamodb.update_item(
        TableName=TABLE,
        Key={"pk": {"S": f"JOB#{job_id}"}, "sk": {"S": "META"}},
        UpdateExpression=(
            "SET #status = :next, #gsi1pk = :gsi1pk, "
            "#sessionId = :sessionId, #runtimeArn = :runtimeArn"
        ),
        ConditionExpression="#status = :pending",
        ExpressionAttributeNames={
            "#status": "status",
            "#gsi1pk": "gsi1pk",
            "#sessionId": "runtimeSessionId",
            "#runtimeArn": "runtimeArn",
        },
        ExpressionAttributeValues={
            ":next": {"S": "DISPATCHING"},
            ":gsi1pk": {"S": "STATUS#DISPATCHING"},
            ":pending": {"S": "PENDING"},
            ":sessionId": {"S": session_id},
            ":runtimeArn": {"S": runtime_arn},
        },
    )


def _fail(job_id: str, code: str, message: str, *, retryable: bool) -> None:
    """Record a dispatch failure, without clobbering a status that is already terminal."""
    try:
        _dynamodb.update_item(
            TableName=TABLE,
            Key={"pk": {"S": f"JOB#{job_id}"}, "sk": {"S": "META"}},
            UpdateExpression="SET #status = :failed, #gsi1pk = :gsi1pk, #error = :error",
            ConditionExpression="#status IN (:pending, :dispatching)",
            ExpressionAttributeNames={
                "#status": "status",
                "#gsi1pk": "gsi1pk",
                "#error": "error",
            },
            ExpressionAttributeValues={
                ":failed": {"S": "FAILED"},
                ":gsi1pk": {"S": "STATUS#FAILED"},
                ":pending": {"S": "PENDING"},
                ":dispatching": {"S": "DISPATCHING"},
                ":error": {
                    "M": {
                        "code": {"S": code},
                        "message": {"S": message[:1024]},
                        "retryable": {"BOOL": retryable},
                    }
                },
            },
        )
    except ClientError:
        logger.warning("could not record dispatch failure; job may already be terminal")
