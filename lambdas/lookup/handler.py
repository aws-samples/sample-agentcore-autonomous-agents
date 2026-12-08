# SPDX-License-Identifier: MIT-0
"""Job lookup: the runner's only path to records of jobs other than its own.

Threat-model T003/T004/M018 (ADR-0012). With session-scoped IAM a harness runtime's credentials
reach only its own job's items (``dynamodb:LeadingKeys = JOB#<runtimeSessionId>``) and its own
``jobs/<id>/`` S3 prefix. The runner legitimately needs three cross-job reads — the prior job of
a resumed chain, the newest job on a PR's branch (review), and the newest job with a PR on the
repository (resume recovery) — so those three, and only those three, are served here.

Binding: every request carries an attestation ``{jobId, nonce}``. The nonce is the name of an
object the caller wrote under ``jobs/<jobId>/.attest/``, a prefix only the session whose
``runtimeSessionId`` equals that job id may write to. Its existence therefore proves the caller
holds *that* job's session credentials, not merely some runtime role. Every lookup is then
constrained to the caller's own repository, read from its META record — a job cannot learn
about jobs on repositories it was not given.

Read-only by construction: the role has GetItem on the table and Query on ``gsi2``, nothing
else; the response is the META record as stored (the same record the read API already returns
to every user-policy holder).
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

TABLE = os.environ["FORGE_JOBS_TABLE"]
BUCKET = os.environ.get("FORGE_ARTIFACTS_BUCKET", "")
#: When false (session-scoped IAM disabled for the stage) the attestation is not checked, because
#: a runtime without the S3 scoping cannot prove anything by writing under jobs/<id>/.
REQUIRE_ATTESTATION = os.environ.get("FORGE_REQUIRE_ATTESTATION", "false").lower() == "true"

_JOB_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_NONCE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$")

_config = Config(retries={"max_attempts": 3, "mode": "adaptive"})
_ddb = boto3.client("dynamodb", config=_config)
_s3 = boto3.client("s3", config=_config)


class Refusal(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    action = str(event.get("action") or "")
    caller = str(event.get("jobId") or "")
    try:
        result = _serve(action, caller, event)
    except Refusal as refusal:
        logger.warning("refused action=%s caller=%s code=%s", action, caller, refusal.code)
        return {"error": {"code": refusal.code, "message": str(refusal)}}
    logger.info("served action=%s caller=%s", action, caller)
    return {"job": result}


def _serve(action: str, caller: str, event: dict[str, Any]) -> dict[str, Any] | None:
    if not _JOB_ID.match(caller):
        raise Refusal("BadRequest", "jobId must be a UUID")
    caller_meta = _get_meta(caller)
    if caller_meta is None:
        raise Refusal("CallerUnknown", f"no job {caller}")
    repo = str(caller_meta.get("repo") or "")
    _attest(caller, str(event.get("nonce") or ""))

    if action == "get_job":
        target = str(event.get("targetJobId") or "")
        if not _JOB_ID.match(target):
            raise Refusal("BadRequest", "targetJobId must be a UUID")
        meta = _get_meta(target)
        if meta is None:
            return None
        if meta.get("repo") != repo:
            # Deliberately indistinguishable from "no such job": the caller learns nothing
            # about jobs outside its repository, not even that they exist.
            return None
        return meta

    if action == "latest_job_with_pr":
        session_key = event.get("sessionKey")
        for job in _repo_jobs(repo, limit=10):
            if session_key is not None:
                candidate_key = job.get("sessionKey") or job.get("repo") or repo
                if candidate_key != session_key:
                    continue
            result = job.get("result")
            if isinstance(result, dict) and result.get("prUrl"):
                return job
        return None

    if action == "latest_job_for_branch":
        branch = str(event.get("branch") or "")
        if not _BRANCH.match(branch):
            raise Refusal("BadRequest", "branch is malformed")
        for job in _repo_jobs(repo, limit=25):
            if job.get("workBranch") == branch:
                return job
        return None

    raise Refusal("BadRequest", f"unknown action {action!r}")


def _attest(job_id: str, nonce: str) -> None:
    """Prove the caller holds job_id's session credentials (see module docstring)."""
    if not REQUIRE_ATTESTATION:
        return
    if not _NONCE.match(nonce):
        raise Refusal("AttestationMissing", "an attestation nonce is required")
    try:
        _s3.head_object(Bucket=BUCKET, Key=f"jobs/{job_id}/.attest/{nonce}")
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "")
        if code in ("404", "NoSuchKey", "NotFound", "403", "Forbidden"):
            raise Refusal(
                "AttestationInvalid",
                f"no attestation object for job {job_id}; only the job's own session can write it",
            ) from None
        raise


def _get_meta(job_id: str) -> dict[str, Any] | None:
    response = _ddb.get_item(
        TableName=TABLE,
        Key={"pk": {"S": f"JOB#{job_id}"}, "sk": {"S": "META"}},
        ConsistentRead=True,
    )
    item = response.get("Item")
    return _from_dynamo(item) if item else None


def _repo_jobs(repo: str, *, limit: int) -> list[dict[str, Any]]:
    """Newest-first META items for ``repo`` from the sparse ``gsi2`` index, one bounded page."""
    response = _ddb.query(
        TableName=TABLE,
        IndexName="gsi2",
        KeyConditionExpression="gsi2pk = :pk",
        ExpressionAttributeValues={":pk": {"S": f"REPO#{repo}"}},
        ScanIndexForward=False,
        Limit=limit,
    )
    return [_from_dynamo(item) for item in response.get("Items") or []]


# Hand-rolled AttributeValue decoding (same shape as container/forge/store.py) so this bundle
# stays dependency-free.
def _from_dynamo(item: dict[str, Any]) -> dict[str, Any]:
    return {key: _unwrap(value) for key, value in item.items()}


def _unwrap(value: dict[str, Any]) -> Any:
    if "S" in value:
        return value["S"]
    if "N" in value:
        raw = value["N"]
        return int(raw) if raw.lstrip("-").isdigit() else float(raw)
    if "BOOL" in value:
        return value["BOOL"]
    if "NULL" in value:
        return None
    if "M" in value:
        return _from_dynamo(value["M"])
    if "L" in value:
        return [_unwrap(v) for v in value["L"]]
    if "SS" in value:
        return list(value["SS"])
    return None
