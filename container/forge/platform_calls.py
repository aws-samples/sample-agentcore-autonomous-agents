# SPDX-License-Identifier: MIT-0
"""The runner's calls to the platform's own Lambdas, and the attestation that binds them.

Session-scoped IAM (ADR-0012, threat-model M018) narrows a runtime session's credentials to its
own job: ``JOB#<jobId>`` items in DynamoDB and the ``jobs/<jobId>/`` S3 prefix. The runner still
needs two things it can no longer reach directly — a git credential (ADR-0011) and a handful of
reads about *other* jobs in its chain — so it asks a Lambda for each.

A Lambda cannot see which session invoked it, so every request carries an **attestation**: a
random nonce the runner has written as an empty object at ``jobs/<jobId>/.attest/<nonce>``.
Because only the session whose ``runtimeSessionId`` equals ``jobId`` may write under that
prefix, the Lambda's ``HeadObject`` on the key proves the caller holds that job's own
credentials. The nonce never appears in a log line; the read API hides dot-prefixed names.

Hygiene is the same as everywhere else in the runner: tokens stay in memory, errors carry a
stable code and an operator remedy, never material.
"""

from __future__ import annotations

import json
import logging
import secrets
from typing import Any

import boto3
from botocore.config import Config

logger = logging.getLogger(__name__)

_BOTO_CONFIG = Config(
    retries={"max_attempts": 3, "mode": "adaptive"},
    read_timeout=40,
    connect_timeout=5,
)

#: Keys the broker always returns. ``expiresAt`` is empty in PAT mode.
CREDENTIAL_KEYS = ("provider", "token", "userName", "userEmail", "expiresAt")


class PlatformCallError(RuntimeError):
    """A platform Lambda refused or could not be reached. Carries a code, never material."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


class JobAttestation:
    """The per-job nonce object that proves a request came from this job's session."""

    def __init__(self, bucket: str, job_id: str, *, client: Any | None = None) -> None:
        self._bucket = bucket
        self._job_id = job_id
        self._client = client or boto3.client("s3", config=_BOTO_CONFIG)
        self.nonce: str | None = None

    def issue(self) -> str:
        """Write the nonce object once; later calls return the same nonce."""
        if self.nonce is None:
            nonce = secrets.token_urlsafe(32)
            self._client.put_object(
                Bucket=self._bucket,
                Key=f"jobs/{self._job_id}/.attest/{nonce}",
                Body=b"",
                ContentType="application/octet-stream",
            )
            self.nonce = nonce
        return self.nonce


def _invoke(client: Any, function_arn: str, payload: dict[str, Any], *, what: str) -> Any:
    try:
        response = client.invoke(
            FunctionName=function_arn,
            InvocationType="RequestResponse",
            Payload=json.dumps(payload).encode(),
        )
    except Exception as error:  # noqa: BLE001 - boto errors can quote request details
        raise PlatformCallError(
            "Unreachable",
            f"could not invoke the {what} ({type(error).__name__}); check the runtime role's "
            "lambda:InvokeFunction grant",
        ) from None
    if response.get("FunctionError"):
        # An unhandled exception inside the function: its payload is a stack trace that may
        # quote request data, so only the fact is surfaced.
        raise PlatformCallError("Failed", f"the {what} raised; see its CloudWatch log group")
    try:
        body = json.loads(response["Payload"].read())
    except (KeyError, ValueError, AttributeError):
        raise PlatformCallError("Failed", f"the {what} returned a non-JSON payload") from None
    refusal = body.get("error") if isinstance(body, dict) else None
    if refusal:
        raise PlatformCallError(
            str(refusal.get("code") or "Refused"), str(refusal.get("message") or "")
        )
    return body


class GitCredentialBroker:
    """Fetches a job-bound git credential from the broker Lambda (ADR-0011)."""

    def __init__(
        self,
        function_arn: str,
        *,
        attestation: JobAttestation | None = None,
        client: Any | None = None,
    ) -> None:
        if not function_arn:
            raise PlatformCallError(
                "BrokerUnconfigured",
                "FORGE_GIT_BROKER_ARN is unset; the runtime definition must supply it "
                "(infra/constructs/harness_runtime.py)",
            )
        self._function_arn = function_arn
        self._attestation = attestation
        self._client = client or boto3.client("lambda", config=_BOTO_CONFIG)

    def fetch(self, job_id: str, repo: str) -> dict[str, str]:
        """One credential for ``job_id`` on ``repo``; raises :class:`PlatformCallError`."""
        payload: dict[str, Any] = {"jobId": job_id, "repo": repo}
        if self._attestation is not None:
            payload["nonce"] = self._attestation.issue()
        body = _invoke(self._client, self._function_arn, payload, what="git credential broker")
        if not isinstance(body, dict) or not body.get("token"):
            raise PlatformCallError("BrokerFailed", "the broker returned no token")
        return {key: str(body.get(key, "")) for key in CREDENTIAL_KEYS}


class JobLookup:
    """Reads about other jobs in this job's chain, served by the lookup Lambda (ADR-0012).

    Every method is best effort from the runner's point of view — a refusal or outage returns
    ``None`` exactly as the direct DynamoDB reads did on a ``ClientError`` — because each feeds
    a fallback (resume recovery, review linkage) and must not fail the job.
    """

    def __init__(
        self,
        function_arn: str,
        job_id: str,
        *,
        attestation: JobAttestation | None = None,
        client: Any | None = None,
    ) -> None:
        self._function_arn = function_arn
        self._job_id = job_id
        self._attestation = attestation
        self._client = client or boto3.client("lambda", config=_BOTO_CONFIG)

    def _call(self, action: str, **fields: Any) -> dict[str, Any] | None:
        if not self._function_arn:
            logger.warning("FORGE_JOB_LOOKUP_ARN unset; %s unavailable", action)
            return None
        payload: dict[str, Any] = {"action": action, "jobId": self._job_id, **fields}
        if self._attestation is not None:
            payload["nonce"] = self._attestation.issue()
        try:
            body = _invoke(self._client, self._function_arn, payload, what="job lookup")
        except PlatformCallError as error:
            logger.warning("job lookup %s failed: %s", action, error.code)
            return None
        job = body.get("job") if isinstance(body, dict) else None
        return job if isinstance(job, dict) else None

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        """Another job's META record, if it is on this job's repository."""
        return self._call("get_job", targetJobId=job_id)

    def latest_job_with_pr(self, session_key: str | None = None) -> dict[str, Any] | None:
        return self._call("latest_job_with_pr", sessionKey=session_key)

    def latest_job_for_branch(self, branch: str) -> dict[str, Any] | None:
        return self._call("latest_job_for_branch", branch=branch)
