# SPDX-License-Identifier: MIT-0
"""Create a job record and hand it to the dispatcher — shared by the API and the webhook.

Extracted from the ``POST /jobs`` handler so the webhook ingress (§6.2) creates jobs through
exactly the same path: one place builds the §2.1 record, the ``JOB_ACCEPTED`` event, and the
§4.1 invocation body, so the two entry points can never drift apart on shape.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from typing import Any

from botocore.exceptions import ClientError
from repository import (
    META_SK,
    PENDING,
    JobRepository,
    build_event,
    job_pk,
    repo_pk,
    status_pk,
    utc_now,
    work_branch_for,
)

logger = logging.getLogger(__name__)


class DispatchError(Exception):
    """The dispatcher could not be invoked; the job was marked FAILED before raising."""


@dataclass(frozen=True)
class Submission:
    """Everything that defines one job, resolved (no defaults left to apply)."""

    harness: str
    prompt: str
    repo: str
    base_ref: str
    max_duration_sec: int
    max_budget_usd: float
    created_by: str
    spec_path: str | None = None
    model: str | None = None
    session_key: str | None = None
    resume: bool = False
    open_pr: bool = True
    env: dict[str, str] = field(default_factory=dict)
    job_type: str = "author"
    review_pr: int | None = None
    rubric_path: str | None = None
    brief: str | None = None
    brief_vars: dict[str, str] = field(default_factory=dict)
    # "webhook:github" when the webhook ingress started the job (§2.1); None for the API.
    triggered_by: str | None = None


def submit(
    repository: JobRepository,
    lambda_client: Any,
    dispatcher_function: str,
    submission: Submission,
) -> str:
    """Persist the job as PENDING and dispatch it. Returns the job id.

    Raises :class:`DispatchError` when the dispatcher invoke fails — after marking the job
    FAILED, so nothing sits in PENDING forever with no container coming.
    """
    job_id = str(uuid.uuid4())
    now = utc_now()
    work_branch = work_branch_for(job_id)
    session_key = submission.session_key or submission.repo

    job: dict[str, Any] = {
        "pk": job_pk(job_id),
        "sk": META_SK,
        "gsi1pk": status_pk(PENDING),
        "gsi1sk": now,
        "gsi2pk": repo_pk(submission.repo),
        "gsi2sk": now,
        "jobId": job_id,
        "status": PENDING,
        "harness": submission.harness,
        "prompt": submission.prompt,
        "repo": submission.repo,
        "baseRef": submission.base_ref,
        "workBranch": work_branch,
        # Recorded so a webhook-triggered resume can continue the right chain (§2.1).
        "sessionKey": session_key,
        "createdAt": now,
        "createdBy": submission.created_by,
        "artifactPrefix": f"jobs/{job_id}/",
        "attempt": 1,
        "eventSeq": 1,
    }
    if submission.model:
        job["model"] = submission.model
    if submission.spec_path:
        job["specPath"] = submission.spec_path
    if submission.job_type != "author":
        job["jobType"] = submission.job_type
    if submission.review_pr is not None:
        job["reviewPr"] = submission.review_pr
    if submission.triggered_by:
        job["triggeredBy"] = submission.triggered_by

    accepted = build_event(
        job_id,
        1,
        "JOB_ACCEPTED",
        message=f"Job accepted for {submission.repo} on {submission.harness}",
        data={
            "harness": submission.harness,
            "repo": submission.repo,
            "workBranch": work_branch,
            "jobType": submission.job_type,
        },
        at=now,
    )
    repository.create_job(job, accepted)

    invocation = {
        "jobId": job_id,
        "harness": submission.harness,
        "prompt": submission.prompt,
        "repo": submission.repo,
        "baseRef": submission.base_ref,
        "workBranch": work_branch,
        "specPath": submission.spec_path,
        "model": submission.model,
        "maxDurationSec": submission.max_duration_sec,
        "maxBudgetUsd": submission.max_budget_usd,
        "sessionKey": session_key,
        "resume": submission.resume,
        "openPr": submission.open_pr,
        "env": submission.env,
        "jobType": submission.job_type,
        "reviewPr": submission.review_pr,
        "rubricPath": submission.rubric_path,
        "brief": submission.brief,
        "briefVars": submission.brief_vars,
    }
    try:
        lambda_client.invoke(
            FunctionName=dispatcher_function,
            InvocationType="Event",
            Payload=json.dumps(invocation).encode(),
        )
    except (ClientError, KeyError) as exc:
        logger.exception("dispatcher invoke failed for job %s", job_id)  # noqa: E501  # nosemgrep: logging-error-without-handling
        seq = repository.mark_failed(
            job_id, "DISPATCH_FAILED", "the dispatcher could not be invoked"
        )
        if seq is not None:
            repository.append_event(
                build_event(
                    job_id,
                    seq,
                    "ERROR",
                    message="Dispatcher could not be invoked; job failed before it started",
                    data={"code": "DISPATCH_FAILED"},
                )
            )
        raise DispatchError(str(job_id)) from exc
    return job_id
