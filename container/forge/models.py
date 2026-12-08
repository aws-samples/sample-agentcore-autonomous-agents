# SPDX-License-Identifier: MIT-0
"""Wire and domain models shared by the container, validated with Pydantic.

These mirror docs/CONTRACT.md §2 and §4 exactly. The contract is the spec; this module is its
executable form. Keep them in sync — the stack tests assert the status enum matches.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# Matched with `fullmatch`, and anchored with `\Z` rather than `$`: Python's `$` also matches
# immediately before a trailing newline, which would let "owner/name\n" validate here and then
# be interpolated into a git remote URL as a different value than the one checked.
REPO_RE = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")

# AgentCore Runtime caps a session at 8h; the contract forbids asking for more.
MAX_DURATION_SEC = 28_800


class JobStatus(StrEnum):
    """Job lifecycle states (docs/CONTRACT.md §2.2)."""

    PENDING = "PENDING"
    DISPATCHING = "DISPATCHING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"

    @property
    def is_terminal(self) -> bool:
        return self in _TERMINAL


_TERMINAL = frozenset(
    {JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.TIMED_OUT, JobStatus.CANCELLED}
)

# Legal transitions. Enforced with a DynamoDB conditional expression as well, so a late writer
# (e.g. a container that lost the race with a cancel) can never clobber a terminal status.
ALLOWED_TRANSITIONS: dict[JobStatus, frozenset[JobStatus]] = {
    JobStatus.PENDING: frozenset(
        {JobStatus.DISPATCHING, JobStatus.FAILED, JobStatus.CANCELLED}
    ),
    JobStatus.DISPATCHING: frozenset(
        {JobStatus.RUNNING, JobStatus.FAILED, JobStatus.CANCELLED}
    ),
    JobStatus.RUNNING: frozenset(
        {JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.TIMED_OUT, JobStatus.CANCELLED}
    ),
    JobStatus.SUCCEEDED: frozenset(),
    JobStatus.FAILED: frozenset(),
    JobStatus.TIMED_OUT: frozenset(),
    JobStatus.CANCELLED: frozenset(),
}


def can_transition(current: JobStatus, target: JobStatus) -> bool:
    return target in ALLOWED_TRANSITIONS[current]


class EventType(StrEnum):
    """Normalised event vocabulary (docs/CONTRACT.md §2.3).

    Every harness's native output is mapped into these by its adapter, so the dashboard and CLI
    render all three harnesses identically.
    """

    JOB_ACCEPTED = "JOB_ACCEPTED"
    DISPATCHED = "DISPATCHED"
    WORKSPACE_READY = "WORKSPACE_READY"
    HARNESS_STARTED = "HARNESS_STARTED"
    TASK_STARTED = "TASK_STARTED"
    TASK_COMPLETED = "TASK_COMPLETED"
    TOOL_USED = "TOOL_USED"
    TOOL_DENIED = "TOOL_DENIED"
    COMMIT_PUSHED = "COMMIT_PUSHED"
    PR_OPENED = "PR_OPENED"
    PR_UPDATED = "PR_UPDATED"
    OUTCOME_REPORTED = "OUTCOME_REPORTED"
    HARNESS_FINISHED = "HARNESS_FINISHED"
    ERROR = "ERROR"
    HEARTBEAT = "HEARTBEAT"
    CANCEL_REQUESTED = "CANCEL_REQUESTED"


def utcnow() -> str:
    """ISO 8601 UTC with a ``Z`` suffix — the only timestamp format on the wire."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class JobSpec(BaseModel):
    """The `/invocations` request body (docs/CONTRACT.md §4.1).

    ``extra="forbid"`` is deliberate: a typo'd field in a job submission should fail loudly at
    the edge rather than silently run a job with a default the caller did not intend.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: str = Field(alias="jobId", min_length=1, max_length=64)
    harness: str = Field(min_length=1, max_length=32)
    prompt: str = Field(min_length=1, max_length=32_768)
    repo: str
    base_ref: str = Field(alias="baseRef", default="main", max_length=255)
    work_branch: str = Field(alias="workBranch", max_length=255)
    spec_path: str | None = Field(alias="specPath", default=None, max_length=1024)
    model: str | None = Field(default=None, max_length=256)
    max_duration_sec: int = Field(alias="maxDurationSec", default=10_800, ge=60)
    # Per-job spend cap in USD. Enforced natively only by the claude harness (docs/CONTRACT.md
    # §4.1); codex and kiro have no budget flag, so for them it is advisory and duration remains
    # the only cap. The 1000 ceiling guards against a fat-fingered cap, not a real budget.
    max_budget_usd: float | None = Field(alias="maxBudgetUsd", default=None, ge=0.01, le=1000)
    session_key: str | None = Field(alias="sessionKey", default=None, max_length=512)
    resume: bool = False
    open_pr: bool = Field(alias="openPr", default=True)
    env: dict[str, str] = Field(default_factory=dict)
    # Review jobs (docs/CONTRACT.md §4.6): evaluate an existing PR and render a verdict instead
    # of producing a change. `review_pr` is required for them and forbidden otherwise.
    # Patterns here use `$`, which is safe in Pydantic's Rust regex engine (end-of-haystack,
    # no trailing-newline match — see the REPO_PATTERN note in lambdas/api/handler.py).
    job_type: str = Field(alias="jobType", default="author", pattern=r"^(author|review)$")
    review_pr: int | None = Field(alias="reviewPr", default=None, ge=1, le=1_000_000)
    rubric_path: str | None = Field(alias="rubricPath", default=None, max_length=1024)
    # Briefs (docs/CONTRACT.md §4.1): the prompt is read from `.forge/briefs/<brief>.md` in the
    # target repo at the base ref, with {{key}} placeholders filled from `brief_vars`.
    brief: str | None = Field(
        alias="brief", default=None, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
    )
    brief_vars: dict[str, str] = Field(alias="briefVars", default_factory=dict)

    @field_validator("repo")
    @classmethod
    def _validate_repo(cls, value: str) -> str:
        if not REPO_RE.fullmatch(value):
            raise ValueError("repo must be in 'owner/name' form")
        return value

    @field_validator("rubric_path")
    @classmethod
    def _validate_rubric_path(cls, value: str | None) -> str | None:
        # Same traversal rule as spec_path: the rubric is read from inside the checkout.
        if value is None:
            return None
        if value.startswith("/") or ".." in value.split("/"):
            raise ValueError("rubricPath must be a relative path inside the repository")
        return value

    @model_validator(mode="after")
    def _validate_review_shape(self) -> JobSpec:
        if self.job_type == "review":
            if self.review_pr is None:
                raise ValueError("a review job requires reviewPr")
            if self.resume:
                # Independence is the point of a review (§4.6): it must never inherit the
                # author's session context.
                raise ValueError("a review job always runs a fresh session; resume is not valid")
        elif self.review_pr is not None:
            raise ValueError("reviewPr is only valid on a review job")
        return self

    @property
    def is_review(self) -> bool:
        return self.job_type == "review"

    @field_validator("max_duration_sec")
    @classmethod
    def _validate_duration(cls, value: int) -> int:
        if value > MAX_DURATION_SEC:
            raise ValueError(
                f"maxDurationSec must not exceed {MAX_DURATION_SEC} "
                "(the AgentCore Runtime session ceiling)"
            )
        return value

    @field_validator("spec_path")
    @classmethod
    def _validate_spec_path(cls, value: str | None) -> str | None:
        # The spec path is interpolated into a prompt and used to read files inside the cloned
        # workspace; a traversal here would let a caller point the harness outside the repo.
        if value is None:
            return None
        if value.startswith("/") or ".." in value.split("/"):
            raise ValueError("specPath must be a relative path inside the repository")
        return value

    @property
    def effective_session_key(self) -> str:
        return self.session_key or self.repo


class HarnessEvent(BaseModel):
    """One normalised progress event emitted by an adapter."""

    model_config = ConfigDict(frozen=True)

    type: EventType
    message: str = ""
    data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("message")
    @classmethod
    def _truncate(cls, value: str) -> str:
        # The contract caps event messages at 1024 chars; harness output lines can be far
        # longer, and the full transcript is in S3 anyway.
        return value if len(value) <= 1024 else value[:1021] + "..."


class Usage(BaseModel):
    """Normalised token and cost accounting across harnesses."""

    model_config = ConfigDict(frozen=True)

    input_tokens: int = 0
    output_tokens: int = 0
    # The slice of input_tokens served from prompt cache. A subset, not an addition: cache reads
    # are billed at a fraction of fresh input, so this is what explains a cheap large job.
    # 0 means "none reported" — only the claude harness reports it today.
    cache_read_input_tokens: int = 0
    # The slice of input_tokens *written* to the prompt cache. Also a subset of input_tokens,
    # billed at a premium over fresh input — it is the other half of the cache story: a job with
    # large cache writes and small reads paid for a cache nothing reused. 0 means "none
    # reported" — only the claude harness reports it today.
    cache_creation_input_tokens: int = 0
    # THIS job's spend. Claude reports a session-cumulative total on resume, so the runner
    # subtracts the prior cumulative (from the session manifest) before this is set — without
    # that, four resumed jobs' per-job reports summed to $11.57 against $4.53 actually spent
    # (docs/CONTRACT.md §2.1, found 2026-10-28).
    cost_usd: str = "0"
    # Cumulative spend of the whole resumed session this job belongs to; equals cost_usd for an
    # unresumed job.
    session_cost_usd: str = "0"
    duration_sec: int = 0

    def to_item(self) -> dict[str, Any]:
        return {
            "inputTokens": self.input_tokens,
            "outputTokens": self.output_tokens,
            "cacheReadInputTokens": self.cache_read_input_tokens,
            "cacheCreationInputTokens": self.cache_creation_input_tokens,
            "costUsd": self.cost_usd,
            "sessionCostUsd": self.session_cost_usd,
            "durationSec": self.duration_sec,
        }


class JobResult(BaseModel):
    """Terminal outcome written to DynamoDB and returned as the final stream line."""

    model_config = ConfigDict(frozen=True)

    status: JobStatus
    pr_url: str | None = None
    commit_sha: str | None = None
    files_changed: int = 0
    summary: str = ""
    usage: Usage = Field(default_factory=Usage)
    # The agent's structured self-report when one was written (docs/CONTRACT.md §4.5/§4.6):
    # {"status", "summary", "details"}. None when the run reported no outcome.
    outcome: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None
    error_retryable: bool = False

    @property
    def needs_attention(self) -> bool:
        """One flag an orchestrator can triage on (field feedback, 2026-10-31).

        True when a human (or orchestrating agent) must act before this job's story is over: the
        job failed or timed out, or it "succeeded" while the agent's own verdict says ``blocked``
        — the SUCCEEDED-with-blocked shape that previously hid in two separate fields. A
        CANCELLED job is excluded (cancellation was itself the human act), and so is
        ``no_change_needed`` (informational, nothing to do).
        """
        if self.status in (JobStatus.FAILED, JobStatus.TIMED_OUT):
            return True
        return self.outcome is not None and self.outcome.get("status") == "blocked"

    def to_result_item(self) -> dict[str, Any]:
        return {
            "prUrl": self.pr_url,
            "commitSha": self.commit_sha,
            "filesChanged": self.files_changed,
            "summary": self.summary,
            "outcome": self.outcome,
        }

    def to_error_item(self) -> dict[str, Any] | None:
        if self.error_code is None:
            return None
        return {
            "code": self.error_code,
            "message": self.error_message or "",
            "retryable": self.error_retryable,
        }
