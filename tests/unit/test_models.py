# SPDX-License-Identifier: MIT-0
"""Domain rules from docs/CONTRACT.md §2 and §4.1, as implemented by ``container/forge/models``.

The status machine and the ``JobSpec`` validators are the contract's teeth: the status machine is
what stops a late writer resurrecting a cancelled job, and ``JobSpec`` is the only place a
caller-supplied string is checked before it reaches a git command or a prompt.
"""

from __future__ import annotations

import itertools
from typing import Any

import pytest
from forge.models import (
    ALLOWED_TRANSITIONS,
    MAX_DURATION_SEC,
    REPO_RE,
    EventType,
    HarnessEvent,
    JobResult,
    JobSpec,
    JobStatus,
    Usage,
    can_transition,
    utcnow,
)
from pydantic import ValidationError

# docs/CONTRACT.md §2.2, transcribed from the contract rather than from the implementation so the
# two can disagree and the test notices.
#
#   PENDING -> DISPATCHING -> RUNNING -> {SUCCEEDED, FAILED, TIMED_OUT, CANCELLED}
#   PENDING / DISPATCHING may also go directly to FAILED or CANCELLED.
CONTRACT_TRANSITIONS: dict[JobStatus, frozenset[JobStatus]] = {
    JobStatus.PENDING: frozenset({JobStatus.DISPATCHING, JobStatus.FAILED, JobStatus.CANCELLED}),
    JobStatus.DISPATCHING: frozenset({JobStatus.RUNNING, JobStatus.FAILED, JobStatus.CANCELLED}),
    JobStatus.RUNNING: frozenset(
        {JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.TIMED_OUT, JobStatus.CANCELLED}
    ),
    JobStatus.SUCCEEDED: frozenset(),
    JobStatus.FAILED: frozenset(),
    JobStatus.TIMED_OUT: frozenset(),
    JobStatus.CANCELLED: frozenset(),
}

CONTRACT_TERMINAL: frozenset[JobStatus] = frozenset(
    {JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.TIMED_OUT, JobStatus.CANCELLED}
)


def _valid_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "jobId": "11111111-2222-3333-4444-555555555555",
        "harness": "claude",
        "prompt": "Implement the tasks in .kiro/specs/foo/tasks.md",
        "repo": "owner/name",
        "baseRef": "main",
        "workBranch": "forge/ab12cd34",
        "specPath": ".kiro/specs/foo",
        "model": None,
        "maxDurationSec": 10_800,
        "sessionKey": None,
        "resume": False,
        "openPr": True,
        "env": {},
    }
    payload.update(overrides)
    return payload


# ------------------------------------------------------------------ status enum


def test_status_enum_matches_the_contract_exactly() -> None:
    # CONTRACT §2.2: "Exactly these values."
    assert {s.value for s in JobStatus} == {
        "PENDING",
        "DISPATCHING",
        "RUNNING",
        "SUCCEEDED",
        "FAILED",
        "TIMED_OUT",
        "CANCELLED",
    }


@pytest.mark.parametrize("status", list(JobStatus))
def test_is_terminal_is_true_for_exactly_the_four_terminal_statuses(status: JobStatus) -> None:
    # CONTRACT §2.2 terminal column.
    assert status.is_terminal is (status in CONTRACT_TERMINAL)


@pytest.mark.parametrize(("current", "target"), list(itertools.product(JobStatus, JobStatus)))
def test_can_transition_allows_exactly_the_contract_transitions(
    current: JobStatus, target: JobStatus
) -> None:
    # CONTRACT §2.2: asserted over the full 7x7 cross-product so a newly-added edge fails here.
    assert can_transition(current, target) is (target in CONTRACT_TRANSITIONS[current])


def test_allowed_transitions_covers_every_status_as_a_source() -> None:
    assert set(ALLOWED_TRANSITIONS) == set(JobStatus)


@pytest.mark.parametrize("status", sorted(CONTRACT_TERMINAL, key=str))
def test_no_status_is_reachable_from_a_terminal_status(status: JobStatus) -> None:
    # The anti-clobber invariant in its pure form: terminal means terminal.
    assert ALLOWED_TRANSITIONS[status] == frozenset()
    assert not any(can_transition(status, target) for target in JobStatus)


def test_pending_is_never_a_transition_target() -> None:
    # Nothing re-opens a job; PENDING only exists as the API's initial write.
    assert not any(can_transition(current, JobStatus.PENDING) for current in JobStatus)


def test_status_is_a_str_enum_so_it_serialises_as_its_contract_value() -> None:
    assert JobStatus.RUNNING == "RUNNING"
    assert f"{JobStatus.TIMED_OUT}" == "TIMED_OUT"


# ------------------------------------------------------------------- event types


def test_event_type_vocabulary_matches_the_contract_exactly() -> None:
    # CONTRACT §2.3 event type list.
    assert {e.value for e in EventType} == {
        "JOB_ACCEPTED",
        "DISPATCHED",
        "WORKSPACE_READY",
        "HARNESS_STARTED",
        "TASK_STARTED",
        "TASK_COMPLETED",
        "TOOL_USED",
        "TOOL_DENIED",
        "COMMIT_PUSHED",
        "PR_OPENED",
        "PR_UPDATED",
        "OUTCOME_REPORTED",
        "HARNESS_FINISHED",
        "ERROR",
        "HEARTBEAT",
        "CANCEL_REQUESTED",
    }


def test_utcnow_is_iso_8601_utc_with_a_z_suffix() -> None:
    # CONTRACT §2.1: "All timestamps are ISO 8601 UTC with `Z` suffix."
    stamp = utcnow()
    assert stamp.endswith("Z")
    assert len(stamp) == 20
    assert stamp[4] == "-" and stamp[10] == "T"


# ---------------------------------------------------------------------- JobSpec


def test_job_spec_accepts_the_contract_example_payload() -> None:
    spec = JobSpec.model_validate(_valid_payload())
    assert spec.job_id.startswith("11111111")
    assert spec.work_branch == "forge/ab12cd34"
    assert spec.open_pr is True


@pytest.mark.parametrize(
    "repo",
    [
        "ownername",  # no slash
        "owner/name/extra",  # too many segments
        "owner/",  # empty name
        "/name",  # empty owner
        "owner name/repo",  # space
        "owner/na me",
        "own:er/name",
        "",
    ],
)
def test_job_spec_rejects_a_repo_that_is_not_owner_slash_name(repo: str) -> None:
    # CONTRACT §4.1: repo must match ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$
    with pytest.raises(ValidationError):
        JobSpec.model_validate(_valid_payload(repo=repo))


@pytest.mark.parametrize("repo", ["owner/name", "Owner-1/repo.name_x", "a/b", "o_w/n-a.me"])
def test_job_spec_accepts_a_well_formed_repo(repo: str) -> None:
    assert JobSpec.model_validate(_valid_payload(repo=repo)).repo == repo


@pytest.mark.parametrize(
    "repo",
    ["acme/widgets\n", "\nacme/widgets", "acme/widgets\n\n", "acme/widgets\r", "acme\n/widgets"],
)
def test_job_spec_rejects_a_repo_with_an_embedded_newline(repo: str) -> None:
    # Regression guard for an anchoring bypass class: Python's `$` also matches immediately
    # before a single trailing newline, so a `$`-anchored REPO_RE accepted `acme/widgets\n`.
    # `repo` is interpolated into the git remote URL, so a smuggled newline is not cosmetic.
    with pytest.raises(ValidationError):
        JobSpec.model_validate(_valid_payload(repo=repo))


def test_repo_pattern_is_fullmatch_anchored() -> None:
    # CONTRACT §4.1: repo must match ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ — and only that.
    assert REPO_RE.fullmatch("owner/name")
    assert REPO_RE.fullmatch("owner/name\n") is None


@pytest.mark.parametrize(
    "spec_path",
    [
        "/etc/passwd",  # absolute
        "/",
        "..",  # traversal
        "../outside",
        ".kiro/../../etc",
        "a/../../b",
        "../",
    ],
)
def test_job_spec_rejects_an_absolute_or_traversing_spec_path(spec_path: str) -> None:
    # The spec path is read from inside the cloned workspace; a traversal would point the harness
    # outside the repository it was asked to work on.
    with pytest.raises(ValidationError):
        JobSpec.model_validate(_valid_payload(specPath=spec_path))


@pytest.mark.parametrize("spec_path", [".kiro/specs/foo", "docs/spec", "a..b/c", None])
def test_job_spec_accepts_a_relative_spec_path_inside_the_repository(
    spec_path: str | None,
) -> None:
    assert JobSpec.model_validate(_valid_payload(specPath=spec_path)).spec_path == spec_path


def test_job_spec_rejects_max_duration_over_the_agentcore_ceiling() -> None:
    # CONTRACT §4.1: maxDurationSec <= 28800 (8h).
    assert MAX_DURATION_SEC == 28_800
    assert JobSpec.model_validate(_valid_payload(maxDurationSec=28_800)).max_duration_sec == 28_800
    with pytest.raises(ValidationError, match="28800"):
        JobSpec.model_validate(_valid_payload(maxDurationSec=28_801))


def test_job_spec_rejects_max_duration_below_the_floor() -> None:
    with pytest.raises(ValidationError):
        JobSpec.model_validate(_valid_payload(maxDurationSec=59))


@pytest.mark.parametrize("budget", [0, -1, -0.01, 1000.01, 5000])
def test_job_spec_rejects_a_budget_outside_the_contract_bounds(budget: float) -> None:
    # CONTRACT §4.1: maxBudgetUsd must be > 0 and <= 1000. Zero is rejected rather than read as
    # "no budget": a caller who typed 0 meant *something*, and a free cap is never it.
    with pytest.raises(ValidationError):
        JobSpec.model_validate(_valid_payload(maxBudgetUsd=budget))


def test_job_spec_accepts_a_budget_within_bounds_and_defaults_to_none() -> None:
    assert JobSpec.model_validate(_valid_payload(maxBudgetUsd=2.5)).max_budget_usd == 2.5
    assert JobSpec.model_validate(_valid_payload(maxBudgetUsd=1000)).max_budget_usd == 1000
    assert JobSpec.model_validate(_valid_payload()).max_budget_usd is None


def test_job_spec_rejects_unknown_extra_fields() -> None:
    # CONTRACT §4.1: "Unknown fields rejected." A typo'd field must not silently run a job with a
    # default the caller did not intend.
    with pytest.raises(ValidationError, match="extra_forbidden|Extra inputs"):
        JobSpec.model_validate(_valid_payload(dangerouslySkipPermissions=True))


def test_job_spec_rejects_a_prompt_over_32768_chars() -> None:
    # CONTRACT §4.1: prompt <= 32768 chars.
    assert JobSpec.model_validate(_valid_payload(prompt="x" * 32_768))
    with pytest.raises(ValidationError):
        JobSpec.model_validate(_valid_payload(prompt="x" * 32_769))


def test_job_spec_rejects_an_empty_prompt() -> None:
    with pytest.raises(ValidationError):
        JobSpec.model_validate(_valid_payload(prompt=""))


def test_job_spec_is_frozen_so_a_harness_adapter_cannot_rewrite_its_own_job() -> None:
    spec = JobSpec.model_validate(_valid_payload())
    with pytest.raises(ValidationError):
        spec.repo = "attacker/elsewhere"  # type: ignore[misc]


def test_effective_session_key_falls_back_to_the_repo() -> None:
    # CONTRACT §3: "`sessionKey` is caller-supplied (defaults to `<repo>`)".
    assert JobSpec.model_validate(_valid_payload(sessionKey=None)).effective_session_key == (
        "owner/name"
    )
    assert JobSpec.model_validate(_valid_payload(sessionKey="")).effective_session_key == (
        "owner/name"
    )
    assert JobSpec.model_validate(
        _valid_payload(sessionKey="team-context")
    ).effective_session_key == "team-context"


def test_job_spec_defaults_match_the_contract_example() -> None:
    minimal = {
        "jobId": "job-1",
        "harness": "codex",
        "prompt": "do the thing",
        "repo": "owner/name",
        "workBranch": "forge/deadbeef",
    }
    spec = JobSpec.model_validate(minimal)
    assert spec.base_ref == "main"  # CONTRACT §2.1: baseRef default `main`
    assert spec.max_duration_sec == 10_800
    assert spec.open_pr is True
    assert spec.resume is False
    assert spec.env == {}
    assert spec.model is None


# ----------------------------------------------------------------- HarnessEvent


def test_harness_event_message_truncates_at_1024_chars() -> None:
    # CONTRACT §2.3: message is "<=1024 chars".
    event = HarnessEvent(type=EventType.TOOL_USED, message="x" * 5_000)
    assert len(event.message) == 1024
    assert event.message.endswith("...")
    assert event.message[:1021] == "x" * 1021


@pytest.mark.parametrize("length", [0, 1, 1023, 1024])
def test_harness_event_message_is_untouched_at_or_below_the_cap(length: int) -> None:
    message = "y" * length
    assert HarnessEvent(type=EventType.HEARTBEAT, message=message).message == message


def test_harness_event_defaults_to_an_empty_message_and_payload() -> None:
    event = HarnessEvent(type=EventType.HEARTBEAT)
    assert event.message == ""
    assert event.data == {}


def test_harness_event_rejects_a_type_outside_the_contract_vocabulary() -> None:
    with pytest.raises(ValidationError):
        HarnessEvent(type="SOMETHING_ELSE")  # type: ignore[arg-type]


# -------------------------------------------------------------- Usage / JobResult


def test_usage_serialises_with_the_contract_attribute_names() -> None:
    # CONTRACT §2.1 `usage` map.
    usage = Usage(
        input_tokens=11,
        output_tokens=22,
        cache_read_input_tokens=7,
        cache_creation_input_tokens=5,
        cost_usd="1.23",
        session_cost_usd="4.56",
        duration_sec=42,
    )
    assert usage.to_item() == {
        "inputTokens": 11,
        "outputTokens": 22,
        "cacheReadInputTokens": 7,
        "cacheCreationInputTokens": 5,
        "costUsd": "1.23",
        "sessionCostUsd": "4.56",
        "durationSec": 42,
    }


def test_usage_cache_reads_and_writes_default_to_zero_when_unreported() -> None:
    # Only the claude harness reports cache traffic today; 0 means "none reported", not "free".
    item = Usage(input_tokens=11).to_item()
    assert item["cacheReadInputTokens"] == 0
    assert item["cacheCreationInputTokens"] == 0


def test_job_result_serialises_with_the_contract_attribute_names() -> None:
    # CONTRACT §2.1 `result` map.
    result = JobResult(
        status=JobStatus.SUCCEEDED,
        pr_url="https://github.com/owner/name/pull/7",
        commit_sha="abc1234",
        files_changed=3,
        summary="done",
    )
    assert result.to_result_item() == {
        "prUrl": "https://github.com/owner/name/pull/7",
        "commitSha": "abc1234",
        "filesChanged": 3,
        "summary": "done",
        "outcome": None,
    }
    assert result.to_error_item() is None


def test_job_result_error_item_is_present_only_when_a_code_is_set() -> None:
    # CONTRACT §2.1 `error` map: {code, message, retryable}.
    result = JobResult(
        status=JobStatus.FAILED,
        error_code="HarnessCrashed",
        error_message="exit 137",
        error_retryable=True,
    )
    assert result.to_error_item() == {
        "code": "HarnessCrashed",
        "message": "exit 137",
        "retryable": True,
    }


class TestNeedsAttention:
    """One flag an orchestrator can triage on (field feedback, 2026-10-31)."""

    def test_failed_and_timed_out_need_attention(self) -> None:
        from forge.models import JobResult, JobStatus

        assert JobResult(status=JobStatus.FAILED).needs_attention is True
        assert JobResult(status=JobStatus.TIMED_OUT).needs_attention is True

    def test_a_clean_success_does_not(self) -> None:
        from forge.models import JobResult, JobStatus

        result = JobResult(
            status=JobStatus.SUCCEEDED,
            outcome={"status": "success", "summary": "done", "details": {}},
        )
        assert result.needs_attention is False

    def test_succeeded_with_a_blocked_outcome_does(self) -> None:
        # The 00bf4dac shape: work was pushed (SUCCEEDED) but the agent reported blocked.
        from forge.models import JobResult, JobStatus

        result = JobResult(
            status=JobStatus.SUCCEEDED,
            outcome={"status": "blocked", "summary": "needs a file outside my list"},
        )
        assert result.needs_attention is True

    def test_cancelled_and_no_change_needed_do_not(self) -> None:
        from forge.models import JobResult, JobStatus

        assert JobResult(status=JobStatus.CANCELLED).needs_attention is False
        informational = JobResult(
            status=JobStatus.SUCCEEDED,
            outcome={"status": "no_change_needed", "summary": "already satisfied"},
        )
        assert informational.needs_attention is False
