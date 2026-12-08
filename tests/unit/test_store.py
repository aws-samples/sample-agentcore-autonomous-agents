# SPDX-License-Identifier: MIT-0
"""``forge.store.JobStore`` against a real DynamoDB table (moto).

Exercised against a table whose key schema and both GSIs match docs/CONTRACT.md §2, because the
behaviour under test *is* the conditional expression DynamoDB evaluates. A mock that merely
records calls would assert the code's intent rather than its effect, and the whole point of the
anti-clobber invariant is that the database, not the application, decides who wins.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from typing import Any

import boto3
import pytest
from forge.models import EventType, HarnessEvent, JobResult, JobStatus, Usage, utcnow
from forge.store import EVENT_TTL_SECONDS, JobStore, TerminalStatusError, _from_dynamo, _to_dynamo
from moto import mock_aws

REGION = "us-east-1"
TABLE = "agent-forge-test-jobs"
JOB_ID = "11111111-2222-3333-4444-555555555555"

TERMINAL_STATUSES = (
    JobStatus.SUCCEEDED,
    JobStatus.FAILED,
    JobStatus.TIMED_OUT,
    JobStatus.CANCELLED,
)


@pytest.fixture(autouse=True)
def _aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """moto refuses to run against ambient credentials; pin fakes for every test."""
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SECURITY_TOKEN": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(key, value)


@pytest.fixture
def dynamodb() -> Iterator[Any]:
    """A table with the contract's key schema, both GSIs, and the TTL attribute enabled."""
    with mock_aws():
        client = boto3.client("dynamodb", region_name=REGION)
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            # CONTRACT §2: pk/sk plus gsi1 (status) and gsi2 (repo), both sorted by createdAt.
            AttributeDefinitions=[
                {"AttributeName": name, "AttributeType": "S"}
                for name in ("pk", "sk", "gsi1pk", "gsi1sk", "gsi2pk", "gsi2sk")
            ],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "gsi1",
                    "KeySchema": [
                        {"AttributeName": "gsi1pk", "KeyType": "HASH"},
                        {"AttributeName": "gsi1sk", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "gsi2",
                    "KeySchema": [
                        {"AttributeName": "gsi2pk", "KeyType": "HASH"},
                        {"AttributeName": "gsi2sk", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
            ],
        )
        # CONTRACT §2: TTL attribute `ttl`, set on EVENT items only.
        client.update_time_to_live(
            TableName=TABLE,
            TimeToLiveSpecification={"Enabled": True, "AttributeName": "ttl"},
        )
        yield client


@pytest.fixture
def store(dynamodb: Any) -> JobStore:
    return JobStore(TABLE, client=dynamodb)


def _seed_job(client: Any, status: JobStatus, *, job_id: str = JOB_ID) -> None:
    """Write a META item the way the API does, with gsi1pk already in sync."""
    client.put_item(
        TableName=TABLE,
        Item={
            "pk": {"S": f"JOB#{job_id}"},
            "sk": {"S": "META"},
            "jobId": {"S": job_id},
            "status": {"S": status.value},
            "gsi1pk": {"S": f"STATUS#{status.value}"},
            "gsi1sk": {"S": utcnow()},
            "gsi2pk": {"S": "REPO#owner/name"},
            "gsi2sk": {"S": utcnow()},
            "harness": {"S": "claude"},
            "repo": {"S": "owner/name"},
        },
    )


def _meta(client: Any, job_id: str = JOB_ID) -> dict[str, Any]:
    return client.get_item(
        TableName=TABLE, Key={"pk": {"S": f"JOB#{job_id}"}, "sk": {"S": "META"}}
    )["Item"]


def _events(client: Any, job_id: str = JOB_ID) -> list[dict[str, Any]]:
    return client.query(
        TableName=TABLE,
        KeyConditionExpression="pk = :pk AND begins_with(sk, :prefix)",
        ExpressionAttributeValues={
            ":pk": {"S": f"JOB#{job_id}"},
            ":prefix": {"S": "EVENT#"},
        },
    )["Items"]


# ----------------------------------------------------------------------- keys


def test_key_helpers_match_the_contract_key_shapes() -> None:
    # CONTRACT §2: pk = `JOB#<jobId>`, event sk = `EVENT#<seq zero-padded to 6 digits>`.
    assert JobStore.job_pk(JOB_ID) == f"JOB#{JOB_ID}"
    assert JobStore.event_sk(1) == "EVENT#000001"
    assert JobStore.event_sk(999_999) == "EVENT#999999"
    # Zero padding exists so lexicographic order matches numeric order for `since=<seq>` tails.
    assert JobStore.event_sk(2) < JobStore.event_sk(10)


# ------------------------------------------------------------------ transitions


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (JobStatus.PENDING, JobStatus.DISPATCHING),
        (JobStatus.PENDING, JobStatus.FAILED),
        (JobStatus.PENDING, JobStatus.CANCELLED),
        (JobStatus.DISPATCHING, JobStatus.RUNNING),
        (JobStatus.DISPATCHING, JobStatus.FAILED),
        (JobStatus.DISPATCHING, JobStatus.CANCELLED),
        (JobStatus.RUNNING, JobStatus.SUCCEEDED),
        (JobStatus.RUNNING, JobStatus.FAILED),
        (JobStatus.RUNNING, JobStatus.TIMED_OUT),
        (JobStatus.RUNNING, JobStatus.CANCELLED),
    ],
)
def test_transition_accepts_every_legal_contract_transition(
    store: JobStore, dynamodb: Any, current: JobStatus, target: JobStatus
) -> None:
    # CONTRACT §2.2 legal transitions.
    _seed_job(dynamodb, current)
    store.transition(JOB_ID, target)
    assert _meta(dynamodb)["status"]["S"] == target.value


def test_transition_keeps_gsi1pk_in_sync_with_status(store: JobStore, dynamodb: Any) -> None:
    # CONTRACT §2.2: "`gsi1pk` must be kept in sync with `status` on every write." The pipeline
    # board queries gsi1, so a stale gsi1pk makes a job invisible in the dashboard.
    _seed_job(dynamodb, JobStatus.PENDING)
    store.transition(JOB_ID, JobStatus.DISPATCHING)
    item = _meta(dynamodb)
    assert item["status"]["S"] == "DISPATCHING"
    assert item["gsi1pk"]["S"] == "STATUS#DISPATCHING"

    store.transition(JOB_ID, JobStatus.RUNNING)
    item = _meta(dynamodb)
    assert (item["status"]["S"], item["gsi1pk"]["S"]) == ("RUNNING", "STATUS#RUNNING")


def test_transition_is_visible_through_the_status_index(store: JobStore, dynamodb: Any) -> None:
    _seed_job(dynamodb, JobStatus.PENDING)
    store.transition(JOB_ID, JobStatus.DISPATCHING)
    found = dynamodb.query(
        TableName=TABLE,
        IndexName="gsi1",
        KeyConditionExpression="gsi1pk = :pk",
        ExpressionAttributeValues={":pk": {"S": "STATUS#DISPATCHING"}},
    )["Items"]
    assert [item["jobId"]["S"] for item in found] == [JOB_ID]


@pytest.mark.parametrize("terminal", TERMINAL_STATUSES)
@pytest.mark.parametrize(
    "target",
    [JobStatus.RUNNING, JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELLED],
)
def test_transition_refuses_to_clobber_an_already_terminal_status(
    store: JobStore, dynamodb: Any, terminal: JobStatus, target: JobStatus
) -> None:
    # CONTRACT §2.2: "Writers MUST use a DynamoDB conditional expression so a terminal status is
    # never overwritten." This is the race between a finishing container and an operator cancel.
    _seed_job(dynamodb, terminal)
    with pytest.raises(TerminalStatusError):
        store.transition(JOB_ID, target)
    item = _meta(dynamodb)
    assert item["status"]["S"] == terminal.value
    assert item["gsi1pk"]["S"] == f"STATUS#{terminal.value}"


@pytest.mark.parametrize("terminal", TERMINAL_STATUSES)
def test_mark_finished_refuses_to_clobber_an_already_terminal_status(
    store: JobStore, dynamodb: Any, terminal: JobStatus
) -> None:
    _seed_job(dynamodb, terminal)
    with pytest.raises(TerminalStatusError):
        store.mark_finished(JOB_ID, JobResult(status=JobStatus.SUCCEEDED, summary="too late"))
    assert _meta(dynamodb)["status"]["S"] == terminal.value


def test_transition_rejects_an_illegal_source_status(store: JobStore, dynamodb: Any) -> None:
    # PENDING -> RUNNING skips DISPATCHING and is not in CONTRACT §2.2.
    _seed_job(dynamodb, JobStatus.PENDING)
    with pytest.raises(TerminalStatusError):
        store.transition(JOB_ID, JobStatus.RUNNING)
    assert _meta(dynamodb)["status"]["S"] == "PENDING"


def test_transition_to_pending_is_rejected_before_any_write(store: JobStore) -> None:
    # Nothing re-opens a job, so PENDING is unreachable and the store says so locally.
    with pytest.raises(ValueError, match="not reachable"):
        store.transition(JOB_ID, JobStatus.PENDING)


def test_transition_on_a_missing_job_raises_rather_than_creating_one(store: JobStore) -> None:
    # An UpdateItem is an upsert; the condition is what stops a dispatcher typo inventing a job.
    with pytest.raises(TerminalStatusError):
        store.transition("no-such-job", JobStatus.DISPATCHING)
    assert store.get_job("no-such-job") is None


def test_transition_writes_extra_attributes_alongside_the_status(
    store: JobStore, dynamodb: Any
) -> None:
    _seed_job(dynamodb, JobStatus.PENDING)
    store.transition(JOB_ID, JobStatus.DISPATCHING, extra={"attempt": 2, "runtimeArn": "arn:x"})
    item = _meta(dynamodb)
    assert item["attempt"]["N"] == "2"
    assert item["runtimeArn"]["S"] == "arn:x"


def test_mark_running_records_the_session_and_runtime(store: JobStore, dynamodb: Any) -> None:
    # CONTRACT §2.1: startedAt / runtimeSessionId / runtimeArn are set when work begins.
    _seed_job(dynamodb, JobStatus.DISPATCHING)
    store.mark_running(JOB_ID, session_id="forge-abc-" + "0" * 32, runtime_arn="arn:aws:x")
    item = _meta(dynamodb)
    assert item["status"]["S"] == "RUNNING"
    assert item["runtimeSessionId"]["S"].startswith("forge-abc-")
    assert item["runtimeArn"]["S"] == "arn:aws:x"
    assert item["startedAt"]["S"].endswith("Z")


def test_mark_finished_writes_the_result_usage_and_error_maps(
    store: JobStore, dynamodb: Any
) -> None:
    # CONTRACT §2.1: result / usage / error are M attributes with documented inner keys.
    _seed_job(dynamodb, JobStatus.RUNNING)
    store.mark_finished(
        JOB_ID,
        JobResult(
            status=JobStatus.FAILED,
            pr_url=None,
            commit_sha="deadbeef",
            files_changed=4,
            summary="partial work pushed",
            usage=Usage(input_tokens=10, output_tokens=20, cost_usd="0.42", duration_sec=99),
            error_code="HarnessCrashed",
            error_message="exit 137",
            error_retryable=True,
        ),
    )
    item = _meta(dynamodb)
    assert item["status"]["S"] == "FAILED"
    assert item["gsi1pk"]["S"] == "STATUS#FAILED"
    assert item["finishedAt"]["S"].endswith("Z")

    result = _from_dynamo(item["result"]["M"])
    assert result == {
        "prUrl": None,
        "commitSha": "deadbeef",
        "filesChanged": 4,
        "summary": "partial work pushed",
        "outcome": None,
    }
    assert _from_dynamo(item["usage"]["M"]) == {
        "inputTokens": 10,
        "outputTokens": 20,
        "cacheReadInputTokens": 0,
        "cacheCreationInputTokens": 0,
        "costUsd": "0.42",
        "sessionCostUsd": "0",
        "durationSec": 99,
    }
    assert _from_dynamo(item["error"]["M"]) == {
        "code": "HarnessCrashed",
        "message": "exit 137",
        "retryable": True,
    }


def test_mark_finished_omits_the_error_map_on_success(store: JobStore, dynamodb: Any) -> None:
    _seed_job(dynamodb, JobStatus.RUNNING)
    store.mark_finished(
        JOB_ID,
        JobResult(status=JobStatus.SUCCEEDED, pr_url="https://example.invalid/pr/1", summary="ok"),
    )
    item = _meta(dynamodb)
    assert item["status"]["S"] == "SUCCEEDED"
    assert "error" not in item


# ---------------------------------------------------------------------- reads


def test_get_job_returns_an_unmarshalled_record_or_none(store: JobStore, dynamodb: Any) -> None:
    assert store.get_job(JOB_ID) is None
    _seed_job(dynamodb, JobStatus.PENDING)
    job = store.get_job(JOB_ID)
    assert job is not None
    assert job["status"] == "PENDING"
    assert job["jobId"] == JOB_ID


def test_current_status_returns_none_for_a_missing_or_unparsable_status(
    store: JobStore, dynamodb: Any
) -> None:
    assert store.current_status(JOB_ID) is None
    _seed_job(dynamodb, JobStatus.RUNNING)
    assert store.current_status(JOB_ID) is JobStatus.RUNNING

    dynamodb.update_item(
        TableName=TABLE,
        Key={"pk": {"S": f"JOB#{JOB_ID}"}, "sk": {"S": "META"}},
        UpdateExpression="SET #s = :s",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":s": {"S": "WHATEVER"}},
    )
    assert store.current_status(JOB_ID) is None


def test_update_progress_writes_the_progress_map_without_touching_status(
    store: JobStore, dynamodb: Any
) -> None:
    # CONTRACT §2.1 `progress`; deliberately not a transition, so a cancelled job still reports.
    _seed_job(dynamodb, JobStatus.CANCELLED)
    store.update_progress(JOB_ID, {"totalTasks": 5, "completedTasks": 2, "currentTask": "tests"})
    item = _meta(dynamodb)
    assert _from_dynamo(item["progress"]["M"]) == {
        "totalTasks": 5,
        "completedTasks": 2,
        "currentTask": "tests",
    }
    assert item["status"]["S"] == "CANCELLED"


# ---------------------------------------------------------------------- events


def test_append_event_writes_a_zero_padded_gapless_sequence_and_a_ttl(
    store: JobStore, dynamodb: Any
) -> None:
    # CONTRACT §2.3: seq is monotonic per job starting at 1, sk zero-padded to 6 digits, and
    # EVENT items carry a 90-day TTL.
    before = int(time.time())
    seqs = [
        store.append_event(JOB_ID, HarnessEvent(type=EventType.WORKSPACE_READY, message="cloned")),
        store.append_event(JOB_ID, HarnessEvent(type=EventType.HARNESS_STARTED)),
        store.append_event(JOB_ID, HarnessEvent(type=EventType.TASK_STARTED, message="task 1")),
    ]
    assert seqs == [1, 2, 3]

    items = _events(dynamodb)
    assert [item["sk"]["S"] for item in items] == ["EVENT#000001", "EVENT#000002", "EVENT#000003"]
    assert [int(item["seq"]["N"]) for item in items] == [1, 2, 3]
    assert items[0]["type"]["S"] == "WORKSPACE_READY"
    assert items[0]["message"]["S"] == "cloned"
    assert items[0]["at"]["S"].endswith("Z")

    ttl = int(items[0]["ttl"]["N"])
    assert before + EVENT_TTL_SECONDS <= ttl <= int(time.time()) + EVENT_TTL_SECONDS
    assert EVENT_TTL_SECONDS == 90 * 24 * 60 * 60


def test_append_event_sequences_are_independent_per_job(store: JobStore, dynamodb: Any) -> None:
    store.append_event("job-a", HarnessEvent(type=EventType.HEARTBEAT))
    store.append_event("job-a", HarnessEvent(type=EventType.HEARTBEAT))
    assert store.append_event("job-b", HarnessEvent(type=EventType.HEARTBEAT)) == 1
    assert [i["sk"]["S"] for i in _events(dynamodb, "job-b")] == ["EVENT#000001"]


def test_append_event_never_raises_when_the_write_fails(dynamodb: Any) -> None:
    # Losing a progress event must not fail the job it is reporting on; the authoritative
    # transcript is in S3 either way.
    store = JobStore("no-such-table", client=dynamodb)
    assert store.append_event(JOB_ID, HarnessEvent(type=EventType.ERROR, message="x")) == 1


def test_append_event_stores_the_nested_data_payload(store: JobStore, dynamodb: Any) -> None:
    store.append_event(
        JOB_ID,
        HarnessEvent(
            type=EventType.TOOL_USED,
            message="ran tests",
            data={"tool": "Bash", "args": ["pytest", "-q"], "ok": True, "exit": 0},
        ),
    )
    assert _from_dynamo(_events(dynamodb)[0]["data"]["M"]) == {
        "tool": "Bash",
        "args": ["pytest", "-q"],
        "ok": True,
        "exit": 0,
    }


def test_sync_sequence_picks_up_an_event_the_api_wrote_before_the_container_existed(
    store: JobStore, dynamodb: Any
) -> None:
    # The API writes JOB_ACCEPTED (seq 1) at submit time; the container's in-process counter must
    # continue from there instead of overwriting it.
    dynamodb.put_item(
        TableName=TABLE,
        Item={
            "pk": {"S": f"JOB#{JOB_ID}"},
            "sk": {"S": "EVENT#000001"},
            "seq": {"N": "1"},
            "at": {"S": utcnow()},
            "type": {"S": EventType.JOB_ACCEPTED.value},
            "message": {"S": "accepted"},
        },
    )
    assert store.sync_sequence(JOB_ID) == 1
    assert store.append_event(JOB_ID, HarnessEvent(type=EventType.WORKSPACE_READY)) == 2
    assert [i["sk"]["S"] for i in _events(dynamodb)] == ["EVENT#000001", "EVENT#000002"]


def test_sync_sequence_returns_zero_when_no_events_exist(store: JobStore) -> None:
    assert store.sync_sequence(JOB_ID) == 0
    assert store.append_event(JOB_ID, HarnessEvent(type=EventType.HEARTBEAT)) == 1


def test_sync_sequence_finds_the_highest_sequence_not_the_first(
    store: JobStore, dynamodb: Any
) -> None:
    for seq in (1, 2, 3, 11):
        dynamodb.put_item(
            TableName=TABLE,
            Item={
                "pk": {"S": f"JOB#{JOB_ID}"},
                "sk": {"S": JobStore.event_sk(seq)},
                "seq": {"N": str(seq)},
                "type": {"S": EventType.HEARTBEAT.value},
            },
        )
    assert store.sync_sequence(JOB_ID) == 11


# Cross-job reads (latest_job_with_pr, latest_job_for_branch) moved to the lookup Lambda with
# session-scoped IAM (ADR-0012); see tests/unit/test_lookup.py.


# ------------------------------------------------------------- cancel detection


def _request_cancel(client: Any, job_id: str = JOB_ID) -> None:
    """What the API's cancel route does to a RUNNING job: mark META, leave the status alone."""
    client.update_item(
        TableName=TABLE,
        Key={"pk": {"S": f"JOB#{job_id}"}, "sk": {"S": "META"}},
        UpdateExpression="SET cancelRequestedAt = :at",
        ExpressionAttributeValues={":at": {"S": utcnow()}},
    )


def test_cancel_requested_detects_a_cancel_requested_marker_on_the_meta_item(
    store: JobStore, dynamodb: Any
) -> None:
    # CONTRACT §4.2: the container polls for a cancel so it can stop cleanly and record a
    # reason. The API marks META for a RUNNING job and lets the container write the terminal
    # status, so the marker — not the event — is the signal.
    _seed_job(dynamodb, JobStatus.RUNNING)
    assert store.cancel_requested(JOB_ID) is False
    _request_cancel(dynamodb)
    assert store.cancel_requested(JOB_ID) is True


def test_cancel_requested_detects_a_status_already_set_to_cancelled(
    store: JobStore, dynamodb: Any
) -> None:
    # The API cancels a PENDING/DISPATCHING job outright, so there is no marker — only a status.
    _seed_job(dynamodb, JobStatus.CANCELLED)
    assert store.cancel_requested(JOB_ID) is True


def test_cancel_requested_is_false_for_a_running_job_that_was_never_cancelled(
    store: JobStore, dynamodb: Any
) -> None:
    _seed_job(dynamodb, JobStatus.RUNNING)
    assert store.cancel_requested(JOB_ID) is False


@pytest.mark.parametrize(
    "status",
    [JobStatus.PENDING, JobStatus.DISPATCHING, JobStatus.RUNNING, JobStatus.SUCCEEDED],
)
def test_cancel_requested_is_false_for_every_non_cancelled_status(
    store: JobStore, dynamodb: Any, status: JobStatus
) -> None:
    _seed_job(dynamodb, status)
    assert store.cancel_requested(JOB_ID) is False


def test_cancel_requested_is_false_for_a_job_that_does_not_exist(store: JobStore) -> None:
    assert store.cancel_requested("no-such-job") is False


def test_cancel_requested_ignores_the_event_log(store: JobStore, dynamodb: Any) -> None:
    # Deliberate: events are the human-readable log, META is the state. A CANCEL_REQUESTED event
    # on its own does not stop the work.
    _seed_job(dynamodb, JobStatus.RUNNING)
    store.append_event(JOB_ID, HarnessEvent(type=EventType.JOB_ACCEPTED))
    store.append_event(JOB_ID, HarnessEvent(type=EventType.CANCEL_REQUESTED, message="by user"))
    assert store.cancel_requested(JOB_ID) is False


def test_a_limit_one_query_with_a_filter_cannot_detect_a_cancel_event(dynamodb: Any) -> None:
    """Regression guard for the trap the previous implementation fell into.

    DynamoDB applies ``Limit`` *before* ``FilterExpression``, so `Limit=1` plus a filter reads
    only the first event (always ``JOB_ACCEPTED``, written by the API at submit time) and then
    discards it. Any future reader of the event log must not reintroduce this shape.
    """
    for seq, event_type in enumerate(
        (EventType.JOB_ACCEPTED, EventType.HEARTBEAT, EventType.CANCEL_REQUESTED), start=1
    ):
        dynamodb.put_item(
            TableName=TABLE,
            Item={
                "pk": {"S": f"JOB#{JOB_ID}"},
                "sk": {"S": JobStore.event_sk(seq)},
                "seq": {"N": str(seq)},
                "type": {"S": event_type.value},
            },
        )

    def _query(**extra: Any) -> dict[str, Any]:
        return dynamodb.query(
            TableName=TABLE,
            KeyConditionExpression="pk = :pk AND begins_with(sk, :prefix)",
            FilterExpression="#t = :cancel",
            ExpressionAttributeNames={"#t": "type"},
            ExpressionAttributeValues={
                ":pk": {"S": f"JOB#{JOB_ID}"},
                ":prefix": {"S": "EVENT#"},
                ":cancel": {"S": EventType.CANCEL_REQUESTED.value},
            },
            **extra,
        )

    assert _query(Limit=1).get("Items") == []
    assert len(_query()["Items"]) == 1


def test_cancel_requested_does_not_leak_across_jobs(store: JobStore, dynamodb: Any) -> None:
    _seed_job(dynamodb, JobStatus.RUNNING, job_id="job-a")
    _seed_job(dynamodb, JobStatus.RUNNING, job_id="job-b")
    _request_cancel(dynamodb, "job-a")
    assert store.cancel_requested("job-a") is True
    assert store.cancel_requested("job-b") is False


# ------------------------------------------------------------ value marshalling


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, {"NULL": True}),
        (True, {"BOOL": True}),
        (False, {"BOOL": False}),
        (0, {"N": "0"}),
        (42, {"N": "42"}),
        (-1, {"N": "-1"}),
        (1.5, {"N": "1.5"}),
        ("text", {"S": "text"}),
        ("", {"NULL": True}),
        ([], {"L": []}),
        ({}, {"M": {}}),
    ],
)
def test_to_dynamo_maps_each_scalar_to_its_attribute_type(
    value: Any, expected: dict[str, Any]
) -> None:
    # An empty string becomes NULL deliberately: DynamoDB historically round-tripped empty
    # strings in maps poorly, and NULL is unambiguous.
    assert _to_dynamo(value) == expected


def test_to_dynamo_round_trips_a_nested_structure_through_a_real_table(
    store: JobStore, dynamodb: Any
) -> None:
    payload: dict[str, Any] = {
        "prUrl": None,
        "summary": "",
        "filesChanged": 3,
        "cost": 1.25,
        "retryable": False,
        "tasks": [
            {"name": "task 1", "done": True},
            {"name": "task 2", "done": False, "note": None},
            [1, 2, 3],
        ],
        "nested": {"a": {"b": {"c": "deep"}}},
    }
    _seed_job(dynamodb, JobStatus.PENDING)
    store.transition(JOB_ID, JobStatus.DISPATCHING, extra={"result": payload})

    restored = _from_dynamo(_meta(dynamodb))["result"]
    # An empty string is intentionally lossy: it comes back as None.
    assert restored == {**payload, "summary": None}


def test_from_dynamo_unwraps_numbers_as_int_or_float() -> None:
    assert _from_dynamo({"a": {"N": "7"}, "b": {"N": "7.5"}}) == {"a": 7, "b": 7.5}


def test_from_dynamo_returns_none_for_an_unsupported_attribute_type() -> None:
    assert _from_dynamo({"blob": {"B": b"bytes"}}) == {"blob": None}
