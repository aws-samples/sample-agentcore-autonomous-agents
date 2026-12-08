# SPDX-License-Identifier: MIT-0
"""The dispatcher Lambda (``lambdas/dispatcher/handler.py``).

Import note: there are two Lambda bundles in this repo and both name their entry module
``handler`` (``lambdas/api/handler.py`` and ``lambdas/dispatcher/handler.py``), so a bare
``import handler`` is ambiguous and whichever test file ran first would win. ``pythonpath``
already contains ``lambdas``, and both bundle directories are implicit namespace packages, so
``import dispatcher.handler`` resolves unambiguously with no ``sys.path`` surgery and no
conftest. The module is imported *inside* ``mock_aws`` and reloaded per test, because it binds
``TABLE`` and its boto3 clients at import time.

The invariant under test is at-most-once dispatch: duplicate delivery of the same event must not
start the same job twice, and that is enforced by a DynamoDB conditional expression rather than
by application bookkeeping — so it is exercised against a real table.
"""

from __future__ import annotations

import importlib
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

REGION = "us-east-1"
TABLE = "agent-forge-test-jobs"
JOB_ID = "11111111-2222-3333-4444-555555555555"
CLAUDE_ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/agent_forge_dev_claude-ab"
CODEX_ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/agent_forge_dev_codex-cd"

# CONTRACT §2.1: runtimeSessionId is >=33 chars. The invoke API accepts 33-256 and the response
# model constrains it to 1-100 of this charset, so the dispatcher must stay inside both.
SESSION_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-_]*$")
SESSION_ID_MIN = 33
SESSION_ID_MAX = 100


@dataclass
class FakeAgentCore:
    """Stand-in for the ``bedrock-agentcore`` client, recording every invoke."""

    error: ClientError | None = None
    calls: list[dict[str, Any]] = field(default_factory=list)

    def invoke_agent_runtime(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return {"response": _Body(b'{"jobId":"x","status":"RUNNING"}')}


class _Body:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return self._payload


@dataclass
class FakeLambdaContext:
    """Minimal context object: Powertools' logger reads these four attributes."""

    function_name: str = "agent-forge-dev-dispatcher"
    memory_limit_in_mb: int = 512
    invoked_function_arn: str = (
        "arn:aws:lambda:us-east-1:123456789012:function:agent-forge-dev-dispatcher"
    )
    aws_request_id: str = "00000000-0000-0000-0000-000000000000"


def _client_error(code: str, operation: str = "InvokeAgentRuntime") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def _event(**overrides: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "jobId": JOB_ID,
        "harness": "claude",
        "prompt": "Implement the tasks in .kiro/specs/foo/tasks.md",
        "repo": "owner/name",
        "baseRef": "main",
        "workBranch": "forge/ab12cd34",
        "maxDurationSec": 10_800,
        "openPr": True,
    }
    event.update(overrides)
    return event


@pytest.fixture(autouse=True)
def _aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SECURITY_TOKEN": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
        # Keep Powertools from reaching for an X-Ray daemon that does not exist here.
        "POWERTOOLS_TRACE_DISABLED": "1",
    }.items():
        monkeypatch.setenv(key, value)


@pytest.fixture
def dynamodb() -> Iterator[Any]:
    with mock_aws():
        client = boto3.client("dynamodb", region_name=REGION)
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": name, "AttributeType": "S"}
                for name in ("pk", "sk", "gsi1pk", "gsi1sk")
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
                }
            ],
        )
        yield client


@pytest.fixture
def runtime_arns() -> str:
    return f"claude={CLAUDE_ARN},codex={CODEX_ARN}"


@pytest.fixture
def dispatcher(
    dynamodb: Any, runtime_arns: str, monkeypatch: pytest.MonkeyPatch
) -> Iterator[ModuleType]:
    """The handler module, reloaded under moto with its environment in place."""
    monkeypatch.setenv("FORGE_JOBS_TABLE", TABLE)
    monkeypatch.setenv("FORGE_RUNTIME_ARNS", runtime_arns)
    monkeypatch.setenv("FORGE_APP", "agent-forge")
    monkeypatch.setenv("FORGE_STAGE", "dev")
    module = importlib.reload(importlib.import_module("dispatcher.handler"))
    yield module


@pytest.fixture
def agentcore(dispatcher: ModuleType, monkeypatch: pytest.MonkeyPatch) -> FakeAgentCore:
    fake = FakeAgentCore()
    monkeypatch.setattr(dispatcher, "_agentcore", fake)
    return fake


def _seed_job(client: Any, status: str = "PENDING") -> None:
    client.put_item(
        TableName=TABLE,
        Item={
            "pk": {"S": f"JOB#{JOB_ID}"},
            "sk": {"S": "META"},
            "jobId": {"S": JOB_ID},
            "status": {"S": status},
            "gsi1pk": {"S": f"STATUS#{status}"},
            "gsi1sk": {"S": "2026-01-01T00:00:00Z"},
            "harness": {"S": "claude"},
            "repo": {"S": "owner/name"},
        },
    )


def _meta(client: Any) -> dict[str, Any]:
    return client.get_item(
        TableName=TABLE, Key={"pk": {"S": f"JOB#{JOB_ID}"}, "sk": {"S": "META"}}
    )["Item"]


# ------------------------------------------------------- env mapping parsing


def test_runtime_arns_parses_the_env_mapping(dispatcher: ModuleType) -> None:
    assert dispatcher._runtime_arns() == {"claude": CLAUDE_ARN, "codex": CODEX_ARN}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", {}),
        ("claude=arn:1", {"claude": "arn:1"}),
        (" claude = arn:1 , codex = arn:2 ", {"claude": "arn:1", "codex": "arn:2"}),
        # Junk entries without `=` are dropped rather than crashing the dispatcher.
        ("claude=arn:1,garbage,codex=arn:2", {"claude": "arn:1", "codex": "arn:2"}),
        ("nothing", {}),
        # An ARN legitimately contains no `=`, but splitting on the first one keeps it intact.
        ("claude=arn:aws:x:y:z:runtime/a=b", {"claude": "arn:aws:x:y:z:runtime/a=b"}),
    ],
)
def test_runtime_arns_handles_every_env_shape(
    dispatcher: ModuleType, monkeypatch: pytest.MonkeyPatch, raw: str, expected: dict[str, str]
) -> None:
    monkeypatch.setenv("FORGE_RUNTIME_ARNS", raw)
    assert dispatcher._runtime_arns() == expected


# ----------------------------------------------------------- malformed events


@pytest.mark.parametrize(
    "event",
    [
        {},
        {"harness": "claude"},
        {"jobId": JOB_ID},
        {"jobId": "", "harness": "claude"},
        {"jobId": JOB_ID, "harness": ""},
        {"jobId": None, "harness": None},
    ],
)
def test_malformed_event_raises_rather_than_guessing(
    dispatcher: ModuleType, agentcore: FakeAgentCore, event: dict[str, Any]
) -> None:
    # Without a job id there is nothing to fail against in DynamoDB, so this must surface in the
    # dispatcher's own logs and metrics instead of being swallowed.
    with pytest.raises(ValueError, match="must include jobId and harness"):
        dispatcher.handler(event, FakeLambdaContext())
    assert agentcore.calls == []


# ------------------------------------------------------- undeployed harness


def test_undeployed_harness_marks_the_job_failed_and_does_not_invoke(
    dispatcher: ModuleType, agentcore: FakeAgentCore, dynamodb: Any
) -> None:
    # `-c harnesses=claude,codex` leaves kiro undeployed; a job for it must fail with a clear
    # code rather than hang in PENDING forever.
    _seed_job(dynamodb)
    result = dispatcher.handler(_event(harness="kiro"), FakeLambdaContext())
    assert result == {"jobId": JOB_ID, "status": "FAILED", "reason": "HarnessNotDeployed"}
    assert agentcore.calls == []

    item = _meta(dynamodb)
    assert item["status"]["S"] == "FAILED"
    # CONTRACT §2.2: gsi1pk is kept in sync with status on every write.
    assert item["gsi1pk"]["S"] == "STATUS#FAILED"
    error = item["error"]["M"]
    assert error["code"]["S"] == "HarnessNotDeployed"
    assert error["retryable"]["BOOL"] is False
    assert "kiro" in error["message"]["S"]


def test_undeployed_harness_with_no_runtimes_at_all_still_fails_cleanly(
    dispatcher: ModuleType, agentcore: FakeAgentCore, dynamodb: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORGE_RUNTIME_ARNS", "")
    _seed_job(dynamodb)
    result = dispatcher.handler(_event(), FakeLambdaContext())
    assert result["status"] == "FAILED"
    assert agentcore.calls == []


# ------------------------------------------------------------- the happy path


def test_happy_path_transitions_pending_to_dispatching_and_invokes_once(
    dispatcher: ModuleType, agentcore: FakeAgentCore, dynamodb: Any
) -> None:
    # CONTRACT §2.2: PENDING -> DISPATCHING is the dispatcher's only status write on success.
    _seed_job(dynamodb)
    result = dispatcher.handler(_event(), FakeLambdaContext())
    assert result["jobId"] == JOB_ID
    assert result["status"] == "DISPATCHING"

    item = _meta(dynamodb)
    assert item["status"]["S"] == "DISPATCHING"
    assert item["gsi1pk"]["S"] == "STATUS#DISPATCHING"
    assert item["runtimeArn"]["S"] == CLAUDE_ARN
    assert item["runtimeSessionId"]["S"] == result["runtimeSessionId"]

    assert len(agentcore.calls) == 1
    call = agentcore.calls[0]
    assert call["agentRuntimeArn"] == CLAUDE_ARN
    assert call["contentType"] == "application/json"
    # CONTRACT §4.1: the container receives the submitted job payload verbatim.
    assert json.loads(call["payload"]) == _event()


def test_session_id_satisfies_both_agentcore_length_and_charset_limits(
    dispatcher: ModuleType, agentcore: FakeAgentCore, dynamodb: Any
) -> None:
    _seed_job(dynamodb)
    result = dispatcher.handler(_event(), FakeLambdaContext())
    session_id = agentcore.calls[0]["runtimeSessionId"]
    assert session_id == result["runtimeSessionId"]
    assert SESSION_ID_MIN <= len(session_id) <= SESSION_ID_MAX
    assert SESSION_ID_RE.match(session_id)
    # ADR-0012: the session id IS the job id, so aws:AgentCoreRuntimeSourceSid in the session's
    # credentials resolves to the job id and IAM can scope S3/DynamoDB to this job.
    assert session_id == JOB_ID


@pytest.mark.parametrize("job_id", ["a", "j1", "x" * 101, "has.dots.in.it.which.is.too.short-no"])
def test_a_job_id_that_cannot_be_a_session_id_is_a_hard_error(
    dispatcher: ModuleType, job_id: str
) -> None:
    # The API issues UUID job ids, so this never fires in production; it exists so a future
    # change to job id shape cannot silently weaken the IAM scoping (ADR-0012).
    with pytest.raises(ValueError, match="session id"):
        dispatcher._session_id(job_id)


def test_session_id_is_stable_per_job(dispatcher: ModuleType) -> None:
    # A retried dispatch reattaches to the job's own session rather than minting a fresh one:
    # the IAM scoping requires sid == job id (ADR-0012).
    assert dispatcher._session_id(JOB_ID) == dispatcher._session_id(JOB_ID) == JOB_ID


def test_a_deployed_harness_reaches_its_own_runtime_only(
    dispatcher: ModuleType, agentcore: FakeAgentCore, dynamodb: Any
) -> None:
    # ADR-0002: one runtime per harness, and the dispatcher's mapping is the only thing that
    # decides which one a job reaches.
    _seed_job(dynamodb)
    dispatcher.handler(_event(harness="codex"), FakeLambdaContext())
    assert agentcore.calls[0]["agentRuntimeArn"] == CODEX_ARN


# ---------------------------------------------- at-most-once under duplicate delivery


@pytest.mark.parametrize(
    "status", ["DISPATCHING", "RUNNING", "SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELLED"]
)
def test_duplicate_delivery_returns_skipped_and_does_not_invoke_again(
    dispatcher: ModuleType, agentcore: FakeAgentCore, dynamodb: Any, status: str
) -> None:
    # CONTRACT §2.2: the conditional expression on `status = PENDING` is what makes dispatch
    # at-most-once. A duplicate SQS/Lambda delivery must be a no-op, not a second job.
    _seed_job(dynamodb, status)
    assert dispatcher.handler(_event(), FakeLambdaContext()) == {
        "jobId": JOB_ID,
        "status": "SKIPPED",
    }
    assert agentcore.calls == []
    assert _meta(dynamodb)["status"]["S"] == status


def test_dispatching_the_same_event_twice_invokes_exactly_once(
    dispatcher: ModuleType, agentcore: FakeAgentCore, dynamodb: Any
) -> None:
    _seed_job(dynamodb)
    event = _event()
    first = dispatcher.handler(event, FakeLambdaContext())
    second = dispatcher.handler(event, FakeLambdaContext())
    assert first["status"] == "DISPATCHING"
    assert second == {"jobId": JOB_ID, "status": "SKIPPED"}
    assert len(agentcore.calls) == 1


def test_a_job_that_does_not_exist_is_skipped_rather_than_created(
    dispatcher: ModuleType, agentcore: FakeAgentCore, dynamodb: Any
) -> None:
    # UpdateItem is an upsert; the condition is what stops a stray event inventing a job record.
    assert dispatcher.handler(_event(), FakeLambdaContext())["status"] == "SKIPPED"
    assert agentcore.calls == []
    assert "Item" not in dynamodb.get_item(
        TableName=TABLE, Key={"pk": {"S": f"JOB#{JOB_ID}"}, "sk": {"S": "META"}}
    )


# ------------------------------------------------------------- invoke failures


@pytest.mark.parametrize(
    "code",
    [
        "RetryableConflictException",
        "ThrottlingException",
        "ServiceQuotaExceededException",
        "InternalServerException",
    ],
)
def test_a_retryable_invoke_failure_re_raises_after_marking_the_job_failed(
    dispatcher: ModuleType, agentcore: FakeAgentCore, dynamodb: Any, code: str
) -> None:
    # Re-raising is what lets the Lambda's own `retry_attempts=1` have another go; the failure is
    # still recorded so the job is never silently stuck in DISPATCHING.
    _seed_job(dynamodb)
    agentcore.error = _client_error(code)
    with pytest.raises(ClientError):
        dispatcher.handler(_event(), FakeLambdaContext())

    item = _meta(dynamodb)
    assert item["status"]["S"] == "FAILED"
    assert item["gsi1pk"]["S"] == "STATUS#FAILED"
    assert item["error"]["M"]["code"]["S"] == code
    assert item["error"]["M"]["retryable"]["BOOL"] is True


@pytest.mark.parametrize(
    "code",
    [
        "AccessDeniedException",
        "ResourceNotFoundException",
        "ValidationException",
        "RuntimeClientError",
    ],
)
def test_a_non_retryable_invoke_failure_returns_failed_without_raising(
    dispatcher: ModuleType, agentcore: FakeAgentCore, dynamodb: Any, code: str
) -> None:
    # Raising here would burn the Lambda retry on something that cannot succeed, and would show
    # up as an unhandled invocation error rather than a failed job.
    _seed_job(dynamodb)
    agentcore.error = _client_error(code)
    assert dispatcher.handler(_event(), FakeLambdaContext()) == {
        "jobId": JOB_ID,
        "status": "FAILED",
        "reason": code,
    }
    item = _meta(dynamodb)
    assert item["status"]["S"] == "FAILED"
    assert item["error"]["M"]["retryable"]["BOOL"] is False


def test_recording_a_dispatch_failure_never_clobbers_a_terminal_status(
    dispatcher: ModuleType, dynamodb: Any
) -> None:
    # CONTRACT §2.2: "a terminal status is never overwritten." A job cancelled while the
    # dispatcher was in flight must stay cancelled.
    _seed_job(dynamodb, "CANCELLED")
    dispatcher._fail(JOB_ID, "AccessDeniedException", "nope", retryable=False)
    item = _meta(dynamodb)
    assert item["status"]["S"] == "CANCELLED"
    assert "error" not in item


def test_recording_a_dispatch_failure_truncates_a_long_message(
    dispatcher: ModuleType, dynamodb: Any
) -> None:
    _seed_job(dynamodb)
    dispatcher._fail(JOB_ID, "SomeCode", "x" * 5_000, retryable=False)
    assert len(_meta(dynamodb)["error"]["M"]["message"]["S"]) == 1024


def test_recording_a_dispatch_failure_on_a_missing_job_does_not_raise(
    dispatcher: ModuleType,
) -> None:
    dispatcher._fail("no-such-job", "SomeCode", "message", retryable=False)


def test_transition_to_dispatching_is_conditional_on_pending(
    dispatcher: ModuleType, dynamodb: Any
) -> None:
    _seed_job(dynamodb, "RUNNING")
    with pytest.raises(ClientError) as caught:
        dispatcher._transition_to_dispatching(JOB_ID, "s" * 40, CLAUDE_ARN)
    assert caught.value.response["Error"]["Code"] == "ConditionalCheckFailedException"


# --------------------------------------------------------------- no secrets leak


def test_the_dispatcher_environment_carries_no_secret_material(dispatcher: ModuleType) -> None:
    # Security invariant 1: the dispatcher only ever handles ARNs and names.
    assert dispatcher.TABLE == TABLE
    assert all("secret" not in key.lower() for key in dispatcher._runtime_arns())
