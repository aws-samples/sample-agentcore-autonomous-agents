# SPDX-License-Identifier: MIT-0
"""The reaper Lambda (``lambdas/reaper/handler.py``) against a real DynamoDB table (moto).

Like the dispatcher, the reaper is named ``handler`` just as ``lambdas/api/handler.py`` is, so a
bare ``import handler`` is ambiguous. ``import reaper.handler`` resolves unambiguously under the
``lambdas`` pythonpath entry. The module binds ``TABLE`` and its boto3 client at import, so it is
imported *inside* ``mock_aws`` and reloaded per test.
"""

from __future__ import annotations

import importlib
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from types import ModuleType
from typing import Any

import boto3
import pytest
from moto import mock_aws

REGION = "us-east-1"
TABLE = "agent-forge-test-jobs"


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


NOW = datetime.now(timezone.utc)
LONG_AGO = _iso(NOW - timedelta(days=3650))
JUST_NOW = _iso(NOW)


@pytest.fixture(autouse=True)
def _aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SECURITY_TOKEN": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
        "FORGE_JOBS_TABLE": TABLE,
        # cutoff = max + grace. Generous so the suite's own runtime never trips a fresh job;
        # the 10-year-old fixtures are orphaned regardless.
        "FORGE_MAX_JOB_DURATION_SEC": "3600",
        "FORGE_REAPER_GRACE_SEC": "0",
    }.items():
        monkeypatch.setenv(key, value)


def _seed(
    client: Any, job_id: str, status: str, *, started_at: str | None, created_at: str
) -> None:
    item: dict[str, Any] = {
        "pk": {"S": f"JOB#{job_id}"},
        "sk": {"S": "META"},
        "jobId": {"S": job_id},
        "status": {"S": status},
        "gsi1pk": {"S": f"STATUS#{status}"},
        "gsi1sk": {"S": created_at},
        "createdAt": {"S": created_at},
        "harness": {"S": "claude"},
        "repo": {"S": "owner/name"},
    }
    if started_at is not None:
        item["startedAt"] = {"S": started_at}
    client.put_item(TableName=TABLE, Item=item)


def _meta(client: Any, job_id: str) -> dict[str, Any]:
    return client.get_item(
        TableName=TABLE, Key={"pk": {"S": f"JOB#{job_id}"}, "sk": {"S": "META"}}
    )["Item"]


@pytest.fixture
def reaper() -> Iterator[tuple[ModuleType, Any]]:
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
        module = importlib.reload(importlib.import_module("reaper.handler"))
        yield module, client


def test_an_orphaned_running_job_is_timed_out(reaper: tuple[ModuleType, Any]) -> None:
    module, client = reaper
    _seed(client, "old", "RUNNING", started_at=LONG_AGO, created_at=LONG_AGO)

    result = module.lambda_handler({}, None)

    assert result == {"scanned": 1, "reaped": 1}
    meta = _meta(client, "old")
    assert meta["status"]["S"] == "TIMED_OUT"
    assert meta["gsi1pk"]["S"] == "STATUS#TIMED_OUT"
    assert meta["needsAttention"]["BOOL"] is True
    assert meta["error"]["M"]["code"]["S"] == "Stalled"
    assert "finishedAt" in meta


def test_a_fresh_running_job_is_left_alone(reaper: tuple[ModuleType, Any]) -> None:
    module, client = reaper
    fresh = _iso(datetime.now(timezone.utc))
    _seed(client, "fresh", "RUNNING", started_at=fresh, created_at=fresh)

    result = module.lambda_handler({}, None)

    assert result == {"scanned": 1, "reaped": 0}
    assert _meta(client, "fresh")["status"]["S"] == "RUNNING"


def test_it_falls_back_to_created_at_when_started_at_is_absent(
    reaper: tuple[ModuleType, Any],
) -> None:
    # A job that never reached mark_running (no startedAt) but was created long ago is still
    # orphaned — a PENDING/DISPATCHING that somehow shows RUNNING in the index.
    module, client = reaper
    _seed(client, "nostart", "RUNNING", started_at=None, created_at=LONG_AGO)

    result = module.lambda_handler({}, None)

    assert result["reaped"] == 1
    assert _meta(client, "nostart")["status"]["S"] == "TIMED_OUT"


def test_only_running_jobs_are_considered(reaper: tuple[ModuleType, Any]) -> None:
    # Terminal and not-yet-running jobs never appear in the STATUS#RUNNING partition.
    module, client = reaper
    _seed(client, "done", "SUCCEEDED", started_at=LONG_AGO, created_at=LONG_AGO)
    _seed(client, "pending", "PENDING", started_at=None, created_at=LONG_AGO)

    result = module.lambda_handler({}, None)

    assert result == {"scanned": 0, "reaped": 0}
    assert _meta(client, "done")["status"]["S"] == "SUCCEEDED"
    assert _meta(client, "pending")["status"]["S"] == "PENDING"
