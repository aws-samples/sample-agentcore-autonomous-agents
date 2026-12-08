# SPDX-License-Identifier: MIT-0
"""The job lookup Lambda (``lambdas/lookup/handler.py``) against moto DynamoDB and S3
(threat-model T003/T004/T005, M018, ADR-0012).

The runner's three cross-job reads, served with two bindings a direct DynamoDB read never had:
the caller must prove its session (an attestation object only its own ``jobs/<id>/`` prefix
could hold), and every answer is confined to the caller's own repository.
"""

from __future__ import annotations

import importlib
from collections.abc import Iterator
from types import ModuleType
from typing import Any

import boto3
import pytest
from moto import mock_aws

REGION = "us-east-1"
TABLE = "agent-forge-test-jobs"
BUCKET = "agent-forge-test-artifacts"
CALLER = "11111111-2222-3333-4444-555555555555"
NONCE = "a" * 43
OTHER_NONCE = "b" * 43


@pytest.fixture(autouse=True)
def _aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SECURITY_TOKEN": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
        "FORGE_JOBS_TABLE": TABLE,
        "FORGE_ARTIFACTS_BUCKET": BUCKET,
        "FORGE_REQUIRE_ATTESTATION": "true",
    }.items():
        monkeypatch.setenv(key, value)


def _seed(
    client: Any,
    job_id: str,
    created_at: str,
    *,
    repo: str = "owner/name",
    work_branch: str | None = None,
    pr_url: str | None = None,
    session_key: str | None = None,
    status: str = "SUCCEEDED",
) -> None:
    item: dict[str, Any] = {
        "pk": {"S": f"JOB#{job_id}"},
        "sk": {"S": "META"},
        "jobId": {"S": job_id},
        "status": {"S": status},
        "gsi1pk": {"S": f"STATUS#{status}"},
        "gsi1sk": {"S": created_at},
        "gsi2pk": {"S": f"REPO#{repo}"},
        "gsi2sk": {"S": created_at},
        "repo": {"S": repo},
        "workBranch": {"S": work_branch or f"forge/{job_id[:8]}"},
    }
    if pr_url is not None:
        item["result"] = {"M": {"prUrl": {"S": pr_url}}}
    if session_key is not None:
        item["sessionKey"] = {"S": session_key}
    client.put_item(TableName=TABLE, Item=item)


@pytest.fixture
def lookup() -> Iterator[tuple[ModuleType, Any, Any]]:
    with mock_aws():
        ddb = boto3.client("dynamodb", region_name=REGION)
        ddb.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": name, "AttributeType": "S"}
                for name in ("pk", "sk", "gsi2pk", "gsi2sk")
            ],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "gsi2",
                    "KeySchema": [
                        {"AttributeName": "gsi2pk", "KeyType": "HASH"},
                        {"AttributeName": "gsi2sk", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
        )
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket=BUCKET)
        # The caller: a RUNNING job on owner/name whose session wrote its attestation object.
        _seed(ddb, CALLER, "2026-10-10T00:00:00Z", status="RUNNING")
        s3.put_object(Bucket=BUCKET, Key=f"jobs/{CALLER}/.attest/{NONCE}", Body=b"")
        module = importlib.reload(importlib.import_module("lookup.handler"))
        yield module, ddb, s3


def _ask(module: ModuleType, action: str, **fields: Any) -> dict[str, Any]:
    return module.lambda_handler(
        {"action": action, "jobId": CALLER, "nonce": NONCE, **fields}, None
    )


# ----------------------------------------------------------------- the three reads


def test_latest_job_with_pr_returns_the_newest_pr_job_on_the_callers_repo(
    lookup: tuple[ModuleType, Any, Any],
) -> None:
    module, ddb, _ = lookup
    _seed(ddb, "old-pr", "2026-10-01T00:00:00Z", pr_url="https://x/pull/1")
    _seed(ddb, "live-pr", "2026-10-02T00:00:00Z", pr_url="https://x/pull/2")
    _seed(ddb, "no-op", "2026-10-03T00:00:00Z")
    _seed(ddb, "foreign", "2026-10-05T00:00:00Z", repo="owner/other", pr_url="https://x/p/9")

    out = _ask(module, "latest_job_with_pr")
    assert out["job"]["jobId"] == "live-pr"


def test_latest_job_with_pr_is_scoped_to_the_session_key(
    lookup: tuple[ModuleType, Any, Any],
) -> None:
    # The cross-session theft the scope exists to prevent (job 95155561, 2026-10-31).
    module, ddb, _ = lookup
    _seed(
        ddb, "consent-pr", "2026-10-02T00:00:00Z", pr_url="https://x/pull/7", session_key="consent"
    )
    _seed(ddb, "nav-pr", "2026-10-01T00:00:00Z", pr_url="https://x/pull/3", session_key="nav")
    _seed(ddb, "keyless-pr", "2026-09-01T00:00:00Z", pr_url="https://x/pull/1")

    assert _ask(module, "latest_job_with_pr", sessionKey="nav")["job"]["jobId"] == "nav-pr"
    assert _ask(module, "latest_job_with_pr", sessionKey="consent")["job"]["jobId"] == "consent-pr"
    assert _ask(module, "latest_job_with_pr", sessionKey="brand-new")["job"] is None
    # A record with no sessionKey belongs to the repo-named session.
    assert (
        _ask(module, "latest_job_with_pr", sessionKey="owner/name")["job"]["jobId"] == "keyless-pr"
    )


def test_latest_job_for_branch_finds_the_newest_job_on_that_branch(
    lookup: tuple[ModuleType, Any, Any],
) -> None:
    module, ddb, _ = lookup
    _seed(ddb, "first", "2026-10-01T00:00:00Z", work_branch="forge/abc")
    _seed(ddb, "second", "2026-10-02T00:00:00Z", work_branch="forge/abc", session_key="s1")
    _seed(ddb, "elsewhere", "2026-10-03T00:00:00Z", work_branch="forge/abc", repo="owner/other")

    out = _ask(module, "latest_job_for_branch", branch="forge/abc")
    assert out["job"]["jobId"] == "second"
    assert _ask(module, "latest_job_for_branch", branch="forge/none")["job"] is None


def test_get_job_returns_a_job_on_the_callers_repo_and_hides_others(
    lookup: tuple[ModuleType, Any, Any],
) -> None:
    module, ddb, _ = lookup
    mine = "22222222-2222-3333-4444-555555555555"
    theirs = "33333333-2222-3333-4444-555555555555"
    _seed(ddb, mine, "2026-10-01T00:00:00Z")
    _seed(ddb, theirs, "2026-10-01T00:00:00Z", repo="owner/other")

    assert _ask(module, "get_job", targetJobId=mine)["job"]["jobId"] == mine
    # Indistinguishable from "no such job": the caller learns nothing about other repos.
    assert _ask(module, "get_job", targetJobId=theirs) == {"job": None}
    assert _ask(module, "get_job", targetJobId="44444444-2222-3333-4444-555555555555") == {
        "job": None
    }


# ----------------------------------------------------------------- the bindings


def _refusal(module: ModuleType, event: dict[str, Any]) -> str:
    out = module.lambda_handler(event, None)
    assert set(out) == {"error"}, out
    return out["error"]["code"]


def test_a_request_without_a_valid_attestation_is_refused(
    lookup: tuple[ModuleType, Any, Any],
) -> None:
    module, _, _ = lookup
    base = {"action": "latest_job_with_pr", "jobId": CALLER}
    assert _refusal(module, base) == "AttestationMissing"
    assert _refusal(module, {**base, "nonce": "short"}) == "AttestationMissing"
    # A well-formed nonce whose object was never written: only the caller's own session could
    # have written under jobs/<CALLER>/, so this caller does not hold that session.
    assert _refusal(module, {**base, "nonce": OTHER_NONCE}) == "AttestationInvalid"


def test_an_attestation_for_another_job_does_not_transfer(
    lookup: tuple[ModuleType, Any, Any],
) -> None:
    # Job B's nonce exists, but under jobs/B/; claiming to be B with A's credentials would have
    # failed at the S3 write, and claiming A with B's nonce fails here.
    module, ddb, s3 = lookup
    other = "99999999-2222-3333-4444-555555555555"
    _seed(ddb, other, "2026-10-01T00:00:00Z", status="RUNNING")
    s3.put_object(Bucket=BUCKET, Key=f"jobs/{other}/.attest/{OTHER_NONCE}", Body=b"")
    assert (
        _refusal(module, {"action": "latest_job_with_pr", "jobId": CALLER, "nonce": OTHER_NONCE})
        == "AttestationInvalid"
    )


def test_attestation_is_not_demanded_when_session_scoping_is_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FORGE_REQUIRE_ATTESTATION", "false")
    with mock_aws():
        ddb = boto3.client("dynamodb", region_name=REGION)
        ddb.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": n, "AttributeType": "S"} for n in ("pk", "sk", "gsi2pk", "gsi2sk")
            ],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "gsi2",
                    "KeySchema": [
                        {"AttributeName": "gsi2pk", "KeyType": "HASH"},
                        {"AttributeName": "gsi2sk", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
        )
        _seed(ddb, CALLER, "2026-10-10T00:00:00Z", status="RUNNING")
        module = importlib.reload(importlib.import_module("lookup.handler"))
        out = module.lambda_handler({"action": "latest_job_with_pr", "jobId": CALLER}, None)
        assert out == {"job": None}


@pytest.mark.parametrize(
    "event",
    [
        {"action": "get_job", "jobId": "not-a-uuid", "nonce": NONCE},
        {"action": "get_job", "jobId": CALLER, "nonce": NONCE, "targetJobId": "x"},
        {"action": "latest_job_for_branch", "jobId": CALLER, "nonce": NONCE, "branch": "-bad"},
        {"action": "delete_everything", "jobId": CALLER, "nonce": NONCE},
    ],
)
def test_malformed_requests_are_refused(
    lookup: tuple[ModuleType, Any, Any], event: dict[str, Any]
) -> None:
    module, _, _ = lookup
    assert _refusal(module, event) == "BadRequest"


def test_an_unknown_caller_is_refused_before_any_attestation_check(
    lookup: tuple[ModuleType, Any, Any],
) -> None:
    module, _, _ = lookup
    ghost = "55555555-2222-3333-4444-555555555555"
    assert _refusal(module, {"action": "latest_job_with_pr", "jobId": ghost, "nonce": NONCE}) == (
        "CallerUnknown"
    )
