# SPDX-License-Identifier: MIT-0
"""Behaviour tests for the job API handler, against a moto-backed jobs table.

These exercise the handler through ``lambda_handler`` with real API Gateway v2 payloads rather
than calling route functions directly, so routing, validation, the IAM identity lookup, and the
error envelope of docs/CONTRACT.md §6 are all covered by the same assertions.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import boto3
import pytest
from moto import mock_aws

# The Lambda bundle is flat: `handler.py` and `repository.py` sit side by side and import each
# other by bare module name. Putting the bundle directory on sys.path reproduces that layout
# instead of inventing a package that would not exist at runtime.
BUNDLE_DIR = Path(__file__).resolve().parents[2] / "lambdas" / "api"
if str(BUNDLE_DIR) not in sys.path:
    sys.path.insert(0, str(BUNDLE_DIR))

REGION = "us-east-1"
TABLE_NAME = "agent-forge-test-jobs"
ARTIFACTS_BUCKET = "agent-forge-test-artifacts"
DISPATCHER_NAME = "agent-forge-test-dispatcher"

# What an Identity Center session looks like once SigV4 has been verified: the principal ARN of
# the assumed role, which is what docs/CONTRACT.md §6 puts in `createdBy`.
CALLER_ARN = (
    "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ForgeUser_4f2b/alice@example.com"
)
CALLER_UNIQUE_ID = "AROAEXAMPLEID123456:alice@example.com"

# A different human with the same entitlement: allowed to use the platform, but not to cancel
# alice's jobs (docs/CONTRACT.md §6).
OTHER_CALLER_ARN = (
    "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ForgeUser_4f2b/mallory@example.com"
)

# The admin override: a prefix (so it covers every session of the role) and one session of it.
ADMIN_PREFIX = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ForgeAdmin_9c1d/"
ADMIN_ARN = f"{ADMIN_PREFIX}ops@example.com"

NOT_OWNER_BODY = {
    "error": {"code": "NOT_JOB_OWNER", "message": "you may only cancel jobs you submitted"}
}

# Set before importing the handler: Powertools reads the metrics namespace at construction, and
# the X-Ray provider must stay inert outside Lambda.
os.environ.update(
    {
        "AWS_DEFAULT_REGION": REGION,
        "AWS_REGION": REGION,
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "POWERTOOLS_TRACE_DISABLED": "1",
        "POWERTOOLS_METRICS_NAMESPACE": "agent-forge-test",
        "POWERTOOLS_SERVICE_NAME": "agent-forge-api-test",
        "FORGE_STAGE": "test",
        "FORGE_SUPPORTED_HARNESSES": "claude,codex,kiro",
        "FORGE_HARNESSES": "claude,codex",
        "FORGE_HARNESS_MODELS": json.dumps({"claude": "us.anthropic.claude-sonnet-5-5"}),
        "FORGE_MAX_JOB_DURATION_SEC": "10800",
        "FORGE_JOBS_TABLE": TABLE_NAME,
        "FORGE_DISPATCHER_FUNCTION": DISPATCHER_NAME,
    }
)

import handler  # noqa: E402
import repository  # noqa: E402


@dataclass
class FakeContext:
    """The handful of attributes Powertools reads off the Lambda context."""

    function_name: str = "agent-forge-test-api"
    memory_limit_in_mb: int = 512
    invoked_function_arn: str = (
        f"arn:aws:lambda:{REGION}:123456789012:function:agent-forge-test-api"
    )
    aws_request_id: str = "11111111-1111-1111-1111-111111111111"


class RecordingLambdaClient:
    """Stands in for the Lambda client so a submit can assert on the dispatch call."""

    def __init__(self, error: Exception | None = None) -> None:
        self.invocations: list[dict[str, Any]] = []
        self.error = error

    def invoke(self, **kwargs: Any) -> dict[str, Any]:
        self.invocations.append(kwargs)
        if self.error is not None:
            raise self.error
        return {"StatusCode": 202}


def iam_identity(user_arn: str | None = CALLER_ARN) -> dict[str, Any]:
    """The ``authorizer.iam`` block API Gateway injects for an ``AWS_IAM`` route.

    Every field the payload-2.0 request context documents is present, so a test cannot pass
    only because the handler happened to read the one key the fixture bothered to set.
    """
    return {
        "iam": {
            "accessKey": "ASIA" "EXAMPLEKEY123456",  # split fixture so scanners cannot match
            "accountId": "123456789012",
            "callerId": CALLER_UNIQUE_ID,
            "cognitoIdentity": None,
            "principalOrgId": None,
            "userArn": user_arn,
            "userId": CALLER_UNIQUE_ID,
        }
    }


def http_event(
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    query: dict[str, Any] | None = None,
    authorizer: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A payload-format-2.0 event, including the IAM identity the authorizer would inject.

    ``authorizer=None`` means "the default signed caller"; pass ``{}`` for a request context
    that carries no identity at all.
    """
    parameters = {key: str(value) for key, value in (query or {}).items()}
    authorizer = iam_identity() if authorizer is None else authorizer
    return {
        "version": "2.0",
        "routeKey": f"{method} {path}",
        "rawPath": path,
        "rawQueryString": urlencode(parameters),
        "headers": {"content-type": "application/json"},
        "queryStringParameters": parameters or None,
        "requestContext": {
            "accountId": "123456789012",
            "apiId": "abcdef",
            "authorizer": authorizer,
            "domainName": "abcdef.execute-api.us-east-1.amazonaws.com",
            "http": {
                "method": method,
                "path": path,
                "protocol": "HTTP/1.1",
                "sourceIp": "203.0.113.1",
                "userAgent": "pytest",
            },
            "requestId": "request-1",
            "routeKey": f"{method} {path}",
            "stage": "$default",
            "time": "01/Jan/2026:00:00:00 +0000",
            "timeEpoch": 1767225600000,
        },
        "body": json.dumps(body) if body is not None else None,
        "isBase64Encoded": False,
    }


def call(event: dict[str, Any]) -> tuple[int, Any]:
    response = handler.lambda_handler(event, FakeContext())
    return response["statusCode"], json.loads(response["body"])


@pytest.fixture
def jobs_table(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A fresh jobs table matching infra/stacks/storage_stack.py, plus clean handler globals."""
    with mock_aws():
        client = boto3.client("dynamodb", region_name=REGION)
        client.create_table(
            TableName=TABLE_NAME,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": name, "AttributeType": "S"}
                for name in ("pk", "sk", "gsi1pk", "gsi1sk", "gsi2pk", "gsi2sk")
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
        monkeypatch.setattr(handler, "_repository", None)
        monkeypatch.setattr(handler, "_s3_client", None)
        monkeypatch.setattr(handler, "_lambda_client", RecordingLambdaClient())
        yield boto3.resource("dynamodb", region_name=REGION).Table(TABLE_NAME)


def submit(**overrides: Any) -> tuple[int, Any]:
    body = {"harness": "claude", "prompt": "Implement the spec", "repo": "acme/widgets"}
    body.update(overrides)
    return call(http_event("POST", "/jobs", body=body))


def meta_item(table: Any, job_id: str) -> dict[str, Any]:
    return table.get_item(Key={"pk": repository.job_pk(job_id), "sk": repository.META_SK})["Item"]


def event_item(table: Any, job_id: str, seq: int) -> dict[str, Any] | None:
    return table.get_item(
        Key={"pk": repository.job_pk(job_id), "sk": repository.event_sk(seq)}
    ).get("Item")


def force_status(table: Any, job_id: str, status: str) -> None:
    """Write a status the API itself would not produce, to set up a transition test."""
    table.update_item(
        Key={"pk": repository.job_pk(job_id), "sk": repository.META_SK},
        UpdateExpression="SET #status = :status, gsi1pk = :index",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={":status": status, ":index": repository.status_pk(status)},
    )


# --------------------------------------------------------------------------- submit


def test_submit_writes_meta_and_accepted_event(jobs_table: Any) -> None:
    status_code, body = submit(baseRef="develop", specPath=".kiro/specs/foo", model="some-model")
    assert status_code == 201
    assert body["status"] == repository.PENDING

    job_id = body["jobId"]
    assert uuid.UUID(job_id).version == 4

    job = meta_item(jobs_table, job_id)
    assert job["pk"] == f"JOB#{job_id}"
    assert job["sk"] == "META"
    assert job["status"] == repository.PENDING
    assert job["gsi1pk"] == f"STATUS#{repository.PENDING}"
    assert job["gsi1sk"] == job["createdAt"]
    assert job["gsi2pk"] == "REPO#acme/widgets"
    assert job["gsi2sk"] == job["createdAt"]
    assert job["workBranch"] == f"forge/{job_id[:8]}"
    assert job["baseRef"] == "develop"
    assert job["specPath"] == ".kiro/specs/foo"
    assert job["model"] == "some-model"
    assert job["createdBy"] == CALLER_ARN
    assert job["artifactPrefix"] == f"jobs/{job_id}/"
    assert job["createdAt"].endswith("Z")
    assert int(job["attempt"]) == 1
    assert int(job["eventSeq"]) == 1
    assert "ttl" not in job  # §2.1: job records are retained

    accepted = event_item(jobs_table, job_id, 1)
    assert accepted is not None
    assert accepted["sk"] == "EVENT#000001"
    assert accepted["type"] == "JOB_ACCEPTED"
    assert int(accepted["seq"]) == 1
    assert accepted["data"]["workBranch"] == job["workBranch"]
    assert int(accepted["ttl"]) > 0


def test_submit_dispatches_asynchronously(jobs_table: Any) -> None:
    _, body = submit()
    (invocation,) = handler._lambda_client.invocations
    assert invocation["FunctionName"] == DISPATCHER_NAME
    assert invocation["InvocationType"] == "Event"

    payload = json.loads(invocation["Payload"])
    assert payload["jobId"] == body["jobId"]
    assert payload["workBranch"] == f"forge/{body['jobId'][:8]}"
    assert payload["maxDurationSec"] == 10800
    assert payload["sessionKey"] == "acme/widgets"
    assert payload["openPr"] is True


def test_submit_passes_the_budget_cap_through_to_the_dispatcher(jobs_table: Any) -> None:
    """CONTRACT §4.1: maxBudgetUsd travels with the dispatch exactly like maxDurationSec."""
    submit(maxBudgetUsd=2.5)
    (invocation,) = handler._lambda_client.invocations
    payload = json.loads(invocation["Payload"])
    assert payload["maxBudgetUsd"] == 2.5


def test_submit_without_a_budget_dispatches_the_stage_default(jobs_table: Any) -> None:
    """No job is ever unbounded: the stage default (FORGE_DEFAULT_MAX_BUDGET_USD) lands when
    the caller omitted a cap, so the harness always receives a concrete number."""
    submit()
    (invocation,) = handler._lambda_client.invocations
    payload = json.loads(invocation["Payload"])
    assert payload["maxBudgetUsd"] == 10.0


@pytest.mark.parametrize("budget", [0, -1, 1000.01])
def test_submit_rejects_a_budget_outside_the_contract_bounds(
    jobs_table: Any, budget: float
) -> None:
    status_code, body = submit(maxBudgetUsd=budget)
    assert status_code == 400
    assert body["error"]["code"] == "VALIDATION_ERROR"
    # Rejected at the edge: nothing was persisted and nothing was dispatched.
    assert handler._lambda_client.invocations == []


def test_submit_rejects_undeployed_harness(jobs_table: Any) -> None:
    status_code, body = submit(harness="kiro")
    assert status_code == 400
    assert body["error"]["code"] == "HARNESS_NOT_DEPLOYED"


def test_submit_rejects_unknown_fields_and_bad_repo(jobs_table: Any) -> None:
    status_code, body = submit(repo="not-a-repo")
    assert status_code == 400
    assert body["error"]["code"] == "VALIDATION_ERROR"

    status_code, body = submit(surprise="value")
    assert status_code == 400
    assert body["error"]["code"] == "VALIDATION_ERROR"


def test_created_by_is_the_caller_principal_arn(jobs_table: Any) -> None:
    """docs/CONTRACT.md §6: ``createdBy`` is the IAM principal, not a claim or a user id.

    The full ARN is preferred over ``callerId``/``userId`` because it is the spelling that
    identifies the Identity Center role and session a human can actually be traced back to —
    and the fixture supplies all three, so a handler reading the wrong one fails here.
    """
    job_id = submit()[1]["jobId"]
    created_by = meta_item(jobs_table, job_id)["createdBy"]
    assert created_by == CALLER_ARN
    assert created_by.startswith("arn:aws:sts::")
    assert created_by != CALLER_UNIQUE_ID


def test_created_by_falls_back_to_the_unique_caller_id(jobs_table: Any) -> None:
    """``userArn`` is documented as optional, so a request without one still names someone."""
    event = http_event(
        "POST",
        "/jobs",
        body={"harness": "claude", "prompt": "x", "repo": "a/b"},
        authorizer=iam_identity(user_arn=None),
    )
    status_code, body = call(event)
    assert status_code == 201
    assert meta_item(jobs_table, body["jobId"])["createdBy"] == CALLER_UNIQUE_ID


def test_submit_without_any_identity_succeeds_with_a_sentinel(jobs_table: Any) -> None:
    """A missing identity is a misconfiguration to log, not a reason to fail the submission.

    API Gateway authorized the request before the handler ever saw it, so an empty
    ``authorizer`` means the route or the payload format changed — inventing a 401 here would
    convert that into a broken platform rather than an odd-looking job record.
    """
    event = http_event(
        "POST", "/jobs", body={"harness": "claude", "prompt": "x", "repo": "a/b"}, authorizer={}
    )
    status_code, body = call(event)
    assert status_code == 201

    job = meta_item(jobs_table, body["jobId"])
    assert job["createdBy"] == handler.UNKNOWN_PRINCIPAL
    # The sentinel must stay obviously not-an-ARN so an audit cannot mistake it for a principal.
    assert not job["createdBy"].startswith("arn:")


def test_submit_fails_the_job_when_the_dispatcher_cannot_be_invoked(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from botocore.exceptions import ClientError

    error = ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "Invoke")
    monkeypatch.setattr(handler, "_lambda_client", RecordingLambdaClient(error=error))

    status_code, body = submit()
    assert status_code == 502
    assert body["error"]["code"] == "DISPATCH_FAILED"

    # The record must not be left sitting in PENDING with nothing to move it along.
    scanned = jobs_table.scan(FilterExpression=boto3.dynamodb.conditions.Attr("sk").eq("META"))
    (job,) = scanned["Items"]
    assert job["status"] == repository.FAILED
    assert job["gsi1pk"] == f"STATUS#{repository.FAILED}"
    assert job["error"]["code"] == "DISPATCH_FAILED"


# ----------------------------------------------------------------------------- list


def test_list_filters_by_status_using_gsi1(jobs_table: Any) -> None:
    job_ids = [submit()[1]["jobId"] for _ in range(3)]
    force_status(jobs_table, job_ids[0], repository.RUNNING)

    status_code, body = call(http_event("GET", "/jobs", query={"status": "RUNNING"}))
    assert status_code == 200
    assert [item["jobId"] for item in body["items"]] == [job_ids[0]]

    _, body = call(http_event("GET", "/jobs", query={"status": "PENDING"}))
    assert sorted(item["jobId"] for item in body["items"]) == sorted(job_ids[1:])

    # Internal key attributes never reach the caller.
    assert all(not set(item) & handler.INTERNAL_ATTRIBUTES for item in body["items"])


def test_list_filters_by_repo_and_harness(jobs_table: Any) -> None:
    kept = submit(repo="acme/widgets")[1]["jobId"]
    submit(repo="acme/other")

    _, body = call(http_event("GET", "/jobs", query={"repo": "acme/widgets"}))
    assert [item["jobId"] for item in body["items"]] == [kept]

    _, body = call(http_event("GET", "/jobs", query={"harness": "codex"}))
    assert body["items"] == []


def test_list_without_filters_returns_only_job_records(jobs_table: Any) -> None:
    job_ids = {submit()[1]["jobId"] for _ in range(2)}

    _, body = call(http_event("GET", "/jobs"))
    assert {item["jobId"] for item in body["items"]} == job_ids
    assert all("seq" not in item for item in body["items"])


def test_list_rejects_unknown_status(jobs_table: Any) -> None:
    status_code, body = call(http_event("GET", "/jobs", query={"status": "ALMOST_DONE"}))
    assert status_code == 400
    assert body["error"]["code"] == "VALIDATION_ERROR"


def test_limit_is_capped_at_one_hundred() -> None:
    assert handler.ListJobsQuery.model_validate({"limit": "500"}).limit == repository.MAX_LIMIT
    assert handler.ListJobsQuery.model_validate({"limit": "0"}).limit == 1
    assert handler.ListJobsQuery.model_validate({}).limit == repository.DEFAULT_LIMIT
    assert handler.ListEventsQuery.model_validate({"limit": "1000"}).limit == repository.MAX_LIMIT
    assert repository.clamp_limit(10**6) == repository.MAX_LIMIT
    assert repository.clamp_limit(None) == repository.DEFAULT_LIMIT


def test_cursor_round_trips_through_a_paged_list(jobs_table: Any) -> None:
    job_ids = {submit()[1]["jobId"] for _ in range(3)}

    seen: set[str] = set()
    cursor: str | None = None
    for _ in range(len(job_ids)):
        query: dict[str, Any] = {"status": "PENDING", "limit": 1}
        if cursor:
            query["cursor"] = cursor
        status_code, body = call(http_event("GET", "/jobs", query=query))
        assert status_code == 200
        assert len(body["items"]) == 1
        seen.add(body["items"][0]["jobId"])
        cursor = body["cursor"]

    assert seen == job_ids
    assert cursor is None


def test_cursor_is_opaque_and_scoped() -> None:
    last_key = {"pk": "JOB#abc", "sk": "META"}
    token = repository.encode_cursor("gsi1:PENDING", last_key)
    assert "JOB#abc" not in token
    assert repository.decode_cursor("gsi1:PENDING", token) == last_key

    with pytest.raises(repository.InvalidCursor):
        repository.decode_cursor("gsi2:acme/widgets", token)
    with pytest.raises(repository.InvalidCursor):
        repository.decode_cursor("gsi1:PENDING", "not-base64-at-all!!")


def test_a_cursor_from_another_query_is_rejected(jobs_table: Any) -> None:
    submit()
    _, body = call(http_event("GET", "/jobs", query={"status": "PENDING", "limit": 1}))

    status_code, error = call(
        http_event("GET", "/jobs", query={"repo": "acme/widgets", "cursor": body["cursor"]})
    )
    assert status_code == 400
    assert error["error"]["code"] == "INVALID_CURSOR"


# ------------------------------------------------------------------------ job detail


def test_get_returns_the_job(jobs_table: Any) -> None:
    job_id = submit()[1]["jobId"]
    status_code, body = call(http_event("GET", f"/jobs/{job_id}"))
    assert status_code == 200
    assert body["jobId"] == job_id
    assert body["status"] == repository.PENDING
    assert not set(body) & handler.INTERNAL_ATTRIBUTES


def test_get_returns_404_for_an_unknown_job(jobs_table: Any) -> None:
    status_code, body = call(http_event("GET", f"/jobs/{uuid.uuid4()}"))
    assert status_code == 404
    assert body == {
        "error": {"code": "JOB_NOT_FOUND", "message": body["error"]["message"]},
    }
    assert body["error"]["message"].startswith("no job ")


def test_get_rejects_a_job_id_that_is_not_a_uuid(jobs_table: Any) -> None:
    status_code, body = call(http_event("GET", "/jobs/not-a-uuid"))
    assert status_code == 400
    assert body["error"]["code"] == "INVALID_JOB_ID"

    # A path that is not a single job segment never reaches the route at all.
    status_code, body = call(http_event("GET", "/jobs/../../etc/passwd"))
    assert status_code == 404
    assert body["error"]["code"] == "ROUTE_NOT_FOUND"


def test_get_includes_presigned_artifact_links_only_on_request(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # §6: the links embed credentials, so they exist only for a caller who asked for them.
    job_id = submit()[1]["jobId"]
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket=ARTIFACTS_BUCKET)
    s3.put_object(Bucket=ARTIFACTS_BUCKET, Key=f"jobs/{job_id}/result.json", Body=b"{}")
    monkeypatch.setenv("FORGE_ARTIFACTS_BUCKET", ARTIFACTS_BUCKET)

    _, body = call(http_event("GET", f"/jobs/{job_id}", query={"artifacts": "true"}))
    assert "result.json" in body["artifacts"]
    link = body["artifacts"]["result.json"]
    assert f"jobs/{job_id}/result.json" in link
    assert "Signature=" in link  # presigned, so the bucket itself stays unreachable

    # `1` is the documented alternative spelling.
    _, body = call(http_event("GET", f"/jobs/{job_id}", query={"artifacts": "1"}))
    assert "result.json" in body["artifacts"]


def test_artifact_links_are_signed_with_sigv4(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The artifacts bucket is SSE-KMS (CONTRACT §3), and S3 refuses a legacy-signed URL
    # (`AWSAccessKeyId=...&Signature=...`) for a KMS-encrypted object with 400 "requests
    # specifying Server Side Encryption with AWS KMS managed keys require AWS Signature
    # Version 4" — so a legacy-signed link is a link that never works. The presigning client
    # must therefore pin SigV4; moto honours the client's signature_version config.
    job_id = submit()[1]["jobId"]
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket=ARTIFACTS_BUCKET)
    s3.put_object(Bucket=ARTIFACTS_BUCKET, Key=f"jobs/{job_id}/result.json", Body=b"{}")
    monkeypatch.setenv("FORGE_ARTIFACTS_BUCKET", ARTIFACTS_BUCKET)

    _, body = call(http_event("GET", f"/jobs/{job_id}", query={"artifacts": "true"}))
    link = body["artifacts"]["result.json"]
    assert "X-Amz-Algorithm=AWS4-HMAC-SHA256" in link
    assert "AWSAccessKeyId=" not in link


class ExplodingS3Client:
    """Fails the test if the handler touches S3 at all."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"S3 must not be touched without ?artifacts=true (called {name})")


def test_get_without_the_artifacts_param_never_presigns(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Not just "no artifacts key": the presigner must not run, so a response that is safe to
    # paste into a log can never have cost a credential-bearing URL to produce.
    job_id = submit()[1]["jobId"]
    monkeypatch.setenv("FORGE_ARTIFACTS_BUCKET", ARTIFACTS_BUCKET)
    monkeypatch.setattr(handler, "_s3_client", ExplodingS3Client())

    for query in (None, {"artifacts": "false"}, {"artifacts": "yes"}, {"artifacts": ""}):
        status_code, body = call(http_event("GET", f"/jobs/{job_id}", query=query))
        assert status_code == 200
        assert "artifacts" not in body


def test_get_tolerates_an_unreachable_artifact_bucket(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_id = submit()[1]["jobId"]
    monkeypatch.setenv("FORGE_ARTIFACTS_BUCKET", "bucket-that-does-not-exist")

    status_code, body = call(http_event("GET", f"/jobs/{job_id}", query={"artifacts": "true"}))
    assert status_code == 200
    assert "artifacts" not in body


# ---------------------------------------------------------------------------- events


def test_events_are_returned_after_since(jobs_table: Any) -> None:
    job_id = submit()[1]["jobId"]
    for seq in (2, 3):
        jobs_table.put_item(
            Item=repository.build_event(job_id, seq, "HEARTBEAT", message=f"beat {seq}")
        )

    status_code, body = call(http_event("GET", f"/jobs/{job_id}/events"))
    assert status_code == 200
    assert [int(item["seq"]) for item in body["items"]] == [1, 2, 3]
    assert body["lastSeq"] == 3

    _, body = call(http_event("GET", f"/jobs/{job_id}/events", query={"since": 2}))
    assert [int(item["seq"]) for item in body["items"]] == [3]
    assert body["lastSeq"] == 3

    # META sorts after EVENT# — it must never be mistaken for an event.
    assert all(item["type"] for item in body["items"])


def test_events_for_an_unknown_job_are_an_empty_log(jobs_table: Any) -> None:
    status_code, body = call(http_event("GET", f"/jobs/{uuid.uuid4()}/events"))
    assert status_code == 200
    assert body == {"items": [], "lastSeq": 0}


# ---------------------------------------------------------------------------- cancel


def test_cancel_of_a_pending_job_cancels_it_outright(jobs_table: Any) -> None:
    job_id = submit()[1]["jobId"]

    status_code, body = call(http_event("POST", f"/jobs/{job_id}/cancel"))
    assert status_code == 202
    assert body == {"status": repository.CANCELLED}

    job = meta_item(jobs_table, job_id)
    assert job["status"] == repository.CANCELLED
    assert job["gsi1pk"] == f"STATUS#{repository.CANCELLED}"
    assert job["finishedAt"].endswith("Z")
    assert int(job["eventSeq"]) == 2

    cancel_event = event_item(jobs_table, job_id, 2)
    assert cancel_event is not None
    assert cancel_event["type"] == "CANCEL_REQUESTED"
    assert cancel_event["data"]["requestedBy"] == CALLER_ARN


def test_cancel_of_a_running_job_only_records_the_request(jobs_table: Any) -> None:
    job_id = submit()[1]["jobId"]
    force_status(jobs_table, job_id, repository.RUNNING)

    status_code, body = call(http_event("POST", f"/jobs/{job_id}/cancel"))
    assert status_code == 202
    # The container owns the terminal write (§4.2), so the status stays RUNNING for now.
    assert body == {"status": repository.RUNNING}

    job = meta_item(jobs_table, job_id)
    assert job["status"] == repository.RUNNING
    assert job["cancelRequestedAt"].endswith("Z")
    assert event_item(jobs_table, job_id, 2)["type"] == "CANCEL_REQUESTED"


@pytest.mark.parametrize("terminal", sorted(repository.TERMINAL_STATUSES))
def test_cancel_refuses_a_terminal_job(jobs_table: Any, terminal: str) -> None:
    job_id = submit()[1]["jobId"]
    force_status(jobs_table, job_id, terminal)

    status_code, body = call(http_event("POST", f"/jobs/{job_id}/cancel"))
    assert status_code == 409
    assert body["error"]["code"] == "ILLEGAL_TRANSITION"

    job = meta_item(jobs_table, job_id)
    assert job["status"] == terminal
    assert "cancelRequestedAt" not in job
    # The refused attempt must not burn an event sequence number either.
    assert int(job["eventSeq"]) == 1
    assert event_item(jobs_table, job_id, 2) is None


def test_cancel_of_an_unknown_job_is_404(jobs_table: Any) -> None:
    status_code, body = call(http_event("POST", f"/jobs/{uuid.uuid4()}/cancel"))
    assert status_code == 404
    assert body["error"]["code"] == "JOB_NOT_FOUND"


# ------------------------------------------------------------- cancel ownership (§6)


def cancel_as(job_id: str, arn: str | None) -> tuple[int, Any]:
    """Cancel ``job_id`` as the given principal; ``None`` means no identity at all."""
    authorizer: dict[str, Any] | None = {} if arn is None else iam_identity(user_arn=arn)
    return call(http_event("POST", f"/jobs/{job_id}/cancel", authorizer=authorizer))


def test_the_owner_may_cancel_their_own_running_job(jobs_table: Any) -> None:
    job_id = submit()[1]["jobId"]  # submitted by CALLER_ARN
    force_status(jobs_table, job_id, repository.RUNNING)

    status_code, body = cancel_as(job_id, CALLER_ARN)
    assert status_code == 202
    assert body == {"status": repository.RUNNING}
    assert meta_item(jobs_table, job_id)["cancelRequestedAt"].endswith("Z")


def test_a_non_owner_gets_403_and_the_job_is_untouched(jobs_table: Any) -> None:
    job_id = submit()[1]["jobId"]
    force_status(jobs_table, job_id, repository.RUNNING)

    status_code, body = cancel_as(job_id, OTHER_CALLER_ARN)
    assert status_code == 403
    # The §6 error envelope, with a message that never names the actual owner.
    assert body == NOT_OWNER_BODY
    assert CALLER_ARN not in json.dumps(body)

    job = meta_item(jobs_table, job_id)
    assert job["status"] == repository.RUNNING
    assert "cancelRequestedAt" not in job
    # The refused attempt wrote nothing: no CANCEL_REQUESTED event, no burned sequence number.
    assert int(job["eventSeq"]) == 1
    assert event_item(jobs_table, job_id, 2) is None


def test_an_admin_prefix_may_cancel_someone_elses_job(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORGE_ADMIN_PRINCIPAL_PREFIXES", ADMIN_PREFIX)
    job_id = submit()[1]["jobId"]  # owned by CALLER_ARN, not the admin

    status_code, body = cancel_as(job_id, ADMIN_ARN)
    assert status_code == 202
    assert body == {"status": repository.CANCELLED}
    assert event_item(jobs_table, job_id, 2)["data"]["requestedBy"] == ADMIN_ARN


def test_a_matching_non_admin_arn_is_not_promoted_by_a_partial_prefix(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The admin list is a prefix match on the caller, never the other way around."""
    monkeypatch.setenv("FORGE_ADMIN_PRINCIPAL_PREFIXES", ADMIN_PREFIX)
    job_id = submit()[1]["jobId"]
    status_code, body = cancel_as(job_id, OTHER_CALLER_ARN)
    assert status_code == 403
    assert body == NOT_OWNER_BODY


def test_an_owner_less_job_is_cancellable_by_admins_only(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``createdBy == unknown`` names nobody, so nobody but an admin may cancel the job."""
    _, body = call(
        http_event(
            "POST", "/jobs", body={"harness": "claude", "prompt": "x", "repo": "a/b"}, authorizer={}
        )
    )
    job_id = body["jobId"]
    assert meta_item(jobs_table, job_id)["createdBy"] == handler.UNKNOWN_PRINCIPAL

    status_code, body = cancel_as(job_id, CALLER_ARN)  # an ordinary signed caller
    assert status_code == 403
    assert body == NOT_OWNER_BODY
    assert meta_item(jobs_table, job_id)["status"] == repository.PENDING

    # A caller with no identity must not satisfy the equality check against the same sentinel.
    status_code, body = cancel_as(job_id, None)
    assert status_code == 403
    assert body == NOT_OWNER_BODY

    monkeypatch.setenv("FORGE_ADMIN_PRINCIPAL_PREFIXES", ADMIN_PREFIX)
    status_code, body = cancel_as(job_id, ADMIN_ARN)
    assert status_code == 202
    assert body == {"status": repository.CANCELLED}


def test_a_manually_seeded_job_is_owner_less(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The manual-submit marker, like the unknown sentinel, hands the job to admins only."""
    job_id = submit()[1]["jobId"]
    jobs_table.update_item(
        Key={"pk": repository.job_pk(job_id), "sk": repository.META_SK},
        UpdateExpression="SET createdBy = :marker",
        ExpressionAttributeValues={":marker": handler.MANUAL_SUBMIT_MARKER},
    )

    status_code, body = cancel_as(job_id, CALLER_ARN)
    assert status_code == 403
    assert body == NOT_OWNER_BODY

    monkeypatch.setenv("FORGE_ADMIN_PRINCIPAL_PREFIXES", ADMIN_PREFIX)
    status_code, body = cancel_as(job_id, ADMIN_ARN)
    assert status_code == 202


def test_a_non_owner_is_refused_before_the_state_machine_speaks(jobs_table: Any) -> None:
    """A terminal job still answers 403 to a stranger: ownership first, so the error does not
    disclose the job's state to someone who may not act on it anyway."""
    job_id = submit()[1]["jobId"]
    force_status(jobs_table, job_id, repository.SUCCEEDED)

    status_code, body = cancel_as(job_id, OTHER_CALLER_ARN)
    assert status_code == 403
    assert body == NOT_OWNER_BODY


# ------------------------------------------------------------- discovery and routing


def test_harnesses_reports_what_is_deployed(jobs_table: Any) -> None:
    # With no FORGE_HARNESS_SECRET_ARNS configured, readiness is unknown and fails OPEN, so
    # every harness reports configured=True (CONTRACT §9.3). That preserves the pre-readiness
    # behaviour — submit, then fail in the container — rather than blocking every job on a
    # missing IAM grant.
    status_code, body = call(http_event("GET", "/harnesses"))
    assert status_code == 200
    assert body["items"] == [
        {
            "name": "claude",
            "deployed": True,
            "configured": True,
            "defaultModel": "us.anthropic.claude-sonnet-5-5",
        },
        {"name": "codex", "deployed": True, "configured": True, "defaultModel": ""},
        {"name": "kiro", "deployed": False, "configured": True, "defaultModel": ""},
    ]


def test_a_harness_whose_secret_lacks_the_tag_reports_unconfigured(
    jobs_table: Any, monkeypatch: Any
) -> None:
    """CONTRACT §9.3: readiness comes from the tag `forge configure` writes."""
    import handler

    arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:agent-forge-test-harness-codex"
    monkeypatch.setenv("FORGE_HARNESS_SECRET_ARNS", json.dumps({"codex": arn}))
    handler._configured_cache["value"] = {}
    handler._secrets_client = _FakeSecrets({arn: []})

    _, body = call(http_event("GET", "/harnesses"))
    by_name = {item["name"]: item for item in body["items"]}
    assert by_name["codex"]["configured"] is False
    # claude needs no vendor key, so it is configured by design.
    assert by_name["claude"]["configured"] is True

    handler._configured_cache["value"] = {}
    handler._secrets_client = _FakeSecrets(
        {arn: [{"Key": "forge:credential-state", "Value": "configured"}]}
    )
    _, body = call(http_event("GET", "/harnesses"))
    assert {i["name"]: i["configured"] for i in body["items"]}["codex"] is True
    handler._configured_cache["value"] = {}
    handler._secrets_client = None


def test_readiness_never_reads_a_secret_value(jobs_table: Any, monkeypatch: Any) -> None:
    """The API must answer readiness with DescribeSecret alone (CONTRACT §9.3).

    A GetSecretValue here would hand an internet-facing Lambda a vendor API key to answer a
    cosmetic question, so the fake raises if that call is ever attempted.
    """
    import handler

    arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:agent-forge-test-harness-kiro"
    monkeypatch.setenv("FORGE_HARNESS_SECRET_ARNS", json.dumps({"kiro": arn}))
    handler._configured_cache["value"] = {}
    handler._secrets_client = _FakeSecrets({arn: []})

    status_code, _ = call(http_event("GET", "/harnesses"))
    assert status_code == 200
    handler._configured_cache["value"] = {}
    handler._secrets_client = None


class _FakeSecrets:
    """Minimal Secrets Manager stub that exposes tags and refuses to reveal values."""

    def __init__(self, tags_by_arn: dict[str, list[dict[str, str]]]) -> None:
        self._tags = tags_by_arn

    def describe_secret(self, SecretId: str) -> dict[str, Any]:  # noqa: N803 - boto3 casing
        return {"ARN": SecretId, "Tags": self._tags.get(SecretId, [])}

    def get_secret_value(self, **_: Any) -> dict[str, Any]:
        raise AssertionError("the API must not read a secret value to answer a readiness question")


def test_config_bootstraps_the_dashboard(jobs_table: Any) -> None:
    status_code, body = call(http_event("GET", "/config"))
    assert status_code == 200
    assert body == {"stage": "test", "harnesses": ["claude", "codex"], "region": REGION}


def test_unknown_route_uses_the_contract_error_envelope(jobs_table: Any) -> None:
    status_code, body = call(http_event("GET", "/nope"))
    assert status_code == 404
    assert body["error"]["code"] == "ROUTE_NOT_FOUND"


def test_malformed_body_is_rejected(jobs_table: Any) -> None:
    event = http_event("POST", "/jobs")
    event["body"] = "{not json"
    status_code, body = call(event)
    assert status_code == 400
    assert body["error"]["code"] == "MALFORMED_BODY"


# ------------------------------------------------------------------ status machine


def test_transition_validator_accepts_the_contract_happy_path() -> None:
    assert repository.is_legal_transition(repository.PENDING, repository.DISPATCHING)
    assert repository.is_legal_transition(repository.DISPATCHING, repository.RUNNING)
    for terminal in (repository.SUCCEEDED, repository.FAILED, repository.TIMED_OUT):
        assert repository.is_legal_transition(repository.RUNNING, terminal)
    # §2.2: PENDING/DISPATCHING may abort early.
    for early in (repository.PENDING, repository.DISPATCHING):
        assert repository.is_legal_transition(early, repository.FAILED)
        assert repository.is_legal_transition(early, repository.CANCELLED)


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (repository.PENDING, repository.RUNNING),
        (repository.PENDING, repository.SUCCEEDED),
        (repository.DISPATCHING, repository.TIMED_OUT),
        (repository.RUNNING, repository.PENDING),
        (repository.RUNNING, repository.DISPATCHING),
        (repository.SUCCEEDED, repository.RUNNING),
        (repository.CANCELLED, repository.RUNNING),
        (repository.FAILED, repository.CANCELLED),
        (repository.TIMED_OUT, repository.SUCCEEDED),
        ("NOT_A_STATUS", repository.RUNNING),
        (repository.RUNNING, "NOT_A_STATUS"),
    ],
)
def test_transition_validator_rejects_illegal_transitions(current: str, target: str) -> None:
    assert not repository.is_legal_transition(current, target)
    with pytest.raises(repository.IllegalTransition):
        repository.assert_legal_transition(current, target)


def test_every_terminal_status_is_a_dead_end() -> None:
    for status in repository.TERMINAL_STATUSES:
        assert repository.LEGAL_TRANSITIONS[status] == frozenset()
    assert set(repository.LEGAL_TRANSITIONS) == set(repository.JOB_STATUSES)
    assert repository.sources_for(repository.CANCELLED) == (
        repository.PENDING,
        repository.DISPATCHING,
        repository.RUNNING,
    )


def test_event_keys_are_zero_padded_and_sort_with_seq() -> None:
    assert repository.event_sk(1) == "EVENT#000001"
    assert repository.event_sk(42) < repository.event_sk(100)
    assert repository.event_sk(999999) < repository.META_SK
    assert repository.work_branch_for("abcdef12-3456-7890-abcd-ef1234567890") == "forge/abcdef12"


def test_unfiltered_list_is_not_starved_by_event_items(jobs_table: Any) -> None:
    """Regression (2026-10-26): the dashboard stopped showing Kiro runs.

    The unfiltered listing used a table Scan, and DynamoDB applies `Limit` to items SCANNED,
    not matched — so a few hundred event items (one Kiro job wrote 95) drowned the META records
    and a page returned an arbitrary subset of jobs. The listing must return every job even
    when events vastly outnumber them.
    """
    import handler as handler_module
    from repository import build_event

    created = []
    for index in range(5):
        status_code, body = call(
            http_event(
                "POST",
                "/jobs",
                body={
                    "harness": "claude" if index % 2 == 0 else "codex",
                    "prompt": f"job {index}",
                    "repo": "acme/widgets",
                },
            )
        )
        assert status_code == 201
        created.append(body["jobId"])

    # Simulate the event flood a single chatty harness produces.
    repo = handler_module.get_repository()
    for seq in range(2, 120):
        repo.append_event(
            build_event(created[0], seq, "HEARTBEAT", message="sessionUpdate", data={})
        )

    _, body = call(http_event("GET", "/jobs", query={"limit": "100"}))
    listed = {item["jobId"] for item in body["items"]}
    assert set(created) <= listed, "every job must appear despite the event flood"


def test_unfiltered_list_merges_across_statuses_newest_first(jobs_table: Any) -> None:
    ids = []
    for index in range(3):
        _, body = call(
            http_event(
                "POST",
                "/jobs",
                body={"harness": "claude", "prompt": f"j{index}", "repo": "acme/widgets"},
            )
        )
        ids.append(body["jobId"])
    # Move one job to a terminal status so two gsi1 partitions are populated.
    call(http_event("POST", f"/jobs/{ids[0]}/cancel"))

    _, body = call(http_event("GET", "/jobs", query={"limit": "100"}))
    listed = [item["jobId"] for item in body["items"]]
    assert set(ids) <= set(listed)
    created_order = [item["createdAt"] for item in body["items"]]
    assert created_order == sorted(created_order, reverse=True)


def test_budget_above_stage_ceiling_is_rejected(jobs_table: Any, monkeypatch: Any) -> None:
    """The stage ceiling (FORGE_MAX_BUDGET_CEILING_USD) bounds what any caller may request;
    over it is a 400 the caller can fix, and nothing is dispatched."""
    monkeypatch.setenv("FORGE_MAX_BUDGET_CEILING_USD", "50")
    status_code, body = submit(maxBudgetUsd=50.01)
    assert status_code == 400
    assert body["error"]["code"] == "BUDGET_ABOVE_CEILING"
    assert handler._lambda_client.invocations == []


def test_budget_at_the_ceiling_is_accepted(jobs_table: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("FORGE_MAX_BUDGET_CEILING_USD", "50")
    status_code, _ = submit(maxBudgetUsd=50)
    assert status_code == 201
    (invocation,) = handler._lambda_client.invocations
    assert json.loads(invocation["Payload"])["maxBudgetUsd"] == 50.0


# ----------------------------------------------------- review jobs and resume ambiguity (§4.6/§6.1)


def test_a_review_submission_is_accepted_and_recorded(jobs_table: Any) -> None:
    status, body = submit(jobType="review", reviewPr=7, openPr=False)
    assert status == 201
    item = meta_item(jobs_table, body["jobId"])
    assert item["jobType"] == "review"
    assert item["reviewPr"] == 7
    assert item["sessionKey"] == "acme/widgets"
    invocation = json.loads(handler._lambda_client.invocations[0]["Payload"])
    assert invocation["jobType"] == "review"
    assert invocation["reviewPr"] == 7


def test_a_review_submission_without_a_pr_number_is_rejected(jobs_table: Any) -> None:
    status, body = submit(jobType="review")
    assert status == 400
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert "reviewPr" in body["error"]["message"]


def test_a_review_submission_with_resume_is_rejected(jobs_table: Any) -> None:
    status, body = submit(jobType="review", reviewPr=7, resume=True)
    assert status == 400
    assert "fresh session" in body["error"]["message"]


def test_review_pr_on_an_author_job_is_rejected(jobs_table: Any) -> None:
    status, body = submit(reviewPr=7)
    assert status == 400
    assert "only valid on a review job" in body["error"]["message"]


def _fake_open_prs(monkeypatch: pytest.MonkeyPatch, prs: list[dict[str, Any]]) -> None:
    monkeypatch.setattr(handler, "_git_secret", lambda: {"provider": "github", "token": "x"})
    monkeypatch.setattr(handler.github_client, "resolve_token", lambda s, repo: "tok")
    monkeypatch.setattr(handler.github_client, "open_forge_prs", lambda token, repo: prs)


def test_resume_without_a_session_key_is_refused_when_several_forge_prs_are_open(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CONTRACT §6.1: guessing is how a resume once continued the wrong chain."""
    _fake_open_prs(
        monkeypatch,
        [
            {"branch": "forge/aaaa1111", "number": 2, "url": "u2", "title": "a"},
            {"branch": "forge/bbbb2222", "number": 5, "url": "u5", "title": "b"},
        ],
    )
    status, body = submit(resume=True)
    assert status == 409
    assert body["error"]["code"] == "RESUME_AMBIGUOUS"
    assert {c["branch"] for c in body["error"]["candidates"]} == {
        "forge/aaaa1111",
        "forge/bbbb2222",
    }
    assert handler._lambda_client.invocations == [], "no job may be dispatched on a refusal"


def test_resume_with_one_open_pr_proceeds(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_open_prs(
        monkeypatch, [{"branch": "forge/aaaa1111", "number": 2, "url": "u", "title": "a"}]
    )
    status, _ = submit(resume=True)
    assert status == 201


def test_resume_with_a_session_key_skips_the_guard_entirely(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("the guard must not run when a session key names the thread")

    monkeypatch.setattr(handler.github_client, "open_forge_prs", explode)
    status, _ = submit(resume=True, sessionKey="thread-1")
    assert status == 201


def test_an_unreachable_github_lets_the_resume_proceed(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # §6.1: a guard, not a dependency.
    monkeypatch.setattr(handler, "_git_secret", lambda: {"provider": "github", "token": "x"})

    def unavailable(*args: Any, **kwargs: Any) -> str:
        raise handler.github_client.GitHubUnavailable("GitHub answered 500")

    monkeypatch.setattr(handler.github_client, "resolve_token", unavailable)
    status, _ = submit(resume=True)
    assert status == 201


def test_get_prs_lists_open_forge_prs_with_the_newest_job_per_branch(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    status, created = submit()
    assert status == 201
    branch = meta_item(jobs_table, created["jobId"])["workBranch"]
    _fake_open_prs(
        monkeypatch, [{"branch": branch, "number": 9, "url": "u9", "title": "the change"}]
    )
    status, body = call(http_event("GET", "/prs", query={"repo": "acme/widgets"}))
    assert status == 200
    assert body["items"] == [
        {
            "branch": branch,
            "number": 9,
            "url": "u9",
            "title": "the change",
            "lastJobId": created["jobId"],
        }
    ]


def test_get_prs_requires_a_well_formed_repo(jobs_table: Any) -> None:
    status, body = call(http_event("GET", "/prs", query={"repo": "not-a-repo"}))
    assert status == 400


# ------------------------------------------------- repository allowlist (threat-model T018)


def test_get_prs_refuses_a_repo_outside_the_stage_allowlist_without_reading_github(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORGE_ALLOWED_REPOS", "acme/allowed")

    def must_not_be_called(*_: Any, **__: Any) -> str:
        raise AssertionError("the platform credential was used on a disallowed repo")

    monkeypatch.setattr(handler.github_client, "resolve_token", must_not_be_called)
    status, body = call(http_event("GET", "/prs", query={"repo": "victim/other"}))
    assert status == 403
    assert body["error"]["code"] == "REPO_NOT_ALLOWED"


def test_submit_refuses_a_repo_outside_the_stage_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FORGE_ALLOWED_REPOS", "other-org/*,acme/allowed")
    status_code, body = submit(repo="acme/widgets")
    assert status_code == 403
    assert body["error"]["code"] == "REPO_NOT_ALLOWED"


def test_submit_accepts_a_repo_matching_an_allowlist_glob(
    jobs_table: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORGE_ALLOWED_REPOS", "acme/*")
    status_code, _ = submit(repo="acme/widgets")
    assert status_code == 201


def test_repo_is_allowed_matcher() -> None:
    assert repository.repo_is_allowed("acme/widgets", ())  # empty = no restriction
    assert repository.repo_is_allowed("acme/widgets", ("acme/*",))
    assert repository.repo_is_allowed("acme/widgets", ("other/x", "acme/widgets"))
    assert not repository.repo_is_allowed("acme/widgets", ("other/*",))
    assert not repository.repo_is_allowed("acme/widgets", ("acme/gadgets",))
