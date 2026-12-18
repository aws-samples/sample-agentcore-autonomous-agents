# SPDX-License-Identifier: MIT-0
"""The git credential broker (``lambdas/broker/handler.py``) against moto DynamoDB and
Secrets Manager (threat-model T001 / M019, ADR-0011).

What the broker is for is what it refuses: a credential is vended only for a job that exists,
is live, and targets exactly the repository asked for. The GitHub mint is faked at the module
boundary so the tests never sign a real JWT or touch the network, and every refusal is checked
for the absence of key and token material.
"""

from __future__ import annotations

import importlib
import json
from collections.abc import Iterator
from types import ModuleType
from typing import Any

import boto3
import pytest
from moto import mock_aws

REGION = "us-east-1"
TABLE = "agent-forge-test-jobs"
JOB = "11111111-2222-3333-4444-555555555555"
OTHER_JOB = "99999999-2222-3333-4444-555555555555"
# Fake material, planted so a leak is unambiguous; split so secret scanners cannot match it.
# Split so secret scanners cannot match a PEM header; the body is a sentinel, never a key.
PEM = (
    "-----BEGIN RSA "
    + "PRIVATE KEY-----\nsentinel-key-DO-NOT-LEAK\n-----END RSA "
    + "PRIVATE KEY-----"
)  # noqa: E501
PAT = "ghp_" + "sentinelPATdoNotLeak0000000000000000"  # noqa: S105  # nosec B105 - split so scanners cannot match
APP_SECRET = {
    "provider": "github-app",
    "appId": "123456",
    "installationId": "789",
    "privateKey": PEM,
    "userName": "custom-bot",
}


@pytest.fixture(autouse=True)
def _aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SECURITY_TOKEN": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
        "FORGE_JOBS_TABLE": TABLE,
    }.items():
        monkeypatch.setenv(key, value)


def _seed(
    client: Any, job_id: str, status: str, repo: str = "acme/widgets", job_type: str = "author"
) -> None:
    client.put_item(
        TableName=TABLE,
        Item={
            "pk": {"S": f"JOB#{job_id}"},
            "sk": {"S": "META"},
            "jobId": {"S": job_id},
            "status": {"S": status},
            "repo": {"S": repo},
            "jobType": {"S": job_type},
        },
    )


@pytest.fixture
def broker(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[ModuleType, Any, list[str]]]:
    with mock_aws():
        ddb = boto3.client("dynamodb", region_name=REGION)
        ddb.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": name, "AttributeType": "S"} for name in ("pk", "sk")
            ],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
        )
        sm = boto3.client("secretsmanager", region_name=REGION)
        arn = sm.create_secret(Name="git", SecretString=json.dumps(APP_SECRET))["ARN"]
        monkeypatch.setenv("FORGE_GIT_SECRET_ARN", arn)
        module = importlib.reload(importlib.import_module("broker.handler"))

        minted: list[str] = []

        def fake_mint(secret: dict[str, str], *, repo: str, **_: Any) -> tuple[str, str]:
            assert secret["privateKey"] == PEM
            minted.append(repo)
            return f"ghs_minted_{len(minted)}", "2026-01-01T01:00:00Z"

        monkeypatch.setattr(module, "_mint_installation_token", fake_mint)
        yield module, ddb, minted


def _set_secret(value: dict[str, str]) -> None:
    sm = boto3.client("secretsmanager", region_name=REGION)
    sm.put_secret_value(SecretId="git", SecretString=json.dumps(value))


# ------------------------------------------------------------------ the happy paths


def test_a_live_job_gets_a_token_scoped_to_its_own_repository(
    broker: tuple[ModuleType, Any, list[str]],
) -> None:
    module, ddb, minted = broker
    _seed(ddb, JOB, "RUNNING")

    out = module.lambda_handler({"jobId": JOB, "repo": "acme/widgets"}, None)

    assert out == {
        "provider": "github-app",
        "token": "ghs_minted_1",
        "expiresAt": "2026-01-01T01:00:00Z",
        "userName": "custom-bot",
        "userEmail": "",
    }
    assert minted == ["acme/widgets"]
    # The signing key is never part of the response.
    assert "sentinel-key" not in json.dumps(out)


def test_dispatching_counts_as_live_because_the_clone_happens_before_running(
    broker: tuple[ModuleType, Any, list[str]],
) -> None:
    module, ddb, _ = broker
    _seed(ddb, JOB, "DISPATCHING")
    assert "token" in module.lambda_handler({"jobId": JOB, "repo": "acme/widgets"}, None)


def test_pat_mode_returns_the_stored_token_without_minting(
    broker: tuple[ModuleType, Any, list[str]],
) -> None:
    module, ddb, minted = broker
    _set_secret({"provider": "github", "token": PAT, "userEmail": "bot@example.test"})
    _seed(ddb, JOB, "RUNNING")

    out = module.lambda_handler({"jobId": JOB, "repo": "acme/widgets"}, None)

    assert out["provider"] == "github"
    assert out["token"] == PAT
    assert out["expiresAt"] == ""
    assert out["userEmail"] == "bot@example.test"
    assert minted == []


def test_the_secret_is_read_once_per_warm_container(
    broker: tuple[ModuleType, Any, list[str]],
) -> None:
    # M032 alarms on git-secret reads; a broker that re-read it per mint would be the noise.
    module, ddb, _ = broker
    _seed(ddb, JOB, "RUNNING")
    module.lambda_handler({"jobId": JOB, "repo": "acme/widgets"}, None)
    _set_secret({"provider": "github", "token": "changed-after-first-read"})
    out = module.lambda_handler({"jobId": JOB, "repo": "acme/widgets"}, None)
    assert out["provider"] == "github-app", "cached value still in use"


# ------------------------------------------------------------------ the refusals


def _refusal(module: ModuleType, event: dict[str, Any]) -> dict[str, str]:
    out = module.lambda_handler(event, None)
    assert set(out) == {"error"}, out
    assert "ghs_" not in json.dumps(out)
    assert "sentinel-key" not in json.dumps(out)
    assert PAT not in json.dumps(out)
    return out["error"]


def test_a_job_in_any_other_status_is_refused(
    broker: tuple[ModuleType, Any, list[str]],
) -> None:
    module, ddb, minted = broker
    for status in ("PENDING", "SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELLED"):
        _seed(ddb, JOB, status)
        error = _refusal(module, {"jobId": JOB, "repo": "acme/widgets"})
        assert error["code"] == "JobNotActive", status
        assert status in error["message"]
    assert minted == []


def test_a_repository_the_job_does_not_target_is_refused_without_naming_the_real_one(
    broker: tuple[ModuleType, Any, list[str]],
) -> None:
    # The binding that bounds T001's residual: a hijacked microVM can at most obtain a token for
    # a repository some *running* job targets — never for an arbitrary installed repository.
    module, ddb, minted = broker
    _seed(ddb, JOB, "RUNNING", repo="acme/widgets")
    error = _refusal(module, {"jobId": JOB, "repo": "acme/payroll"})
    assert error["code"] == "RepoMismatch"
    assert "acme/widgets" not in error["message"]
    assert minted == []


def test_a_repository_outside_the_stage_allowlist_is_refused_even_if_the_record_names_it(
    broker: tuple[ModuleType, Any, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A job that rewrote its own record's `repo` must still not obtain a token for a
    # repository the stage does not permit (T018): the allowlist is checked at mint time.
    module, ddb, minted = broker
    monkeypatch.setattr(module, "ALLOWED_REPOS", ("acme/*",))
    _seed(ddb, JOB, "RUNNING", repo="victim/other")
    error = _refusal(module, {"jobId": JOB, "repo": "victim/other"})
    assert error["code"] == "RepoNotAllowed"
    assert minted == []
    # An allowed repository is unaffected.
    _seed(ddb, JOB, "RUNNING", repo="acme/widgets")
    assert "token" in module.lambda_handler({"jobId": JOB, "repo": "acme/widgets"}, None)


def test_the_allowlist_is_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_JOBS_TABLE", "t")
    monkeypatch.setenv("FORGE_GIT_SECRET_ARN", "arn:aws:secretsmanager:us-east-1:1:secret:x")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("FORGE_ALLOWED_REPOS", " acme/* , other/one ,")
    module = importlib.reload(importlib.import_module("broker.handler"))
    try:
        assert module.ALLOWED_REPOS == ("acme/*", "other/one")
    finally:
        monkeypatch.delenv("FORGE_ALLOWED_REPOS")
        importlib.reload(module)


def test_an_unknown_job_is_refused(broker: tuple[ModuleType, Any, list[str]]) -> None:
    module, _, minted = broker
    assert _refusal(module, {"jobId": OTHER_JOB, "repo": "acme/widgets"})["code"] == "JobNotFound"
    assert minted == []


@pytest.mark.parametrize(
    "event",
    [
        {},
        {"jobId": "not-a-uuid", "repo": "acme/widgets"},
        {"jobId": JOB, "repo": "widgets"},
        {"jobId": JOB, "repo": "acme/widgets/extra"},
        {"jobId": JOB, "repo": "acme/wid gets"},
    ],
)
def test_malformed_requests_are_refused_before_any_lookup(
    broker: tuple[ModuleType, Any, list[str]], event: dict[str, Any]
) -> None:
    module, _, minted = broker
    assert _refusal(module, event)["code"] == "BadRequest"
    assert minted == []


def test_an_unpopulated_pat_is_a_credential_unset_refusal(
    broker: tuple[ModuleType, Any, list[str]],
) -> None:
    module, ddb, _ = broker
    _set_secret({"provider": "github", "token": "REPLACE_ME"})
    _seed(ddb, JOB, "RUNNING")
    error = _refusal(module, {"jobId": JOB, "repo": "acme/widgets"})
    assert error["code"] == "CredentialUnset"
    assert "forge configure --git" in error["message"]


def test_an_unparseable_secret_is_refused_without_quoting_it(
    broker: tuple[ModuleType, Any, list[str]],
) -> None:
    module, ddb, _ = broker
    sm = boto3.client("secretsmanager", region_name=REGION)
    sm.put_secret_value(SecretId="git", SecretString="ghp_notjson_sentinel")
    _seed(ddb, JOB, "RUNNING")
    error = _refusal(module, {"jobId": JOB, "repo": "acme/widgets"})
    assert error["code"] == "CredentialUnreadable"
    assert "notjson_sentinel" not in error["message"]


# ------------------------------------------------------------------ the real mint's hygiene


def test_a_github_app_secret_missing_a_field_is_refused_before_signing(
    broker: tuple[ModuleType, Any, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    module, ddb, _ = broker
    # Put the real mint back for this test; it must refuse before any network or signing step.
    monkeypatch.setattr(
        module, "_mint_installation_token", importlib.reload(module)._mint_installation_token
    )
    _set_secret({**APP_SECRET, "installationId": "REPLACE_ME"})
    _seed(ddb, JOB, "RUNNING")
    error = _refusal(module, {"jobId": JOB, "repo": "acme/widgets"})
    assert error["code"] == "CredentialUnset"


def test_an_unsignable_key_names_the_exception_type_only(
    broker: tuple[ModuleType, Any, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    module, ddb, _ = broker
    monkeypatch.setattr(
        module, "_mint_installation_token", importlib.reload(module)._mint_installation_token
    )
    # A "PEM" that is not one: PyJWT raises; the refusal must not echo the material.
    _seed(ddb, JOB, "RUNNING")
    error = _refusal(module, {"jobId": JOB, "repo": "acme/widgets"})
    assert error["code"] == "CredentialInvalid"
    assert "forge configure --git" in error["message"]


# ------------------------------------------------------------------ review tokens are read-only


def test_a_review_job_gets_a_token_without_contents_write(
    broker: tuple[ModuleType, Any, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reviewer runs the reviewed PR's code; its token must not be able to push."""
    module, ddb, _ = broker
    asked: list[dict[str, str] | None] = []

    def fake_mint(
        secret: dict[str, str], *, repo: str, permissions: dict[str, str] | None = None
    ) -> tuple[str, str]:
        asked.append(permissions)
        return "ghs_x", ""

    monkeypatch.setattr(module, "_mint_installation_token", fake_mint)
    _seed(ddb, JOB, "RUNNING", job_type="review")
    module.lambda_handler({"jobId": JOB, "repo": "acme/widgets"}, None)
    _seed(ddb, JOB, "RUNNING", job_type="author")
    module.lambda_handler({"jobId": JOB, "repo": "acme/widgets"}, None)

    review, author = asked
    assert review == {"contents": "read", "pull_requests": "write", "statuses": "write"}
    assert author is None, "author jobs keep the installation's full permissions"


class _FakeResponse:
    def __init__(self, body: dict[str, Any]) -> None:
        self._body = json.dumps(body).encode()

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_: Any) -> None:
        return None

    def read(self) -> bytes:
        return self._body


def _real_mint(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch, statuses: list[int]
) -> list[dict[str, Any]]:
    """Wire the real mint to a fake GitHub that answers ``statuses`` in order."""
    import urllib.error

    sent: list[dict[str, Any]] = []
    answers = iter(statuses)
    monkeypatch.setattr(module.jwt, "encode", lambda *a, **k: "app-jwt")

    def fake_urlopen(request: Any, timeout: float) -> _FakeResponse:
        sent.append(json.loads(request.data))
        status = next(answers)
        if status != 201:
            raise urllib.error.HTTPError(request.full_url, status, "refused", {}, None)
        return _FakeResponse({"token": "ghs_real", "expires_at": "2026-01-01T01:00:00Z"})

    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    return sent


def test_the_narrowed_request_reaches_github(monkeypatch: pytest.MonkeyPatch) -> None:
    module = importlib.import_module("broker.handler")
    sent = _real_mint(module, monkeypatch, [201])
    token, _ = module._mint_installation_token(
        APP_SECRET, repo="acme/widgets", permissions=module.REVIEW_TOKEN_PERMISSIONS
    )
    assert token == "ghs_real"
    assert sent == [
        {"repositories": ["widgets"], "permissions": module.REVIEW_TOKEN_PERMISSIONS}
    ]
    # Author jobs send no permissions key at all (the installation's full set).
    sent = _real_mint(module, monkeypatch, [201])
    module._mint_installation_token(APP_SECRET, repo="acme/widgets")
    assert sent == [{"repositories": ["widgets"]}]


def test_an_app_without_commit_statuses_is_retried_once_narrower_never_wider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = importlib.import_module("broker.handler")
    sent = _real_mint(module, monkeypatch, [422, 201])
    module._mint_installation_token(
        APP_SECRET, repo="acme/widgets", permissions=module.REVIEW_TOKEN_PERMISSIONS
    )
    assert [body.get("permissions") for body in sent] == [
        {"contents": "read", "pull_requests": "write", "statuses": "write"},
        {"contents": "read", "pull_requests": "write"},
    ]

    # Refused again: a refusal, and still no request without a permissions narrowing.
    sent = _real_mint(module, monkeypatch, [422, 422])
    with pytest.raises(module.BrokerRefusal) as refused:
        module._mint_installation_token(
            APP_SECRET, repo="acme/widgets", permissions=module.REVIEW_TOKEN_PERMISSIONS
        )
    assert refused.value.code == "GitHubRefused"
    assert all("permissions" in body for body in sent)
    assert len(sent) == 2

    # Other failures are not retried.
    sent = _real_mint(module, monkeypatch, [403])
    with pytest.raises(module.BrokerRefusal):
        module._mint_installation_token(
            APP_SECRET, repo="acme/widgets", permissions=module.REVIEW_TOKEN_PERMISSIONS
        )
    assert len(sent) == 1


# ------------------------------------------------------------------ session attestation (ADR-0012)


@pytest.fixture
def attesting_broker(
    broker: tuple[ModuleType, Any, list[str]], monkeypatch: pytest.MonkeyPatch
) -> tuple[ModuleType, Any, Any, list[str]]:
    """The broker as deployed with sessionScopedIam on: an attestation object is required."""
    module, ddb, minted = broker
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="agent-forge-test-artifacts")
    monkeypatch.setenv("FORGE_ARTIFACTS_BUCKET", "agent-forge-test-artifacts")
    monkeypatch.setenv("FORGE_REQUIRE_ATTESTATION", "true")
    module = importlib.reload(module)

    def fake_mint(secret: dict[str, str], *, repo: str, **_: Any) -> tuple[str, str]:
        minted.append(repo)
        return f"ghs_minted_{len(minted)}", ""

    monkeypatch.setattr(module, "_mint_installation_token", fake_mint)
    return module, ddb, s3, minted


NONCE = "n" * 43


def test_with_scoping_on_a_token_is_vended_only_against_the_jobs_own_attestation(
    attesting_broker: tuple[ModuleType, Any, Any, list[str]],
) -> None:
    module, ddb, s3, minted = attesting_broker
    _seed(ddb, JOB, "RUNNING")
    # Only the session whose runtimeSessionId == JOB can write under jobs/JOB/ (IAM), so the
    # object's existence is the proof the Lambda checks.
    s3.put_object(Bucket="agent-forge-test-artifacts", Key=f"jobs/{JOB}/.attest/{NONCE}", Body=b"")

    out = module.lambda_handler({"jobId": JOB, "repo": "acme/widgets", "nonce": NONCE}, None)
    assert out["token"] == "ghs_minted_1"
    assert minted == ["acme/widgets"]


def test_with_scoping_on_a_request_without_its_attestation_is_refused_before_any_lookup(
    attesting_broker: tuple[ModuleType, Any, Any, list[str]],
) -> None:
    module, ddb, s3, minted = attesting_broker
    _seed(ddb, JOB, "RUNNING")
    missing = module.lambda_handler({"jobId": JOB, "repo": "acme/widgets"}, None)
    assert missing["error"]["code"] == "AttestationMissing"
    # A nonce whose object was written under ANOTHER job's prefix proves nothing about JOB.
    s3.put_object(
        Bucket="agent-forge-test-artifacts", Key=f"jobs/{OTHER_JOB}/.attest/{NONCE}", Body=b""
    )
    wrong = module.lambda_handler({"jobId": JOB, "repo": "acme/widgets", "nonce": NONCE}, None)
    assert wrong["error"]["code"] == "AttestationInvalid"
    assert minted == []
