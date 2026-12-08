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


def _seed(client: Any, job_id: str, status: str, repo: str = "acme/widgets") -> None:
    client.put_item(
        TableName=TABLE,
        Item={
            "pk": {"S": f"JOB#{job_id}"},
            "sk": {"S": "META"},
            "jobId": {"S": job_id},
            "status": {"S": status},
            "repo": {"S": repo},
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

        def fake_mint(secret: dict[str, str], *, repo: str) -> tuple[str, str]:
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

    def fake_mint(secret: dict[str, str], *, repo: str) -> tuple[str, str]:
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
