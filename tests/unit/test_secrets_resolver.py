# SPDX-License-Identifier: MIT-0
"""``forge.secrets.SecretResolver`` against a real Secrets Manager (moto).

Security invariant 1 (CONTRACT §10) says secret *values* live only in Secrets Manager and are
fetched at runtime by ARN. The corollary this module tests is the one that is easy to lose by
accident: an error path must name the ARN and the failure mode and nothing else. A
``JSONDecodeError`` quotes the document it failed to parse — which here *is* the secret — so
every raise uses ``from None`` and a hand-written message.
"""

from __future__ import annotations

import json
import traceback
from collections.abc import Iterator
from typing import Any

import boto3
import pytest
from forge.secrets import SecretError, SecretResolver, default_resolver
from moto import mock_aws

REGION = "us-east-1"

# A value distinctive enough that its appearance anywhere in an error message is unambiguous.
SENTINEL = "s3nt1nel-Zq8vK2pLx9-DO-NOT-LEAK"  # noqa: S105 - fake credential for tests


class CountingClient:
    """Wraps a real (moto) client and counts ``get_secret_value`` calls."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls: list[str] = []

    def get_secret_value(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(str(kwargs.get("SecretId")))
        return self._inner.get_secret_value(**kwargs)


@pytest.fixture(autouse=True)
def _aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SECURITY_TOKEN": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(key, value)
    default_resolver.cache_clear()


@pytest.fixture
def secretsmanager() -> Iterator[Any]:
    with mock_aws():
        yield boto3.client("secretsmanager", region_name=REGION)


@pytest.fixture
def counting(secretsmanager: Any) -> CountingClient:
    return CountingClient(secretsmanager)


def _create(client: Any, name: str, secret_string: str) -> str:
    return str(client.create_secret(Name=name, SecretString=secret_string)["ARN"])


def _rendered_exception(error: BaseException) -> str:
    """The whole traceback text, so a leak through ``__cause__`` would also be caught."""
    return "".join(traceback.format_exception(type(error), error, error.__traceback__))


# ------------------------------------------------------- the Bedrock-auth case


def test_empty_arn_returns_an_empty_mapping_and_makes_no_api_call(
    counting: CountingClient,
) -> None:
    # CONTRACT §4.3: `FORGE_HARNESS_SECRET_ARN` is empty for a Bedrock-authenticated harness.
    # That is a valid configuration, not an error, and must not cost an API call either.
    resolver = SecretResolver(client=counting)
    assert resolver.get_json("") == {}
    assert counting.calls == []


def test_require_on_an_empty_arn_still_raises_a_secret_error(counting: CountingClient) -> None:
    # Claude has no secret at all, so asking for a key from "no secret" is a wiring bug.
    resolver = SecretResolver(client=counting)
    with pytest.raises(SecretError, match="missing a populated"):
        resolver.require("", "OPENAI_API_KEY")
    assert counting.calls == []


# ------------------------------------------------------------ resolution + cache


def test_valid_json_resolves_to_a_flat_string_mapping(
    secretsmanager: Any, counting: CountingClient
) -> None:
    # CONTRACT §4.4 git secret shape.
    arn = _create(
        secretsmanager,
        "git",
        json.dumps(
            {
                "provider": "github",
                "token": SENTINEL,
                "userName": "agent-forge[bot]",
                "userEmail": "bot@example.invalid",
            }
        ),
    )
    assert SecretResolver(client=counting).get_json(arn) == {
        "provider": "github",
        "token": SENTINEL,
        "userName": "agent-forge[bot]",
        "userEmail": "bot@example.invalid",
    }


def test_non_string_json_values_are_coerced_to_strings(
    secretsmanager: Any, counting: CountingClient
) -> None:
    arn = _create(secretsmanager, "mixed", json.dumps({"n": 1, "b": True, "x": None}))
    assert SecretResolver(client=counting).get_json(arn) == {"n": "1", "b": "True", "x": "None"}


def test_get_json_calls_the_api_once_across_two_reads_of_the_same_arn(
    secretsmanager: Any, counting: CountingClient
) -> None:
    # A container serves many jobs and the values do not change within its lifetime, so the
    # resolver must not re-fetch per job.
    arn = _create(secretsmanager, "harness-codex", json.dumps({"OPENAI_API_KEY": SENTINEL}))
    resolver = SecretResolver(client=counting)
    first = resolver.get_json(arn)
    second = resolver.get_json(arn)
    assert first == second
    assert counting.calls == [arn]


def test_require_reuses_the_cached_value(secretsmanager: Any, counting: CountingClient) -> None:
    arn = _create(secretsmanager, "harness-kiro", json.dumps({"KIRO_API_KEY": SENTINEL}))
    resolver = SecretResolver(client=counting)
    assert resolver.get_json(arn)["KIRO_API_KEY"] == SENTINEL
    assert resolver.require(arn, "KIRO_API_KEY") == SENTINEL
    assert counting.calls == [arn]


def test_distinct_arns_are_cached_independently(
    secretsmanager: Any, counting: CountingClient
) -> None:
    git = _create(secretsmanager, "git2", json.dumps({"token": "t"}))
    codex = _create(secretsmanager, "codex2", json.dumps({"OPENAI_API_KEY": "k"}))
    resolver = SecretResolver(client=counting)
    resolver.get_json(git)
    resolver.get_json(codex)
    resolver.get_json(git)
    assert counting.calls == [git, codex]


def test_default_resolver_is_a_singleton() -> None:
    assert default_resolver() is default_resolver()


# --------------------------------------------------------------- failure modes


def test_an_unreadable_secret_raises_secret_error(counting: CountingClient) -> None:
    resolver = SecretResolver(client=counting)
    with pytest.raises(SecretError, match="could not read secret"):
        resolver.get_json("arn:aws:secretsmanager:us-east-1:123456789012:secret:absent-AbCdEf")


def test_an_unreadable_secret_message_points_at_the_likely_cause(
    counting: CountingClient,
) -> None:
    # The common failure is a missing grant or key policy, so the message says so rather than
    # leaving an operator to guess from a botocore error code.
    with pytest.raises(SecretError) as caught:
        SecretResolver(client=counting).get_json("arn:aws:secretsmanager:::secret:absent")
    assert "secretsmanager:GetSecretValue" in str(caught.value)
    assert "KMS key policy" in str(caught.value)


def test_non_json_raises_secret_error(secretsmanager: Any, counting: CountingClient) -> None:
    arn = _create(secretsmanager, "plain", f"just-a-raw-token-{SENTINEL}")
    with pytest.raises(SecretError, match="is not valid JSON"):
        SecretResolver(client=counting).get_json(arn)


@pytest.mark.parametrize("document", ['["a", "b"]', '"a string"', "42", "true", "null"])
def test_a_non_object_json_document_raises_secret_error(
    secretsmanager: Any, counting: CountingClient, document: str
) -> None:
    # CONTRACT §4.4: every secret is a JSON object of string values.
    arn = _create(secretsmanager, f"doc-{abs(hash(document))}", document)
    with pytest.raises(SecretError, match="must be a JSON object|has no SecretString"):
        SecretResolver(client=counting).get_json(arn)


def test_require_raises_when_the_key_is_missing(
    secretsmanager: Any, counting: CountingClient
) -> None:
    arn = _create(secretsmanager, "codex-empty", json.dumps({"SOMETHING_ELSE": SENTINEL}))
    with pytest.raises(SecretError, match="missing a populated 'OPENAI_API_KEY'"):
        SecretResolver(client=counting).require(arn, "OPENAI_API_KEY")


def test_require_raises_when_the_key_is_still_the_placeholder(
    secretsmanager: Any, counting: CountingClient
) -> None:
    # CDK creates these secrets with `REPLACE_ME` so the console shows an operator which keys to
    # fill in; a job must refuse to start rather than authenticate with the placeholder.
    arn = _create(secretsmanager, "codex-placeholder", json.dumps({"OPENAI_API_KEY": "REPLACE_ME"}))
    with pytest.raises(SecretError, match="an operator must set it"):
        SecretResolver(client=counting).require(arn, "OPENAI_API_KEY")


def test_require_raises_when_the_key_is_empty(
    secretsmanager: Any, counting: CountingClient
) -> None:
    arn = _create(secretsmanager, "codex-blank", json.dumps({"OPENAI_API_KEY": ""}))
    with pytest.raises(SecretError, match="missing a populated"):
        SecretResolver(client=counting).require(arn, "OPENAI_API_KEY")


# ------------------------------------------------- no exception leaks a secret


def test_a_non_json_secret_never_appears_in_the_raised_message(
    secretsmanager: Any, counting: CountingClient
) -> None:
    # `json.JSONDecodeError` quotes the document it failed to parse, so this is the single most
    # likely way a secret ends up in a CloudWatch log.
    arn = _create(secretsmanager, "leaky-plain", f"not json: {SENTINEL}")
    with pytest.raises(SecretError) as caught:
        SecretResolver(client=counting).get_json(arn)
    assert SENTINEL not in _rendered_exception(caught.value)
    # `raise ... from None` is what keeps the JSONDecodeError (which carries the whole document
    # on its `.doc` attribute) out of every rendered traceback.
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__ is True
    assert isinstance(caught.value.__context__, json.JSONDecodeError)


def test_a_non_object_secret_never_appears_in_the_raised_message(
    secretsmanager: Any, counting: CountingClient
) -> None:
    arn = _create(secretsmanager, "leaky-array", json.dumps([SENTINEL, SENTINEL]))
    with pytest.raises(SecretError) as caught:
        SecretResolver(client=counting).get_json(arn)
    assert SENTINEL not in _rendered_exception(caught.value)


def test_a_missing_key_error_never_reveals_the_secrets_other_values(
    secretsmanager: Any, counting: CountingClient
) -> None:
    arn = _create(
        secretsmanager,
        "leaky-require",
        json.dumps({"OPENAI_API_KEY": "REPLACE_ME", "token": SENTINEL}),
    )
    with pytest.raises(SecretError) as caught:
        SecretResolver(client=counting).require(arn, "OPENAI_API_KEY")
    assert SENTINEL not in _rendered_exception(caught.value)


def test_an_empty_secret_string_error_never_quotes_the_secret(
    secretsmanager: Any, counting: CountingClient
) -> None:
    arn = str(
        secretsmanager.create_secret(Name="binary-only", SecretBinary=SENTINEL.encode())["ARN"]
    )
    with pytest.raises(SecretError, match="binary secrets unsupported") as caught:
        SecretResolver(client=counting).get_json(arn)
    assert SENTINEL not in _rendered_exception(caught.value)


def test_no_failure_mode_leaks_the_secret(secretsmanager: Any, counting: CountingClient) -> None:
    """Sweep every raising path with the sentinel planted, so a new one cannot be added quietly."""
    documents = [
        f"raw {SENTINEL}",
        json.dumps([SENTINEL]),
        json.dumps(SENTINEL),
        json.dumps({"OPENAI_API_KEY": "REPLACE_ME", "other": SENTINEL}),
        json.dumps({"other": SENTINEL}),
    ]
    resolver = SecretResolver(client=counting)
    raised = 0
    for index, document in enumerate(documents):
        arn = _create(secretsmanager, f"sweep-{index}", document)
        for call in (lambda a=arn: resolver.get_json(a), lambda a=arn: resolver.require(a, "k")):
            try:
                call()
            except SecretError as error:
                raised += 1
                assert SENTINEL not in _rendered_exception(error)
    assert raised >= len(documents)
