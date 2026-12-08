# SPDX-License-Identifier: MIT-0
"""Tests for ``forge configure`` (docs/CONTRACT.md §9).

AWS is mocked with ``moto`` rather than hand-written fakes, which is a deliberate difference
from ``test_cli.py``: this command's whole job is to manipulate real Secrets Manager state
(merge a JSON value, tag the secret, leave the rest alone), so the secrets are created here
with the same ``REPLACE_ME`` placeholders CDK writes and the assertions read the state back
through the API. A fake would only prove the CLI calls the methods we told it to call.

GitHub and OpenAI are mocked at httpx's transport layer with ``respx``, so the real validation
code — status handling, the ``x-oauth-scopes`` header, the refusal — is exercised.

``SENTINEL`` is the credential used almost everywhere, so any test that accidentally renders a
value fails the leak test as well as its own assertion.
"""

from __future__ import annotations

import json
import traceback
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import boto3
import httpx
import pytest
import respx
from botocore.exceptions import ClientError
from moto import mock_aws
from typer.testing import CliRunner

from forge_cli import configure, main

REGION = "eu-west-1"
APP = "agent-forge"
STAGE = "dev"
WEBHOOK_URL = "https://abc123.execute-api.us-east-1.amazonaws.com/webhooks/github"

# Planted everywhere so a leak shows up in more than one test.
SENTINEL = "ghp_sentinel_do_not_print_1234567890"
GITHUB_USER = "https://api.github.com/user"
OPENAI_MODELS = "https://api.openai.com/v1/models"

GIT_PLACEHOLDER: dict[str, str] = {
    "provider": "github",
    "token": configure.PLACEHOLDER,
    "userName": "agent-forge[bot]",
    "userEmail": "agent-forge@users.noreply.github.com",
}

runner = CliRunner()


# --- fixtures -------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def aws_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate from the developer's real AWS config, profile, and ``~/.forge``."""
    monkeypatch.setenv("FORGE_HOME", str(tmp_path / "forge-home"))
    for leaked in (
        "FORGE_APP",
        "FORGE_STAGE",
        "FORGE_REGION",
        "FORGE_API_URL",
        "AWS_PROFILE",
        "FORGE_GIT_TOKEN",
        "FORGE_GIT_APP_ID",
        "FORGE_GIT_INSTALLATION_ID",
        "FORGE_GIT_APP_PRIVATE_KEY_FILE",
        "FORGE_CODEX_API_KEY",
        "FORGE_KIRO_API_KEY",
        "FORGE_GIT_USER_NAME",
        "FORGE_GIT_USER_EMAIL",
        "FORGE_GIT_PROVIDER",
    ):
        monkeypatch.delenv(leaked, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.setenv("AWS_REGION", REGION)
    # No test should fall through to a real terminal prompt.
    monkeypatch.setattr(configure, "_stdin_is_tty", lambda: False)


class Stage:
    """The SSM parameters and secrets one deployed stage publishes."""

    def __init__(self, *, harnesses: tuple[str, ...] = ("claude", "codex", "kiro")) -> None:
        self.ssm = boto3.client("ssm", region_name=REGION)
        self.sm = boto3.client("secretsmanager", region_name=REGION)
        self.harnesses = harnesses
        self.arns: dict[str, str] = {}

    def deploy(
        self,
        *,
        git_value: dict[str, str] | None = None,
        harness_values: dict[str, dict[str, str]] | None = None,
        webhook_value: dict[str, str] | None = None,
        publish_git_arn: bool = True,
    ) -> Stage:
        self._put_param("harnesses", ",".join(self.harnesses))
        git = self.sm.create_secret(
            Name=f"{APP}-{STAGE}-git-credentials",
            SecretString=json.dumps(git_value or GIT_PLACEHOLDER),
        )
        self.arns["git"] = git["ARN"]
        if publish_git_arn:
            self._put_param("git-secret-arn", git["ARN"])

        # The §6.2 webhook secret is its own secret since the T008 split.
        webhook = self.sm.create_secret(
            Name=f"{APP}-{STAGE}-webhook-secret",
            SecretString=json.dumps(webhook_value or {"webhookSecret": configure.PLACEHOLDER}),
        )
        self.arns["webhook"] = webhook["ARN"]
        self._put_param("webhook-secret-arn", webhook["ARN"])
        self._put_param("webhook-url", WEBHOOK_URL)

        for harness in self.harnesses:
            field = configure.HARNESS_SECRET_FIELD.get(harness)
            if field is None:
                continue
            value = (harness_values or {}).get(harness, {field: configure.PLACEHOLDER})
            secret = self.sm.create_secret(
                Name=f"{APP}-{STAGE}-harness-{harness}", SecretString=json.dumps(value)
            )
            self.arns[harness] = secret["ARN"]
            self._put_param(f"harness-secret-arn/{harness}", secret["ARN"])
        return self

    def _put_param(self, suffix: str, value: str) -> None:
        self.ssm.put_parameter(
            Name=f"/{APP}/{STAGE}/{suffix}", Value=value, Type="String", Overwrite=True
        )

    def payload(self, key: str) -> dict[str, Any]:
        raw = self.sm.get_secret_value(SecretId=self.arns[key])["SecretString"]
        decoded: dict[str, Any] = json.loads(raw)
        return decoded

    def tags(self, key: str) -> dict[str, str]:
        described = self.sm.describe_secret(SecretId=self.arns[key])
        return {t["Key"]: t["Value"] for t in described.get("Tags") or []}


@pytest.fixture
def stage() -> Iterator[Stage]:
    with mock_aws():
        yield Stage()


@pytest.fixture
def http() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        yield router


# --- helpers --------------------------------------------------------------------------------


def github_ok(http: respx.MockRouter, *, login: str = "agent-forge[bot]", scopes: str | None):
    """``GET /user`` responding 200. ``scopes=None`` models a fine-grained token."""
    headers = {} if scopes is None else {"x-oauth-scopes": scopes}
    return http.get(GITHUB_USER).respond(200, json={"login": login}, headers=headers)


def invoke(*args: str, **kwargs: Any) -> Any:
    return runner.invoke(main.app, ["configure", *args], **kwargs)


def all_output(result: Any) -> str:
    return f"{result.stdout}\n{result.stderr}"


def flat(text: str) -> str:
    """Collapse whitespace so an assertion survives ``rich`` wrapping the line it lands on."""
    return " ".join(text.split())


def assert_no_leak(result: Any, secret: str = SENTINEL) -> None:
    """No output and no exception traceback may contain the credential, in any form."""
    assert secret not in all_output(result)
    if result.exception is not None:
        rendered = "".join(
            traceback.format_exception(
                type(result.exception), result.exception, result.exception.__traceback__
            )
        )
        assert secret not in rendered


# --- --check (read-only readiness) ----------------------------------------------------------


def test_check_reports_a_placeholder_secret_as_unconfigured_and_writes_nothing(
    stage: Stage,
) -> None:
    stage.deploy()

    result = invoke("--check")

    assert result.exit_code == main.EXIT_JOB_FAILED
    output = all_output(result)
    assert "NOT configured" in flat(output)
    assert configure.PLACEHOLDER in flat(output)
    # Read-only: the placeholder survives and no readiness tag was invented.
    assert stage.payload("git")["token"] == configure.PLACEHOLDER
    assert stage.payload("codex")["OPENAI_API_KEY"] == configure.PLACEHOLDER
    assert stage.tags("git") == {}
    assert stage.tags("codex") == {}


def test_check_exits_zero_when_every_needed_credential_is_set(stage: Stage) -> None:
    stage.deploy(
        git_value={**GIT_PLACEHOLDER, "token": "a-real-token"},
        harness_values={
            "codex": {"OPENAI_API_KEY": "sk-real"},
            "kiro": {"KIRO_API_KEY": "kiro-real"},
        },
    )

    result = invoke("--check")

    assert result.exit_code == main.EXIT_OK
    assert "Everything this stage needs is configured" in flat(result.stderr)


def test_check_reports_claude_as_configured_by_design(stage: Stage) -> None:
    stage.deploy()

    result = invoke("--check")

    output = all_output(result)
    assert "claude (IAM auth)" in flat(output)
    assert "configured by design" in flat(output)
    assert "runtime role" in flat(output)


def test_check_json_parses_and_never_carries_a_value(stage: Stage) -> None:
    stage.deploy(git_value={**GIT_PLACEHOLDER, "token": SENTINEL})

    result = invoke("--check", "--json")

    payload = json.loads(result.stdout)
    assert payload["mode"] == "check"
    assert payload["complete"] is False
    by_key = {item["credential"]: item for item in payload["items"]}
    assert by_key["git"]["configured"] is True
    assert by_key["codex"]["configured"] is False
    assert by_key["claude"]["action"] == "no-secret"
    assert_no_leak(result)


def test_check_rejects_the_write_only_flags(stage: Stage) -> None:
    stage.deploy()

    result = invoke("--check", "--yes")

    assert result.exit_code == main.EXIT_USAGE
    assert "--check is read-only" in flat(result.stderr)


# --- writing --------------------------------------------------------------------------------


def test_write_replaces_only_the_token_and_preserves_the_git_identity(
    stage: Stage, http: respx.MockRouter
) -> None:
    stage.deploy(
        git_value={
            **GIT_PLACEHOLDER,
            "userName": "custom-bot",
            "userEmail": "custom@example.test",
            "keepMe": "operator-set",
        }
    )
    github_ok(http, scopes="public_repo")

    result = invoke("--git", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_OK
    stored = stage.payload("git")
    assert stored["token"] == SENTINEL
    assert stored["userName"] == "custom-bot"
    assert stored["userEmail"] == "custom@example.test"
    assert stored["provider"] == "github"
    # Rule 6: a field the operator added by hand is not collateral damage.
    assert stored["keepMe"] == "operator-set"
    assert_no_leak(result)


def test_a_successful_write_tags_the_secret_configured(
    stage: Stage, http: respx.MockRouter
) -> None:
    stage.deploy()
    github_ok(http, scopes=None)

    result = invoke("--git", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_OK
    assert stage.tags("git") == {
        configure.CREDENTIAL_STATE_TAG: configure.CREDENTIAL_STATE_CONFIGURED
    }


def test_a_tagging_failure_is_reported_as_a_stale_flag_not_a_failed_write(
    stage: Stage, http: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.deploy()
    github_ok(http, scopes=None)

    real_make_client = configure.make_client

    class NoTagging:
        """A Secrets Manager client whose principal lacks ``TagResource``."""

        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

        def tag_resource(self, **_kwargs: Any) -> None:
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "nope"}}, "TagResource"
            )

    def patched(service: str, **kwargs: Any) -> Any:
        client = real_make_client(service, **kwargs)
        return NoTagging(client) if service == "secretsmanager" else client

    monkeypatch.setattr(configure, "make_client", patched)

    result = invoke("--git", input=f"{SENTINEL}\n")

    # The value is in; only the advisory flag is missing, so this is not a failure.
    assert result.exit_code == main.EXIT_OK
    assert stage.payload("git")["token"] == SENTINEL
    assert "tagging" in flat(result.stderr)
    assert "may keep reporting this harness as unconfigured" in flat(result.stderr)


def test_git_identity_env_vars_override_the_stored_identity(
    stage: Stage, http: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.deploy()
    github_ok(http, scopes=None)
    monkeypatch.setenv("FORGE_GIT_TOKEN", SENTINEL)
    monkeypatch.setenv("FORGE_GIT_USER_NAME", "ci-bot")

    result = invoke("--git", "--from-env")

    assert result.exit_code == main.EXIT_OK
    stored = stage.payload("git")
    assert stored["userName"] == "ci-bot"
    # Not supplied, so not touched.
    assert stored["userEmail"] == GIT_PLACEHOLDER["userEmail"]


def test_rerunning_with_nothing_to_do_is_idempotent_and_exits_zero(stage: Stage) -> None:
    stage.deploy(
        git_value={**GIT_PLACEHOLDER, "token": "live"},
        harness_values={
            "codex": {"OPENAI_API_KEY": "sk-live"},
            "kiro": {"KIRO_API_KEY": "kiro-live"},
        },
    )

    result = invoke()

    assert result.exit_code == main.EXIT_OK
    assert "Nothing to do" in flat(result.stderr)
    assert stage.payload("git")["token"] == "live"


# --- git scope enforcement (invariant 4 / ADR-0005 boundary 2) ------------------------------


def test_a_dangerous_scope_token_is_refused_and_nothing_is_written(
    stage: Stage, http: respx.MockRouter
) -> None:
    stage.deploy()
    github_ok(http, scopes="repo, workflow, admin:org")

    result = invoke("--git", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_JOB_FAILED
    output = all_output(result)
    flattened = flat(output)
    assert "REFUSED" in flattened
    assert "admin:org" in flattened and "workflow" in flattened
    assert "invariant 4" in flattened and "ADR-0005" in flattened
    assert "no override flag" in flattened
    # The point of the refusal: the credential never lands.
    assert stage.payload("git")["token"] == configure.PLACEHOLDER
    assert stage.tags("git") == {}
    assert_no_leak(result)


def test_a_fine_grained_token_is_accepted_with_the_advisory_note(
    stage: Stage, http: respx.MockRouter
) -> None:
    stage.deploy()
    github_ok(http, login="forge-bot", scopes=None)

    result = invoke("--git", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_OK
    assert stage.payload("git")["token"] == SENTINEL
    stderr = flat(result.stderr)
    # The operator is told who the token is, and that scope could not be checked.
    assert "forge-bot" in stderr
    assert "could NOT be verified automatically" in stderr
    assert "Contents: read and write" in stderr
    assert "Pull requests: read and write" in stderr


def test_a_broad_repo_scope_warns_but_still_stores(
    stage: Stage, http: respx.MockRouter
) -> None:
    stage.deploy()
    github_ok(http, scopes="repo")

    result = invoke("--git", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_OK
    assert stage.payload("git")["token"] == SENTINEL
    assert "write access to every repository" in flat(result.stderr)


def test_an_unauthenticated_git_token_is_not_stored(
    stage: Stage, http: respx.MockRouter
) -> None:
    stage.deploy()
    http.get(GITHUB_USER).respond(401, json={"message": "Bad credentials"})

    result = invoke("--git", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_JOB_FAILED
    assert "GitHub rejected the token" in flat(result.stderr)
    assert stage.payload("git")["token"] == configure.PLACEHOLDER
    assert_no_leak(result)


def test_a_network_failure_is_could_not_verify_and_yes_stores_anyway(
    stage: Stage, http: respx.MockRouter
) -> None:
    stage.deploy()
    http.get(GITHUB_USER).mock(side_effect=httpx.ConnectError("dns went away"))

    result = invoke("--git", "--yes", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_OK
    assert stage.payload("git")["token"] == SENTINEL
    assert "Could not reach api.github.com" in flat(result.stderr)
    assert "Stored without verification" in flat(result.stderr)
    assert_no_leak(result)


def test_no_validate_skips_the_network_entirely(
    stage: Stage, http: respx.MockRouter
) -> None:
    route = github_ok(http, scopes=None)

    stage.deploy()
    result = invoke("--git", "--no-validate", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_OK
    assert not route.called
    assert stage.payload("git")["token"] == SENTINEL
    assert "Validation skipped" in flat(result.stderr)


# --- harness keys ---------------------------------------------------------------------------


def test_a_codex_key_is_validated_against_the_models_endpoint(
    stage: Stage, http: respx.MockRouter
) -> None:
    stage.deploy()
    route = http.get(OPENAI_MODELS).respond(200, json={"data": []})

    result = invoke("--harness", "codex", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_OK
    assert route.called
    assert route.calls[0].request.headers["authorization"] == f"Bearer {SENTINEL}"
    assert stage.payload("codex")["OPENAI_API_KEY"] == SENTINEL
    assert "consumes no model quota" in flat(result.stderr)
    assert_no_leak(result)


def test_a_rejected_codex_key_is_not_stored(stage: Stage, http: respx.MockRouter) -> None:
    stage.deploy()
    http.get(OPENAI_MODELS).respond(401, json={"error": {"message": "bad key"}})

    result = invoke("--harness", "codex", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_JOB_FAILED
    assert stage.payload("codex")["OPENAI_API_KEY"] == configure.PLACEHOLDER
    assert "OpenAI rejected the key" in flat(result.stderr)
    assert_no_leak(result)


@pytest.mark.parametrize("status", [403, 429])
def test_openai_403_and_429_are_could_not_verify_not_invalid(
    stage: Stage, http: respx.MockRouter, status: int
) -> None:
    stage.deploy()
    http.get(OPENAI_MODELS).respond(status, json={"error": {"message": "slow down"}})

    result = invoke("--harness", "codex", "--yes", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_OK
    assert stage.payload("codex")["OPENAI_API_KEY"] == SENTINEL
    assert "rather than invalid" in flat(result.stderr)


def test_a_kiro_key_is_stored_with_an_honest_unverifiable_note(
    stage: Stage, http: respx.MockRouter
) -> None:
    stage.deploy()

    result = invoke("--harness", "kiro", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_OK
    assert stage.payload("kiro")["KIRO_API_KEY"] == SENTINEL
    assert "no documented public endpoint" in flat(result.stderr)
    assert "when a kiro job runs" in flat(result.stderr)
    # No endpoint was invented for it.
    assert not http.calls


def test_the_placeholder_itself_is_rejected_as_a_value(stage: Stage) -> None:
    stage.deploy()

    result = invoke("--harness", "kiro", input=f"{configure.PLACEHOLDER}\n")

    assert result.exit_code == main.EXIT_JOB_FAILED
    assert "empty or the literal REPLACE_ME" in flat(all_output(result))
    assert stage.payload("kiro")["KIRO_API_KEY"] == configure.PLACEHOLDER


def test_harness_claude_is_rejected_with_the_by_design_explanation(stage: Stage) -> None:
    stage.deploy()

    result = invoke("--harness", "claude")

    assert result.exit_code == main.EXIT_USAGE
    stderr = flat(result.stderr)
    assert "no secret to configure, by design" in stderr
    assert "IAM role" in stderr
    assert "always reports as configured" in stderr


def test_an_undeployed_harness_is_rejected_with_the_deployed_list(stage: Stage) -> None:
    Stage(harnesses=("claude", "codex")).deploy()

    result = invoke("--harness", "kiro")

    assert result.exit_code == main.EXIT_USAGE
    assert "not deployed" in flat(result.stderr)
    assert "codex" in flat(result.stderr)


# --- --from-env (CI) ------------------------------------------------------------------------


def test_from_env_skips_variables_that_are_not_set(
    stage: Stage, http: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.deploy()
    github_ok(http, scopes=None)
    monkeypatch.setenv("FORGE_GIT_TOKEN", SENTINEL)

    result = invoke("--from-env")

    # The git token landed; the two unset vendor keys are skipped, so the stage is incomplete.
    assert result.exit_code == main.EXIT_JOB_FAILED
    assert stage.payload("git")["token"] == SENTINEL
    assert stage.payload("codex")["OPENAI_API_KEY"] == configure.PLACEHOLDER
    stderr = flat(result.stderr)
    assert "FORGE_CODEX_API_KEY is not set" in flat(all_output(result))
    assert "export FORGE_KIRO_API_KEY" in stderr
    assert_no_leak(result)


def test_write_json_report_parses(
    stage: Stage, http: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.deploy()
    github_ok(http, scopes=None)
    monkeypatch.setenv("FORGE_GIT_TOKEN", SENTINEL)

    result = invoke("--git", "--from-env", "--json")

    payload = json.loads(result.stdout)
    assert payload["mode"] == "write"
    assert payload["complete"] is True
    assert payload["items"][0]["action"] == "written"
    assert payload["items"][0]["credentialStateTag"] == configure.CREDENTIAL_STATE_CONFIGURED
    assert_no_leak(result)


def test_piped_stdin_cannot_serve_more_than_one_target(stage: Stage) -> None:
    stage.deploy()

    result = invoke(input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_USAGE
    assert "stdin is not a terminal" in flat(result.stderr)
    assert "--from-env" in flat(result.stderr)
    assert stage.payload("git")["token"] == configure.PLACEHOLDER
    assert_no_leak(result)


def test_an_interactive_run_uses_a_no_echo_prompt(
    stage: Stage, http: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.deploy()
    github_ok(http, scopes=None)
    http.get(OPENAI_MODELS).respond(200, json={"data": []})
    monkeypatch.setattr(configure, "_stdin_is_tty", lambda: True)
    # The operator takes the legacy PAT route at the mode question; the App route's interactive
    # flow is covered in the GitHub App section below.
    monkeypatch.setattr(configure, "_prompt_git_mode", lambda: "pat")
    asked: list[str] = []

    def fake_prompt(label: str) -> str:
        asked.append(label)
        return SENTINEL

    monkeypatch.setattr(configure, "_prompt_secret", fake_prompt)

    result = invoke()

    assert result.exit_code == main.EXIT_OK
    # One prompt per unconfigured secret, claude excluded because it has none.
    assert asked == ["git token", "codex API key", "kiro API key"]
    assert stage.payload("git")["token"] == SENTINEL
    assert stage.payload("kiro")["KIRO_API_KEY"] == SENTINEL
    assert_no_leak(result)


# --- discovery errors -----------------------------------------------------------------------


def test_a_missing_ssm_parameter_names_it_and_says_the_stage_may_not_be_deployed(
    stage: Stage,
) -> None:
    stage.deploy(publish_git_arn=False)

    result = invoke("--check")

    assert result.exit_code == main.EXIT_USAGE
    stderr = flat(result.stderr)
    assert "/agent-forge/dev/git-secret-arn" in stderr
    assert "does not look fully deployed" in stderr
    assert "cdk deploy" in stderr


def test_an_undeployed_stage_is_a_configuration_error(stage: Stage) -> None:
    result = invoke("--check", "--stage", "nope")

    assert result.exit_code == main.EXIT_USAGE
    assert "/agent-forge/nope/harnesses" in flat(result.stderr)


def test_access_denied_on_ssm_names_the_iam_action_and_exits_three(
    stage: Stage, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.deploy()
    real_make_client = configure.make_client

    class DeniedSsm:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

        def get_parameters(self, **_kwargs: Any) -> None:
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "GetParameters"
            )

    monkeypatch.setattr(
        configure,
        "make_client",
        lambda service, **kwargs: (
            DeniedSsm(real_make_client(service, **kwargs))
            if service == "ssm"
            else real_make_client(service, **kwargs)
        ),
    )

    result = invoke("--check")

    assert result.exit_code == main.EXIT_AUTH
    assert "ssm:GetParameters" in flat(result.stderr)
    assert "/agent-forge/dev/*" in flat(result.stderr)


# --- git via GitHub App (the preferred mode, CONTRACT §4.4 / ADR-0008) -----------------------

APP_URL = "https://api.github.com/app"
APP_INSTALLATION_URL = "https://api.github.com/app/installations/789"
APP_HOOK_CONFIG_URL = "https://api.github.com/app/hook/config"


@pytest.fixture(scope="module")
def app_pem() -> str:
    """A real RSA key, so the PEM parse and the RS256 signing are genuinely exercised.

    It doubles as the sentinel for this section: its body appearing in any output is a leak.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


@pytest.fixture
def app_env(
    app_pem: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Path:
    key_file = tmp_path / "forge-app.pem"
    key_file.write_text(app_pem)
    monkeypatch.setenv("FORGE_GIT_APP_ID", "123456")
    monkeypatch.setenv("FORGE_GIT_INSTALLATION_ID", "789")
    monkeypatch.setenv("FORGE_GIT_APP_PRIVATE_KEY_FILE", str(key_file))
    return key_file


def github_app_ok(http: respx.MockRouter) -> None:
    http.get(APP_URL).respond(200, json={"slug": "forge-bot", "name": "Forge Bot"})
    http.get(APP_INSTALLATION_URL).respond(
        200, json={"id": 789, "account": {"login": "acme"}}
    )


def test_app_mode_from_env_stores_the_contract_shape_and_tags(
    stage: Stage, http: respx.MockRouter, app_env: Path, app_pem: str
) -> None:
    stage.deploy(git_value={**GIT_PLACEHOLDER, "keepMe": "operator-set"})
    github_app_ok(http)

    result = invoke("--git", "--from-env")

    assert result.exit_code == main.EXIT_OK
    stored = stage.payload("git")
    # The §4.4 App shape, merged over what was there (rule 6): identity and extras survive.
    assert stored["provider"] == "github-app"
    assert stored["appId"] == "123456"
    assert stored["installationId"] == "789"
    assert stored["privateKey"] == app_pem
    assert stored["keepMe"] == "operator-set"
    assert stored["userName"] == GIT_PLACEHOLDER["userName"]
    assert stage.tags("git") == {
        configure.CREDENTIAL_STATE_TAG: configure.CREDENTIAL_STATE_CONFIGURED
    }
    # The validation authenticated with an app JWT, never with the key itself.
    auth = str(http.calls[0].request.headers["authorization"])
    assert auth.startswith("Bearer eyJ")
    assert "acme" in flat(result.stderr)  # the installation's account is reported
    assert_no_leak(result, app_pem)


def test_app_mode_wins_over_a_simultaneously_exported_pat(
    stage: Stage, http: respx.MockRouter, app_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Both sets exported: the preferred mode is taken, and GET /user is never consulted.
    stage.deploy()
    github_app_ok(http)
    monkeypatch.setenv("FORGE_GIT_TOKEN", SENTINEL)

    result = invoke("--git", "--from-env")

    assert result.exit_code == main.EXIT_OK
    assert stage.payload("git")["provider"] == "github-app"
    assert not any(str(c.request.url) == GITHUB_USER for c in http.calls)
    assert_no_leak(result)


def test_a_bad_pem_is_refused_before_any_network_call(
    stage: Stage, http: respx.MockRouter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.deploy()
    key_file = tmp_path / "bad.pem"
    key_file.write_text(
        "-----BEGIN RSA " "PRIVATE KEY-----\ngarbage\n-----END RSA " "PRIVATE KEY-----"
    )
    monkeypatch.setenv("FORGE_GIT_APP_ID", "123456")
    monkeypatch.setenv("FORGE_GIT_INSTALLATION_ID", "789")
    monkeypatch.setenv("FORGE_GIT_APP_PRIVATE_KEY_FILE", str(key_file))

    result = invoke("--git", "--from-env")

    assert result.exit_code == main.EXIT_JOB_FAILED
    output = flat(all_output(result))
    assert "private key was refused" in output
    assert "parseable" in output
    assert not http.calls
    # Nothing was written: the placeholder PAT shape survives untouched.
    assert stage.payload("git")["token"] == configure.PLACEHOLDER
    assert stage.payload("git")["provider"] == "github"
    assert stage.tags("git") == {}
    assert "garbage" not in all_output(result)


def test_a_401_on_get_app_refuses_the_credentials_and_writes_nothing(
    stage: Stage, http: respx.MockRouter, app_env: Path, app_pem: str
) -> None:
    stage.deploy()
    http.get(APP_URL).respond(401, json={"message": "bad jwt"})

    result = invoke("--git", "--from-env")

    assert result.exit_code == main.EXIT_JOB_FAILED
    output = flat(all_output(result))
    assert "401 on GET /app" in output
    assert "do not match" in output
    assert stage.payload("git")["provider"] == "github"
    assert stage.tags("git") == {}
    assert_no_leak(result, app_pem)


def test_a_404_installation_names_the_id_and_where_to_find_it(
    stage: Stage, http: respx.MockRouter, app_env: Path, app_pem: str
) -> None:
    stage.deploy()
    http.get(APP_URL).respond(200, json={"slug": "forge-bot"})
    http.get(APP_INSTALLATION_URL).respond(404, json={"message": "Not Found"})

    result = invoke("--git", "--from-env")

    assert result.exit_code == main.EXIT_JOB_FAILED
    output = flat(all_output(result))
    assert "789" in output and "was not found" in output
    assert "installations/<id>" in output
    assert stage.payload("git")["provider"] == "github"
    assert_no_leak(result, app_pem)


def test_a_partial_app_env_is_a_usage_error_naming_the_missing_variables(
    stage: Stage, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.deploy()
    monkeypatch.setenv("FORGE_GIT_APP_ID", "123456")

    result = invoke("--git", "--from-env")

    assert result.exit_code == main.EXIT_USAGE
    stderr = flat(result.stderr)
    assert "FORGE_GIT_INSTALLATION_ID" in stderr
    assert "FORGE_GIT_APP_PRIVATE_KEY_FILE" in stderr
    assert stage.payload("git")["token"] == configure.PLACEHOLDER


def test_an_unreadable_key_file_is_actionable_and_writes_nothing(
    stage: Stage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.deploy()
    monkeypatch.setenv("FORGE_GIT_APP_ID", "123456")
    monkeypatch.setenv("FORGE_GIT_INSTALLATION_ID", "789")
    monkeypatch.setenv("FORGE_GIT_APP_PRIVATE_KEY_FILE", str(tmp_path / "missing.pem"))

    result = invoke("--git", "--from-env")

    assert result.exit_code == main.EXIT_JOB_FAILED
    assert "could not read the private key file" in flat(result.stderr)
    assert stage.payload("git")["token"] == configure.PLACEHOLDER


def test_interactive_mode_defaults_to_the_app_route(
    stage: Stage,
    http: respx.MockRouter,
    app_pem: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stage.deploy()
    github_app_ok(http)
    key_file = tmp_path / "forge-app.pem"
    key_file.write_text(app_pem)
    monkeypatch.setattr(configure, "_stdin_is_tty", lambda: True)
    prompts: list[str] = []

    def fake_prompt(label: str, default: str | None = None, **_: Any) -> str:
        prompts.append(label)
        if "mode" in label:
            return str(default)  # take the default: App mode is preferred (ADR-0008)
        if "App id" in label:
            return "123456"
        if "Installation id" in label:
            return "789"
        return str(key_file)  # the key arrives as a file path, never typed

    monkeypatch.setattr(configure.typer, "prompt", fake_prompt)

    result = invoke("--git")

    assert result.exit_code == main.EXIT_OK
    assert any("recommended" in p for p in prompts)
    assert stage.payload("git")["provider"] == "github-app"
    assert stage.payload("git")["privateKey"] == app_pem
    assert_no_leak(result, app_pem)


def test_check_reports_an_app_mode_secret_as_configured(stage: Stage) -> None:
    stage.deploy(
        git_value={
            "provider": "github-app",
            "appId": "123456",
            "installationId": "789",
            "privateKey": "-----BEGIN " "PRIVATE KEY-----\nx\n-----END " "PRIVATE KEY-----",
            # The pre-switch placeholder token is inert in App mode and must not count against
            # readiness.
            "token": configure.PLACEHOLDER,
        },
        harness_values={
            "codex": {"OPENAI_API_KEY": "sk-real"},
            "kiro": {"KIRO_API_KEY": "kiro-real"},
        },
    )

    result = invoke("--check")

    assert result.exit_code == main.EXIT_OK
    assert "github-app credentials are set" in flat(all_output(result))


def test_check_names_the_missing_app_fields(stage: Stage) -> None:
    stage.deploy(
        git_value={"provider": "github-app", "appId": "123456", "privateKey": ""}
    )

    result = invoke("--check", "--git")

    assert result.exit_code == main.EXIT_JOB_FAILED
    output = flat(all_output(result))
    assert "installationId" in output and "privateKey" in output


def test_stdin_remains_the_pat_route(stage: Stage, http: respx.MockRouter) -> None:
    # A single piped value can only sensibly be a token, so piping keeps today's behaviour.
    stage.deploy()
    github_ok(http, scopes=None)

    result = invoke("--git", input=f"{SENTINEL}\n")

    assert result.exit_code == main.EXIT_OK
    assert stage.payload("git")["provider"] == "github"
    assert stage.payload("git")["token"] == SENTINEL


# --- the two invariants this command exists to hold -----------------------------------------


def test_no_option_of_the_configure_command_could_carry_a_secret_value() -> None:
    """§9.1 rule 1: a credential must never be expressible as an argv value.

    Asserted against the registered click command rather than the source, so adding an
    innocent-looking ``--token`` option fails here even if the help text is tidy.
    """
    import typer.main

    command = typer.main.get_command(main.app)
    configure_cmd = command.commands["configure"]  # type: ignore[attr-defined]

    forbidden = ("token", "key", "secret", "password", "credential", "pat", "pass")
    value_bearing = {
        param.name
        for param in configure_cmd.params
        if not getattr(param, "is_flag", False) and getattr(param, "nargs", 1) != 0
    }
    assert value_bearing == {"harness", "app_name", "stage", "region", "profile", "repo"}
    for name in value_bearing:
        assert not any(word in name.lower() for word in forbidden), name
    for param in configure_cmd.params:
        for opt in getattr(param, "opts", []):
            if param.name in value_bearing:
                assert not any(word in opt.lower() for word in forbidden), opt


def test_a_planted_credential_never_reaches_output_or_a_traceback(
    stage: Stage, http: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """§9.1 rule 2, across the success, refusal, rejection, and transport-error paths."""
    stage.deploy()
    monkeypatch.setenv("FORGE_GIT_TOKEN", SENTINEL)
    monkeypatch.setenv("FORGE_CODEX_API_KEY", SENTINEL)
    monkeypatch.setenv("FORGE_KIRO_API_KEY", SENTINEL)

    # 1. Refused: a dangerous classic scope.
    github = github_ok(http, scopes="repo, delete_repo")
    assert_no_leak(invoke("--git", "--from-env"))

    # 2. Rejected by the vendor.
    http.get(OPENAI_MODELS).respond(401, json={"error": {"message": "bad key"}})
    assert_no_leak(invoke("--harness", "codex", "--from-env"))

    # 3. A transport error, whose text is borrowed from the exception.
    github.mock(side_effect=httpx.ConnectError(f"connect to {SENTINEL} failed"))
    assert_no_leak(invoke("--git", "--from-env"))

    # 4. The happy path, including the stored-then-reported table.
    github_ok(http, scopes=None)
    written = invoke("--git", "--from-env")
    assert written.exit_code == main.EXIT_OK
    assert_no_leak(written)
    assert stage.payload("git")["token"] == SENTINEL

    # 5. A stored value must not leak back out through the readiness report either.
    assert_no_leak(invoke("--check"))
    assert_no_leak(invoke("--check", "--json"))


# --- --webhook (CONTRACT §6.2 shared secret) ------------------------------------------------


def test_webhook_provisions_the_secret_without_touching_the_git_credential(
    stage: Stage,
) -> None:
    """Enabling webhooks must not make an operator re-handle a working git credential."""
    stage.deploy(
        git_value={
            "provider": "github",
            "token": "ghp_working_token",
            "userName": "custom[bot]",
            "userEmail": "custom@example.com",
        }
    )
    result = invoke("--webhook", "--stage", "dev")
    assert result.exit_code == 0, all_output(result)

    payload = stage.payload("git")
    assert payload["token"] == "ghp_working_token", "the token must survive untouched"
    assert payload["userName"] == "custom[bot]", "identity fields must survive untouched"
    assert "webhookSecret" not in payload, "the git secret must not carry the webhook secret"
    secret = stage.payload("webhook")["webhookSecret"]
    assert len(secret) == 64 and all(c in "0123456789abcdef" for c in secret)
    # Shown once, because it has to be pasted into GitHub's webhook form.
    assert secret in all_output(result)


def test_webhook_keeps_an_existing_secret_unless_rotation_is_asked_for(stage: Stage) -> None:
    stage.deploy(
        git_value={"provider": "github", "token": "t"},
        webhook_value={"webhookSecret": "already-set-value"},
    )
    result = invoke("--webhook", "--stage", "dev")
    assert result.exit_code == 0, all_output(result)
    assert stage.payload("webhook")["webhookSecret"] == "already-set-value"
    assert "already set" in flat(all_output(result))
    # The value itself is NOT echoed when it was not generated now.
    assert "already-set-value" not in all_output(result)


def test_webhook_with_yes_rotates_the_secret(stage: Stage) -> None:
    stage.deploy(
        git_value={"provider": "github", "token": "t"},
        webhook_value={"webhookSecret": "old-value"},
    )
    result = invoke("--webhook", "--yes", "--stage", "dev")
    assert result.exit_code == 0, all_output(result)
    rotated = stage.payload("webhook")["webhookSecret"]
    assert rotated != "old-value"
    assert len(rotated) == 64


def test_webhook_honours_a_supplied_secret_and_never_echoes_it(
    stage: Stage, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An operator migrating an existing GitHub webhook supplies its secret via the §9.2 env
    # var; a value forge did not generate is never printed.
    monkeypatch.setenv("FORGE_GIT_WEBHOOK_SECRET", SENTINEL)
    stage.deploy(git_value={"provider": "github", "token": "t"})
    result = invoke("--webhook", "--stage", "dev")
    assert result.exit_code == 0, all_output(result)
    assert stage.payload("webhook")["webhookSecret"] == SENTINEL
    assert_no_leak(result)


def test_webhook_cannot_be_combined_with_check_or_a_harness(stage: Stage) -> None:
    stage.deploy()
    for extra in (("--check",), ("--harness", "kiro")):
        result = invoke("--webhook", *extra, "--stage", "dev")
        assert result.exit_code == 2, all_output(result)


def test_check_says_whether_the_webhook_secret_is_set(stage: Stage) -> None:
    stage.deploy(
        git_value={"provider": "github", "token": "t"},
        harness_values={
            "codex": {"OPENAI_API_KEY": "sk-real"},
            "kiro": {"KIRO_API_KEY": "kiro-real"},
        },
    )
    before = invoke("--check", "--stage", "dev")
    assert "webhookSecret NOT set" in flat(all_output(before))

    invoke("--webhook", "--stage", "dev")
    after = invoke("--check", "--stage", "dev")
    assert "webhookSecret set" in flat(all_output(after))


# --- --webhook syncs the GitHub App (threat-model T030) --------------------------------------


def _app_stage(stage: Stage, app_pem: str, **webhook: str) -> None:
    stage.deploy(
        git_value={
            "provider": "github-app",
            "appId": "123456",
            "installationId": "789",
            "privateKey": app_pem,
        },
        webhook_value={"webhookSecret": webhook["secret"]} if webhook else None,
    )


def test_webhook_in_app_mode_writes_url_and_secret_to_the_app_and_prints_neither(
    stage: Stage, http: respx.MockRouter, app_pem: str
) -> None:
    _app_stage(stage, app_pem)
    patched = http.patch(APP_HOOK_CONFIG_URL).respond(
        200, json={"url": WEBHOOK_URL, "content_type": "json", "secret": "********"}
    )
    http.get(APP_URL).respond(
        200,
        json={"events": ["pull_request", "pull_request_review", "issue_comment", "check_suite"]},
    )

    result = invoke("--webhook", "--stage", "dev")

    assert result.exit_code == 0, all_output(result)
    secret = stage.payload("webhook")["webhookSecret"]
    assert patched.called
    body = json.loads(patched.calls.last.request.content)
    assert body["url"] == WEBHOOK_URL
    assert body["secret"] == secret
    assert body["content_type"] == "json"
    # Signed as the App, not with a PAT.
    assert patched.calls.last.request.headers["Authorization"].startswith("Bearer ")
    out = all_output(result)
    assert "GitHub App webhook synced" in flat(out)
    assert secret not in out, "App mode never prints the secret; it went straight to GitHub"
    assert app_pem.splitlines()[1] not in out
    assert "not subscribed" not in flat(out)


def test_webhook_in_app_mode_reports_missing_event_subscriptions(
    stage: Stage, http: respx.MockRouter, app_pem: str
) -> None:
    # GitHub has no API for an App's event subscriptions, so the one thing the operator still
    # does by hand is named precisely.
    _app_stage(stage, app_pem)
    http.patch(APP_HOOK_CONFIG_URL).respond(200, json={"url": WEBHOOK_URL})
    http.get(APP_URL).respond(200, json={"events": ["pull_request"]})

    result = invoke("--webhook", "--stage", "dev")

    assert result.exit_code == 0, all_output(result)
    text = flat(all_output(result))
    assert "not subscribed to: check_suite, issue_comment, pull_request_review" in text
    assert "Permissions & events" in text


def test_webhook_sync_failure_keeps_the_secret_and_says_what_to_do_by_hand(
    stage: Stage, http: respx.MockRouter, app_pem: str
) -> None:
    _app_stage(stage, app_pem)
    http.patch(APP_HOOK_CONFIG_URL).respond(403, json={"message": "nope"})

    result = invoke("--webhook", "--stage", "dev")

    # Provisioning succeeded; the GitHub side is advisory and must not fail the command.
    assert result.exit_code == 0, all_output(result)
    assert len(stage.payload("webhook")["webhookSecret"]) == 64
    text = flat(all_output(result))
    assert "GitHub answered 403" in text and WEBHOOK_URL in text


def test_webhook_in_pat_mode_still_prints_the_secret_for_manual_setup(stage: Stage) -> None:
    stage.deploy(git_value={"provider": "github", "token": "t"})
    result = invoke("--webhook", "--stage", "dev")
    assert result.exit_code == 0, all_output(result)
    assert stage.payload("webhook")["webhookSecret"] in all_output(result)
    assert "PAT mode" in flat(all_output(result))


def test_check_flags_an_app_webhook_pointing_at_a_previous_deploy(
    stage: Stage, http: respx.MockRouter, app_pem: str
) -> None:
    # The T030 failure mode made observable: after a from-scratch redeploy the App still points
    # at the old API id; --check says so and names the fix.
    _app_stage(stage, app_pem, secret="already-set-value")  # nosec B106 - fake fixture value
    http.get(APP_HOOK_CONFIG_URL).respond(
        200, json={"url": "https://old00000.execute-api.us-east-1.amazonaws.com/webhooks/github"}
    )
    http.get(APP_URL).respond(
        200,
        json={"events": ["pull_request", "pull_request_review", "issue_comment", "check_suite"]},
    )

    result = invoke("--check", "--stage", "dev")

    text = flat(all_output(result))
    assert "GitHub App webhook URL is https://old00000" in text
    assert "forge configure --webhook" in text


def test_check_is_quiet_when_the_app_webhook_matches(
    stage: Stage, http: respx.MockRouter, app_pem: str
) -> None:
    _app_stage(stage, app_pem, secret="already-set-value")  # nosec B106 - fake fixture value
    http.get(APP_HOOK_CONFIG_URL).respond(200, json={"url": WEBHOOK_URL})
    http.get(APP_URL).respond(
        200,
        json={"events": ["pull_request", "pull_request_review", "issue_comment", "check_suite"]},
    )
    result = invoke("--check", "--stage", "dev")
    text = flat(all_output(result))
    assert "webhookSecret set" in text
    assert "GitHub App webhook URL is" not in text
    assert "not subscribed" not in text
