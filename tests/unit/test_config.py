# SPDX-License-Identifier: MIT-0
"""Deployment configuration resolution (``infra/config.py``).

``resolve_config`` is the only place an account id, a region, or a stage name enters the system
(ADR-0001), so its validation is a deployment-safety control: a typo'd stage must fail at synth
rather than create a second, silently-colliding set of physical resources.
"""

from __future__ import annotations

import aws_cdk as cdk
import pytest

from infra.config import SUPPORTED_HARNESSES, ForgeConfig, resolve_config

# Context keys that must be pinned on every test App so nothing leaks in from the environment.
_BASE_CONTEXT: dict[str, object] = {"appName": "agent-forge", "stage": "dev"}

_ENV_KEYS = ("CDK_DEPLOY_ACCOUNT", "CDK_DEPLOY_REGION", "CDK_DEFAULT_ACCOUNT", "CDK_DEFAULT_REGION")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start every test with no account/region environment, so precedence is explicit."""
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("CDK_CONTEXT_JSON", raising=False)


def _config(**context: object) -> ForgeConfig:
    return resolve_config(cdk.App(context={**_BASE_CONTEXT, **context}))


# --------------------------------------------------------------------------- defaults


def test_defaults_resolve_to_dev_stage_and_every_supported_harness() -> None:
    config = resolve_config(cdk.App(context={}))
    # CONTRACT §1: appName defaults to `agent-forge`, stage to `dev`.
    assert config.app_name == "agent-forge"
    assert config.stage == "dev"
    assert config.harnesses == SUPPORTED_HARNESSES
    assert config.max_job_duration_sec == 10_800
    assert config.tags == {"Application": "agent-forge", "Stage": "dev", "ManagedBy": "cdk"}


def test_env_property_exposes_resolved_account_and_region() -> None:
    config = _config(account="123456789012", region="eu-west-1")
    env = config.env
    assert isinstance(env, cdk.Environment)
    assert (config.account, config.region) == ("123456789012", "eu-west-1")


# ------------------------------------------------------------------- name validation


@pytest.mark.parametrize(
    "app_name",
    [
        "Agent-Forge",  # uppercase
        "agent_forge",  # underscore
        "agent forge",  # space
        "1agent",  # must start with a letter
        "-agent",  # must start with a letter
        "agent.forge",  # dot
        "",  # empty falls back to the default, so test the explicit-charset path below
    ],
)
def test_resolve_config_rejects_bad_app_name_charset(app_name: str) -> None:
    # CONTRACT §1: physical names are `<app>-<stage>-<purpose>`, so the tokens must be
    # DNS/S3-safe lowercase. An empty value is treated as "unset" and falls back to the default.
    if app_name == "":
        assert _config(appName=app_name).app_name == "agent-forge"
        return
    with pytest.raises(ValueError, match="appName"):
        _config(appName=app_name)


def test_resolve_config_rejects_over_length_app_name() -> None:
    assert _config(appName="a" * 24).app_name == "a" * 24
    with pytest.raises(ValueError, match="at most 24 characters"):
        _config(appName="a" * 25)


@pytest.mark.parametrize("stage", ["Prod", "pre_prod", "prod stage", "9prod", "prod.1"])
def test_resolve_config_rejects_bad_stage_charset(stage: str) -> None:
    with pytest.raises(ValueError, match="stage"):
        _config(stage=stage)


@pytest.mark.parametrize("app_name", ["agent-forge\n", "\nagent-forge", "agent-forge\n\n"])
def test_resolve_config_rejects_an_app_name_with_an_embedded_newline(app_name: str) -> None:
    # Regression guard for an anchoring bypass class: Python's `$` also matches immediately
    # before a single trailing newline, so a `$`-anchored, `re.match`-ed pattern accepted a
    # trailing `\n`. These tokens become physical resource names and SSM paths.
    with pytest.raises(ValueError, match="appName"):
        _config(appName=app_name)


@pytest.mark.parametrize("stage", ["dev\n", "\ndev", "prod\n"])
def test_resolve_config_rejects_a_stage_with_an_embedded_newline(stage: str) -> None:
    with pytest.raises(ValueError, match="stage"):
        _config(stage=stage)


def test_resolve_config_rejects_over_length_stage() -> None:
    assert _config(stage="s" * 16).stage == "s" * 16
    with pytest.raises(ValueError, match="at most 16 characters"):
        _config(stage="s" * 17)


# ---------------------------------------------------------------------- harness list


def test_resolve_config_rejects_unknown_harness() -> None:
    with pytest.raises(ValueError, match="unknown harness"):
        _config(harnesses="claude,gpt-engineer")


def test_resolve_config_rejects_empty_harnesses() -> None:
    # A stage with no executor is a deployment that silently accepts jobs it can never run.
    with pytest.raises(ValueError, match="at least one harness"):
        _config(harnesses=",")


def test_resolve_config_trims_whitespace_around_harness_names() -> None:
    assert _config(harnesses=" claude , codex ").harnesses == ("claude", "codex")


def test_resolve_config_accepts_a_single_harness() -> None:
    assert _config(harnesses="claude").harnesses == ("claude",)


# ------------------------------------------------------------------ admin principals


def test_admin_principals_default_to_an_empty_tuple() -> None:
    # No override configured means nobody may cancel another user's job (CONTRACT §6).
    assert _config().admin_principals == ()


def test_admin_principals_parse_as_a_trimmed_tuple_of_prefixes() -> None:
    config = _config(
        adminPrincipals=(
            " arn:aws:sts::111111111111:assumed-role/ForgeAdmin_ , "
            "arn:aws:iam::111111111111:role/break-glass "
        )
    )
    assert config.admin_principals == (
        "arn:aws:sts::111111111111:assumed-role/ForgeAdmin_",
        "arn:aws:iam::111111111111:role/break-glass",
    )


@pytest.mark.parametrize(
    "value",
    [
        "ForgeAdmin",  # bare role name, not an ARN
        "arn:aws:iam::1:role/ok,admin*",  # one good entry does not excuse a bad one
        "*",  # a wildcard would make everyone an admin
    ],
)
def test_admin_principals_reject_entries_that_are_not_arn_prefixes(value: str) -> None:
    # A prefix that does not start with `arn:` could never match a principal — or, worse, a
    # future loose comparison could make it match everything. Fail the synth instead.
    with pytest.raises(ValueError, match="adminPrincipals"):
        _config(adminPrincipals=value)


# ------------------------------------------------------------------- job duration


@pytest.mark.parametrize("seconds", [0, 59, 28_801, 86_400])
def test_resolve_config_rejects_max_job_duration_outside_60_to_28800(seconds: int) -> None:
    # CONTRACT §4.1: maxDurationSec <= 28800, the AgentCore Runtime session ceiling.
    with pytest.raises(ValueError, match="maxJobDurationSec"):
        _config(maxJobDurationSec=str(seconds))


@pytest.mark.parametrize("seconds", [60, 10_800, 28_800])
def test_resolve_config_accepts_max_job_duration_on_the_boundaries(seconds: int) -> None:
    assert _config(maxJobDurationSec=str(seconds)).max_job_duration_sec == seconds


# ------------------------------------------------------- account / region precedence


def test_account_and_region_prefer_context_over_every_environment_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CDK_DEPLOY_ACCOUNT", "222222222222")
    monkeypatch.setenv("CDK_DEFAULT_ACCOUNT", "333333333333")
    monkeypatch.setenv("CDK_DEPLOY_REGION", "eu-west-1")
    monkeypatch.setenv("CDK_DEFAULT_REGION", "ap-south-1")
    config = _config(account="111111111111", region="us-east-2")
    assert (config.account, config.region) == ("111111111111", "us-east-2")


def test_account_and_region_prefer_cdk_deploy_over_cdk_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CDK_DEPLOY_ACCOUNT", "222222222222")
    monkeypatch.setenv("CDK_DEFAULT_ACCOUNT", "333333333333")
    monkeypatch.setenv("CDK_DEPLOY_REGION", "eu-west-1")
    monkeypatch.setenv("CDK_DEFAULT_REGION", "ap-south-1")
    config = _config()
    assert (config.account, config.region) == ("222222222222", "eu-west-1")


def test_account_and_region_fall_back_to_cdk_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CDK_DEFAULT_ACCOUNT", "333333333333")
    monkeypatch.setenv("CDK_DEFAULT_REGION", "ap-south-1")
    config = _config()
    assert (config.account, config.region) == ("333333333333", "ap-south-1")


def test_account_and_region_stay_none_when_nothing_supplies_them() -> None:
    # ADR-0001: no account id is committed, so an unresolved environment is env-agnostic, not an
    # error.
    config = _config()
    assert config.account is None
    assert config.region is None


def test_sandbox_account_is_separate_from_the_platform_account() -> None:
    # ADR-0005 boundary 3: agents deploy into a sandbox account, never the platform's own.
    config = _config(account="111111111111", sandboxAccount="999999999999")
    assert config.sandbox_account == "999999999999"
    assert config.sandbox_account != config.account


def test_sandbox_account_defaults_to_none() -> None:
    config = _config()
    assert config.sandbox_account is None


def test_no_dashboard_domain_is_configurable() -> None:
    """ADR-0006: the dashboard is served from localhost, so there is no hosted origin to name.

    Asserted rather than merely absent, because `dashboardDomain` used to exist and a
    reintroduced field would quietly bring back the CORS/callback ordering problem it caused.
    """
    assert not hasattr(_config(), "dashboard_domain")


# ------------------------------------------------------------------- output shapes


def test_resource_name_is_app_stage_purpose() -> None:
    # CONTRACT §1: physical names are `<app>-<stage>-<purpose>`.
    config = _config(appName="agent-forge", stage="prod")
    assert config.resource_name("jobs") == "agent-forge-prod-jobs"
    assert config.resource_name("artifacts") == "agent-forge-prod-artifacts"


def test_ssm_path_is_slash_app_slash_stage_slash_segments() -> None:
    # CONTRACT §1: `/<app>/<stage>/runtime-arn/<harness>`.
    config = _config(appName="agent-forge", stage="dev")
    assert config.ssm_path("api-url") == "/agent-forge/dev/api-url"
    assert config.ssm_path("runtime-arn", "claude") == "/agent-forge/dev/runtime-arn/claude"


def test_stack_name_capitalises_every_hyphen_separated_token() -> None:
    config = _config(appName="agent-forge", stage="dev")
    assert config.stack_name("storage") == "AgentForgeDevStorage"
    assert config.stack_name("runtime") == "AgentForgeDevRuntime"
    assert _config(appName="forge", stage="prod").stack_name("api") == "ForgeProdApi"


def test_harness_opts_exposes_bedrock_and_api_key_flags() -> None:
    # Security invariant 2: only the Bedrock-authenticated harness may reach bedrock:InvokeModel,
    # and only the others carry a vendor API key.
    config = _config()
    assert config.harness_opts("claude")["uses_bedrock"] is True
    assert config.harness_opts("claude")["needs_api_key"] is False
    for harness in ("codex", "kiro"):
        assert config.harness_opts(harness)["uses_bedrock"] is False
        assert config.harness_opts(harness)["needs_api_key"] is True


def test_config_is_frozen_so_a_stack_cannot_mutate_shared_configuration() -> None:
    config = _config()
    with pytest.raises(Exception):  # noqa: B017 - pydantic/dataclass FrozenInstanceError
        config.stage = "prod"  # type: ignore[misc]


# ------------------------------------------------- allowedRepos (threat-model T018)


def test_allowed_repos_default_to_empty() -> None:
    assert _config().allowed_repos == ()


def test_allowed_repos_parse_as_a_trimmed_tuple_of_globs() -> None:
    cfg = _config(allowedRepos="acme/*, acme/widgets ,other/x")
    assert cfg.allowed_repos == ("acme/*", "acme/widgets", "other/x")


def test_allowed_repos_reject_entries_without_a_slash() -> None:
    with pytest.raises(ValueError, match="allowedRepos"):
        _config(allowedRepos="acme")


# ------------------------------------------------- opt-in hardening flags (M024, M032)


def test_vpc_egress_and_audit_trail_default_off() -> None:
    cfg = _config()
    assert cfg.vpc_egress is False
    assert cfg.audit_trail is False


@pytest.mark.parametrize("raw", ["true", "True", "1", "yes", "on"])
def test_boolean_flags_accept_common_truthy_spellings(raw: str) -> None:
    cfg = _config(vpcEgress=raw, auditTrail=raw)
    assert cfg.vpc_egress is True and cfg.audit_trail is True


def test_boolean_flags_reject_garbage() -> None:
    with pytest.raises(ValueError, match="vpcEgress"):
        _config(vpcEgress="maybe")
