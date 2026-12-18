# SPDX-License-Identifier: MIT-0
"""The stage repository allowlist reaches the git credential broker (T018).

The broker mints tokens for whatever repository a job's record names; the allowlist in its
environment is the check that does not depend on that record staying honest.
"""

from __future__ import annotations

from typing import Any

from aws_cdk.assertions import Template

from tests.unit.test_infra_synth import (  # noqa: F401 - autouse fixtures must be in scope
    Deployment,
    _app,
    _repo_root_cwd,
    _stub_container_image,
)


def _broker_env(template: Template) -> dict[str, Any]:
    (function,) = [
        fn
        for fn in template.find_resources("AWS::Lambda::Function").values()
        if str(fn["Properties"].get("FunctionName", "")).endswith("git-broker")
        or "FORGE_GIT_SECRET_ARN" in fn["Properties"].get("Environment", {}).get("Variables", {})
    ]
    return function["Properties"]["Environment"]["Variables"]


def test_the_broker_carries_the_stage_allowlist() -> None:
    deployment = Deployment(
        _app(appName="agent-forge", stage="dev", harnesses="claude", allowedRepos="acme/*,b/c")
    )
    env = _broker_env(Template.from_stack(deployment.runtime))
    assert env["FORGE_ALLOWED_REPOS"] == "acme/*,b/c"


def test_without_an_allowlist_the_broker_env_has_none() -> None:
    deployment = Deployment(_app(appName="agent-forge", stage="dev", harnesses="claude"))
    env = _broker_env(Template.from_stack(deployment.runtime))
    assert "FORGE_ALLOWED_REPOS" not in env
