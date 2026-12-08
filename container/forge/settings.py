# SPDX-License-Identifier: MIT-0
"""Container settings read from the environment injected by the runtime definition.

Validated once at import time so a misconfigured runtime fails its health check immediately
rather than accepting jobs it cannot run.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


class SettingsError(RuntimeError):
    """A required environment variable is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    """Resolved container configuration (docs/CONTRACT.md §4.3)."""

    harness: str
    app: str
    stage: str
    jobs_table: str
    artifacts_bucket: str
    # The git credential broker Lambda (M019): the container never holds the git secret ARN.
    git_broker_arn: str
    # The job lookup Lambda (ADR-0012): cross-job reads the session-scoped role cannot make.
    job_lookup_arn: str
    harness_secret_arn: str
    model_default: str
    heartbeat_sec: int
    max_duration_sec: int
    region: str
    workspace_root: str = "/workspace"
    state_root: str = "/state"
    # Role in the sandbox account an agent may assume for real-AWS verification; empty when no
    # sandbox account is configured for this stage (ADR-0009). Consumed by the baked-in
    # `forge-sandbox-creds` helper rather than by the forge itself.
    sandbox_role_arn: str = ""


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SettingsError(
            f"required environment variable {name} is unset; the AgentCore runtime definition "
            "must supply it (see infra/constructs/harness_runtime.py)"
        )
    return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    heartbeat = int(os.environ.get("FORGE_HEARTBEAT_SEC", "30"))
    if heartbeat < 5:
        raise SettingsError("FORGE_HEARTBEAT_SEC must be at least 5 seconds")

    return Settings(
        harness=_required("FORGE_HARNESS"),
        app=os.environ.get("FORGE_APP", "agent-forge"),
        stage=os.environ.get("FORGE_STAGE", "dev"),
        jobs_table=_required("FORGE_JOBS_TABLE"),
        artifacts_bucket=_required("FORGE_ARTIFACTS_BUCKET"),
        git_broker_arn=_required("FORGE_GIT_BROKER_ARN"),
        job_lookup_arn=os.environ.get("FORGE_JOB_LOOKUP_ARN", "").strip(),
        # Empty is valid: a Bedrock-authenticated harness has no vendor API key.
        harness_secret_arn=os.environ.get("FORGE_HARNESS_SECRET_ARN", "").strip(),
        model_default=os.environ.get("FORGE_MODEL_DEFAULT", "").strip(),
        heartbeat_sec=heartbeat,
        max_duration_sec=int(os.environ.get("FORGE_MAX_DURATION_SEC", "10800")),
        region=os.environ.get("AWS_REGION", "us-east-1"),
        # Empty is valid and the default: a stage with no sandbox account simply has no
        # real-AWS verification tier.
        sandbox_role_arn=os.environ.get("FORGE_SANDBOX_ROLE_ARN", "").strip(),
    )
