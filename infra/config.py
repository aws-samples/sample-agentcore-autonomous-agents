# SPDX-License-Identifier: MIT-0
"""Deployment configuration resolved from CDK context — no committed account ids (ADR-0001).

Every value comes from ``-c key=value`` context, ``CDK_DEPLOY_*`` / ``CDK_DEFAULT_*`` env vars,
or a documented default, so the same source tree deploys into any AWS account with no edit.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

import aws_cdk as cdk

# The harnesses this platform knows how to run. Adding one means adding an adapter module in
# `container/harness/` and listing it here; the CDK layer is otherwise unchanged (ADR-0002).
SUPPORTED_HARNESSES: tuple[str, ...] = ("claude", "codex", "kiro")

# Harness defaults. `uses_bedrock` drives IAM: only a Bedrock-authenticated harness gets
# `bedrock:InvokeModel` on its runtime role (security invariant 2).
HARNESS_DEFAULTS: dict[str, dict[str, object]] = {
    "claude": {
        "uses_bedrock": True,
        "needs_api_key": False,
        "default_model": "us.anthropic.claude-sonnet-5-5",
    },
    "codex": {
        "uses_bedrock": False,
        "needs_api_key": True,
        "default_model": "gpt-5-codex",
    },
    "kiro": {
        "uses_bedrock": False,
        "needs_api_key": True,
        "default_model": "",
    },
}

_STAGE_RE = re.compile(r"^[a-z][a-z0-9-]{0,15}$")
_APP_RE = re.compile(r"^[a-z][a-z0-9-]{0,23}$")


@dataclass(frozen=True)
class ForgeConfig:
    """Resolved deployment configuration for one synth."""

    app_name: str
    stage: str
    harnesses: tuple[str, ...]
    account: str | None
    region: str | None
    # Account the agents are allowed to deploy INTO. Deliberately separate from the account
    # hosting the platform so an autonomous job can never reach production (invariant 5).
    sandbox_account: str | None
    log_retention_days: int
    max_job_duration_sec: int
    # Per-job spend guardrails, applied server-side at submission. The default lands on any job
    # whose caller did not pass --max-budget (so no job is ever unbounded); the ceiling caps
    # what any caller may request. Enforced only by the claude harness; recorded-but-advisory
    # for codex and kiro, whose CLIs expose no budget flag. Deliberately generous: a budget-
    # stopped job still costs what it spent and delivers nothing mergeable, so the default must
    # clear a real spec-implementation job (~$3-15 observed scale on Sonnet), not just demos.
    # These are stage context values — tune per stage as real cost data accumulates.
    default_max_budget_usd: float = 10.0
    max_budget_ceiling_usd: float = 50.0
    # Principal-ARN prefixes that may cancel any job, not only their own (docs/CONTRACT.md §6).
    # Empty means this deployment has no admin override at all.
    admin_principals: tuple[str, ...] = ()
    # How many webhook-triggered author/reviewer rounds one PR may consume before the ingress
    # stops and publishes LOOP_EXHAUSTED (docs/CONTRACT.md §6.2). Context `webhookLoopLimit`.
    webhook_loop_limit: int = 2
    # Optional per-stage repository allowlist: globs like ``owner/*`` or ``owner/name``. Empty
    # means no restriction. Bounds a submitter's reach to the stage, on top of the GitHub App's
    # own install scope (threat-model T018). Context ``allowedRepos``, comma-separated.
    allowed_repos: tuple[str, ...] = ()
    # Opt-in hardening, both default OFF so the sample deploys with no NAT/firewall/trail cost:
    # `vpcEgress=true` runs the harness microVMs in a VPC with HTTPS-only egress through a NAT
    # (threat-model T001/T002/T006); `auditTrail=true` adds a CloudTrail with data events on the
    # jobs table and artifacts bucket plus alarms on credential use from the runtimes (T020).
    vpc_egress: bool = False
    audit_trail: bool = False
    # Whether the audit trail also logs DynamoDB item-level data events on the jobs table.
    # Default on; some accounts/regions answer "The AWS::DynamoDB::Table data resource type
    # is not supported" at CreateTrail (observed 2026-11-13), in which case deploy with
    # -c auditTableEvents=false and keep the S3 and management selectors.
    audit_table_events: bool = True
    # Session-scoped IAM on the harness runtime roles (ADR-0012): DynamoDB limited to the
    # session's own JOB# items, S3 to its own jobs/<id>/ prefix, via aws:AgentCoreRuntimeSourceSid.
    # Default on. The escape hatch exists because a wrong condition denies every job and that
    # only shows at runtime; it also turns off the Lambdas' attestation requirement.
    session_scoped_iam: bool = True
    tags: dict[str, str] = field(default_factory=dict)

    @property
    def env(self) -> cdk.Environment:
        return cdk.Environment(account=self.account, region=self.region)

    def resource_name(self, purpose: str) -> str:
        """Physical name for a resource: ``<app>-<stage>-<purpose>``."""
        return f"{self.app_name}-{self.stage}-{purpose}"

    def stack_name(self, purpose: str) -> str:
        """Stack name in PascalCase-ish form: ``<App><Stage><Purpose>``."""
        parts = [*self.app_name.split("-"), self.stage, purpose]
        return "".join(p.capitalize() for p in parts if p)

    def ssm_path(self, *segments: str) -> str:
        return "/" + "/".join([self.app_name, self.stage, *segments])

    def harness_opts(self, harness: str) -> dict[str, object]:
        return HARNESS_DEFAULTS[harness]


def _ctx(app: cdk.App, key: str, default: str | None = None) -> str | None:
    value = app.node.try_get_context(key)
    if value is None or value == "":
        return default
    return str(value)


def _flag(app: cdk.App, key: str, *, default: bool = False) -> bool:
    """A boolean context value. Accepts true/false/1/0/yes/no (case-insensitive)."""
    raw = (_ctx(app, key, str(default).lower()) or str(default).lower()).strip().lower()
    if raw in ("true", "1", "yes", "on"):
        return True
    if raw in ("false", "0", "no", "off"):
        return False
    raise ValueError(f"{key} must be true or false, got {raw!r}")


def resolve_config(app: cdk.App) -> ForgeConfig:
    """Build :class:`ForgeConfig` from CDK context and environment, validating as we go."""
    app_name = _ctx(app, "appName", "agent-forge") or "agent-forge"
    stage = _ctx(app, "stage", "dev") or "dev"

    if not _APP_RE.fullmatch(app_name):
        raise ValueError(
            f"appName {app_name!r} must be lowercase alphanumeric with hyphens, "
            "start with a letter, and be at most 24 characters"
        )
    if not _STAGE_RE.fullmatch(stage):
        raise ValueError(
            f"stage {stage!r} must be lowercase alphanumeric with hyphens, "
            "start with a letter, and be at most 16 characters"
        )

    raw_harnesses = _ctx(app, "harnesses", ",".join(SUPPORTED_HARNESSES)) or ""
    harnesses = tuple(h.strip() for h in raw_harnesses.split(",") if h.strip())
    unknown = [h for h in harnesses if h not in SUPPORTED_HARNESSES]
    if unknown:
        raise ValueError(
            f"unknown harness(es) {unknown}; supported: {list(SUPPORTED_HARNESSES)}"
        )
    if not harnesses:
        raise ValueError("at least one harness must be enabled via -c harnesses=...")

    account = (
        _ctx(app, "account")
        or os.environ.get("CDK_DEPLOY_ACCOUNT")
        or os.environ.get("CDK_DEFAULT_ACCOUNT")
    )
    region = (
        _ctx(app, "region")
        or os.environ.get("CDK_DEPLOY_REGION")
        or os.environ.get("CDK_DEFAULT_REGION")
    )

    raw_admins = _ctx(app, "adminPrincipals", "") or ""
    admin_principals = tuple(p.strip() for p in raw_admins.split(",") if p.strip())
    not_arns = [p for p in admin_principals if not p.startswith("arn:")]
    if not_arns:
        raise ValueError(
            f"adminPrincipals entries must be principal ARN prefixes starting with 'arn:'; "
            f"got {not_arns}"
        )

    retention = int(_ctx(app, "logRetentionDays", "90") or "90")
    max_duration = int(_ctx(app, "maxJobDurationSec", "10800") or "10800")
    if not 60 <= max_duration <= 28800:
        raise ValueError(
            f"maxJobDurationSec {max_duration} must be between 60 and 28800 "
            "(8h is the AgentCore Runtime session ceiling)"
        )

    loop_limit = int(_ctx(app, "webhookLoopLimit", "2") or "2")
    if not 1 <= loop_limit <= 10:
        raise ValueError(f"webhookLoopLimit {loop_limit} must be between 1 and 10")

    raw_allowed = _ctx(app, "allowedRepos", "") or ""
    allowed_repos = tuple(r.strip() for r in raw_allowed.split(",") if r.strip())
    bad_repos = [r for r in allowed_repos if "/" not in r]
    if bad_repos:
        raise ValueError(
            f"allowedRepos entries must be 'owner/name' or 'owner/*' globs; got {bad_repos}"
        )

    default_budget = float(_ctx(app, "defaultMaxBudgetUsd", "10") or "10")
    budget_ceiling = float(_ctx(app, "maxBudgetCeilingUsd", "50") or "50")
    # 0.01 floor mirrors the API/JobSpec validation (the cap renders as two decimals); 1000 is
    # the absolute schema bound. The default must not exceed the ceiling or every un-flagged
    # submission would be rejected by the stage's own policy.
    if not 0.01 <= budget_ceiling <= 1000:
        raise ValueError(f"maxBudgetCeilingUsd {budget_ceiling} must be between 0.01 and 1000")
    if not 0.01 <= default_budget <= budget_ceiling:
        raise ValueError(
            f"defaultMaxBudgetUsd {default_budget} must be between 0.01 and the ceiling "
            f"({budget_ceiling})"
        )

    return ForgeConfig(
        app_name=app_name,
        stage=stage,
        harnesses=harnesses,
        account=account,
        region=region,
        sandbox_account=_ctx(app, "sandboxAccount"),
        log_retention_days=retention,
        max_job_duration_sec=max_duration,
        default_max_budget_usd=default_budget,
        max_budget_ceiling_usd=budget_ceiling,
        admin_principals=admin_principals,
        webhook_loop_limit=loop_limit,
        allowed_repos=allowed_repos,
        vpc_egress=_flag(app, "vpcEgress"),
        audit_trail=_flag(app, "auditTrail"),
        audit_table_events=_flag(app, "auditTableEvents", default=True),
        session_scoped_iam=_flag(app, "sessionScopedIam", default=True),
        tags={
            "Application": app_name,
            "Stage": stage,
            "ManagedBy": "cdk",
        },
    )
