# SPDX-License-Identifier: MIT-0
"""The sandbox ACCOUNT's own stack — deployed into the sandbox, never into the platform account.

This is the other half of ADR-0005 boundary 3 as implemented by ADR-0009. The platform account's
harness execution roles gain exactly one cross-account statement (``sts:AssumeRole`` on the role
built here), and this stack provides everything the disposable account needs to be safe to hand
to an autonomous agent:

* the ``<app>-<stage>-sandbox-agent`` role the agents assume,
* a monthly budget so a runaway agent is a bounded bill,
* a nightly sweep that deletes ``agenttest-*`` CloudFormation stacks older than a day.

Deliberately standalone: it does **not** import ``infra.config`` or anything else from the
platform tree, because it synthesises for a *different target account* with a different (smaller)
context surface. It resolves the same ``appName``/``stage`` context keys so the two deployments
agree on names, plus the keys only this account needs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aws_cdk as cdk
from aws_cdk import aws_budgets as budgets
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from constructs import Construct

# Same charset rules as infra/config.py — restated rather than imported so this app never grows
# a dependency on the platform tree (see module docstring).
_STAGE_RE = re.compile(r"^[a-z][a-z0-9-]{0,15}$")
_APP_RE = re.compile(r"^[a-z][a-z0-9-]{0,23}$")
_ACCOUNT_RE = re.compile(r"^\d{12}$")

#: Must match the harness list the platform deploys (infra/config.py SUPPORTED_HARNESSES). Roles
#: for harnesses that were never deployed simply never present themselves, so listing all three
#: here costs nothing and means enabling a harness later needs no sandbox redeploy.
PLATFORM_HARNESSES: tuple[str, ...] = ("claude", "codex", "kiro")

#: Every stack an agent creates in this account must carry this prefix; the nightly sweep
#: deletes stacks by it, and the generated AGENTS.md instructs agents to use it (ADR-0009).
AGENT_STACK_PREFIX = "agenttest-"


@dataclass(frozen=True)
class SandboxConfig:
    """Resolved configuration for one sandbox-account synth."""

    app_name: str
    stage: str
    platform_account: str
    budget_email: str | None
    budget_usd: int
    cleanup_after_hours: int

    def resource_name(self, purpose: str) -> str:
        return f"{self.app_name}-{self.stage}-{purpose}"

    def stack_name(self) -> str:
        parts = [*self.app_name.split("-"), self.stage, "sandbox"]
        return "".join(p.capitalize() for p in parts if p)

    @property
    def platform_role_arns(self) -> tuple[str, ...]:
        """The three harness execution roles in the platform account, by naming convention.

        These names are the cross-account contract with ``infra/constructs/harness_runtime.py``
        (``role_name=config.resource_name(f"runtime-{harness}")``). A harness the platform never
        deployed has no such role, which is harmless: the trust condition below names ARNs, it
        does not require them to exist.
        """
        return tuple(
            f"arn:aws:iam::{self.platform_account}:role/"  # nosemgrep: string-concat-in-list
            f"{self.resource_name(f'runtime-{harness}')}"
            for harness in PLATFORM_HARNESSES
        )


def _ctx(app: cdk.App, key: str, default: str | None = None) -> str | None:
    value = app.node.try_get_context(key)
    if value is None or value == "":
        return default
    return str(value)


def resolve_sandbox_config(app: cdk.App) -> SandboxConfig:
    """Build :class:`SandboxConfig` from CDK context, validating as we go.

    ``platformAccount`` is the one REQUIRED key: without it there is nothing to trust, and
    guessing (e.g. defaulting to the deploying account) would trust the wrong account silently.
    """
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

    platform_account = _ctx(app, "platformAccount")
    if platform_account is None:
        raise ValueError(
            "platformAccount context is required: pass "
            "-c platformAccount=<12-digit id of the account running agent-forge> so this "
            "stack knows which account's harness roles to trust"
        )
    if not _ACCOUNT_RE.fullmatch(platform_account):
        raise ValueError(
            f"platformAccount {platform_account!r} must be a 12-digit AWS account id"
        )

    budget_email = _ctx(app, "budgetEmail")
    budget_usd = int(_ctx(app, "budgetUsd", "100") or "100")
    if budget_usd < 1:
        raise ValueError(f"budgetUsd {budget_usd} must be a positive whole number of dollars")
    cleanup_after_hours = int(_ctx(app, "cleanupAfterHours", "24") or "24")
    if cleanup_after_hours < 1:
        raise ValueError(f"cleanupAfterHours {cleanup_after_hours} must be at least 1")

    return SandboxConfig(
        app_name=app_name,
        stage=stage,
        platform_account=platform_account,
        budget_email=budget_email,
        budget_usd=budget_usd,
        cleanup_after_hours=cleanup_after_hours,
    )


class SandboxStack(cdk.Stack):
    """Everything the disposable agent sandbox account needs (ADR-0009)."""

    def __init__(
        self, scope: Construct, construct_id: str, *, config: SandboxConfig, **kwargs: Any
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config

        self.agent_role = self._build_agent_role()
        self._build_budget()
        self.cleanup_function = self._build_nightly_cleanup()

        cdk.CfnOutput(
            self,
            "SandboxAgentRoleArn",
            value=self.agent_role.role_arn,
            description="Role the platform's harness runtimes assume for sandbox deploys",
        )

    # ------------------------------------------------------------------ agent role

    def _build_agent_role(self) -> iam.Role:
        """The role every agent job assumes via ``forge-sandbox-creds``.

        Trust: the platform account, narrowed with an ``aws:PrincipalArn`` condition to exactly
        the three harness execution roles. The condition form (rather than three ArnPrincipals)
        is deliberate: IAM validates literal role-ARN principals against *existing* roles at
        policy-write time, so naming a harness the platform has not deployed would fail this
        stack's deploy — and a trusted role that is later deleted and recreated would silently
        stop matching, because IAM pins literal principals to the role's unique id. The
        account-principal-plus-condition form tolerates both while allowing exactly the same
        three ARNs.
        """
        role = iam.Role(
            self,
            "AgentRole",
            role_name=self.config.resource_name("sandbox-agent"),
            assumed_by=iam.PrincipalWithConditions(
                iam.AccountPrincipal(self.config.platform_account),
                {"StringEquals": {"aws:PrincipalArn": list(self.config.platform_role_arns)}},
            ),
            # Matches forge-sandbox-creds' DurationSeconds=3600; a longer-lived agent session
            # re-runs the helper.
            max_session_duration=cdk.Duration.hours(1),
            description=(
                "Assumed by agent-forge harness runtimes for real-AWS verification; "
                "everything it touches is disposable (ADR-0009)"
            ),
        )
        self._attach_power_user_with_identity_guardrails(role)
        return role

    def _attach_power_user_with_identity_guardrails(self, role: iam.Role) -> None:
        """PowerUserAccess, plus an explicit deny wall around identity and account management.

        The trade-off, recorded (ADR-0009): CDK deploys need ``iam:PassRole``, and a CDK
        bootstrap's cfn-exec role creates IAM roles on the deployer's behalf — so an agent CAN
        end up creating service roles inside the sandbox. That is accepted because the ACCOUNT
        is the boundary (ADR-0005 boundary 3): a role minted inside a disposable account with no
        trust edges back out of it widens nothing. What the deny wall actually protects is the
        account's *own* skeleton — this stack's roles, the trust relationship back to the
        platform, and membership in any AWS Organization — from being rewired by an agent.

        Written as an explicit DENY, not just "PowerUserAccess happens to exclude iam": a later
        operator attaching a broader policy to this role would otherwise widen it silently. IAM
        has no "deny iam:* except these" statement form, so the deny enumerates every mutating
        IAM verb family, which leaves exactly the carve-out usable: ``iam:PassRole``,
        ``iam:Get*``, ``iam:List*`` (and the read-only ``iam:Simulate*``).
        """
        role.add_managed_policy(
            iam.ManagedPolicy.from_aws_managed_policy_name("PowerUserAccess")
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="PassRoleForAgentStacks",
                actions=["iam:PassRole"],
                # Scoped to roles agent stacks create (CloudFormation default-names resources
                # after the stack, so the agenttest- prefix carries through) and to the CDK
                # bootstrap roles a `cdk deploy` passes to CloudFormation.
                resources=[
                    f"arn:aws:iam::{cdk.Aws.ACCOUNT_ID}:role/{AGENT_STACK_PREFIX}*",
                    f"arn:aws:iam::{cdk.Aws.ACCOUNT_ID}:role/cdk-*",
                ],
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="ReadIam",
                # PowerUserAccess allows only a handful of iam reads; CDK synth/deploy and
                # honest debugging need the rest of the read surface.
                actions=["iam:Get*", "iam:List*"],
                resources=["*"],
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="DenyIdentityAndAccountMutation",
                effect=iam.Effect.DENY,
                actions=[
                    "iam:Add*",
                    "iam:Attach*",
                    "iam:Change*",
                    "iam:Create*",
                    "iam:Deactivate*",
                    "iam:Delete*",
                    "iam:Detach*",
                    "iam:Enable*",
                    "iam:Put*",
                    "iam:Remove*",
                    "iam:Reset*",
                    "iam:Resync*",
                    "iam:Set*",
                    "iam:Tag*",
                    "iam:Untag*",
                    "iam:Update*",
                    "iam:Upload*",
                    "organizations:*",
                    "account:*",
                ],
                resources=["*"],
            )
        )

    # ------------------------------------------------------------------ budget

    def _build_budget(self) -> budgets.CfnBudget:
        """Monthly cost ceiling. Notify at 80%; at 100% a budget ACTION freezes the agent role
        (ADR-0009 closes the notify-only gap) — but only when an email is configured, since a
        budget action requires a subscriber to notify when it fires.
        """
        notifications = None
        if self.config.budget_email:
            notifications = [
                budgets.CfnBudget.NotificationWithSubscribersProperty(
                    notification=budgets.CfnBudget.NotificationProperty(
                        notification_type="ACTUAL",
                        comparison_operator="GREATER_THAN",
                        threshold=80,
                        threshold_type="PERCENTAGE",
                    ),
                    subscribers=[
                        budgets.CfnBudget.SubscriberProperty(
                            subscription_type="EMAIL", address=self.config.budget_email
                        )
                    ],
                )
            ]
        budget = budgets.CfnBudget(
            self,
            "MonthlyBudget",
            budget=budgets.CfnBudget.BudgetDataProperty(
                budget_name=self.config.resource_name("sandbox-monthly"),
                budget_type="COST",
                time_unit="MONTHLY",
                budget_limit=budgets.CfnBudget.SpendProperty(
                    amount=self.config.budget_usd, unit="USD"
                ),
            ),
            # Omitted cleanly when no email was supplied: an unsubscribed notification is a
            # deploy-time validation error, not a silent no-op.
            notifications_with_subscribers=notifications,
        )
        if self.config.budget_email:
            self._build_budget_freeze_action(budget, email=self.config.budget_email)
        return budget

    def _build_budget_freeze_action(self, budget: budgets.CfnBudget, *, email: str) -> None:
        """At 100% of the monthly budget, attach a deny-all policy to the sandbox agent role so
        runaway agent spend cannot continue — the hard stop ADR-0009 left as a gap.

        VERIFY ON DEPLOY: AWS Budgets actions are finicky and unobservable until they fire.
        Confirm (1) the action shows status OK in the Budgets console (a wrong execution-role
        permission leaves it silently broken), and (2) by forcing a threshold breach in a
        throwaway test, that the deny policy actually attaches to the agent role. The execution
        role below grants only Attach/DetachRolePolicy of this one freeze policy on this one
        role; widen it only if the console reports the action cannot apply.
        """
        freeze = iam.ManagedPolicy(
            self,
            "BudgetFreezePolicy",
            managed_policy_name=self.config.resource_name("sandbox-budget-freeze"),
            description="Deny-all, attached to the sandbox agent role at 100% budget (ADR-0009)",
            statements=[
                iam.PolicyStatement(
                    sid="FreezeAllSpend",
                    effect=iam.Effect.DENY,
                    actions=["*"],
                    resources=["*"],
                )
            ],
        )
        action_role = iam.Role(
            self,
            "BudgetActionRole",
            role_name=self.config.resource_name("sandbox-budget-action"),
            assumed_by=iam.ServicePrincipal("budgets.amazonaws.com"),
            description="Assumed by AWS Budgets to freeze the agent role at 100% spend",
        )
        action_role.add_to_policy(
            iam.PolicyStatement(
                sid="AttachFreezePolicy",
                actions=["iam:AttachRolePolicy", "iam:DetachRolePolicy"],
                resources=[self.agent_role.role_arn],
                conditions={"ArnEquals": {"iam:PolicyARN": freeze.managed_policy_arn}},
            )
        )
        budgets.CfnBudgetsAction(
            self,
            "BudgetFreezeAction",
            budget_name=budget.ref,
            action_type="APPLY_IAM_POLICY",
            action_threshold=budgets.CfnBudgetsAction.ActionThresholdProperty(
                type="PERCENTAGE",
                value=100,
            ),
            approval_model="AUTOMATIC",
            execution_role_arn=action_role.role_arn,
            notification_type="ACTUAL",
            definition=budgets.CfnBudgetsAction.DefinitionProperty(
                iam_action_definition=budgets.CfnBudgetsAction.IamActionDefinitionProperty(
                    policy_arn=freeze.managed_policy_arn,
                    roles=[self.agent_role.role_name],
                ),
            ),
            subscribers=[
                budgets.CfnBudgetsAction.SubscriberProperty(type="EMAIL", address=email)
            ],
        )

    # ------------------------------------------------------------------ nightly sweep

    def _build_nightly_cleanup(self) -> lambda_.Function:
        """04:00 UTC: delete ``agenttest-*`` stacks older than ``cleanupAfterHours``.

        The sweep is what makes "everything in the sandbox is disposable" true rather than
        aspirational — agents are *instructed* to destroy what they create, but an agent that
        crashed or was cancelled mid-verify leaves its stack behind.
        """
        log_group = logs.LogGroup(
            self,
            "CleanupLogs",
            log_group_name=f"/aws/lambda/{self.config.resource_name('sandbox-cleanup')}",
            retention=logs.RetentionDays.ONE_MONTH,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )

        role = iam.Role(
            self,
            "CleanupRole",
            role_name=self.config.resource_name("sandbox-cleanup"),
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            description="Nightly agenttest-* stack sweep (ADR-0009)",
        )
        log_group.grant_write(role)
        role.add_to_policy(
            iam.PolicyStatement(
                sid="FindAgentStacks",
                # DescribeStacks takes no name when listing, so it cannot be resource-scoped.
                actions=["cloudformation:DescribeStacks", "cloudformation:ListStacks"],
                resources=["*"],
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="DeleteAgentStacks",
                actions=["cloudformation:DeleteStack"],
                resources=[
                    cdk.Arn.format(
                        cdk.ArnComponents(
                            service="cloudformation",
                            resource="stack",
                            # Stack ARNs end /name/uuid, so the wildcard covers both segments.
                            resource_name=f"{AGENT_STACK_PREFIX}*/*",
                            arn_format=cdk.ArnFormat.SLASH_RESOURCE_NAME,
                        ),
                        self,
                    )
                ],
            )
        )
        # DeleteStack is only the trigger: CloudFormation then deletes the stack's RESOURCES
        # with this role's permissions (agent stacks deployed with caller credentials carry no
        # service role). Those resources are whatever an agent created under PowerUserAccess, so
        # the sweeper needs the same breadth — PowerUserAccess with the identical identity-deny
        # wall as the agent role, for the identical reason (ADR-0009). A stack whose resources
        # include IAM roles (created via the CDK cfn-exec path) will go DELETE_FAILED here and
        # be retried, ultimately needing a human — logged, and acceptable in a swept account.
        self._attach_power_user_with_identity_guardrails(role)

        function = lambda_.Function(
            self,
            "Cleanup",
            function_name=self.config.resource_name("sandbox-cleanup"),
            runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.ARM_64,
            handler="handler.handler",
            # Plain asset, no bundling: the handler uses only the runtime's bundled boto3.
            code=lambda_.Code.from_asset(str(Path(__file__).parent / "cleanup")),
            role=role,
            log_group=log_group,
            timeout=cdk.Duration.minutes(5),
            memory_size=256,
            environment={
                "CLEANUP_AFTER_HOURS": str(self.config.cleanup_after_hours),
            },
        )

        events.Rule(
            self,
            "NightlySweep",
            rule_name=self.config.resource_name("sandbox-sweep"),
            schedule=events.Schedule.cron(minute="0", hour="4"),
            description="Delete aged agenttest-* stacks every night at 04:00 UTC",
            targets=[targets.LambdaFunction(function)],
        )
        return function
