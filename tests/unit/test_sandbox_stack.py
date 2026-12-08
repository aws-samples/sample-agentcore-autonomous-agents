# SPDX-License-Identifier: MIT-0
"""Template-level assertions over the sandbox account's standalone stack (ADR-0009).

Same approach as ``test_infra_synth.py``: synthesize the real stack and hold the ADR's claims to
the CloudFormation. The headline assertions are the two that make the account a *boundary*
rather than a convenience — the trust policy admits exactly the three platform harness roles,
and the agent/cleanup roles carry an explicit deny on identity mutation that leaves only the
documented carve-out usable.
"""

from __future__ import annotations

import json
from typing import Any

import aws_cdk as cdk
import pytest
from aws_cdk.assertions import Template

from sandbox.sandbox_stack import (
    AGENT_STACK_PREFIX,
    SandboxStack,
    resolve_sandbox_config,
)

PLATFORM_ACCOUNT = "999988887777"

EXPECTED_TRUSTED_ARNS = {
    f"arn:aws:iam::{PLATFORM_ACCOUNT}:role/agent-forge-dev-runtime-{harness}"
    for harness in ("claude", "codex", "kiro")
}


def _template(**context: str) -> Template:
    app = cdk.App(context={"platformAccount": PLATFORM_ACCOUNT, **context})
    config = resolve_sandbox_config(app)
    return Template.from_stack(SandboxStack(app, config.stack_name(), config=config))


@pytest.fixture(scope="module")
def template() -> Template:
    return _template()


def _role_properties(template: Template, role_name: str) -> dict[str, Any]:
    return next(
        resource["Properties"]
        for resource in template.find_resources("AWS::IAM::Role").values()
        if resource["Properties"].get("RoleName") == role_name
    )


# ------------------------------------------------------------------ agent role


def test_agent_role_trust_policy_admits_exactly_the_three_platform_harness_roles(
    template: Template,
) -> None:
    """ADR-0009 decision 2. The condition form is asserted too: the principal is the platform
    ACCOUNT narrowed by ``aws:PrincipalArn``, which tolerates not-yet-deployed harness roles and
    survives a role being deleted and recreated (a literal role-ARN principal would do neither).
    """
    role = _role_properties(template, "agent-forge-dev-sandbox-agent")
    statements = role["AssumeRolePolicyDocument"]["Statement"]
    assert len(statements) == 1
    statement = statements[0]
    assert statement["Effect"] == "Allow"
    assert statement["Action"] == "sts:AssumeRole"
    assert PLATFORM_ACCOUNT in json.dumps(statement["Principal"])
    trusted = statement["Condition"]["StringEquals"]["aws:PrincipalArn"]
    assert set(trusted) == EXPECTED_TRUSTED_ARNS


def test_agent_role_sessions_are_capped_at_one_hour(template: Template) -> None:
    # Matches forge-sandbox-creds' DurationSeconds=3600.
    role = _role_properties(template, "agent-forge-dev-sandbox-agent")
    assert role["MaxSessionDuration"] == 3600


def test_agent_role_gets_power_user_access(template: Template) -> None:
    role = _role_properties(template, "agent-forge-dev-sandbox-agent")
    assert any(
        "PowerUserAccess" in json.dumps(policy) for policy in role["ManagedPolicyArns"]
    )


def _statements_attached_to(template: Template, role_name: str) -> list[dict[str, Any]]:
    role_logical_ids = {
        logical_id
        for logical_id, resource in template.find_resources("AWS::IAM::Role").items()
        if resource["Properties"].get("RoleName") == role_name
    }
    return [
        statement
        for resource in template.find_resources("AWS::IAM::Policy").values()
        for statement in resource["Properties"]["PolicyDocument"]["Statement"]
        if any(
            isinstance(role, dict) and role.get("Ref") in role_logical_ids
            for role in resource["Properties"].get("Roles", [])
        )
    ]


@pytest.mark.parametrize(
    "role_name", ["agent-forge-dev-sandbox-agent", "agent-forge-dev-sandbox-cleanup"]
)
def test_both_sandbox_roles_deny_identity_mutation_outside_the_carve_out(
    template: Template, role_name: str
) -> None:
    """The explicit deny wall (ADR-0009 rationale 4), on the agent AND the sweeper.

    The deny must cover IAM mutation, Organizations, and account management — but must NOT
    cover the carve-out (`iam:PassRole`, `iam:Get*`, `iam:List*`), or CDK deploys and honest
    debugging die with it.
    """
    denies = [
        statement
        for statement in _statements_attached_to(template, role_name)
        if statement["Effect"] == "Deny"
    ]
    assert len(denies) == 1
    actions = denies[0]["Action"]
    assert "organizations:*" in actions
    assert "account:*" in actions
    assert {"iam:Create*", "iam:Delete*", "iam:Attach*", "iam:Put*", "iam:Update*"} <= set(
        actions
    )
    # The carve-out survives: nothing in the deny matches PassRole, Get* or List*.
    for carved_out in ("iam:PassRole", "iam:GetRole", "iam:ListRoles"):
        assert not any(
            carved_out == action
            or (action.endswith("*") and carved_out.startswith(action[:-1]))
            for action in actions
        ), f"{role_name} denies {carved_out}"


def test_agent_role_pass_role_is_scoped_to_agent_and_cdk_bootstrap_roles(
    template: Template,
) -> None:
    statements = [
        statement
        for statement in _statements_attached_to(template, "agent-forge-dev-sandbox-agent")
        if statement.get("Action") == "iam:PassRole"
        or "iam:PassRole" in statement.get("Action", [])
    ]
    assert len(statements) == 1
    rendered = json.dumps(statements[0]["Resource"])
    assert f"role/{AGENT_STACK_PREFIX}" in rendered
    assert "role/cdk-" in rendered
    assert statements[0]["Effect"] == "Allow"


# ------------------------------------------------------------------ budget


def test_budget_is_monthly_with_the_default_amount(template: Template) -> None:
    template.resource_count_is("AWS::Budgets::Budget", 1)
    budget = next(
        iter(template.find_resources("AWS::Budgets::Budget").values())
    )["Properties"]["Budget"]
    assert budget["TimeUnit"] == "MONTHLY"
    assert budget["BudgetType"] == "COST"
    assert budget["BudgetLimit"] == {"Amount": 100, "Unit": "USD"}


def test_budget_amount_comes_from_context() -> None:
    budget = next(
        iter(_template(budgetUsd="250").find_resources("AWS::Budgets::Budget").values())
    )["Properties"]["Budget"]
    assert budget["BudgetLimit"]["Amount"] == 250


def test_budget_notification_exists_only_when_an_email_is_given(template: Template) -> None:
    # Without budgetEmail, the property is omitted entirely — an unsubscribed notification would
    # fail deploy-time validation.
    unnotified = next(
        iter(template.find_resources("AWS::Budgets::Budget").values())
    )["Properties"]
    assert "NotificationsWithSubscribers" not in unnotified

    notified = next(
        iter(
            _template(budgetEmail="ops@example.com")
            .find_resources("AWS::Budgets::Budget")
            .values()
        )
    )["Properties"]["NotificationsWithSubscribers"]
    assert len(notified) == 1
    assert notified[0]["Notification"] == {
        "NotificationType": "ACTUAL",
        "ComparisonOperator": "GREATER_THAN",
        "Threshold": 80,
        "ThresholdType": "PERCENTAGE",
    }
    assert notified[0]["Subscribers"] == [
        {"SubscriptionType": "EMAIL", "Address": "ops@example.com"}
    ]


# ------------------------------------------------------------------ nightly sweep


def test_the_sweep_runs_nightly_at_0400_utc_and_targets_the_cleanup_lambda(
    template: Template,
) -> None:
    rules = template.find_resources("AWS::Events::Rule")
    assert len(rules) == 1
    properties = next(iter(rules.values()))["Properties"]
    assert properties["ScheduleExpression"] == "cron(0 4 * * ? *)"
    assert properties["State"] == "ENABLED"
    assert len(properties["Targets"]) == 1

    functions = template.find_resources("AWS::Lambda::Function")
    cleanup = next(
        value["Properties"]
        for value in functions.values()
        if value["Properties"].get("FunctionName") == "agent-forge-dev-sandbox-cleanup"
    )
    assert cleanup["Runtime"] == "python3.12"
    assert cleanup["Handler"] == "handler.handler"
    assert cleanup["Environment"]["Variables"]["CLEANUP_AFTER_HOURS"] == "24"


def test_cleanup_age_threshold_comes_from_context() -> None:
    template = _template(cleanupAfterHours="48")
    functions = template.find_resources("AWS::Lambda::Function")
    cleanup = next(
        value["Properties"]
        for value in functions.values()
        if value["Properties"].get("FunctionName") == "agent-forge-dev-sandbox-cleanup"
    )
    assert cleanup["Environment"]["Variables"]["CLEANUP_AFTER_HOURS"] == "48"


def test_cleanup_lambda_delete_stack_is_scoped_to_the_agenttest_prefix(
    template: Template,
) -> None:
    statements = [
        statement
        for statement in _statements_attached_to(template, "agent-forge-dev-sandbox-cleanup")
        if "cloudformation:DeleteStack" in statement.get("Action", [])
        or statement.get("Action") == "cloudformation:DeleteStack"
    ]
    assert len(statements) == 1
    rendered = json.dumps(statements[0]["Resource"])
    assert f"stack/{AGENT_STACK_PREFIX}" in rendered


def test_cleanup_lambda_has_an_explicit_log_group_with_finite_retention(
    template: Template,
) -> None:
    # Same invariant the platform holds (CONTRACT §10 invariant 7): never-infinite retention.
    groups = template.find_resources("AWS::Logs::LogGroup")
    properties = next(
        value["Properties"]
        for value in groups.values()
        if value["Properties"]["LogGroupName"]
        == "/aws/lambda/agent-forge-dev-sandbox-cleanup"
    )
    assert properties["RetentionInDays"] == 30


# ------------------------------------------------------------------ context resolution


def test_missing_platform_account_fails_synth_with_a_clear_message() -> None:
    app = cdk.App()
    with pytest.raises(ValueError, match="platformAccount context is required"):
        resolve_sandbox_config(app)


def test_a_malformed_platform_account_is_rejected() -> None:
    app = cdk.App(context={"platformAccount": "not-an-account"})
    with pytest.raises(ValueError, match="12-digit AWS account id"):
        resolve_sandbox_config(app)


def test_app_name_and_stage_flow_into_every_cross_account_name() -> None:
    app = cdk.App(
        context={"platformAccount": PLATFORM_ACCOUNT, "appName": "forge2", "stage": "prod"}
    )
    config = resolve_sandbox_config(app)
    assert config.resource_name("sandbox-agent") == "forge2-prod-sandbox-agent"
    assert config.stack_name() == "Forge2ProdSandbox"
    assert config.platform_role_arns == tuple(
        f"arn:aws:iam::{PLATFORM_ACCOUNT}:role/forge2-prod-runtime-{harness}"
        for harness in ("claude", "codex", "kiro")
    )


def test_budget_and_cleanup_defaults_resolve_when_unset() -> None:
    app = cdk.App(context={"platformAccount": PLATFORM_ACCOUNT})
    config = resolve_sandbox_config(app)
    assert config.budget_usd == 100
    assert config.cleanup_after_hours == 24
    assert config.budget_email is None


# ------------------------------------------------- budget hard-stop action (M036, ADR-0009)


def test_a_budget_freeze_action_is_provisioned_when_an_email_is_set() -> None:
    template = _template(budgetEmail="ops@example.com")
    template.resource_count_is("AWS::Budgets::BudgetsAction", 1)
    action = next(iter(template.find_resources("AWS::Budgets::BudgetsAction").values()))
    props = action["Properties"]
    assert props["ActionType"] == "APPLY_IAM_POLICY"
    assert props["ActionThreshold"] == {"Type": "PERCENTAGE", "Value": 100}
    assert props["ApprovalModel"] == "AUTOMATIC"


def test_no_budget_freeze_action_without_an_email(template: Template) -> None:
    # The action needs a subscriber to notify, so it is created only alongside an email.
    template.resource_count_is("AWS::Budgets::BudgetsAction", 0)
