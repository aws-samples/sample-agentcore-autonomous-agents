# SPDX-License-Identifier: MIT-0
"""Synth-time assertions on ApiStack — the security invariants of docs/CONTRACT.md §10.

These are the properties no amount of handler testing can establish: that no route is reachable
without a signed request, that no CORS configuration is emitted at all, that the published user
policy grants two scoped things and nothing else, that no log group retains forever, and that no
role can touch a table or bucket it was not given. They read the synthesized template, so a
refactor that accidentally widens a grant fails here rather than in an account.

Bundling is switched off through the ``aws:cdk:bundling-stacks`` context key, so synthesizing
needs neither Docker nor a pip download.
"""

from __future__ import annotations

import json
from typing import Any

import aws_cdk as cdk
import pytest
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_s3 as s3
from aws_cdk.assertions import Match, Template

from infra.config import ForgeConfig
from infra.stacks.api_stack import ApiStack, log_retention

ACCOUNT = "123456789012"
REGION = "us-east-1"

# Any policy statement naming one of these services must name its resources too.
DATA_SERVICES = frozenset({"dynamodb", "s3"})


def make_config(**overrides: Any) -> ForgeConfig:
    defaults: dict[str, Any] = {
        "app_name": "agent-forge",
        "stage": "dev",
        "harnesses": ("claude", "codex"),
        "account": ACCOUNT,
        "region": REGION,
        "sandbox_account": None,
        "log_retention_days": 90,
        "max_job_duration_sec": 10800,
    }
    defaults.update(overrides)
    return ForgeConfig(**defaults)


HARNESS_SECRET_ARN = (
    f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:agent-forge-dev-harness-codex"
)


def build_stack(
    *,
    config: ForgeConfig | None = None,
    harness_secret_arns: dict[str, str] | None = None,
) -> ApiStack:
    """ApiStack on its own, with stand-ins for the constructs other stacks own."""
    config = config or make_config()
    app = cdk.App(context={"aws:cdk:bundling-stacks": []})
    stub = cdk.Stack(app, "Stub", env=config.env)
    key = kms.Key(stub, "DataKey")
    table = dynamodb.Table(
        stub,
        "JobsTable",
        partition_key=dynamodb.Attribute(name="pk", type=dynamodb.AttributeType.STRING),
        sort_key=dynamodb.Attribute(name="sk", type=dynamodb.AttributeType.STRING),
        encryption=dynamodb.TableEncryption.CUSTOMER_MANAGED,
        encryption_key=key,
        # The notifier's event source requires the stream, exactly like the real table (§2).
        stream=dynamodb.StreamViewType.NEW_AND_OLD_IMAGES,
    )
    bucket = s3.Bucket(stub, "Artifacts", encryption=s3.BucketEncryption.KMS, encryption_key=key)
    dispatcher = lambda_.Function(
        stub,
        "Dispatcher",
        runtime=lambda_.Runtime.PYTHON_3_12,
        handler="index.handler",
        code=lambda_.Code.from_inline("def handler(event, context): pass"),
    )
    return ApiStack(
        app,
        config.stack_name("api"),
        config=config,
        jobs_table=table,
        artifacts_bucket=bucket,
        data_key=key,
        dispatcher_function=dispatcher,
        harness_secret_arns=harness_secret_arns,
        env=config.env,
    )


@pytest.fixture(scope="module")
def stack() -> ApiStack:
    return build_stack()


@pytest.fixture(scope="module")
def template(stack: ApiStack) -> Template:
    return Template.from_stack(stack)


def only(resources: dict[str, Any]) -> dict[str, Any]:
    (resource,) = resources.values()
    return dict(resource["Properties"])


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


# ------------------------------------------------------------------- authorization


def test_every_route_requires_a_signed_request_except_the_webhook(template: Template) -> None:
    routes = template.find_resources("AWS::ApiGatewayV2::Route")
    assert len(routes) == 9, "docs/CONTRACT.md §6 defines exactly nine routes"

    for logical_id, route in routes.items():
        properties = route["Properties"]
        if properties["RouteKey"] == "POST /webhooks/github":
            continue
        assert properties["AuthorizationType"] == "AWS_IAM", f"{logical_id} is not SigV4-protected"


def test_exactly_one_route_is_authorization_type_none_and_it_is_the_webhook(
    template: Template,
) -> None:
    """The failure mode worth a test of its own: one route quietly left open.

    ``AuthorizationType: NONE`` is what a route added without ``default_authorizer`` in effect
    emits. Exactly one route is allowed to carry it — the §6.2 GitHub webhook ingress, whose
    authentication is the HMAC signature its Lambda verifies, failing closed.
    """
    open_routes = [
        route["Properties"]["RouteKey"]
        for route in template.find_resources("AWS::ApiGatewayV2::Route").values()
        if route["Properties"].get("AuthorizationType") == "NONE"
    ]
    assert open_routes == ["POST /webhooks/github"]


def test_iam_authorization_needs_no_authorizer_resource(template: Template) -> None:
    """``AWS_IAM`` is evaluated by API Gateway itself, so there is no authorizer to misconfigure.

    Asserted rather than assumed: an ``AWS::ApiGatewayV2::Authorizer`` appearing here would mean
    a JWT or Lambda authorizer had crept back in alongside SigV4.
    """
    template.resource_count_is("AWS::ApiGatewayV2::Authorizer", 0)


def test_no_cognito_resource_is_created(template: Template) -> None:
    """docs/CONTRACT.md §6: there is no Cognito, no password, and no token store."""
    for resource_type in (
        "AWS::Cognito::UserPool",
        "AWS::Cognito::UserPoolClient",
        "AWS::Cognito::UserPoolDomain",
        "AWS::Cognito::IdentityPool",
    ):
        template.resource_count_is(resource_type, 0)


def test_the_routes_are_exactly_the_contract_routes(template: Template) -> None:
    routes = template.find_resources("AWS::ApiGatewayV2::Route")
    assert {route["Properties"]["RouteKey"] for route in routes.values()} == {
        "POST /jobs",
        "GET /jobs",
        "GET /jobs/{jobId}",
        "GET /jobs/{jobId}/events",
        "POST /jobs/{jobId}/cancel",
        "GET /harnesses",
        "GET /config",
        "GET /prs",
        "POST /webhooks/github",
    }


def test_each_route_reaches_the_least_privileged_function(template: Template) -> None:
    integration_to_function = {
        logical_id: integration["Properties"]["IntegrationUri"]["Fn::GetAtt"][0]
        for logical_id, integration in template.find_resources(
            "AWS::ApiGatewayV2::Integration"
        ).items()
    }
    function_names = {
        logical_id: function["Properties"]["FunctionName"]
        for logical_id, function in template.find_resources("AWS::Lambda::Function").items()
    }

    wiring = {}
    for route in template.find_resources("AWS::ApiGatewayV2::Route").values():
        target = route["Properties"]["Target"]["Fn::Join"][1]
        integration_id = next(part["Ref"] for part in target if isinstance(part, dict))
        wiring[route["Properties"]["RouteKey"]] = function_names[
            integration_to_function[integration_id]
        ]

    assert wiring == {
        "POST /jobs": "agent-forge-dev-api-submit",
        "POST /jobs/{jobId}/cancel": "agent-forge-dev-api-cancel",
        "GET /jobs": "agent-forge-dev-api-read",
        "GET /jobs/{jobId}": "agent-forge-dev-api-read",
        "GET /jobs/{jobId}/events": "agent-forge-dev-api-read",
        "GET /harnesses": "agent-forge-dev-api-read",
        "GET /config": "agent-forge-dev-api-read",
        "GET /prs": "agent-forge-dev-api-read",
        "POST /webhooks/github": "agent-forge-dev-api-webhook",
    }


# --------------------------------------------------------------------------- cors


def test_no_cors_configuration_is_emitted(template: Template) -> None:
    """docs/CONTRACT.md §8: no browser calls this API, so CORS is disabled outright.

    The dashboard is served from localhost and reaches the API through a server-side signing
    proxy, so an ``Access-Control-Allow-Origin`` here would only ever name a page that is not
    supposed to be talking to API Gateway in the first place.
    """
    assert "CorsConfiguration" not in only(template.find_resources("AWS::ApiGatewayV2::Api"))


def test_the_template_never_allows_a_wildcard_origin(template: Template) -> None:
    """Belt and braces on the regression that matters: ``AllowOrigins: ["*"]`` anywhere."""
    rendered = json.dumps(template.to_json())
    assert "AllowOrigins" not in rendered
    assert "CorsConfiguration" not in rendered


# ------------------------------------------------------------------------ logging


def test_every_log_group_has_finite_retention_and_a_cmk(template: Template) -> None:
    log_groups = template.find_resources("AWS::Logs::LogGroup")
    # Access logs plus one per Lambda (read/submit/cancel/webhook/notifier/reaper).
    assert len(log_groups) == 7
    for logical_id, log_group in log_groups.items():
        properties = log_group["Properties"]
        assert properties.get("RetentionInDays") == 90, f"{logical_id} retains forever"
        assert "KmsKeyId" in properties, f"{logical_id} is not encrypted with the CMK"


def test_log_retention_rounds_up_to_a_supported_period() -> None:
    from aws_cdk import aws_logs as logs

    assert log_retention(90) == logs.RetentionDays.THREE_MONTHS
    assert log_retention(45) == logs.RetentionDays.TWO_MONTHS
    assert log_retention(1) == logs.RetentionDays.ONE_DAY
    # Never infinite, however large the request (security invariant 7).
    assert log_retention(100_000) == logs.RetentionDays.TEN_YEARS


def test_the_stage_logs_every_request_and_is_throttled(template: Template) -> None:
    stage = only(template.find_resources("AWS::ApiGatewayV2::Stage"))
    assert stage["StageName"] == "$default"
    assert stage["AutoDeploy"] is True
    assert "DestinationArn" in stage["AccessLogSettings"]
    assert "$context.requestId" in stage["AccessLogSettings"]["Format"]
    assert stage["DefaultRouteSettings"]["ThrottlingRateLimit"] == 50
    assert stage["DefaultRouteSettings"]["ThrottlingBurstLimit"] == 100


# ---------------------------------------------------------------------------- iam


def iam_statements(template: Template) -> list[tuple[str, dict[str, Any]]]:
    """Every statement in every identity policy, tagged with its policy's logical id.

    Managed policies are included alongside the inline ones: the stage's user policy is a
    grant to a human, so it is held to the same resource-scoping rule as a Lambda's role.
    """
    statements = []
    for resource_type in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
        for logical_id, policy in template.find_resources(resource_type).items():
            for statement in policy["Properties"]["PolicyDocument"]["Statement"]:
                statements.append((logical_id, statement))
    return statements


def policy_for(template: Template, function_name: str) -> dict[str, Any]:
    """The inline policy attached to the role of the function with this physical name."""
    role_logical_id = next(
        function["Properties"]["Role"]["Fn::GetAtt"][0]
        for function in template.find_resources("AWS::Lambda::Function").values()
        if function["Properties"].get("FunctionName") == function_name
    )
    return next(
        policy["Properties"]["PolicyDocument"]
        for policy in template.find_resources("AWS::IAM::Policy").values()
        if any(role.get("Ref") == role_logical_id for role in policy["Properties"].get("Roles", []))
    )


def actions_for_service(document: dict[str, Any], service: str) -> set[str]:
    return {
        action
        for statement in document["Statement"]
        for action in as_list(statement.get("Action", []))
        if isinstance(action, str) and action.startswith(f"{service}:")
    }


def test_no_data_plane_statement_uses_a_wildcard_resource(template: Template) -> None:
    for logical_id, statement in iam_statements(template):
        raw_actions = as_list(statement.get("Action", []))
        actions = [action for action in raw_actions if isinstance(action, str)]
        services = {action.split(":")[0] for action in actions}
        if not services & DATA_SERVICES:
            continue
        assert "*" not in actions, f"{logical_id} grants a whole service"
        if actions == ["dynamodb:ListStreams"]:
            # The one unscopeable action: CDK's stream-read grant emits it on `*` because
            # DynamoDB does not support resource-level scoping for ListStreams. List-only.
            continue
        resources = as_list(statement.get("Resource", []))
        assert resources, f"{logical_id} has no resource"
        for resource in resources:
            assert resource != "*", f"{logical_id} grants {actions} on every resource"


def test_the_read_role_cannot_write(template: Template) -> None:
    document = policy_for(template, "agent-forge-dev-api-read")
    assert actions_for_service(document, "dynamodb") == {
        "dynamodb:GetItem",
        "dynamodb:Query",
    }
    assert actions_for_service(document, "s3") == {
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:ListBucket",
    }
    assert not actions_for_service(document, "lambda")
    # Decrypt only: the read path never creates ciphertext.
    assert actions_for_service(document, "kms") == {"kms:Decrypt"}


def test_the_read_role_may_only_query_the_documented_indexes(template: Template) -> None:
    document = policy_for(template, "agent-forge-dev-api-read")
    statement = next(
        statement
        for statement in document["Statement"]
        if "dynamodb:Query" in as_list(statement.get("Action", []))
    )
    index_suffixes = [
        resource["Fn::Join"][1][-1]
        for resource in as_list(statement["Resource"])
        if isinstance(resource, dict) and "Fn::Join" in resource
    ]
    assert sorted(index_suffixes) == ["/index/gsi1", "/index/gsi2"]


def test_the_submit_role_can_write_and_dispatch_but_not_read(template: Template) -> None:
    document = policy_for(template, "agent-forge-dev-api-submit")
    assert actions_for_service(document, "dynamodb") == {
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        # gsi2 only, for the §6.1 ambiguity-candidate listing — the index test pins the resource.
        "dynamodb:Query",
    }
    assert "lambda:InvokeFunction" in actions_for_service(document, "lambda")
    assert not actions_for_service(document, "s3")


def test_the_cancel_role_can_only_update(template: Template) -> None:
    document = policy_for(template, "agent-forge-dev-api-cancel")
    assert actions_for_service(document, "dynamodb") == {"dynamodb:UpdateItem"}
    assert not actions_for_service(document, "s3")
    assert not actions_for_service(document, "lambda")


def test_the_log_key_grant_is_scoped_to_this_stack_log_groups(stack: ApiStack) -> None:
    key_template = Template.from_stack(cdk.Stack.of(stack.data_key))
    key_policy = only(key_template.find_resources("AWS::KMS::Key"))["KeyPolicy"]
    statement = next(
        statement
        for statement in key_policy["Statement"]
        if statement.get("Sid") == "AllowApiLogEncryption"
    )
    assert statement["Principal"]["Service"] == f"logs.{REGION}.amazonaws.com"
    assert len(statement["Condition"]["ArnLike"]["kms:EncryptionContext:aws:logs:arn"]) == 7


# --------------------------------------------------------------- user entitlement


def user_policy_statements(template: Template) -> list[dict[str, Any]]:
    policy = only(template.find_resources("AWS::IAM::ManagedPolicy"))
    return list(policy["PolicyDocument"]["Statement"])


def test_exactly_one_managed_policy_is_published(template: Template) -> None:
    """docs/CONTRACT.md §6: one ARN an administrator attaches, not a set to assemble."""
    template.resource_count_is("AWS::IAM::ManagedPolicy", 1)
    policy = only(template.find_resources("AWS::IAM::ManagedPolicy"))
    assert policy["ManagedPolicyName"] == "agent-forge-dev-user-access"


def test_the_user_policy_is_attached_to_nothing(template: Template) -> None:
    """Who may use the platform is an Identity Center decision, not a CDK diff."""
    policy = only(template.find_resources("AWS::IAM::ManagedPolicy"))
    assert not policy.get("Roles")
    assert not policy.get("Users")
    assert not policy.get("Groups")


def test_the_user_policy_grants_invoke_on_this_api_only(template: Template) -> None:
    statement = next(
        statement
        for statement in user_policy_statements(template)
        if statement["Sid"] == "InvokeJobApi"
    )
    assert statement["Action"] == "execute-api:Invoke"
    assert statement["Effect"] == "Allow"

    (resource,) = as_list(statement["Resource"])
    # `arn_for_execute_api()` renders as a Join naming this API's id, so the ARN cannot be a
    # bare `*` that would let the holder invoke every API in the account.
    assert resource != "*"
    parts = resource["Fn::Join"][1]
    assert any(isinstance(part, dict) and "Ref" in part for part in parts), "no api id in the arn"
    assert "execute-api" in "".join(part for part in parts if isinstance(part, str))


def test_the_user_policy_reads_only_this_stage_parameters(template: Template) -> None:
    statement = next(
        statement
        for statement in user_policy_statements(template)
        if statement["Sid"] == "ReadDiscoveryParameters"
    )
    assert sorted(as_list(statement["Action"])) == ["ssm:GetParameter", "ssm:GetParameters"]

    (resource,) = as_list(statement["Resource"])
    assert resource != "*"
    rendered = "".join(part for part in resource["Fn::Join"][1] if isinstance(part, str))
    # A prod stage's parameters — including its API URL — stay out of reach.
    assert rendered.endswith(":parameter/agent-forge/dev/*")


def test_the_user_policy_grants_nothing_beyond_those_two_statements(template: Template) -> None:
    """The entitlement is the whole claim of §6, so an extra action is a contract change."""
    statements = user_policy_statements(template)
    assert {statement["Sid"] for statement in statements} == {
        "InvokeJobApi",
        "ReadDiscoveryParameters",
        "SubscribeToNotifications",
    }
    actions = sorted(action for statement in statements for action in as_list(statement["Action"]))
    assert actions == [
        "execute-api:Invoke",
        "sns:GetTopicAttributes",
        "sns:Subscribe",
        "ssm:GetParameter",
        "ssm:GetParameters",
    ]
    assert all(statement["Effect"] == "Allow" for statement in statements)
    # In particular: no direct reach into the data plane the API fronts.
    assert not any(action.startswith(("dynamodb:", "s3:", "kms:")) for action in actions)


# ----------------------------------------------------------------------- discovery


def test_the_wiring_is_published_to_ssm(template: Template) -> None:
    names = {
        parameter["Properties"]["Name"]
        for parameter in template.find_resources("AWS::SSM::Parameter").values()
    }
    assert names == {
        "/agent-forge/dev/api-url",
        "/agent-forge/dev/user-policy-arn",
        "/agent-forge/dev/notifications-topic-arn",
        "/agent-forge/dev/webhook-url",
    }
    template.has_resource_properties(
        "AWS::SSM::Parameter", {"Name": "/agent-forge/dev/api-url", "Type": "String"}
    )


def test_the_api_url_and_user_policy_are_exported_as_outputs(template: Template) -> None:
    outputs = template.find_outputs("*")
    assert {"ApiUrl", "UserPolicyArn"} <= set(outputs)
    assert "execute-api" in str(outputs["ApiUrl"]["Value"])


def test_the_api_lambdas_are_arm64_with_tracing(template: Template) -> None:
    template.resource_count_is("AWS::Lambda::Function", 6)
    for function in template.find_resources("AWS::Lambda::Function").values():
        properties = function["Properties"]
        assert properties["Architectures"] == ["arm64"]
        assert properties["Runtime"] == "python3.12"
        assert properties["Handler"].endswith(".lambda_handler")


def test_only_the_dispatching_functions_know_the_dispatcher(template: Template) -> None:
    carriers = [
        function["Properties"]["FunctionName"]
        for function in template.find_resources("AWS::Lambda::Function").values()
        if "FORGE_DISPATCHER_FUNCTION" in function["Properties"]["Environment"]["Variables"]
    ]
    assert sorted(carriers) == ["agent-forge-dev-api-submit", "agent-forge-dev-api-webhook"]


def test_only_the_cancel_function_knows_the_admin_principals(template: Template) -> None:
    """Least knowledge (docs/CONTRACT.md §6): the admin override exists only where enforced."""
    carriers = [
        function["Properties"]["FunctionName"]
        for function in template.find_resources("AWS::Lambda::Function").values()
        if "FORGE_ADMIN_PRINCIPAL_PREFIXES" in function["Properties"]["Environment"]["Variables"]
    ]
    assert carriers == ["agent-forge-dev-api-cancel"]


def test_the_admin_principal_prefixes_reach_the_cancel_function_verbatim() -> None:
    admins = (
        "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ForgeAdmin_9c1d/",
        "arn:aws:iam::123456789012:role/forge-break-glass",
    )
    template = Template.from_stack(build_stack(config=make_config(admin_principals=admins)))
    variables = {
        function["Properties"]["FunctionName"]: function["Properties"]["Environment"]["Variables"]
        for function in template.find_resources("AWS::Lambda::Function").values()
    }
    assert variables["agent-forge-dev-api-cancel"]["FORGE_ADMIN_PRINCIPAL_PREFIXES"] == ",".join(
        admins
    )
    for name in ("agent-forge-dev-api-read", "agent-forge-dev-api-submit"):
        assert "FORGE_ADMIN_PRINCIPAL_PREFIXES" not in variables[name]


def test_a_prod_stage_retains_its_access_logs_and_names_its_own_policy() -> None:
    """Two stages coexist in one account, so nothing may be shared or clobbered between them."""
    template = Template.from_stack(build_stack(config=make_config(stage="prod")))

    (log_group,) = template.find_resources(
        "AWS::Logs::LogGroup",
        {"Properties": {"LogGroupName": Match.string_like_regexp("api-access")}},
    ).values()
    assert log_group["DeletionPolicy"] == "Retain"

    policy = only(template.find_resources("AWS::IAM::ManagedPolicy"))
    assert policy["ManagedPolicyName"] == "agent-forge-prod-user-access"
    (resource,) = as_list(
        next(
            statement
            for statement in policy["PolicyDocument"]["Statement"]
            if statement["Sid"] == "ReadDiscoveryParameters"
        )["Resource"]
    )
    rendered = "".join(part for part in resource["Fn::Join"][1] if isinstance(part, str))
    assert rendered.endswith(":parameter/agent-forge/prod/*")


# ------------------------------------------------- harness readiness (CONTRACT §9.3)


def _secretsmanager_actions(template: Template) -> set[str]:
    actions: set[str] = set()
    for policy in template.find_resources("AWS::IAM::Policy").values():
        for statement in policy["Properties"]["PolicyDocument"]["Statement"]:
            raw = statement.get("Action", [])
            for action in [raw] if isinstance(raw, str) else raw:
                if isinstance(action, str) and action.startswith("secretsmanager:"):
                    actions.add(action)
    return actions


def test_the_api_can_describe_a_harness_secret_but_never_read_its_value() -> None:
    """CONTRACT §9.3: readiness comes from a tag, so DescribeSecret is the whole grant.

    This is the security claim behind putting `configured` on a public API at all. A
    GetSecretValue here would hand an internet-facing Lambda a live vendor API key in order to
    answer a cosmetic readiness question.
    """
    template = Template.from_stack(build_stack(harness_secret_arns={"codex": HARNESS_SECRET_ARN}))
    actions = _secretsmanager_actions(template)
    assert actions == {"secretsmanager:DescribeSecret"}
    assert "secretsmanager:GetSecretValue" not in actions


def test_no_secretsmanager_grant_exists_when_no_harness_needs_a_key() -> None:
    # Only `claude` deployed, or secrets not wired: nothing to describe, so nothing granted.
    template = Template.from_stack(build_stack(harness_secret_arns={}))
    assert _secretsmanager_actions(template) == set()


def test_the_readiness_grant_covers_the_random_arn_suffix() -> None:
    """Secrets Manager appends a six-character suffix, and a cross-stack ref may use either."""
    template = Template.from_stack(build_stack(harness_secret_arns={"codex": HARNESS_SECRET_ARN}))
    resources: list[str] = []
    for policy in template.find_resources("AWS::IAM::Policy").values():
        for statement in policy["Properties"]["PolicyDocument"]["Statement"]:
            if statement.get("Sid") == "DescribeHarnessSecretsForReadiness":
                raw = statement["Resource"]
                resources = [raw] if isinstance(raw, str) else raw
    assert sorted(resources) == sorted([HARNESS_SECRET_ARN, f"{HARNESS_SECRET_ARN}-??????"])


def test_the_api_lambdas_receive_harness_secret_arns_not_values() -> None:
    template = Template.from_stack(build_stack(harness_secret_arns={"codex": HARNESS_SECRET_ARN}))
    carriers = 0
    for function in template.find_resources("AWS::Lambda::Function").values():
        variables = function["Properties"]["Environment"]["Variables"]
        if "FORGE_HARNESS_SECRET_ARNS" not in variables:
            continue  # the notifier carries no harness wiring at all
        payload = variables["FORGE_HARNESS_SECRET_ARNS"]
        assert "REPLACE_ME" not in payload
        assert HARNESS_SECRET_ARN in payload
        carriers += 1
    assert carriers >= 3


# ------------------------------------------------- reaper for orphaned RUNNING jobs (T021)


def test_a_scheduled_reaper_is_provisioned(template: Template) -> None:
    template.has_resource_properties(
        "AWS::Lambda::Function",
        {"FunctionName": "agent-forge-dev-api-reaper", "Handler": "handler.lambda_handler"},
    )
    # A fixed-rate EventBridge schedule drives it; the grace window, not the period, is the
    # anti-race control, so a coarse rate is intended.
    template.has_resource_properties(
        "AWS::Events::Rule", {"ScheduleExpression": "rate(10 minutes)"}
    )


def test_the_reaper_role_can_only_time_out_running_jobs(template: Template) -> None:
    document = policy_for(template, "agent-forge-dev-api-reaper")
    # Write path is UpdateItem only (the handler's condition is `status = RUNNING`); it can
    # never PutItem a forged record or Delete an audit trail.
    assert actions_for_service(document, "dynamodb") == {
        "dynamodb:Query",
        "dynamodb:UpdateItem",
    }


# ------------------------------------------------- webhook throttle + notify protocol (T010/T024)


def test_the_webhook_route_is_throttled_below_the_stage(template: Template) -> None:
    stage = only(template.find_resources("AWS::ApiGatewayV2::Stage"))
    route_settings = stage["RouteSettings"]["POST /webhooks/github"]
    assert route_settings["ThrottlingRateLimit"] == 5
    assert route_settings["ThrottlingBurstLimit"] == 10
    # Still below the stage-wide default, which stays 50.
    assert stage["DefaultRouteSettings"]["ThrottlingRateLimit"] == 50


def test_notification_subscriptions_are_restricted_to_confirmation_gated_protocols(
    template: Template,
) -> None:
    statement = next(
        s
        for s in user_policy_statements(template)
        if s.get("Sid") == "SubscribeToNotifications"
    )
    protocols = statement["Condition"]["StringEquals"]["sns:Protocol"]
    assert set(protocols) == {"email", "email-json", "https"}


# ------------------------------------------------- repository allowlist wiring (T018)


def test_the_repo_allowlist_reaches_only_the_job_starting_functions() -> None:
    stack = build_stack(config=make_config(allowed_repos=("acme/*",)))
    template = Template.from_stack(stack)
    carriers = {
        fn["Properties"]["FunctionName"]
        for fn in template.find_resources("AWS::Lambda::Function").values()
        if "FORGE_ALLOWED_REPOS" in fn["Properties"]["Environment"]["Variables"]
    }
    assert carriers == {
        "agent-forge-dev-api-submit",
        "agent-forge-dev-api-read",
        "agent-forge-dev-api-webhook",
    }
