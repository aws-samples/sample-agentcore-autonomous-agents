# SPDX-License-Identifier: MIT-0
"""Template-level assertions over the real stacks (``aws_cdk.assertions.Template``).

These are the tests that hold CONTRACT §10's security invariants to the synthesized
CloudFormation rather than to the authors' intent. The headline one is invariant 2 / ADR-0002:
*only* the Claude runtime's role may carry ``bedrock:InvokeModel``. Asserting that the Codex and
Kiro roles do **not** is the whole point — a test that only checked Claude's role would still
pass if someone widened the grant to every harness.

Docker is never required. Two things make that true:

* ``AgentRuntimeArtifact.from_asset`` is replaced with ``from_image_uri`` so no harness image is
  built. (The factory names are verified against the installed ``aws_cdk.aws_bedrockagentcore``
  by :func:`test_agent_runtime_artifact_factories_exist`, so this stub cannot silently rot.)
* ``aws:cdk:bundling-stacks`` is set to ``[]``, which switches off every ``BundlingOptions``
  asset in the app (the dispatcher bundle and the API bundle).
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import aws_cdk as cdk
import pytest
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk.assertions import Match, Template

from infra.config import HARNESS_DEFAULTS, SUPPORTED_HARNESSES, ForgeConfig, resolve_config
from infra.constructs.harness_runtime import RUNTIME_NAME_RE, runtime_name_for
from infra.stacks.api_stack import ApiStack
from infra.stacks.audit_stack import AuditStack
from infra.stacks.runtime_stack import RuntimeStack
from infra.stacks.secrets_stack import SecretsStack
from infra.stacks.storage_stack import StorageStack

REPO_ROOT = Path(__file__).resolve().parents[2]
STUB_IMAGE_URI = "123456789012.dkr.ecr.us-east-1.amazonaws.com/stub:latest"

ACCOUNT = "123456789012"
REGION = "us-east-1"

# Switches off every Docker-bundled asset in the app, so synth is pure template generation.
NO_BUNDLING: dict[str, Any] = {"aws:cdk:bundling-stacks": []}


@pytest.fixture(autouse=True)
def _repo_root_cwd() -> Iterator[None]:
    """Asset paths in the stacks (``container``, ``lambdas/dispatcher``, ``web/dist``) are
    relative to the directory ``cdk`` runs the app from, which is the repo root."""
    previous = Path.cwd()
    os.chdir(REPO_ROOT)
    try:
        yield
    finally:
        os.chdir(previous)


@pytest.fixture(autouse=True)
def _stub_container_image(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace the harness image asset with a fixed URI so synth never invokes Docker."""

    def _from_asset(directory: str, **_: Any) -> agentcore.AgentRuntimeArtifact:
        return agentcore.AgentRuntimeArtifact.from_image_uri(STUB_IMAGE_URI)

    monkeypatch.setattr(agentcore.AgentRuntimeArtifact, "from_asset", staticmethod(_from_asset))


def _app(**context: Any) -> cdk.App:
    return cdk.App(context={**NO_BUNDLING, "account": ACCOUNT, "region": REGION, **context})


class Deployment:
    """Every stack of one synth, built exactly the way ``app.py`` builds them."""

    def __init__(self, app: cdk.App) -> None:
        self.app = app
        self.config = resolve_config(app)
        common: dict[str, Any] = {"env": self.config.env, "tags": self.config.tags}

        self.storage = StorageStack(
            app, self.config.stack_name("storage"), config=self.config, **common
        )
        self.secrets = SecretsStack(
            app, self.config.stack_name("secrets"), config=self.config, **common
        )
        self.runtime = RuntimeStack(
            app,
            self.config.stack_name("runtime"),
            config=self.config,
            jobs_table=self.storage.jobs_table,
            artifacts_bucket=self.storage.artifacts_bucket,
            data_key=self.storage.key,
            secrets_key=self.secrets.key,
            git_secret=self.secrets.git_secret,
            harness_secrets=dict(self.secrets.harness_secrets),
            container_dir="container",
            **common,
        )
        self.api = ApiStack(
            app,
            self.config.stack_name("api"),
            config=self.config,
            jobs_table=self.storage.jobs_table,
            artifacts_bucket=self.storage.artifacts_bucket,
            data_key=self.storage.key,
            dispatcher_function=self.runtime.dispatcher,
            harness_secret_arns={
                harness: self.secrets.secret_arn_for(harness) for harness in self.config.harnesses
            },
            **common,
        )
        self.audit: AuditStack | None = None
        if self.config.audit_trail:
            self.audit = AuditStack(
                app,
                self.config.stack_name("audit"),
                config=self.config,
                jobs_table=self.storage.jobs_table,
                artifacts_bucket=self.storage.artifacts_bucket,
                notifications_topic=self.api.notifications_topic,
                git_secret_arn=self.secrets.git_secret.secret_arn,
                **common,
            )

    @property
    def stacks(self) -> dict[str, cdk.Stack]:
        # Four, not five: the dashboard is served from localhost by the CLI, so there is no
        # hosted site stack and no Cognito (ADR-0006).
        return {
            "storage": self.storage,
            "secrets": self.secrets,
            "runtime": self.runtime,
            "api": self.api,
        }


@pytest.fixture(scope="function")
def deployment() -> Deployment:
    """A default dev deployment with all three harnesses enabled."""
    return Deployment(_app(appName="agent-forge", stage="dev", harnesses="claude,codex,kiro"))


@pytest.fixture
def storage_template(deployment: Deployment) -> Template:
    return Template.from_stack(deployment.storage)


@pytest.fixture
def secrets_template(deployment: Deployment) -> Template:
    return Template.from_stack(deployment.secrets)


@pytest.fixture
def runtime_template(deployment: Deployment) -> Template:
    return Template.from_stack(deployment.runtime)


# -------------------------------------------------------------- stub sanity check


def test_agent_runtime_artifact_factories_exist() -> None:
    """The stub above depends on these two factory names; fail loudly if the L2 renames them."""
    assert callable(agentcore.AgentRuntimeArtifact.from_asset)
    assert callable(agentcore.AgentRuntimeArtifact.from_image_uri)


# ------------------------------------------------------------------ StorageStack


def test_jobs_table_has_point_in_time_recovery(storage_template: Template) -> None:
    # CONTRACT §2: "PITR: on." The job record is the audit trail of what an autonomous agent did.
    storage_template.has_resource_properties(
        "AWS::DynamoDB::Table",
        {"PointInTimeRecoverySpecification": {"PointInTimeRecoveryEnabled": True}},
    )


def test_jobs_table_uses_customer_managed_encryption(storage_template: Template) -> None:
    storage_template.has_resource_properties(
        "AWS::DynamoDB::Table",
        {
            "SSESpecification": {
                "SSEEnabled": True,
                "SSEType": "KMS",
                "KMSMasterKeyId": Match.any_value(),
            }
        },
    )


def test_jobs_table_has_the_contract_ttl_attribute(storage_template: Template) -> None:
    # CONTRACT §2: "TTL attribute: `ttl` (number, epoch seconds) — set on EVENT items only".
    storage_template.has_resource_properties(
        "AWS::DynamoDB::Table",
        {"TimeToLiveSpecification": {"AttributeName": "ttl", "Enabled": True}},
    )


def test_jobs_table_has_the_contract_key_schema_and_both_gsis(
    storage_template: Template,
) -> None:
    # CONTRACT §2: pk/sk, gsi1 on STATUS#, gsi2 on REPO#, both sorted by createdAt.
    tables = storage_template.find_resources("AWS::DynamoDB::Table")
    properties = next(iter(tables.values()))["Properties"]
    assert properties["TableName"] == "agent-forge-dev-jobs"
    assert properties["BillingMode"] == "PAY_PER_REQUEST"
    assert properties["KeySchema"] == [
        {"AttributeName": "pk", "KeyType": "HASH"},
        {"AttributeName": "sk", "KeyType": "RANGE"},
    ]
    indexes = {index["IndexName"]: index for index in properties["GlobalSecondaryIndexes"]}
    assert set(indexes) == {"gsi1", "gsi2"}
    for name in ("gsi1", "gsi2"):
        assert indexes[name]["KeySchema"] == [
            {"AttributeName": f"{name}pk", "KeyType": "HASH"},
            {"AttributeName": f"{name}sk", "KeyType": "RANGE"},
        ]
        assert indexes[name]["Projection"]["ProjectionType"] == "ALL"


def test_artifacts_bucket_blocks_all_public_access(storage_template: Template) -> None:
    # Security invariant 6. The bucket holds prompts and harness output, i.e. customer source.
    storage_template.has_resource_properties(
        "AWS::S3::Bucket",
        {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "BlockPublicPolicy": True,
                "IgnorePublicAcls": True,
                "RestrictPublicBuckets": True,
            }
        },
    )


def test_data_key_policy_lets_cloudwatch_logs_use_the_key(storage_template: Template) -> None:
    """Regression guard for a first-deploy failure (2026-10-24).

    A KMS-encrypted log group requires the KEY POLICY to grant the CloudWatch Logs service
    principal — IAM grants on roles are not consulted for this. Without the statement, every
    encrypted log group in the Runtime and Api stacks fails to CREATE with "The specified KMS
    key does not exist or is not allowed to be used". Nothing at synth time catches it, so this
    test pins the statement itself.
    """
    keys = storage_template.find_resources("AWS::KMS::Key")
    data_key = next(
        value["Properties"]
        for value in keys.values()
        if "jobs table and artifacts" in value["Properties"].get("Description", "")
    )
    statements = data_key["KeyPolicy"]["Statement"]
    logs_statements = [s for s in statements if s.get("Sid") == "AllowCloudWatchLogsUse"]
    assert logs_statements, "the data key must grant the CloudWatch Logs service principal"
    statement = logs_statements[0]
    principal = statement["Principal"]["Service"]
    assert "logs." in str(principal)
    assert "kms:GenerateDataKey*" in statement["Action"]
    # The grant must be scoped to this account's log groups via encryption context, not open
    # to the service acting for anyone.
    condition = statement["Condition"]["ArnLike"]["kms:EncryptionContext:aws:logs:arn"]
    assert "log-group:*" in str(condition)


def test_artifacts_bucket_is_sse_kms_and_versioned(storage_template: Template) -> None:
    # CONTRACT §3: "Versioned, SSE-KMS, public access blocked, TLS-only policy".
    # Selected as the stack's only bucket: it deliberately has NO BucketName, because a
    # predictable global name could be squatted (security-scan finding, 2026-11-10).
    buckets = storage_template.find_resources("AWS::S3::Bucket")
    (properties,) = [value["Properties"] for value in buckets.values()]
    assert "BucketName" not in properties
    rule = properties["BucketEncryption"]["ServerSideEncryptionConfiguration"][0]
    assert rule["ServerSideEncryptionByDefault"]["SSEAlgorithm"] == "aws:kms"
    assert rule["ServerSideEncryptionByDefault"]["KMSMasterKeyID"]
    assert rule["BucketKeyEnabled"] is True
    assert properties["VersioningConfiguration"] == {"Status": "Enabled"}


def test_artifacts_bucket_denies_non_tls_access(storage_template: Template) -> None:
    # Security invariant 6: belt-and-braces, so dropping `enforce_ssl` later cannot open a
    # cleartext path to the artifacts.
    policies = storage_template.find_resources("AWS::S3::BucketPolicy")
    statements = [
        statement
        for policy in policies.values()
        for statement in policy["Properties"]["PolicyDocument"]["Statement"]
    ]
    deny_insecure = [
        statement
        for statement in statements
        if statement["Effect"] == "Deny"
        and statement.get("Condition") == {"Bool": {"aws:SecureTransport": "false"}}
    ]
    assert deny_insecure, "artifacts bucket has no deny-non-TLS statement"
    for statement in deny_insecure:
        assert statement["Action"] == "s3:*"
        assert statement["Principal"] == {"AWS": "*"}


def test_artifacts_bucket_has_the_three_contract_lifecycle_rules(
    storage_template: Template,
) -> None:
    # CONTRACT §3: caches expire, sessions expire, job artifacts transition to IA then expire.
    # Selected as the stack's only bucket: it deliberately has NO BucketName, because a
    # predictable global name could be squatted (security-scan finding, 2026-11-10).
    buckets = storage_template.find_resources("AWS::S3::Bucket")
    (properties,) = [value["Properties"] for value in buckets.values()]
    assert "BucketName" not in properties
    rules = {rule["Id"]: rule for rule in properties["LifecycleConfiguration"]["Rules"]}
    assert set(rules) == {"expire-caches", "expire-sessions", "age-job-artifacts"}

    assert rules["expire-caches"]["Prefix"] == "caches/"
    assert rules["expire-caches"]["ExpirationInDays"] == 30

    assert rules["expire-sessions"]["Prefix"] == "sessions/"
    assert rules["expire-sessions"]["ExpirationInDays"] == 60

    jobs = rules["age-job-artifacts"]
    assert jobs["Prefix"] == "jobs/"
    assert jobs["ExpirationInDays"] == 365
    assert jobs["Transitions"] == [{"StorageClass": "STANDARD_IA", "TransitionInDays": 30}]
    assert all(rule["Status"] == "Enabled" for rule in rules.values())


def test_storage_publishes_discovery_parameters_not_values(storage_template: Template) -> None:
    # CONTRACT §1: the CLI and dashboard discover wiring from SSM instead of hardcoding ARNs.
    parameters = {
        value["Properties"]["Name"]
        for value in storage_template.find_resources("AWS::SSM::Parameter").values()
    }
    assert {
        "/agent-forge/dev/jobs-table",
        "/agent-forge/dev/artifacts-bucket",
    } <= parameters


# ------------------------------------------------------------------ SecretsStack


def test_a_secret_exists_for_each_harness_that_needs_an_api_key_and_not_for_claude(
    secrets_template: Template,
) -> None:
    # CONTRACT §4.4 / ADR-0002: Claude authenticates to Bedrock with its runtime role, so it has
    # no secret at all. A secret for claude would be a credential nobody needs to exist.
    names = {
        value["Properties"]["Name"]
        for value in secrets_template.find_resources("AWS::SecretsManager::Secret").values()
    }
    assert names == {
        "agent-forge-dev-git-credentials",
        "agent-forge-dev-webhook-secret",
        "agent-forge-dev-harness-codex",
        "agent-forge-dev-harness-kiro",
    }
    assert not any("claude" in name for name in names)
    assert HARNESS_DEFAULTS["claude"]["needs_api_key"] is False


def test_every_secret_including_the_git_secret_is_encrypted_with_the_stacks_own_cmk(
    secrets_template: Template,
) -> None:
    # CONTRACT §10: these are the keys to a git remote and to paid model APIs, so they get a CMK
    # whose grants are separate from the data-plane key.
    secrets = secrets_template.find_resources("AWS::SecretsManager::Secret")
    assert secrets
    keys = {
        json.dumps(value["Properties"]["KmsKeyId"], sort_keys=True) for value in secrets.values()
    }
    assert len(keys) == 1, "secrets are spread across more than one CMK"
    secrets_template.resource_count_is("AWS::KMS::Key", 1)
    secrets_template.has_resource_properties("AWS::KMS::Key", {"EnableKeyRotation": True})


def test_no_synthesized_secret_value_is_anything_but_the_replace_me_placeholder(
    secrets_template: Template,
) -> None:
    """Security invariant 1, asserted in the only form that is actually falsifiable.

    ``REPLACE_ME`` *does* appear in the template, legitimately: CDK creates the secrets with a
    key-only template so the console shows an operator which fields to populate, and the real
    values are put in out of band. So "no literal in the template" cannot be the assertion.

    What can be asserted is that every value in every synthesized ``SecretString`` is either the
    placeholder or one of the documented non-credential defaults from CONTRACT §4.4. A real
    token pasted into ``secrets_stack.py`` — the actual failure mode — fails this test.
    """
    allowed_non_credentials = {
        "github",
        "agent-forge[bot]",
        "agent-forge@users.noreply.github.com",
    }
    secrets = secrets_template.find_resources("AWS::SecretsManager::Secret")
    assert secrets
    for logical_id, resource in secrets.items():
        properties = resource["Properties"]
        # Nothing is generated: these are externally issued credentials.
        assert "GenerateSecretString" not in properties, logical_id
        document = json.loads(properties["SecretString"])
        for key, value in document.items():
            assert value == "REPLACE_ME" or value in allowed_non_credentials, (
                f"{logical_id}.{key} carries a literal that is neither the REPLACE_ME "
                f"placeholder nor a documented non-credential default"
            )
        # Every credential-shaped key is a placeholder, never a value.
        for key in ("token", "OPENAI_API_KEY", "KIRO_API_KEY"):
            if key in document:
                assert document[key] == "REPLACE_ME", f"{logical_id}.{key} is populated in CDK"


def test_secrets_stack_publishes_arns_never_values(secrets_template: Template) -> None:
    # Publishing an ARN to SSM is safe; publishing a secret is not.
    for value in secrets_template.find_resources("AWS::SSM::Parameter").values():
        assert "REPLACE_ME" not in json.dumps(value["Properties"]["Value"])


def test_a_stage_with_only_claude_creates_no_harness_api_key_secret() -> None:
    template = Template.from_stack(
        Deployment(_app(appName="agent-forge", stage="dev", harnesses="claude")).secrets
    )
    names = {
        value["Properties"]["Name"]
        for value in template.find_resources("AWS::SecretsManager::Secret").values()
    }
    assert names == {"agent-forge-dev-git-credentials", "agent-forge-dev-webhook-secret"}


# -------------------------------------------------------- runtime_name_for (§ADR-0002)


@pytest.mark.parametrize("harness", SUPPORTED_HARNESSES)
def test_runtime_name_for_produces_an_underscore_only_agentcore_name(harness: str) -> None:
    # AgentCore validates `agentRuntimeName` against ^[a-zA-Z][a-zA-Z0-9_]{0,47}$, which
    # excludes the hyphens used everywhere else in this project's naming.
    config = resolve_config(_app(appName="agent-forge", stage="dev"))
    name = runtime_name_for(config, harness)
    assert name == f"agent_forge_dev_{harness}"
    assert "-" not in name
    assert RUNTIME_NAME_RE.match(name)
    assert RUNTIME_NAME_RE.pattern == r"^[a-zA-Z][a-zA-Z0-9_]{0,47}$"


def _bare_config(app_name: str, stage: str) -> ForgeConfig:
    """A config built directly, bypassing ``resolve_config``, to reach the construct's own guard."""
    return ForgeConfig(
        app_name=app_name,
        stage=stage,
        harnesses=("claude",),
        account=ACCOUNT,
        region=REGION,
        sandbox_account=None,
        log_retention_days=90,
        max_job_duration_sec=10_800,
    )


@pytest.mark.parametrize(
    ("app_name", "stage"),
    [
        ("a" * 40, "dev"),
        ("agent-forge", "s" * 40),
        ("a" * 24, "s" * 24),
    ],
)
def test_runtime_name_for_raises_for_an_over_long_app_or_stage(app_name: str, stage: str) -> None:
    # Raising rather than truncating: a name collision between two stages would make two
    # deployments fight over one runtime, which is worse than a failed synth.
    with pytest.raises(ValueError, match="does not match AgentCore's required pattern"):
        runtime_name_for(_bare_config(app_name, stage), "claude")


def test_runtime_name_for_raises_when_the_name_would_not_start_with_a_letter() -> None:
    with pytest.raises(ValueError, match="does not match AgentCore's required pattern"):
        runtime_name_for(_bare_config("1app", "dev"), "claude")


# ------------------------------------------------------- HarnessRuntime / RuntimeStack


def _roles_by_logical_id(template: Template) -> dict[str, str]:
    return {
        logical_id: resource["Properties"].get("RoleName", logical_id)
        for logical_id, resource in template.find_resources("AWS::IAM::Role").items()
    }


def _role_names_with_action(template: Template, action: str) -> set[str]:
    """Role names whose attached policies contain ``action`` in any statement."""
    names = _roles_by_logical_id(template)
    found: set[str] = set()
    for resource in template.find_resources("AWS::IAM::Policy").values():
        properties = resource["Properties"]
        for statement in properties["PolicyDocument"]["Statement"]:
            actions = statement.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            if action not in actions:
                continue
            for role in properties.get("Roles", []):
                if isinstance(role, dict) and "Ref" in role:
                    found.add(names.get(role["Ref"], role["Ref"]))
    return found


def test_exactly_one_runtime_is_created_per_enabled_harness(
    deployment: Deployment, runtime_template: Template
) -> None:
    # ADR-0002: one runtime per harness, and adding a fourth is one more instantiation.
    runtime_template.resource_count_is("AWS::BedrockAgentCore::Runtime", 3)
    names = {
        resource["Properties"]["AgentRuntimeName"]
        for resource in runtime_template.find_resources("AWS::BedrockAgentCore::Runtime").values()
    }
    assert names == {f"agent_forge_dev_{h}" for h in ("claude", "codex", "kiro")}
    assert set(deployment.runtime.runtimes) == {"claude", "codex", "kiro"}


def test_a_single_harness_context_synthesizes_exactly_one_runtime() -> None:
    # `-c harnesses=claude` is the documented prod configuration.
    deployment = Deployment(_app(appName="agent-forge", stage="prod", harnesses="claude"))
    template = Template.from_stack(deployment.runtime)
    template.resource_count_is("AWS::BedrockAgentCore::Runtime", 1)
    template.has_resource_properties(
        "AWS::BedrockAgentCore::Runtime", {"AgentRuntimeName": "agent_forge_prod_claude"}
    )
    assert list(deployment.runtime.runtimes) == ["claude"]


def test_only_the_claude_runtime_role_can_invoke_a_bedrock_model(
    runtime_template: Template,
) -> None:
    """Security invariant 2 / ADR-0002's central claim.

    "The Claude runtime gets `bedrock:InvokeModel`; the Codex and Kiro runtimes do NOT." The
    negative half is the one that matters: ADR-0005 rationale 3 leans on it for blast radius.
    """
    holders = _role_names_with_action(runtime_template, "bedrock:InvokeModel")
    assert holders == {"agent-forge-dev-runtime-claude"}
    assert "agent-forge-dev-runtime-codex" not in holders
    assert "agent-forge-dev-runtime-kiro" not in holders


@pytest.mark.parametrize(
    "action",
    [
        "bedrock:InvokeModel",
        "bedrock:InvokeModelWithResponseStream",
        "bedrock:ListInferenceProfiles",
        "bedrock:GetInferenceProfile",
    ],
)
def test_no_non_bedrock_harness_role_holds_any_bedrock_action(
    runtime_template: Template, action: str
) -> None:
    holders = _role_names_with_action(runtime_template, action)
    assert holders <= {"agent-forge-dev-runtime-claude"}


def test_the_bedrock_statement_is_scoped_to_models_not_to_bedrock_star(
    runtime_template: Template,
) -> None:
    statements = [
        statement
        for resource in runtime_template.find_resources("AWS::IAM::Policy").values()
        for statement in resource["Properties"]["PolicyDocument"]["Statement"]
        if statement.get("Sid") == "InvokeBedrockModels"
    ]
    assert len(statements) == 1
    assert "bedrock:*" not in statements[0]["Action"]
    assert statements[0]["Resource"] != "*"


def test_no_harness_role_can_delete_a_job_record_or_scan_the_table(
    runtime_template: Template,
) -> None:
    # ADR-0005 rationale 3: "cannot ... delete a job record". Auditability substitutes for
    # supervision, which only works if the agent cannot erase its own trail.
    for action in ("dynamodb:DeleteItem", "dynamodb:Scan", "dynamodb:DeleteTable"):
        assert _role_names_with_action(runtime_template, action) == set()


@pytest.mark.parametrize("harness", ["claude", "codex", "kiro"])
def test_each_runtime_role_trust_policy_carries_the_confused_deputy_condition(
    runtime_template: Template, harness: str
) -> None:
    # The role must only be assumable by AgentCore on behalf of resources in this account.
    role = next(
        resource
        for resource in runtime_template.find_resources("AWS::IAM::Role").values()
        if resource["Properties"].get("RoleName") == f"agent-forge-dev-runtime-{harness}"
    )
    statements = role["Properties"]["AssumeRolePolicyDocument"]["Statement"]
    assert len(statements) == 1
    statement = statements[0]
    assert statement["Principal"] == {"Service": "bedrock-agentcore.amazonaws.com"}
    assert statement["Condition"]["StringEquals"]["aws:SourceAccount"] == {"Ref": "AWS::AccountId"}
    assert "aws:SourceArn" in statement["Condition"]["ArnLike"]


@pytest.mark.parametrize("harness", ["claude", "codex", "kiro"])
def test_each_runtime_uses_iam_auth_and_the_http_container_contract(
    runtime_template: Template, harness: str
) -> None:
    # CONTRACT §4: plain HTTP on 8080. Security invariant 3: every runtime has an authorizer, so
    # there is no unauthenticated path to an agent.
    runtime = next(
        resource
        for resource in runtime_template.find_resources("AWS::BedrockAgentCore::Runtime").values()
        if resource["Properties"]["AgentRuntimeName"] == f"agent_forge_dev_{harness}"
    )
    properties = runtime["Properties"]
    assert properties["ProtocolConfiguration"] == "HTTP"
    assert properties["PlatformVersion"] == "V2"
    assert properties["NetworkConfiguration"] == {"NetworkMode": "PUBLIC"}
    # ADR-0004: the idle timeout is 15 min and maxLifetime is the configured job ceiling.
    assert properties["LifecycleConfiguration"]["IdleRuntimeSessionTimeout"] == 900
    assert properties["LifecycleConfiguration"]["MaxLifetime"] == 10_800


@pytest.mark.parametrize("harness", ["claude", "codex", "kiro"])
def test_no_runtime_environment_variable_carries_a_secret_value(
    runtime_template: Template, harness: str
) -> None:
    # Security invariant 1 / CONTRACT §4.3: "No secrets here" — ARNs only.
    runtime = next(
        resource
        for resource in runtime_template.find_resources("AWS::BedrockAgentCore::Runtime").values()
        if resource["Properties"]["AgentRuntimeName"] == f"agent_forge_dev_{harness}"
    )
    environment = runtime["Properties"]["EnvironmentVariables"]
    assert environment["FORGE_HARNESS"] == harness
    rendered = json.dumps(environment)
    assert "REPLACE_ME" not in rendered
    for key, value in environment.items():
        if isinstance(value, str) and value:
            assert "ghp_" not in value and "sk-" not in value, key
    # Claude authenticates with its role, so its harness-secret ARN is deliberately empty.
    if harness == "claude":
        assert environment["FORGE_HARNESS_SECRET_ARN"] == ""
    else:
        assert environment["FORGE_HARNESS_SECRET_ARN"] != ""


def test_each_runtime_publishes_its_arn_to_the_contract_ssm_path(
    runtime_template: Template,
) -> None:
    # CONTRACT §1: `/<app>/<stage>/runtime-arn/<harness>`.
    names = {
        value["Properties"]["Name"]
        for value in runtime_template.find_resources("AWS::SSM::Parameter").values()
    }
    assert {f"/agent-forge/dev/runtime-arn/{h}" for h in ("claude", "codex", "kiro")} <= names


# ------------------------------------------------ git credential broker (T001 / M019, ADR-0011)


def _secret_refs(statement: dict[str, Any]) -> str:
    return json.dumps(statement.get("Resource", []))


@pytest.mark.parametrize("harness", ["claude", "codex", "kiro"])
def test_no_runtime_role_can_read_the_git_secret(runtime_template: Template, harness: str) -> None:
    # The whole point of the broker: anything in the microVM can use the runtime role, so a
    # GetSecretValue grant on the git secret would hand a prompt-injected harness the GitHub
    # App's private key. The git secret is an import from the Secrets stack, so its ARN shows
    # up as a Fn::ImportValue; the harness secret (also imported) must be the only one left.
    role = f"agent-forge-dev-runtime-{harness}"
    statements = _statements_for_role(runtime_template, role, "secretsmanager:GetSecretValue")
    if harness == "claude":
        assert statements == [], "claude has no secret of its own and must read none"
    else:
        assert len(statements) == 1
        assert "GitCredential" not in _secret_refs(statements[0])
        assert f"HarnessCredentials{harness.capitalize()}" in _secret_refs(statements[0])


@pytest.mark.parametrize("harness", ["claude", "codex", "kiro"])
def test_each_runtime_role_may_invoke_only_the_broker_and_the_lookup(
    runtime_template: Template, harness: str
) -> None:
    role = f"agent-forge-dev-runtime-{harness}"
    statements = _statements_for_role(runtime_template, role, "lambda:InvokeFunction")
    targets = sorted(json.dumps(s["Resource"]) for s in statements)
    assert len(targets) == 2
    assert any("GitBroker" in t for t in targets) and any("JobLookup" in t for t in targets)


# ---------------------------------------- session-scoped IAM (M018 / T003 / T004, ADR-0012)


def _statement(template: Template, role: str, sid: str) -> dict[str, Any]:
    names = _roles_by_logical_id(template)
    for resource in template.find_resources("AWS::IAM::Policy").values():
        props = resource["Properties"]
        attached = {names.get(r["Ref"], r["Ref"]) for r in props.get("Roles", []) if "Ref" in r}
        if role not in attached:
            continue
        for statement in props["PolicyDocument"]["Statement"]:
            if statement.get("Sid") == sid:
                return statement
    raise AssertionError(f"{role} has no statement {sid}")


@pytest.mark.parametrize("harness", ["claude", "codex", "kiro"])
def test_runtime_dynamodb_access_is_confined_to_the_sessions_own_job(
    runtime_template: Template, harness: str
) -> None:
    # The runtime session id IS the job id (dispatcher), and AgentCore vends it as
    # aws:AgentCoreRuntimeSourceSid, so LeadingKeys = JOB#<sid> confines a job to its own items.
    statement = _statement(
        runtime_template, f"agent-forge-dev-runtime-{harness}", "JobRecordAccess"
    )
    assert statement["Condition"] == {
        "ForAllValues:StringEquals": {
            "dynamodb:LeadingKeys": ["JOB#${aws:AgentCoreRuntimeSourceSid}"]
        }
    }
    # No index access: gsi1/gsi2 are not keyed by job, so the condition could not apply there.
    resources = statement["Resource"]
    assert "index" not in json.dumps(resources)
    assert "dynamodb:DeleteItem" not in statement["Action"]
    assert "dynamodb:Scan" not in statement["Action"]


@pytest.mark.parametrize("harness", ["claude", "codex", "kiro"])
def test_runtime_s3_object_access_is_confined_to_the_sessions_own_job_prefix(
    runtime_template: Template, harness: str
) -> None:
    role = f"agent-forge-dev-runtime-{harness}"
    rendered = json.dumps(_statement(runtime_template, role, "ArtifactAccess")["Resource"])
    assert "/jobs/${aws:AgentCoreRuntimeSourceSid}/*" in rendered
    assert "/jobs/*" not in rendered
    # Harness-wide session and cache prefixes remain: a chain of jobs shares them (CONTRACT §3).
    assert f"/sessions/{harness}/*" in rendered and f"/caches/{harness}/*" in rendered
    listing = _statement(runtime_template, role, "ArtifactBucketList")
    assert (
        "jobs/${aws:AgentCoreRuntimeSourceSid}/*" in listing["Condition"]["StringLike"]["s3:prefix"]
    )


def test_session_scoping_can_be_switched_off_per_stage() -> None:
    deployment = Deployment(
        _app(appName="agent-forge", stage="dev", harnesses="claude", sessionScopedIam="false")
    )
    template = Template.from_stack(deployment.runtime)
    statement = _statement(template, "agent-forge-dev-runtime-claude", "JobRecordAccess")
    assert "Condition" not in statement
    assert "index" in json.dumps(statement["Resource"])
    # And the Lambdas stop demanding an attestation the unscoped role could not back.
    for logical, fn in template.find_resources("AWS::Lambda::Function").items():
        if "GitBroker" in logical or "JobLookup" in logical:
            assert (
                fn["Properties"]["Environment"]["Variables"]["FORGE_REQUIRE_ATTESTATION"] == "false"
            )


#: Every attribute container/forge/store.py writes, on META and on EVENT# items. The trust-attribute
#: Deny must name none of them, or the container's own status/event writes would fail.
CONTAINER_WRITTEN_ATTRIBUTES = {
    "pk", "sk", "status", "gsi1pk", "startedAt", "runtimeSessionId", "runtimeArn", "finishedAt",
    "result", "usage", "needsAttention", "error", "progress", "model", "authorModel",
    "workBranch", "seq", "at", "type", "message", "data", "ttl",
}  # fmt: skip


@pytest.mark.parametrize("harness", ["claude", "codex", "kiro"])
def test_runtime_role_may_not_rewrite_its_jobs_trust_attributes(
    runtime_template: Template, harness: str
) -> None:
    # T003/T004: LeadingKeys lets a session write its own JOB#<id> items, so without this a
    # hostile job could set its own META `repo` and be vended another repository's token by the
    # broker, or move itself into another repository's gsi2 partition for the lookup Lambda.
    statement = _statement(
        runtime_template, f"agent-forge-dev-runtime-{harness}", "DenyJobTrustAttributeWrites"
    )
    assert statement["Effect"] == "Deny"
    assert set(statement["Action"]) == {
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:BatchWriteItem",
    }
    denied = set(statement["Condition"]["ForAnyValue:StringEquals"]["dynamodb:Attributes"])
    assert {
        "repo", "gsi2pk", "gsi2sk", "gsi1sk", "sessionKey", "harness", "baseRef", "createdBy",
        "artifactPrefix", "prompt", "jobType", "reviewPr",
    } <= denied  # fmt: skip
    assert denied.isdisjoint(CONTAINER_WRITTEN_ATTRIBUTES)


@pytest.mark.parametrize("harness", ["claude", "codex", "kiro"])
def test_runtime_shared_state_writes_are_confined_to_the_writers_own_key_segment(
    runtime_template: Template, harness: str
) -> None:
    # T006: sessions/ and caches/ are read harness-wide, but a session may only write under a
    # key segment equal to its own id, which is what makes the writer id in a key trustworthy.
    role = f"agent-forge-dev-runtime-{harness}"
    sid = "${aws:AgentCoreRuntimeSourceSid}"
    writes = json.dumps(_statement(runtime_template, role, "ArtifactAccess")["Resource"])
    assert f"/sessions/{harness}/*/{sid}/*" in writes
    assert f"/caches/{harness}/*/{sid}/*" in writes
    assert f'/sessions/{harness}/*"' not in writes and f'/caches/{harness}/*"' not in writes
    read = _statement(runtime_template, role, "SharedStateRead")
    assert read["Action"] == "s3:GetObject"
    rendered = json.dumps(read["Resource"])
    assert f'/sessions/{harness}/*"' in rendered and f'/caches/{harness}/*"' in rendered


def test_unscoped_stages_keep_harness_wide_shared_writes_but_still_deny_trust_writes() -> None:
    deployment = Deployment(
        _app(appName="agent-forge", stage="dev", harnesses="claude", sessionScopedIam="false")
    )
    template = Template.from_stack(deployment.runtime)
    role = "agent-forge-dev-runtime-claude"
    writes = json.dumps(_statement(template, role, "ArtifactAccess")["Resource"])
    assert '/caches/claude/*"' in writes and '/sessions/claude/*"' in writes
    assert _statement(template, role, "DenyJobTrustAttributeWrites")["Effect"] == "Deny"


def test_broker_and_lookup_demand_attestation_and_may_read_only_attestation_objects(
    runtime_template: Template,
) -> None:
    names = _roles_by_logical_id(runtime_template)
    for logical, fn in runtime_template.find_resources("AWS::Lambda::Function").items():
        if "GitBroker" in logical or "JobLookup" in logical:
            env = fn["Properties"]["Environment"]["Variables"]
            assert env["FORGE_REQUIRE_ATTESTATION"] == "true"
            assert "FORGE_ARTIFACTS_BUCKET" in env
            role = names[fn["Properties"]["Role"]["Fn::GetAtt"][0]]
            reads = _statements_for_role(runtime_template, role, "s3:GetObject")
            assert len(reads) == 1
            assert "/jobs/*/.attest/*" in json.dumps(reads[0]["Resource"])


def test_the_lookup_is_read_only_and_queries_only_gsi2(runtime_template: Template) -> None:
    (role,) = {
        name
        for logical, name in _roles_by_logical_id(runtime_template).items()
        if "JobLookup" in logical
    }
    assert _statements_for_role(runtime_template, role, "dynamodb:GetItem")
    (query,) = _statements_for_role(runtime_template, role, "dynamodb:Query")
    assert "index/gsi2" in json.dumps(query["Resource"])
    for write in (
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:Scan",
    ):
        assert _statements_for_role(runtime_template, role, write) == []
    assert _statements_for_role(runtime_template, role, "secretsmanager:GetSecretValue") == []


def test_the_broker_alone_reads_the_git_secret_and_only_gets_job_meta(
    runtime_template: Template,
) -> None:
    broker_roles = {
        name
        for logical, name in _roles_by_logical_id(runtime_template).items()
        if "GitBroker" in logical
    }
    assert len(broker_roles) == 1
    (role,) = broker_roles
    reads = _statements_for_role(runtime_template, role, "secretsmanager:GetSecretValue")
    assert len(reads) == 1 and "GitCredential" in _secret_refs(reads[0])
    # The broker binds a token to a job by reading that job's META record, nothing wider.
    assert _statements_for_role(runtime_template, role, "dynamodb:GetItem")
    for wider in ("dynamodb:Query", "dynamodb:Scan", "dynamodb:PutItem", "dynamodb:UpdateItem"):
        assert _statements_for_role(runtime_template, role, wider) == []
    # And every GetSecretValue grant in the stack belongs to either the broker or a harness's
    # own secret — nothing else reads any secret.
    assert _role_names_with_action(runtime_template, "secretsmanager:GetSecretValue") == {
        role,
        "agent-forge-dev-runtime-codex",
        "agent-forge-dev-runtime-kiro",
    }


@pytest.mark.parametrize("harness", ["claude", "codex", "kiro"])
def test_runtime_environment_names_the_broker_not_the_git_secret(
    runtime_template: Template, harness: str
) -> None:
    runtime = next(
        resource
        for resource in runtime_template.find_resources("AWS::BedrockAgentCore::Runtime").values()
        if resource["Properties"]["AgentRuntimeName"] == f"agent_forge_dev_{harness}"
    )
    environment = runtime["Properties"]["EnvironmentVariables"]
    assert "FORGE_GIT_SECRET_ARN" not in environment
    assert "GitBroker" in json.dumps(environment["FORGE_GIT_BROKER_ARN"])
    assert "JobLookup" in json.dumps(environment["FORGE_JOB_LOOKUP_ARN"])


# --------------------------------------------------- sandbox account wiring (ADR-0009)


SANDBOX_ACCOUNT = "111122223333"
SANDBOX_ROLE_ARN = f"arn:aws:iam::{SANDBOX_ACCOUNT}:role/agent-forge-dev-sandbox-agent"


def _statements_for_role(template: Template, role_name: str, action: str) -> list[dict[str, Any]]:
    """All policy statements carrying ``action`` that are attached to ``role_name``."""
    names = _roles_by_logical_id(template)
    statements: list[dict[str, Any]] = []
    for resource in template.find_resources("AWS::IAM::Policy").values():
        properties = resource["Properties"]
        attached_to = {
            names.get(role["Ref"], role["Ref"])
            for role in properties.get("Roles", [])
            if isinstance(role, dict) and "Ref" in role
        }
        if role_name not in attached_to:
            continue
        for statement in properties["PolicyDocument"]["Statement"]:
            actions = statement.get("Action", [])
            if action in ([actions] if isinstance(actions, str) else actions):
                statements.append(statement)
    return statements


def test_without_a_sandbox_account_no_harness_role_can_assume_any_role(
    runtime_template: Template,
) -> None:
    # ADR-0009: the sandbox feature must be inert when unset — no sts:AssumeRole anywhere, so
    # there is no cross-account edge at all, not even a dangling one.
    assert _role_names_with_action(runtime_template, "sts:AssumeRole") == set()


def test_without_a_sandbox_account_the_container_env_var_is_empty(
    runtime_template: Template,
) -> None:
    for resource in runtime_template.find_resources("AWS::BedrockAgentCore::Runtime").values():
        assert resource["Properties"]["EnvironmentVariables"]["FORGE_SANDBOX_ROLE_ARN"] == ""


def test_with_a_sandbox_account_each_harness_role_gets_exactly_one_assume_role_statement() -> None:
    """ADR-0005 boundary 3 as enforced: one statement, one exact ARN, per harness role."""
    deployment = Deployment(
        _app(
            appName="agent-forge",
            stage="dev",
            harnesses="claude,codex,kiro",
            sandboxAccount=SANDBOX_ACCOUNT,
        )
    )
    template = Template.from_stack(deployment.runtime)
    assert _role_names_with_action(template, "sts:AssumeRole") == {
        f"agent-forge-dev-runtime-{h}" for h in ("claude", "codex", "kiro")
    }
    for harness in ("claude", "codex", "kiro"):
        statements = _statements_for_role(
            template, f"agent-forge-dev-runtime-{harness}", "sts:AssumeRole"
        )
        assert len(statements) == 1, harness
        statement = statements[0]
        assert statement["Effect"] == "Allow"
        # Exactly the one sandbox agent role — the ARN convention sandbox/sandbox_stack.py
        # implements — never a wildcard and never the sandbox account root.
        assert statement["Resource"] == SANDBOX_ROLE_ARN


def test_with_a_sandbox_account_the_container_env_var_carries_the_role_arn() -> None:
    deployment = Deployment(
        _app(
            appName="agent-forge",
            stage="dev",
            harnesses="claude,codex,kiro",
            sandboxAccount=SANDBOX_ACCOUNT,
        )
    )
    template = Template.from_stack(deployment.runtime)
    runtimes = template.find_resources("AWS::BedrockAgentCore::Runtime")
    assert len(runtimes) == 3
    for resource in runtimes.values():
        environment = resource["Properties"]["EnvironmentVariables"]
        assert environment["FORGE_SANDBOX_ROLE_ARN"] == SANDBOX_ROLE_ARN


# ------------------------------------------------------------------- dispatcher


def test_the_dispatcher_has_a_short_explicit_timeout(runtime_template: Template) -> None:
    # The dispatcher only hands a job off; the container then runs for hours. A short timeout
    # makes a wiring failure fast and obvious instead of burning 15 minutes.
    functions = runtime_template.find_resources("AWS::Lambda::Function")
    dispatcher = next(
        value["Properties"]
        for value in functions.values()
        if value["Properties"].get("FunctionName") == "agent-forge-dev-dispatcher"
    )
    assert dispatcher["Timeout"] == 60
    assert dispatcher["Architectures"] == ["arm64"]
    assert dispatcher["Runtime"] == "python3.12"
    assert dispatcher["Handler"] == "handler.handler"


def test_the_dispatcher_has_an_explicit_log_group_with_a_finite_retention(
    runtime_template: Template,
) -> None:
    # Security invariant 7: "CloudWatch log groups: KMS-encrypted, explicit retention (never
    # infinite)." An implicit log group would default to never expiring.
    groups = runtime_template.find_resources("AWS::Logs::LogGroup")
    assert groups, "the dispatcher has no explicit log group"
    dispatcher_group = next(
        (logical_id, value)
        for logical_id, value in groups.items()
        if value["Properties"]["LogGroupName"] == "/aws/lambda/agent-forge-dev-dispatcher"
    )
    properties = dispatcher_group[1]["Properties"]
    assert properties["RetentionInDays"] == 90
    assert properties["KmsKeyId"]

    functions = runtime_template.find_resources("AWS::Lambda::Function")
    dispatcher = next(
        value["Properties"]
        for value in functions.values()
        if value["Properties"].get("FunctionName") == "agent-forge-dev-dispatcher"
    )
    assert dispatcher["LoggingConfig"]["LogGroup"] == {"Ref": dispatcher_group[0]}


def test_the_dispatcher_knows_every_enabled_runtime_arn(runtime_template: Template) -> None:
    functions = runtime_template.find_resources("AWS::Lambda::Function")
    dispatcher = next(
        value["Properties"]
        for value in functions.values()
        if value["Properties"].get("FunctionName") == "agent-forge-dev-dispatcher"
    )
    mapping = json.dumps(dispatcher["Environment"]["Variables"]["FORGE_RUNTIME_ARNS"])
    for harness in ("claude", "codex", "kiro"):
        assert f"{harness}=" in mapping


def test_the_dispatcher_can_invoke_and_stop_every_runtime(runtime_template: Template) -> None:
    # Cancellation is `StopRuntimeSession` issued by the dispatcher (CONTRACT §4.2), which the
    # runtime L2's grant_invoke does not bundle.
    for action in ("bedrock-agentcore:InvokeAgentRuntime", "bedrock-agentcore:StopRuntimeSession"):
        holders = _role_names_with_action(runtime_template, action)
        assert holders, f"nothing is granted {action}"


def test_a_single_harness_stage_leaves_the_other_runtimes_out_of_the_dispatcher_map() -> None:
    template = Template.from_stack(
        Deployment(_app(appName="agent-forge", stage="prod", harnesses="claude")).runtime
    )
    functions = template.find_resources("AWS::Lambda::Function")
    dispatcher = next(
        value["Properties"]
        for value in functions.values()
        if value["Properties"].get("FunctionName") == "agent-forge-prod-dispatcher"
    )
    mapping = json.dumps(dispatcher["Environment"]["Variables"]["FORGE_RUNTIME_ARNS"])
    assert "claude=" in mapping
    assert "codex=" not in mapping and "kiro=" not in mapping


# ------------------------------------------------------------ whole-app smoke tests


def test_the_whole_app_synthesizes_with_no_context() -> None:
    # ADR-0001: the tree deploys into any account unchanged, so a context-free synth must work.
    app = cdk.App(context=dict(NO_BUNDLING))
    deployment = Deployment(app)
    assembly = app.synth()
    assert {stack.stack_name for stack in deployment.stacks.values()} <= {
        artifact.stack_name for artifact in assembly.stacks
    }
    assert deployment.config.stage == "dev"
    assert deployment.config.harnesses == SUPPORTED_HARNESSES
    for stack in deployment.stacks.values():
        assert Template.from_stack(stack).to_json()["Resources"]


def test_the_whole_app_synthesizes_for_prod_with_two_harnesses() -> None:
    # `cdk deploy --all -c stage=prod -c harnesses=claude,codex`
    app = cdk.App(context={**NO_BUNDLING, "stage": "prod", "harnesses": "claude,codex"})
    deployment = Deployment(app)
    assembly = app.synth()
    stack_names = {artifact.stack_name for artifact in assembly.stacks}
    assert {
        "AgentForgeProdStorage",
        "AgentForgeProdSecrets",
        "AgentForgeProdRuntime",
        "AgentForgeProdApi",
    } <= stack_names

    runtime_template = Template.from_stack(deployment.runtime)
    runtime_template.resource_count_is("AWS::BedrockAgentCore::Runtime", 2)
    assert _role_names_with_action(runtime_template, "bedrock:InvokeModel") == {
        "agent-forge-prod-runtime-claude"
    }

    # Prod retains the durable record of what the agents did.
    storage = Template.from_stack(deployment.storage).to_json()
    retained = [
        logical_id
        for logical_id, resource in storage["Resources"].items()
        if resource.get("DeletionPolicy") == "Retain"
    ]
    assert retained, "no storage resource is retained in prod"


def test_no_synthesized_template_contains_a_hardcoded_account_id() -> None:
    # ADR-0001: "No account id or region is committed anywhere." With an env-agnostic synth every
    # account reference must be a pseudo-parameter.
    app = cdk.App(context=dict(NO_BUNDLING))
    deployment = Deployment(app)
    for name, stack in deployment.stacks.items():
        # The stub container URI this module injects is the only legitimate occurrence.
        rendered = json.dumps(Template.from_stack(stack).to_json()).replace(STUB_IMAGE_URI, "")
        assert ACCOUNT not in rendered, name
        assert "us-east-1" not in rendered, name


# ----------------------------------------------- CONTRACT §0: forge produces, never ships


def test_no_stack_grants_any_write_to_a_target_products_aws_account() -> None:
    """CONTRACT §0 / invariant 10: forge holds GitHub credentials only.

    The whole platform's claim is that it produces branches and verdicts, and cannot deploy.
    The falsifiable form of that: no role anywhere in the synthesized app may assume a role or
    deploy infrastructure outside this account — the ADR-0009 sandbox role being the single
    documented exception, and it is itself part of forge's deployment, never a product's.
    """
    # Synthesized WITH a sandbox account, so the one documented `sts:AssumeRole` exception is
    # live in the template rather than absent — a test that never sees an AssumeRole statement
    # cannot prove it would reject the wrong one.
    deployment = Deployment(
        _app(
            appName="agent-forge",
            stage="dev",
            harnesses="claude,codex,kiro",
            sandboxAccount="111122223333",
        )
    )
    forbidden_prefixes = (
        "cloudformation:",
        "codedeploy:",
        "codepipeline:",
        "ecs:",
        "eks:",
        "elasticbeanstalk:",
        "apprunner:",
        "organizations:",
    )
    offenders: list[tuple[str, str, str]] = []
    for stack in deployment.stacks.values():
        template = Template.from_stack(stack)
        for resource_type in ("AWS::IAM::Policy", "AWS::IAM::Role", "AWS::IAM::ManagedPolicy"):
            for logical_id, resource in template.find_resources(resource_type).items():
                properties = resource["Properties"]
                documents = []
                if "PolicyDocument" in properties:
                    documents.append(properties["PolicyDocument"])
                for inline in properties.get("Policies", []) or []:
                    documents.append(inline["PolicyDocument"])
                for document in documents:
                    for statement in document.get("Statement", []):
                        if statement.get("Effect") != "Allow":
                            continue
                        actions = statement.get("Action", [])
                        actions = actions if isinstance(actions, list) else [actions]
                        for action in actions:
                            if not isinstance(action, str):
                                continue
                            if action.startswith(forbidden_prefixes):
                                offenders.append((stack.stack_name, logical_id, action))
                            if action == "sts:AssumeRole":
                                # Only the documented sandbox-agent role (ADR-0009) may be
                                # assumable, and only from a harness runtime role.
                                resources = statement.get("Resource", [])
                                resources = (
                                    resources if isinstance(resources, list) else [resources]
                                )
                                for target in resources:
                                    rendered = json.dumps(target)
                                    if "sandbox-agent" not in rendered:
                                        offenders.append(
                                            (stack.stack_name, logical_id, f"AssumeRole {rendered}")
                                        )
    assert offenders == [], (
        "CONTRACT §0: forge must never be able to deploy or assume into a product account; "
        f"found {offenders}"
    )
    # The exception is present and is exactly the ADR-0009 sandbox role: the three harness
    # runtimes may assume it and nothing else.
    sandbox_grants = [
        logical_id
        for stack in deployment.stacks.values()
        for logical_id, resource in Template.from_stack(stack)
        .find_resources("AWS::IAM::Policy")
        .items()
        if "sandbox-agent" in json.dumps(resource["Properties"]["PolicyDocument"])
    ]
    assert len(sandbox_grants) == 3, (
        "expected exactly the three harness runtime roles to hold the sandbox AssumeRole; "
        f"got {sandbox_grants}"
    )


def test_the_platform_never_grants_itself_pull_request_merge_capability() -> None:
    """CONTRACT §0: forge never merges a PR.

    Mechanically, merge capability is a property of the GitHub credential, not of IAM — so the
    enforceable assertion here is that no source file calls GitHub's merge endpoints.
    """
    roots = (Path("container"), Path("lambdas"), Path("cli/forge_cli"))
    offenders = []
    for root in roots:
        for path in root.rglob("*.py"):
            text = path.read_text()
            for needle in ("/merge", "merge_method", "PUT /repos"):
                if needle in text:
                    offenders.append(f"{path}: {needle}")
    assert offenders == [], f"CONTRACT §0: nothing may merge a pull request; found {offenders}"


# ------------------------------------------------- MMDSv2 (M025) is a post-deploy script, not CDK


def test_runtimes_carry_no_mmds_custom_resource(runtime_template: Template) -> None:
    # Neither aws-cdk-lib nor the live CloudFormation schema exposes metadataConfiguration, and
    # UpdateAgentRuntime is a full-replacement update, so MMDSv2 is enforced by
    # scripts/require_mmdsv2.py after deploy rather than by a custom resource that would have
    # to mirror the whole runtime definition (first deploys, 2026-11-12).
    runtime_template.resource_count_is("Custom::AWS", 0)
    script = Path(__file__).resolve().parents[2] / "scripts" / "require_mmdsv2.py"
    assert script.exists()
    assert "requireMMDSV2" in script.read_text()


# ------------------------------------------------- opt-in VPC egress (M024, T001/T002/T006)


def test_runtimes_use_the_public_network_by_default(runtime_template: Template) -> None:
    for runtime in runtime_template.find_resources("AWS::BedrockAgentCore::Runtime").values():
        assert runtime["Properties"]["NetworkConfiguration"]["NetworkMode"] == "PUBLIC"
    runtime_template.resource_count_is("AWS::EC2::VPC", 0)


def test_vpc_egress_puts_every_runtime_in_a_private_subnet_with_https_only_egress() -> None:
    deployment = Deployment(
        _app(appName="agent-forge", stage="dev", harnesses="claude,codex", vpcEgress="true")
    )
    template = Template.from_stack(deployment.runtime)
    template.resource_count_is("AWS::EC2::VPC", 1)
    template.resource_count_is("AWS::EC2::NatGateway", 1)
    template.resource_count_is("AWS::EC2::FlowLog", 1)
    for runtime in template.find_resources("AWS::BedrockAgentCore::Runtime").values():
        assert runtime["Properties"]["NetworkConfiguration"]["NetworkMode"] == "VPC"
    # The runtime security group permits exactly one egress rule: TCP/443 to anywhere.
    runtime_sg = next(
        sg
        for sg in template.find_resources("AWS::EC2::SecurityGroup").values()
        if sg["Properties"].get("GroupName") == "agent-forge-dev-runtime-egress"
    )
    egress = runtime_sg["Properties"]["SecurityGroupEgress"]
    assert len(egress) == 1
    assert (egress[0]["IpProtocol"], egress[0]["FromPort"], egress[0]["ToPort"]) == (
        "tcp",
        443,
        443,
    )
    # AWS requires ECR (api+dkr), S3 and Logs endpoints for VPC-mode container agents.
    services = {
        str(ep["Properties"]["ServiceName"])
        for ep in template.find_resources("AWS::EC2::VPCEndpoint").values()
    }
    for needle in ("ecr.api", "ecr.dkr", "logs", "s3", "dynamodb", "secretsmanager", "sts"):
        assert any(needle in s for s in services), f"missing {needle} endpoint: {services}"


# ------------------------------------------------- opt-in audit trail (M032, T001/T020)


def test_no_audit_stack_by_default(deployment: Deployment) -> None:
    assert deployment.audit is None


def test_audit_trail_logs_data_events_on_both_job_stores_and_alarms_on_credential_use() -> None:
    deployment = Deployment(
        _app(appName="agent-forge", stage="dev", harnesses="claude", auditTrail="true")
    )
    assert deployment.audit is not None
    template = Template.from_stack(deployment.audit)
    trail = next(iter(template.find_resources("AWS::CloudTrail::Trail").values()))["Properties"]
    # A trail carries EventSelectors OR AdvancedEventSelectors, never both.
    assert "EventSelectors" not in trail
    names = {s["Name"] for s in trail["AdvancedEventSelectors"]}
    assert names == {"management-events", "artifact-object-events", "jobs-table-data-events"}
    assert trail["EnableLogFileValidation"] is True
    assert "CloudWatchLogsLogGroupArn" in trail
    # Two alarms (git-secret read rate by runtime roles; sandbox-role assumption), both wired
    # to the stage notifications topic.
    template.resource_count_is("AWS::CloudWatch::Alarm", 2)
    template.resource_count_is("AWS::Logs::MetricFilter", 2)
    for alarm in template.find_resources("AWS::CloudWatch::Alarm").values():
        assert alarm["Properties"]["AlarmActions"], "alarm has no action"
    # Trail bucket keeps the artifacts-bucket posture (invariant 6).
    bucket = next(iter(template.find_resources("AWS::S3::Bucket").values()))["Properties"]
    assert bucket["PublicAccessBlockConfiguration"]["BlockPublicAcls"] is True
    assert bucket["VersioningConfiguration"] == {"Status": "Enabled"}
    # The Trail L2 leaves the KMS key policy to the caller; without a CloudTrail grant the
    # live CreateTrail fails ("Insufficient permissions to access S3 bucket", 2026-11-13).
    key = next(iter(template.find_resources("AWS::KMS::Key").values()))["Properties"]
    cloudtrail_actions = {
        action
        for statement in key["KeyPolicy"]["Statement"]
        if statement.get("Principal", {}).get("Service") == "cloudtrail.amazonaws.com"
        for action in (
            [statement["Action"]] if isinstance(statement["Action"], str) else statement["Action"]
        )
    }
    assert {"kms:GenerateDataKey*", "kms:DescribeKey"} <= cloudtrail_actions
    # The git-secret read alarm is a presence check since M019: any read by a runtime role.
    git_alarm = next(
        a["Properties"]
        for a in template.find_resources("AWS::CloudWatch::Alarm").values()
        if "git-secret" in a["Properties"]["AlarmName"]
    )
    assert git_alarm["Threshold"] == 0


def test_audit_table_data_events_can_be_dropped_for_accounts_that_refuse_them() -> None:
    # Observed 2026-11-13: CreateTrail answered "The AWS::DynamoDB::Table data resource type is
    # not supported" in one account/region. The flag keeps the trail deployable there.
    deployment = Deployment(
        _app(
            appName="agent-forge",
            stage="dev",
            harnesses="claude",
            auditTrail="true",
            auditTableEvents="false",
        )
    )
    assert deployment.audit is not None
    template = Template.from_stack(deployment.audit)
    trail = next(iter(template.find_resources("AWS::CloudTrail::Trail").values()))["Properties"]
    names = {s["Name"] for s in trail["AdvancedEventSelectors"]}
    assert names == {"management-events", "artifact-object-events"}
