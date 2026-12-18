# SPDX-License-Identifier: MIT-0
"""Control plane: who may talk to the platform, and the only door they may talk through.

Everything a human or CI job can do to a job record goes through this stack, so it owns the HTTP
front door (API Gateway HTTP API with IAM authorization on every route — security invariant 3)
and three narrowly-scoped Lambdas.

There is no identity provider here, and that is the point. A caller already needs AWS credentials
to read the docs/CONTRACT.md §1 discovery parameters, so those same credentials — in practice
from IAM Identity Center — are what SigV4-authorize the API (§6). Authorization is therefore
ordinary IAM policy that composes with permission sets, and this stack manages no users, no
passwords, and no token store. What it does publish is a managed policy spelling out the whole
entitlement, for an administrator to attach.

The read/submit/cancel split exists for IAM, not for code: all three functions run the same
``lambdas/api`` bundle, but a read request can only ever reach a role that cannot write, and a
cancel request can only ever reach a role that can neither create jobs nor invoke the dispatcher.
That containment is impossible with one function, and cheap with three.
"""

from __future__ import annotations

import json
from typing import Any

import aws_cdk as cdk
import jsii
from aws_cdk import aws_apigateway as apigw
from aws_cdk import aws_apigatewayv2 as apigwv2
from aws_cdk import aws_apigatewayv2_authorizers as authorizers
from aws_cdk import aws_apigatewayv2_integrations as integrations
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_lambda_event_sources as event_sources
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_sns as sns
from aws_cdk import aws_ssm as ssm
from constructs import Construct

from infra.bundling import python_lambda_code
from infra.config import HARNESS_DEFAULTS, SUPPORTED_HARNESSES, ForgeConfig

# The GSIs the read Lambda is allowed to query. Named explicitly rather than `index/*` so adding
# a future index does not silently widen the API's read surface (docs/CONTRACT.md §2).
QUERYABLE_INDEXES: tuple[str, ...] = ("gsi1", "gsi2")

# Artifacts live under `jobs/<jobId>/` (docs/CONTRACT.md §3); the API never reads the session or
# dependency-cache prefixes, so its grant stops at this one.
JOB_ARTIFACT_PREFIX = "jobs/*"

# Per-stage request ceiling. HTTP APIs have no usage plans, so this stage-level throttle is the
# only backpressure between the internet and the jobs table.
API_RATE_LIMIT = 50
API_BURST_LIMIT = 100

# The webhook route is the one unauthenticated entry; throttle it well below the stage so a
# flood of deliveries cannot crowd out authenticated calls or hammer Secrets Manager (T010).
WEBHOOK_RATE_LIMIT = 5
WEBHOOK_BURST_LIMIT = 10

# CloudWatch Logs only accepts this discrete set of retention periods.
_RETENTION_BY_DAYS: tuple[tuple[int, logs.RetentionDays], ...] = (
    (1, logs.RetentionDays.ONE_DAY),
    (3, logs.RetentionDays.THREE_DAYS),
    (5, logs.RetentionDays.FIVE_DAYS),
    (7, logs.RetentionDays.ONE_WEEK),
    (14, logs.RetentionDays.TWO_WEEKS),
    (30, logs.RetentionDays.ONE_MONTH),
    (60, logs.RetentionDays.TWO_MONTHS),
    (90, logs.RetentionDays.THREE_MONTHS),
    (120, logs.RetentionDays.FOUR_MONTHS),
    (150, logs.RetentionDays.FIVE_MONTHS),
    (180, logs.RetentionDays.SIX_MONTHS),
    (365, logs.RetentionDays.ONE_YEAR),
    (400, logs.RetentionDays.THIRTEEN_MONTHS),
    (545, logs.RetentionDays.EIGHTEEN_MONTHS),
    (731, logs.RetentionDays.TWO_YEARS),
    (1827, logs.RetentionDays.FIVE_YEARS),
    (3653, logs.RetentionDays.TEN_YEARS),
)


def log_retention(days: int) -> logs.RetentionDays:
    """Round ``days`` up to a retention period CloudWatch accepts.

    Never returns ``INFINITE``: security invariant 7 requires every log group to expire.
    """
    for threshold, retention in _RETENTION_BY_DAYS:
        if days <= threshold:
            return retention
    return _RETENTION_BY_DAYS[-1][1]


class ApiStack(cdk.Stack):
    """HTTP API with IAM authorization, the job API Lambdas, and the stage's user policy."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        config: ForgeConfig,
        jobs_table: dynamodb.ITable,
        artifacts_bucket: s3.IBucket,
        data_key: kms.IKey,
        dispatcher_function: lambda_.IFunction,
        # Plain ARN strings, not ISecret objects, and deliberately so: calling a `grant_*`
        # helper on a CMK-encrypted secret writes a statement into the secret's and the key's
        # resource policies, which live in SecretsStack and would close a dependency cycle
        # against this stack. Strings make that mistake impossible to make by accident.
        harness_secret_arns: dict[str, str] | None = None,
        # Same string-only discipline for the git secret and its CMK: the submit/read functions
        # read it for the §6.1 guard and GET /prs, the webhook function for §6.2.
        git_secret_arn: str = "",
        webhook_secret_arn: str = "",
        secrets_key_arn: str = "",
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config
        self.jobs_table = jobs_table
        self.artifacts_bucket = artifacts_bucket
        self.data_key = data_key
        self.dispatcher_function = dispatcher_function
        self.harness_secret_arns = {k: v for k, v in (harness_secret_arns or {}).items() if v}
        self.git_secret_arn = git_secret_arn
        self.webhook_secret_arn = webhook_secret_arn
        self.secrets_key_arn = secrets_key_arn

        is_prod = config.stage == "prod"

        # Log group names are literals, which keeps the CMK grant below free of any reference
        # back into this stack (the key lives in the storage stack).
        self._access_log_group_name = (
            f"/aws/vendedlogs/apigateway/{config.resource_name('api-access')}"
        )
        self._lambda_log_group_names = {
            role: f"/aws/lambda/{config.resource_name(f'api-{role}')}"
            for role in ("read", "submit", "cancel", "webhook", "notifier", "reaper")
        }
        self._allow_logs_service_to_use_key(
            [self._access_log_group_name, *self._lambda_log_group_names.values()]
        )

        self.access_log_group = self._build_access_log_group(is_prod)
        self.notifications_topic = self._build_notifications_topic()

        # Shared bundle: the same handler module serves every route, so one asset is staged and
        # the functions reference it with different roles (and the webhook with a different
        # handler module).
        code = _api_bundle()
        self.read_function = self._build_function("ReadFunction", "read", code)
        self.submit_function = self._build_function("SubmitFunction", "submit", code)
        self.cancel_function = self._build_function("CancelFunction", "cancel", code)
        self.webhook_function = self._build_function(
            "WebhookFunction", "webhook", code, handler="webhook_handler.lambda_handler"
        )
        self.notifier_function = self._build_notifier()
        self.reaper_function = self._build_reaper()
        self._grant_read()
        self._grant_submit()
        self._grant_cancel()
        self._grant_webhook()

        self.api, self.stage = self._build_api()
        self._add_routes()
        self._throttle_webhook_route()

        self.user_policy = self._build_user_policy()

        self._publish_discovery_parameters()
        self._outputs()

    # ----------------------------------------------------------------- observability

    def _build_access_log_group(self, is_prod: bool) -> logs.LogGroup:
        """Access logs for the HTTP API: KMS-encrypted, finite retention (invariant 7)."""
        return logs.LogGroup(
            self,
            "ApiAccessLogs",
            # `/aws/vendedlogs/` is the prefix API Gateway may write to without extra setup.
            log_group_name=self._access_log_group_name,
            retention=log_retention(self.config.log_retention_days),
            encryption_key=self.data_key,
            removal_policy=cdk.RemovalPolicy.RETAIN if is_prod else cdk.RemovalPolicy.DESTROY,
        )

    def _allow_logs_service_to_use_key(self, log_group_names: list[str]) -> None:
        """Let CloudWatch Logs encrypt with the shared CMK, for these log groups only.

        A CMK-encrypted log group is rejected at creation unless the key policy already allows
        the regional logs principal, and CDK does not add that statement for us. The ARNs are
        built from the key's own stack so the statement — which lands in whichever stack owns the
        key — introduces no dependency back onto this stack.
        """
        key_stack = cdk.Stack.of(self.data_key)
        log_group_arns = [
            key_stack.format_arn(
                service="logs",
                resource="log-group",
                resource_name=f"{name}:*",
                arn_format=cdk.ArnFormat.COLON_RESOURCE_NAME,
            )
            for name in log_group_names
        ]
        self.data_key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AllowApiLogEncryption",
                principals=[iam.ServicePrincipal(f"logs.{key_stack.region}.amazonaws.com")],
                actions=[
                    "kms:Encrypt*",
                    "kms:Decrypt*",
                    "kms:ReEncrypt*",
                    "kms:GenerateDataKey*",
                    "kms:Describe*",
                ],
                resources=["*"],  # A key policy's resource is always the key it is attached to.
                conditions={"ArnLike": {"kms:EncryptionContext:aws:logs:arn": log_group_arns}},
            ),
            allow_no_op=True,
        )

    def _build_notifications_topic(self) -> sns.Topic:
        """The per-stage notification topic (docs/CONTRACT.md §6.3).

        Encrypted with the shared data key; the key policy grants the SNS service principal
        use of it, because SNS must decrypt to deliver to subscribers.
        """
        key_stack = cdk.Stack.of(self.data_key)
        self.data_key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AllowSnsUseForNotifications",
                principals=[iam.ServicePrincipal("sns.amazonaws.com")],
                actions=["kms:Decrypt", "kms:GenerateDataKey*"],
                resources=["*"],
                conditions={"StringEquals": {"aws:SourceAccount": key_stack.account}},
            ),
            allow_no_op=True,
        )
        return sns.Topic(
            self,
            "NotificationsTopic",
            topic_name=self.config.resource_name("notifications"),
            display_name=f"{self.config.app_name} {self.config.stage} job notifications",
            master_key=self.data_key,
        )

    # ------------------------------------------------------------------- compute

    def _build_function(
        self,
        construct_id: str,
        role: str,
        code: lambda_.Code,
        *,
        handler: str = "handler.lambda_handler",
    ) -> lambda_.Function:
        """One API Lambda. ``role`` selects which routes reach it and nothing else."""
        return lambda_.Function(
            self,
            construct_id,
            function_name=self.config.resource_name(f"api-{role}"),
            runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.ARM_64,
            handler=handler,
            code=code,
            memory_size=512,
            timeout=cdk.Duration.seconds(15),
            environment=self._function_environment(role),
            tracing=lambda_.Tracing.ACTIVE,
            log_group=logs.LogGroup(
                self,
                f"{construct_id}Logs",
                log_group_name=self._lambda_log_group_names[role],
                retention=log_retention(self.config.log_retention_days),
                encryption_key=self.data_key,
                removal_policy=cdk.RemovalPolicy.DESTROY,
            ),
        )

    def _function_environment(self, role: str) -> dict[str, str]:
        env = {
            "FORGE_APP": self.config.app_name,
            "FORGE_STAGE": self.config.stage,
            "FORGE_ROLE": role,
            "FORGE_JOBS_TABLE": self.jobs_table.table_name,
            "FORGE_ARTIFACTS_BUCKET": self.artifacts_bucket.bucket_name,
            "FORGE_SUPPORTED_HARNESSES": ",".join(SUPPORTED_HARNESSES),
            "FORGE_HARNESSES": ",".join(self.config.harnesses),
            "FORGE_HARNESS_MODELS": json.dumps(
                {h: HARNESS_DEFAULTS[h]["default_model"] for h in SUPPORTED_HARNESSES},
                sort_keys=True,
            ),
            # ARNs only — the value is never needed here. Readiness comes from a tag
            # (docs/CONTRACT.md §9.3) so this internet-facing Lambda holds no GetSecretValue.
            "FORGE_HARNESS_SECRET_ARNS": json.dumps(self.harness_secret_arns, sort_keys=True),
            "FORGE_MAX_JOB_DURATION_SEC": str(self.config.max_job_duration_sec),
            # Stage spend policy (docs/CONTRACT.md §6): the default lands on submissions that
            # omit a cap so no job is ever unbounded; the ceiling bounds what any caller may
            # request. Enforced by the claude harness; recorded-but-advisory for codex/kiro.
            "FORGE_DEFAULT_MAX_BUDGET_USD": str(self.config.default_max_budget_usd),
            "FORGE_MAX_BUDGET_CEILING_USD": str(self.config.max_budget_ceiling_usd),
            "POWERTOOLS_SERVICE_NAME": f"{self.config.app_name}-api",
            "POWERTOOLS_METRICS_NAMESPACE": self.config.app_name,
            "POWERTOOLS_LOG_LEVEL": "INFO",
        }
        if role in ("submit", "read", "webhook") and self.config.allowed_repos:
            # The stage repository allowlist is enforced on both entry points that start jobs
            # (threat-model T018), and on GET /prs (read), the other route that reads GitHub
            # with the platform credential. Absent when unset, so the default is "no limit".
            env["FORGE_ALLOWED_REPOS"] = ",".join(self.config.allowed_repos)
        if role in ("submit", "read", "webhook") and self.git_secret_arn:
            # The §6.1 ambiguity guard (submit), GET /prs (read), and the §6.2 ingress
            # (webhook) all read GitHub with the platform credential.
            env["FORGE_GIT_SECRET_ARN"] = self.git_secret_arn
        if role in ("submit", "webhook"):
            env["FORGE_DISPATCHER_FUNCTION"] = self.dispatcher_function.function_name
        if role == "webhook":
            env["FORGE_NOTIFICATIONS_TOPIC_ARN"] = self.notifications_topic.topic_arn
            env["FORGE_WEBHOOK_LOOP_LIMIT"] = str(self.config.webhook_loop_limit)
            if self.webhook_secret_arn:
                # The HMAC secret lives in its own secret, read only by this function (T008).
                env["FORGE_WEBHOOK_SECRET_ARN"] = self.webhook_secret_arn
            env["FORGE_REVIEW_HARNESS"] = (
                "claude" if "claude" in self.config.harnesses else self.config.harnesses[0]
            )
        if role == "cancel":
            # Least knowledge: only the function that enforces cancel ownership learns who may
            # override it (docs/CONTRACT.md §6). Set even when empty so the handler's read is
            # uniform and "no admins" is an explicit value rather than a missing variable.
            env["FORGE_ADMIN_PRINCIPAL_PREFIXES"] = ",".join(self.config.admin_principals)
        return env

    # ----------------------------------------------------------------------- IAM

    def _grant_read(self) -> None:
        """Read path: the job record, the two documented indexes, and job artifacts."""
        self.read_function.add_to_role_policy(
            iam.PolicyStatement(
                sid="ReadJobRecords",
                # No Scan: listing fans out bounded Query calls across the status/repo indexes
                # (lambdas/api/repository.py), so the read role never needs it.
                actions=["dynamodb:GetItem", "dynamodb:Query"],
                resources=[
                    self.jobs_table.table_arn,
                    *(f"{self.jobs_table.table_arn}/index/{index}" for index in QUERYABLE_INDEXES),
                ],
            )
        )
        # Presigned artifact links on the job detail view. List is scoped by prefix condition so
        # the API cannot enumerate harness session state or dependency caches.
        self.read_function.add_to_role_policy(
            iam.PolicyStatement(
                sid="ReadJobArtifacts",
                actions=["s3:GetObject", "s3:GetObjectVersion"],
                resources=[self.artifacts_bucket.arn_for_objects(JOB_ARTIFACT_PREFIX)],
            )
        )
        self.read_function.add_to_role_policy(
            iam.PolicyStatement(
                sid="ListJobArtifacts",
                actions=["s3:ListBucket"],
                resources=[self.artifacts_bucket.bucket_arn],
                conditions={"StringLike": {"s3:prefix": [JOB_ARTIFACT_PREFIX]}},
            )
        )
        # Readiness for `GET /harnesses`: DescribeSecret ONLY, which returns metadata and tags
        # but never `SecretString`. There is intentionally no GetSecretValue here — see
        # docs/CONTRACT.md §9.3. The `-??????` form covers the random suffix Secrets Manager
        # appends, since a cross-stack reference may resolve to either spelling.
        if self.harness_secret_arns:
            self.read_function.add_to_role_policy(
                iam.PolicyStatement(
                    sid="DescribeHarnessSecretsForReadiness",
                    actions=["secretsmanager:DescribeSecret"],
                    resources=[
                        arn
                        for base in sorted(self.harness_secret_arns.values())
                        for arn in (base, f"{base}-??????")
                    ],
                )
            )

        self.data_key.grant_decrypt(self.read_function)
        self._grant_git_secret_read(self.read_function, "GetPrs")

    def _grant_submit(self) -> None:
        """Submit path: create the job record, then hand it to the dispatcher."""
        self.submit_function.add_to_role_policy(
            iam.PolicyStatement(
                sid="WriteJobRecords",
                # No Scan. PutItem/UpdateItem cover the META+event transaction and the
                # dispatch-failure rollback; Query on gsi2 serves the §6.1 candidate listing.
                actions=["dynamodb:PutItem", "dynamodb:UpdateItem"],
                resources=[self.jobs_table.table_arn],
            )
        )
        self.submit_function.add_to_role_policy(
            iam.PolicyStatement(
                sid="ReadRepoIndexForAmbiguityGuard",
                actions=["dynamodb:Query"],
                resources=[f"{self.jobs_table.table_arn}/index/gsi2"],
            )
        )
        self.dispatcher_function.grant_invoke(self.submit_function)
        self.data_key.grant_encrypt_decrypt(self.submit_function)
        self._grant_git_secret_read(self.submit_function, "AmbiguityGuard")

    def _grant_webhook(self) -> None:
        """Webhook ingress (§6.2): job creation, bookkeeping items, the git secret, SNS.

        Its own role on purpose — this is the one function reachable without IAM auth, so it
        holds no artifact access and no harness-secret access at all.
        """
        self.webhook_function.add_to_role_policy(
            iam.PolicyStatement(
                sid="WriteJobsAndMarkers",
                actions=["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:GetItem"],
                resources=[self.jobs_table.table_arn],
            )
        )
        self.webhook_function.add_to_role_policy(
            iam.PolicyStatement(
                sid="ReadRepoIndexForResumeRouting",
                actions=["dynamodb:Query"],
                resources=[f"{self.jobs_table.table_arn}/index/gsi2"],
            )
        )
        self.dispatcher_function.grant_invoke(self.webhook_function)
        self.notifications_topic.grant_publish(self.webhook_function)
        self.data_key.grant_encrypt_decrypt(self.webhook_function)
        self._grant_git_secret_read(self.webhook_function, "WebhookIngress")
        if self.webhook_secret_arn:
            # The HMAC secret is its own secret, read by this function alone (T008). The CMK
            # decrypt is already granted by _grant_git_secret_read (same secrets key).
            self.webhook_function.add_to_role_policy(
                iam.PolicyStatement(
                    sid="ReadWebhookSecret",
                    actions=["secretsmanager:GetSecretValue"],
                    resources=[self.webhook_secret_arn, f"{self.webhook_secret_arn}-??????"],
                )
            )

    def _grant_git_secret_read(self, function: lambda_.Function, sid_suffix: str) -> None:
        """GetSecretValue on the git secret plus Decrypt on its CMK, as identity statements.

        Identity-only with plain ARN strings for the same cycle-avoidance reason the harness
        secrets are passed as strings. This is a deliberate widening relative to the harness
        secrets' Describe-only posture, documented at §6/§6.1/§6.2: these functions cannot ask
        GitHub anything without the credential.
        """
        if not self.git_secret_arn:
            return
        function.add_to_role_policy(
            iam.PolicyStatement(
                sid=f"ReadGitSecretFor{sid_suffix}",
                actions=["secretsmanager:GetSecretValue"],
                resources=[self.git_secret_arn, f"{self.git_secret_arn}-??????"],
            )
        )
        if self.secrets_key_arn:
            function.add_to_role_policy(
                iam.PolicyStatement(
                    sid=f"DecryptGitSecretFor{sid_suffix}",
                    actions=["kms:Decrypt"],
                    resources=[self.secrets_key_arn],
                )
            )

    def _build_notifier(self) -> lambda_.Function:
        """Terminal-state notifications off the jobs-table stream (§6.3)."""
        function = lambda_.Function(
            self,
            "NotifierFunction",
            function_name=self.config.resource_name("api-notifier"),
            runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.ARM_64,
            handler="handler.lambda_handler",
            code=python_lambda_code("lambdas/notifier"),
            memory_size=256,
            timeout=cdk.Duration.seconds(30),
            environment={
                "FORGE_NOTIFICATIONS_TOPIC_ARN": self.notifications_topic.topic_arn,
            },
            log_group=logs.LogGroup(
                self,
                "NotifierFunctionLogs",
                log_group_name=self._lambda_log_group_names["notifier"],
                retention=log_retention(self.config.log_retention_days),
                encryption_key=self.data_key,
                removal_policy=cdk.RemovalPolicy.DESTROY,
            ),
        )
        function.add_event_source(
            event_sources.DynamoEventSource(
                self.jobs_table,  # type: ignore[arg-type]
                starting_position=lambda_.StartingPosition.LATEST,
                batch_size=10,
                retry_attempts=2,
                # META items only: event rows outnumber METAs ~100:1 and none of them can be a
                # status transition.
                filters=[
                    lambda_.FilterCriteria.filter(
                        {"dynamodb": {"Keys": {"sk": {"S": lambda_.FilterRule.is_equal("META")}}}}
                    )
                ],
            )
        )
        self.notifications_topic.grant_publish(function)
        self.data_key.grant_encrypt_decrypt(function)
        return function

    def _build_reaper(self) -> lambda_.Function:
        """Scheduled reaper for orphaned RUNNING jobs (threat-model T021).

        A container whose session AgentCore reclaimed, or that was SIGTERM'd mid-job, leaves its
        job in RUNNING forever. This function runs on a fixed schedule, lists STATUS#RUNNING, and
        times out anything silent past the stage ceiling plus a grace window — conditionally, so
        a container that finishes concurrently always wins.
        """
        function = lambda_.Function(
            self,
            "ReaperFunction",
            function_name=self.config.resource_name("api-reaper"),
            runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.ARM_64,
            handler="handler.lambda_handler",
            code=python_lambda_code("lambdas/reaper"),
            memory_size=256,
            timeout=cdk.Duration.seconds(60),
            environment={
                "FORGE_JOBS_TABLE": self.jobs_table.table_name,
                "FORGE_MAX_JOB_DURATION_SEC": str(self.config.max_job_duration_sec),
            },
            log_group=logs.LogGroup(
                self,
                "ReaperFunctionLogs",
                log_group_name=self._lambda_log_group_names["reaper"],
                retention=log_retention(self.config.log_retention_days),
                encryption_key=self.data_key,
                removal_policy=cdk.RemovalPolicy.DESTROY,
            ),
        )
        function.add_to_role_policy(
            iam.PolicyStatement(
                sid="ListRunningJobs",
                actions=["dynamodb:Query"],
                resources=[f"{self.jobs_table.table_arn}/index/gsi1"],
            )
        )
        function.add_to_role_policy(
            iam.PolicyStatement(
                sid="TimeOutOrphanedJobs",
                # UpdateItem only, and the handler's condition is `status = RUNNING`, so the
                # reaper can never overwrite a terminal status or forge a record.
                actions=["dynamodb:UpdateItem"],
                resources=[self.jobs_table.table_arn],
            )
        )
        self.data_key.grant_encrypt_decrypt(function)
        # Fixed cadence. The grace window, not the period, is what prevents racing a live job,
        # so a coarse schedule is fine and keeps the invoke cost negligible.
        events.Rule(
            self,
            "ReaperSchedule",
            rule_name=self.config.resource_name("reaper-schedule"),
            schedule=events.Schedule.rate(cdk.Duration.minutes(10)),
            targets=[targets.LambdaFunction(function)],
        )
        return function

    def _grant_cancel(self) -> None:
        """Cancel path: UpdateItem only.

        Both writes a cancel makes — the status transition on the META item and the
        ``CANCEL_REQUESTED`` event — are upserts, so this role never needs PutItem and therefore
        cannot forge a job record.
        """
        self.cancel_function.add_to_role_policy(
            iam.PolicyStatement(
                sid="UpdateJobStatus",
                actions=["dynamodb:UpdateItem"],
                resources=[self.jobs_table.table_arn],
            )
        )
        self.data_key.grant_encrypt_decrypt(self.cancel_function)

    # ------------------------------------------------------------------ http api

    def _build_api(self) -> tuple[apigwv2.HttpApi, apigwv2.HttpStage]:
        """The front door: SigV4 on every route, and no CORS at all (docs/CONTRACT.md §6).

        There is deliberately no ``cors_preflight``. No browser reaches this API: the dashboard
        is served from localhost and forwards through a server-side SigV4 signing proxy (§8), so
        every request already arrives from a non-browser caller. A CORS configuration here could
        only widen which page is allowed to drive that proxy's credentials.
        """
        api = apigwv2.HttpApi(
            self,
            "HttpApi",
            api_name=self.config.resource_name("api"),
            description=f"{self.config.app_name} {self.config.stage} job control plane",
            # Every route inherits IAM authorization, including one added later by someone who
            # never thought about auth: authorized by default rather than open by default
            # (invariant 3). `HttpIamAuthorizer` takes no arguments because there is nothing to
            # configure — the trust decision lives entirely in the caller's own IAM policy.
            default_authorizer=authorizers.HttpIamAuthorizer(),
            # The default stage cannot carry access log or throttle settings, so it is declared
            # explicitly below.
            create_default_stage=False,
        )

        stage = apigwv2.HttpStage(
            self,
            "DefaultStage",
            http_api=api,
            auto_deploy=True,
            description=f"{self.config.stage} stage",
            detailed_metrics_enabled=True,
            throttle=apigwv2.ThrottleSettings(
                rate_limit=API_RATE_LIMIT, burst_limit=API_BURST_LIMIT
            ),
            access_log_settings=_AccessLogSettings(
                destination=apigwv2.LogGroupLogDestination(self.access_log_group),
                log_format=_ACCESS_LOG_FORMAT,
            ),
        )
        return api, stage

    def _add_routes(self) -> None:
        """Wire docs/CONTRACT.md §6 to the least-privileged function that can serve it."""
        read = integrations.HttpLambdaIntegration("ReadIntegration", self.read_function)
        submit = integrations.HttpLambdaIntegration("SubmitIntegration", self.submit_function)
        cancel = integrations.HttpLambdaIntegration("CancelIntegration", self.cancel_function)

        routes: tuple[tuple[str, apigwv2.HttpMethod, apigwv2.HttpRouteIntegration], ...] = (
            ("/jobs", apigwv2.HttpMethod.POST, submit),
            ("/jobs", apigwv2.HttpMethod.GET, read),
            ("/jobs/{jobId}", apigwv2.HttpMethod.GET, read),
            ("/jobs/{jobId}/events", apigwv2.HttpMethod.GET, read),
            ("/jobs/{jobId}/cancel", apigwv2.HttpMethod.POST, cancel),
            ("/harnesses", apigwv2.HttpMethod.GET, read),
            ("/config", apigwv2.HttpMethod.GET, read),
            ("/prs", apigwv2.HttpMethod.GET, read),
        )
        for path, method, integration in routes:
            self.api.add_routes(path=path, methods=[method], integration=integration)

        # The ONE route without IAM authorization (§6.2): GitHub cannot SigV4-sign. The explicit
        # none-authorizer overrides the API default; authentication is the HMAC signature the
        # webhook function verifies against the provisioned webhookSecret, failing closed.
        self.webhook_routes = self.api.add_routes(
            path="/webhooks/github",
            methods=[apigwv2.HttpMethod.POST],
            integration=integrations.HttpLambdaIntegration(
                "WebhookIntegration", self.webhook_function
            ),
            authorizer=apigwv2.HttpNoneAuthorizer(),
        )

    def _throttle_webhook_route(self) -> None:
        """Throttle POST /webhooks/github below the stage ceiling (threat-model T010).

        HTTP APIs have no usage plans, so route-level throttling is set through the L1 stage's
        ``RouteSettings``, keyed by the route key. The stage-wide default still applies to every
        other route; this only tightens the one unauthenticated entry.
        """
        cfn_stage = self.stage.node.default_child
        assert isinstance(cfn_stage, apigwv2.CfnStage)  # nosec B101 - the L2 always builds one
        # Per-route settings are validated against EXISTING routes when the stage is created,
        # so on a fresh deploy the stage must be created after the webhook route — otherwise
        # API Gateway answers "Unable to find Route by key POST /webhooks/github" and the stack
        # rolls back (first deploy, 2026-11-12). On an update the route already exists, which
        # is why synth and an in-place update never showed it.
        for route in self.webhook_routes:
            cfn_stage.node.add_dependency(route)
        # Raw override with CloudFormation-cased keys: assigning RouteSettingsProperty objects
        # through the setter renders camelCase keys the service rejects, so set the property
        # verbatim. The route key carries no dots, so it is a single override path segment.
        cfn_stage.add_property_override(
            "RouteSettings",
            {
                "POST /webhooks/github": {
                    "ThrottlingRateLimit": WEBHOOK_RATE_LIMIT,
                    "ThrottlingBurstLimit": WEBHOOK_BURST_LIMIT,
                }
            },
        )

    # ------------------------------------------------------------ user entitlement

    def _build_user_policy(self) -> iam.ManagedPolicy:
        """The entitlement to use this stage, expressed as a policy an admin can attach.

        Since authorization is SigV4 (docs/CONTRACT.md §6), "may use agent-forge ``<stage>``" is
        not a user record anywhere — it is exactly two IAM grants: invoke this API, and read this
        stage's discovery parameters so the CLI can find it. Publishing them as a managed policy
        means an administrator attaches one ARN to an Identity Center permission set instead of
        hand-copying statements, and that the entitlement is versioned with the stage that
        defines it.

        Attached to nothing here, on purpose. Attaching it would require this stack to hold
        ``iam:AttachRolePolicy`` and would turn "who may use the platform" into a CDK diff.
        """
        return iam.ManagedPolicy(
            self,
            "UserPolicy",
            managed_policy_name=self.config.resource_name("user-access"),
            description=(
                f"Invoke the {self.config.app_name} {self.config.stage} job API and read its "
                "discovery parameters"
            ),
            statements=[
                iam.PolicyStatement(
                    sid="InvokeJobApi",
                    actions=["execute-api:Invoke"],
                    # With no arguments this is `<apiId>/*/*/*` — every stage, method and path
                    # of THIS api and no other api in the account.
                    resources=[self.api.arn_for_execute_api()],
                ),
                iam.PolicyStatement(
                    sid="ReadDiscoveryParameters",
                    # Both spellings: a single `GetParameter` is what the CLI uses for one
                    # lookup, `GetParameters` for the batch read of the whole §1 set.
                    actions=["ssm:GetParameter", "ssm:GetParameters"],
                    resources=[self._discovery_parameter_arn()],
                ),
                iam.PolicyStatement(
                    sid="SubscribeToNotifications",
                    # `forge run --notify` subscribes the caller's target to the stage topic
                    # with a per-job filter policy (§6.3).
                    actions=["sns:Subscribe", "sns:GetTopicAttributes"],
                    resources=[self.notifications_topic.topic_arn],
                    # Confirmation-gated channels only: block sms/sqs/lambda/application/
                    # firehose, which are not `forge run --notify` targets and would be odd
                    # exfiltration sinks for job summaries (threat-model T024). A deployer who
                    # needs programmatic fan-out can widen this managed policy.
                    conditions={
                        "StringEquals": {"sns:Protocol": ["email", "email-json", "https"]},
                    },
                ),
            ],
        )

    def _discovery_parameter_arn(self) -> str:
        """Every parameter under this stage's prefix, and nothing from another stage."""
        return self.format_arn(
            service="ssm",
            resource="parameter",
            # `ssm_path` is absolute, the ARN's resource segment is not, and `parameter//...`
            # would match nothing while looking correct.
            resource_name=self.config.ssm_path("*").lstrip("/"),
            arn_format=cdk.ArnFormat.SLASH_RESOURCE_NAME,
        )

    # --------------------------------------------------------------- discovery

    @property
    def api_url(self) -> str:
        """Base URL of the API, without the trailing slash API Gateway appends."""
        return f"https://{self.api.api_id}.execute-api.{self.region}.{self.url_suffix}"

    def _publish_discovery_parameters(self) -> None:
        """Publish wiring to SSM so the CLI and dashboard discover it (docs/CONTRACT.md §1)."""
        ssm.StringParameter(
            self,
            "ApiUrlParam",
            parameter_name=self.config.ssm_path("api-url"),
            string_value=self.api_url,
            description="Base URL of the agent-forge job API",
        )
        ssm.StringParameter(
            self,
            "UserPolicyArnParam",
            parameter_name=self.config.ssm_path("user-policy-arn"),
            string_value=self.user_policy.managed_policy_arn,
            description="Managed IAM policy granting a human the right to use this stage",
        )
        ssm.StringParameter(
            self,
            "NotificationsTopicArnParam",
            parameter_name=self.config.ssm_path("notifications-topic-arn"),
            string_value=self.notifications_topic.topic_arn,
            description="SNS topic publishing job and review notifications (§6.3)",
        )
        ssm.StringParameter(
            self,
            "WebhookUrlParam",
            parameter_name=self.config.ssm_path("webhook-url"),
            string_value=f"{self.api_url}/webhooks/github",
            description="GitHub webhook ingress URL (§6.2) — point the repo/App webhook here",
        )

    def _outputs(self) -> None:
        cdk.CfnOutput(self, "ApiUrl", value=self.api_url, description="Job API base URL")
        cdk.CfnOutput(
            self,
            "UserPolicyArn",
            value=self.user_policy.managed_policy_arn,
            description="Attach this managed policy to grant a human access to this stage",
        )


@jsii.implements(apigwv2.IAccessLogSettings)
class _AccessLogSettings:
    """Adapter for ``HttpStage(access_log_settings=...)``.

    ``IAccessLogSettings`` is a behavioural jsii interface, not a struct, so there is no
    generated Python class to instantiate and a plain dict is rejected at the jsii boundary.
    """

    def __init__(
        self, *, destination: apigwv2.IAccessLogDestination, log_format: apigw.AccessLogFormat
    ) -> None:
        self._destination = destination
        self._format = log_format

    @property
    def destination(self) -> apigwv2.IAccessLogDestination:
        return self._destination

    @property
    def format(self) -> apigw.AccessLogFormat:
        return self._format


def _api_bundle() -> lambda_.Code:
    """Package ``lambdas/api`` with its pinned dependencies.

    Delegates to the shared helper, which bundles with the host's pip when it can and only
    falls back to Docker when it cannot — so ``cdk synth``, template assertions, and CI do not
    require a running Docker daemon. See ``infra/bundling.py`` for why that matters.
    """
    return python_lambda_code("lambdas/api")


# JSON access logs: one object per request, with the signed caller's principal ARN so an action
# on a job record can always be traced back to an identity. `$context.identity.userArn` is only
# populated for routes using IAM authorization, which here is all of them.
_ACCESS_LOG_FORMAT = apigw.AccessLogFormat.custom(
    json.dumps(
        {
            "requestId": "$context.requestId",
            "requestTime": "$context.requestTime",
            "httpMethod": "$context.httpMethod",
            "routeKey": "$context.routeKey",
            "path": "$context.path",
            "status": "$context.status",
            "protocol": "$context.protocol",
            "responseLatency": "$context.responseLatency",
            "responseLength": "$context.responseLength",
            "sourceIp": "$context.identity.sourceIp",
            "userAgent": "$context.identity.userAgent",
            "principal": "$context.identity.userArn",
            "integrationError": "$context.integrationErrorMessage",
        }
    )
)
