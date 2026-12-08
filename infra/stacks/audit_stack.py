# SPDX-License-Identifier: MIT-0
"""Opt-in audit plane: CloudTrail data events on the job stores, plus alarms on credential use
from inside the harness microVMs (threat-model M032; T001, T003, T012, T020).

Why opt-in (``-c auditTrail=true``): management events are free on a first trail but DATA
events on DynamoDB and S3 are billed per event, and a busy stage writes ~100 event items per
job. The sample must not impose that cost by default; a deployer running agents on confidential
repositories should turn it on.

What it gives you once on:

* Every ``GetSecretValue`` on the git secret, every ``sts:AssumeRole`` into the sandbox, every
  write to the jobs table and every read of ``jobs/*`` is a CloudTrail record carrying the
  calling role and — for the runtimes — the session that made it, so an unsupervised run is
  reconstructable from an immutable source rather than from events the same role wrote.
* Two alarms on the stage notifications topic: the git secret read by a runtime role more than
  the expected once-per-job rate, and any sandbox-role assumption at all when the stage has no
  sandbox configured (which can only be a hijacked runtime role).

VERIFY ON DEPLOY: (1) the trail shows "Logging: on" and delivers to both S3 and the log group;
(2) the metric filters match real event JSON — run one job and confirm the GetSecretValue filter
counts 1 (the filter patterns below were written against the documented CloudTrail record shape,
not against captured records); (3) the alarms transition INSUFFICIENT_DATA -> OK once events
flow. Data-event cost is the thing to watch on a busy stage.
"""

from __future__ import annotations

from typing import Any

import aws_cdk as cdk
from aws_cdk import aws_cloudtrail as cloudtrail
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_cloudwatch_actions as cw_actions
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_sns as sns
from constructs import Construct

from infra.config import ForgeConfig
from infra.constructs.harness_runtime import sandbox_role_arn

# CloudTrail delivers data events to the log group in batches, so the alarm period is coarse.
ALARM_PERIOD = cdk.Duration.minutes(15)


class AuditStack(cdk.Stack):
    """CloudTrail with data events on the jobs table and artifacts bucket, and credential alarms."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        config: ForgeConfig,
        jobs_table: dynamodb.ITable,
        artifacts_bucket: s3.IBucket,
        notifications_topic: sns.ITopic,
        git_secret_arn: str,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config
        is_prod = config.stage == "prod"
        removal = cdk.RemovalPolicy.RETAIN if is_prod else cdk.RemovalPolicy.DESTROY

        # Own CMK, not StorageStack's data key: CloudTrail and the Logs service both need
        # resource-policy grants on the key that encrypts them, and writing those into the
        # Storage stack's key policy from here would close a dependency cycle (Storage would
        # then depend on this stack's log group ARN). One audit key keeps the grants local.
        self.key = kms.Key(
            self,
            "AuditKey",
            alias=f"alias/{config.resource_name('audit')}",
            description=f"{config.app_name} {config.stage} — CloudTrail audit logs",
            enable_key_rotation=True,
            removal_policy=removal,
        )

        # Trail logs: their own bucket, same posture as the artifacts bucket (invariant 6).
        self.trail_bucket = s3.Bucket(
            self,
            "TrailBucket",
            encryption=s3.BucketEncryption.KMS,
            encryption_key=self.key,
            bucket_key_enabled=True,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            versioned=True,
            removal_policy=removal,
            auto_delete_objects=not is_prod,
            lifecycle_rules=[
                s3.LifecycleRule(
                    id="age-trail-logs",
                    transitions=[
                        s3.Transition(
                            storage_class=s3.StorageClass.INFREQUENT_ACCESS,
                            transition_after=cdk.Duration.days(30),
                        )
                    ],
                    expiration=cdk.Duration.days(365),
                )
            ],
        )
        self.log_group = logs.LogGroup(
            self,
            "TrailLogs",
            log_group_name=f"/aws/cloudtrail/{config.resource_name('audit')}",
            retention=logs.RetentionDays.THREE_MONTHS,
            encryption_key=self.key,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )
        # The Trail L2 does NOT grant the CloudTrail service principal on `encryption_key`
        # (its docs leave the key policy to the caller), and because the bucket's default
        # encryption is this key, CreateTrail's bucket-permission probe fails with
        # "Insufficient permissions to access S3 bucket" rather than a KMS error. Found on the
        # first live deploy of this stack. Statement shape per the CloudTrail KMS key-policy
        # guide: GenerateDataKey scoped to this trail's encryption context, plus DescribeKey.
        trail_arn = self.format_arn(
            service="cloudtrail", resource="trail", resource_name=config.resource_name("audit")
        )
        self.key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AllowCloudTrailEncryptLogs",
                principals=[iam.ServicePrincipal("cloudtrail.amazonaws.com")],
                actions=["kms:GenerateDataKey*"],
                resources=["*"],
                conditions={
                    "StringEquals": {"aws:SourceArn": trail_arn},
                    "StringLike": {
                        "kms:EncryptionContext:aws:cloudtrail:arn": self.format_arn(
                            service="cloudtrail", resource="trail", resource_name="*"
                        )
                    },
                },
            )
        )
        self.key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AllowCloudTrailDescribeKey",
                principals=[iam.ServicePrincipal("cloudtrail.amazonaws.com")],
                actions=["kms:DescribeKey"],
                resources=["*"],
                conditions={"StringEquals": {"aws:SourceArn": trail_arn}},
            )
        )
        # The Logs service principal is what the key must additionally admit (same shape as
        # the API access-log grant).
        self.key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AllowAuditLogEncryption",
                principals=[iam.ServicePrincipal(f"logs.{self.region}.amazonaws.com")],
                actions=[
                    "kms:Encrypt*",
                    "kms:Decrypt*",
                    "kms:ReEncrypt*",
                    "kms:GenerateDataKey*",
                    "kms:Describe*",
                ],
                resources=["*"],
                conditions={
                    "ArnLike": {
                        "kms:EncryptionContext:aws:logs:arn": self.format_arn(
                            service="logs",
                            resource="log-group",
                            resource_name=f"/aws/cloudtrail/{config.resource_name('audit')}",
                            arn_format=cdk.ArnFormat.COLON_RESOURCE_NAME,
                        )
                    }
                },
            ),
        )

        self.trail = cloudtrail.Trail(
            self,
            "Trail",
            trail_name=config.resource_name("audit"),
            bucket=self.trail_bucket,
            encryption_key=self.key,
            enable_file_validation=True,
            is_multi_region_trail=False,
            include_global_service_events=True,
            send_to_cloud_watch_logs=True,
            cloud_watch_log_group=self.log_group,
            # The L2 renders management events as a classic EventSelector. A trail may carry
            # EventSelectors OR AdvancedEventSelectors, never both, and the DynamoDB data
            # selector needs the advanced form — so the classic property is deleted below and
            # management events are re-expressed as an advanced selector.
            management_events=cloudtrail.ReadWriteType.ALL,
        )
        cfn_trail = self.trail.node.default_child
        assert isinstance(cfn_trail, cloudtrail.CfnTrail)  # nosec B101 - L2 always builds one
        cfn_trail.add_property_deletion_override("EventSelectors")
        cfn_trail.add_property_override(
            "AdvancedEventSelectors",
            [
                {
                    "Name": "management-events",
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Management"]},
                    ],
                },
                {
                    # Object-level reads and writes under jobs/* — who read which transcript.
                    "Name": "artifact-object-events",
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Data"]},
                        {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                        {
                            "Field": "resources.ARN",
                            "StartsWith": [f"{artifacts_bucket.bucket_arn}/jobs/"],
                        },
                    ],
                },
            ]
            + (
                [
                    {
                        "Name": "jobs-table-data-events",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Data"]},
                            {"Field": "resources.type", "Equals": ["AWS::DynamoDB::Table"]},
                            {"Field": "resources.ARN", "Equals": [jobs_table.table_arn]},
                        ],
                    }
                ]
                # Not every account/region accepts the DynamoDB data resource type (CreateTrail
                # answers UnsupportedOperationException; observed 2026-11-13). The S3 and
                # management selectors still deploy; -c auditTableEvents=false drops this one.
                if config.audit_table_events
                else []
            ),
        )

        self._build_alarms(notifications_topic, git_secret_arn)
        cdk.CfnOutput(self, "TrailArn", value=self.trail.trail_arn)

    def _build_alarms(self, topic: sns.ITopic, git_secret_arn: str) -> None:
        """Alarms for the two credential uses a hijacked runtime role would show."""
        runtime_role_prefix = self.config.resource_name("runtime-")
        namespace = f"{self.config.app_name}/{self.config.stage}/audit"

        # Since M019 the runtime roles hold no grant on the git secret — only the broker reads
        # it — so a GetSecretValue by a runtime role is either a denied attempt (CloudTrail logs
        # the AccessDenied) or a policy regression. Either is worth a page: alarm on one (T001).
        git_reads = logs.MetricFilter(
            self,
            "GitSecretReadsByRuntimes",
            log_group=self.log_group,
            metric_namespace=namespace,
            metric_name="GitSecretReadsByRuntimeRoles",
            filter_pattern=logs.FilterPattern.all(
                logs.FilterPattern.string_value("$.eventName", "=", "GetSecretValue"),
                logs.FilterPattern.string_value(
                    "$.requestParameters.secretId", "=", git_secret_arn
                ),
                logs.FilterPattern.string_value(
                    "$.userIdentity.sessionContext.sessionIssuer.userName",
                    "=",
                    f"{runtime_role_prefix}*",
                ),
            ),
            metric_value="1",
            default_value=0,
        )
        cloudwatch.Alarm(
            self,
            "GitSecretReadRateAlarm",
            alarm_name=self.config.resource_name("audit-git-secret-reads"),
            alarm_description=(
                "A harness runtime role attempted to read the git secret. Runtime roles have no "
                "grant on it (the broker reads it for them), so this is a harness process using "
                "the ambient role, or a policy regression (threat-model T001 / M019)."
            ),
            metric=git_reads.metric(period=ALARM_PERIOD, statistic="Sum"),
            threshold=0,
            evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        ).add_alarm_action(cw_actions.SnsAction(topic))

        # Any AssumeRole into the sandbox role is worth a notification; when the stage has NO
        # sandbox configured the statement does not exist on the runtime roles, so a success
        # here can only mean a role outside this design — alarm on one.
        sandbox_arn = sandbox_role_arn(self.config)
        assume_filter = (
            logs.FilterPattern.all(
                logs.FilterPattern.string_value("$.eventName", "=", "AssumeRole"),
                logs.FilterPattern.string_value(
                    "$.requestParameters.roleArn", "=", sandbox_arn
                ),
            )
            if sandbox_arn
            else logs.FilterPattern.all(
                logs.FilterPattern.string_value("$.eventName", "=", "AssumeRole"),
                logs.FilterPattern.string_value(
                    "$.requestParameters.roleArn",
                    "=",
                    f"*{self.config.resource_name('sandbox-agent')}",
                ),
            )
        )
        sandbox_assumes = logs.MetricFilter(
            self,
            "SandboxRoleAssumptions",
            log_group=self.log_group,
            metric_namespace=namespace,
            metric_name="SandboxRoleAssumptions",
            filter_pattern=assume_filter,
            metric_value="1",
            default_value=0,
        )
        cloudwatch.Alarm(
            self,
            "SandboxAssumeAlarm",
            alarm_name=self.config.resource_name("audit-sandbox-assume"),
            alarm_description=(
                "A principal assumed the sandbox agent role"
                + (
                    " — expected only from a running job via forge-sandbox-creds; review the "
                    "session in CloudTrail."
                    if sandbox_arn
                    else " although this stage has NO sandbox configured; no runtime role "
                    "should be able to (threat-model T012)."
                )
            ),
            metric=sandbox_assumes.metric(period=ALARM_PERIOD, statistic="Sum"),
            threshold=0 if not sandbox_arn else 20,
            evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        ).add_alarm_action(cw_actions.SnsAction(topic))
