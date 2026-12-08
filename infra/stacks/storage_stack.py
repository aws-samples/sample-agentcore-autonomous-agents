# SPDX-License-Identifier: MIT-0
"""Storage plane: the jobs table, the artifacts bucket, and the KMS key protecting both.

Separated from compute so the durable record of what the agents did survives teardown and
redeploy of the executor layer.
"""

from __future__ import annotations

from typing import Any

import aws_cdk as cdk
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_ssm as ssm
from constructs import Construct

from infra.config import ForgeConfig


class StorageStack(cdk.Stack):
    """Jobs table + artifacts bucket + shared CMK."""

    def __init__(
        self, scope: Construct, construct_id: str, *, config: ForgeConfig, **kwargs: Any
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config
        is_prod = config.stage == "prod"

        # One CMK for the platform's data at rest. Rotation on; alias makes it referenceable
        # from other stacks and the console without exporting the ARN.
        self.key = kms.Key(
            self,
            "DataKey",
            alias=f"alias/{config.resource_name('data')}",
            description=f"{config.app_name} {config.stage} — jobs table and artifacts at rest",
            enable_key_rotation=True,
            removal_policy=cdk.RemovalPolicy.RETAIN if is_prod else cdk.RemovalPolicy.DESTROY,
        )

        # CloudWatch Logs encrypts a log group with a CMK only if the KEY POLICY grants the Logs
        # service principal — an IAM grant on a role is not consulted for this. Without this
        # statement every KMS-encrypted log group in the Runtime and Api stacks fails to create
        # with "The specified KMS key does not exist or is not allowed to be used" (found on the
        # first real deploy; no synth-time check catches it). The encryption-context condition
        # scopes the grant to this account's log groups rather than letting the service use the
        # key on anyone's behalf.
        self.key.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AllowCloudWatchLogsUse",
                principals=[
                    iam.ServicePrincipal(f"logs.{cdk.Stack.of(self).region}.amazonaws.com")
                ],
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
                        "kms:EncryptionContext:aws:logs:arn": (
                            f"arn:{cdk.Aws.PARTITION}:logs:{cdk.Stack.of(self).region}:"
                            f"{cdk.Aws.ACCOUNT_ID}:log-group:*"
                        )
                    }
                },
            )
        )

        # Single-table design: JOB#<id>/META for the record, JOB#<id>/EVENT#<seq> for the
        # append-only progress log (docs/CONTRACT.md §2).
        self.jobs_table = dynamodb.Table(
            self,
            "JobsTable",
            table_name=config.resource_name("jobs"),
            partition_key=dynamodb.Attribute(name="pk", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="sk", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            encryption=dynamodb.TableEncryption.CUSTOMER_MANAGED,
            encryption_key=self.key,
            point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled=True
            ),
            # Events carry a TTL; job META records do not, so they are retained indefinitely.
            time_to_live_attribute="ttl",
            # The dashboard tails events; streams let a future fan-out (WebSocket push,
            # notifications) attach without schema change.
            stream=dynamodb.StreamViewType.NEW_AND_OLD_IMAGES,
            removal_policy=cdk.RemovalPolicy.RETAIN if is_prod else cdk.RemovalPolicy.DESTROY,
        )

        # List jobs by status, newest first — the dashboard's pipeline board.
        self.jobs_table.add_global_secondary_index(
            index_name="gsi1",
            partition_key=dynamodb.Attribute(name="gsi1pk", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="gsi1sk", type=dynamodb.AttributeType.STRING),
            projection_type=dynamodb.ProjectionType.ALL,
        )
        # List jobs by repository, newest first — per-project history.
        self.jobs_table.add_global_secondary_index(
            index_name="gsi2",
            partition_key=dynamodb.Attribute(name="gsi2pk", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="gsi2sk", type=dynamodb.AttributeType.STRING),
            projection_type=dynamodb.ProjectionType.ALL,
        )

        # Harness transcripts, diffs, session checkpoints, dependency caches
        # (docs/CONTRACT.md §3). Contains source code — treated as confidential.
        # No explicit bucket_name: S3 names are a global namespace, and the sample's derived
        # name (<app>-<stage>-artifacts) is predictable enough for a third party to
        # pre-register, which would fail every fresh deploy. CloudFormation generates a
        # per-account-unique name instead; consumers never guess it — they read the §1 SSM
        # discovery parameter, which publishes whatever name was generated.
        self.artifacts_bucket = s3.Bucket(
            self,
            "ArtifactsBucket",
            encryption=s3.BucketEncryption.KMS,
            encryption_key=self.key,
            bucket_key_enabled=True,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            versioned=True,
            removal_policy=cdk.RemovalPolicy.RETAIN if is_prod else cdk.RemovalPolicy.DESTROY,
            auto_delete_objects=not is_prod,
            lifecycle_rules=[
                # Dependency caches are expendable: a miss costs time, never correctness.
                s3.LifecycleRule(
                    id="expire-caches",
                    prefix="caches/",
                    expiration=cdk.Duration.days(30),
                    abort_incomplete_multipart_upload_after=cdk.Duration.days(3),
                ),
                # Session state is only useful while the context is still relevant.
                s3.LifecycleRule(
                    id="expire-sessions",
                    prefix="sessions/",
                    expiration=cdk.Duration.days(60),
                ),
                # Job artifacts are the audit trail of what an autonomous agent did; keep a
                # year, but move off Standard once nobody is actively reading them.
                s3.LifecycleRule(
                    id="age-job-artifacts",
                    prefix="jobs/",
                    transitions=[
                        s3.Transition(
                            storage_class=s3.StorageClass.INFREQUENT_ACCESS,
                            transition_after=cdk.Duration.days(30),
                        )
                    ],
                    expiration=cdk.Duration.days(365),
                    noncurrent_version_expiration=cdk.Duration.days(30),
                ),
            ],
        )

        # Belt-and-braces: deny any non-TLS access even if a future policy edit drops
        # `enforce_ssl`. Cheap, and this bucket holds customer source code.
        self.artifacts_bucket.add_to_resource_policy(
            iam.PolicyStatement(
                sid="DenyInsecureTransport",
                effect=iam.Effect.DENY,
                principals=[iam.AnyPrincipal()],
                actions=["s3:*"],
                resources=[
                    self.artifacts_bucket.bucket_arn,
                    self.artifacts_bucket.arn_for_objects("*"),
                ],
                conditions={"Bool": {"aws:SecureTransport": "false"}},
            )
        )

        self._publish_discovery_parameters()
        self._outputs()

    def _publish_discovery_parameters(self) -> None:
        """Publish names to SSM so the CLI and dashboard discover wiring, not hardcode it."""
        ssm.StringParameter(
            self,
            "JobsTableParam",
            parameter_name=self.config.ssm_path("jobs-table"),
            string_value=self.jobs_table.table_name,
            description="DynamoDB table holding agent-forge job records and events",
        )
        ssm.StringParameter(
            self,
            "ArtifactsBucketParam",
            parameter_name=self.config.ssm_path("artifacts-bucket"),
            string_value=self.artifacts_bucket.bucket_name,
            description="S3 bucket holding agent-forge job artifacts, sessions, and caches",
        )
        ssm.StringParameter(
            self,
            "DataKeyArnParam",
            parameter_name=self.config.ssm_path("data-key-arn"),
            string_value=self.key.key_arn,
            description="KMS CMK protecting agent-forge data at rest",
        )

    def _outputs(self) -> None:
        cdk.CfnOutput(self, "JobsTableName", value=self.jobs_table.table_name)
        cdk.CfnOutput(self, "ArtifactsBucketName", value=self.artifacts_bucket.bucket_name)
        cdk.CfnOutput(self, "DataKeyArn", value=self.key.key_arn)
