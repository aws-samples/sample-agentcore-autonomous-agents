# SPDX-License-Identifier: MIT-0
"""Execution plane: one AgentCore Runtime per enabled harness, plus the dispatcher.

The dispatcher is a thin Lambda that turns an accepted job into an ``InvokeAgentRuntime`` call
against the right harness's runtime. It is deliberately small: it holds no business logic, only
the harness-to-runtime mapping and the session-id convention, so that the long-running work and
all status reporting live in the container where they can outlive any Lambda timeout.
"""

from __future__ import annotations

from typing import Any

import aws_cdk as cdk
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_secretsmanager as secretsmanager
from aws_cdk import aws_ssm as ssm
from constructs import Construct

from infra.bundling import python_lambda_code
from infra.config import ForgeConfig
from infra.constructs.harness_runtime import HarnessRuntime


class RuntimeStack(cdk.Stack):
    """The harness runtimes and the dispatcher that invokes them."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        config: ForgeConfig,
        jobs_table: dynamodb.ITable,
        artifacts_bucket: s3.IBucket,
        data_key: kms.IKey,
        secrets_key: kms.IKey,
        git_secret: secretsmanager.ISecret,
        harness_secrets: dict[str, secretsmanager.ISecret],
        container_dir: str,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config

        # Opt-in (ADR-0005/threat-model T001, T002, T006): place every harness microVM in a VPC
        # whose only way out is HTTPS through a NAT, instead of AgentCore's default open public
        # network. Default off so the sample deploys with no NAT cost; see
        # _build_egress_network for what it does and does not stop.
        self.network = self._build_egress_network() if config.vpc_egress else None

        # The only execution-plane principal that can read the git secret (threat-model M019,
        # ADR-0011). Built before the runtimes because their roles are granted invoke on it and
        # their environment carries its ARN.
        self.git_broker = self._build_git_broker(
            jobs_table, artifacts_bucket, data_key, secrets_key, git_secret
        )
        # The runner's only path to records of jobs other than its own once the role is
        # session-scoped (ADR-0012): three read-only lookups, bound to the caller's repository.
        self.job_lookup = self._build_job_lookup(jobs_table, artifacts_bucket, data_key)

        self.runtimes: dict[str, HarnessRuntime] = {}
        for harness in config.harnesses:
            self.runtimes[harness] = HarnessRuntime(
                self,
                f"Harness{harness.capitalize()}",
                config=config,
                harness=harness,
                container_dir=container_dir,
                jobs_table=jobs_table,
                artifacts_bucket=artifacts_bucket,
                data_key=data_key,
                secrets_key=secrets_key,
                git_broker=self.git_broker,
                job_lookup=self.job_lookup,
                harness_secret=harness_secrets.get(harness),
                network=self.network,
            )

        self.dispatcher = self._build_dispatcher(jobs_table, data_key)
        for runtime in self.runtimes.values():
            runtime.grant_invoke(self.dispatcher)

        self._outputs()

    def _build_egress_network(self) -> agentcore.RuntimeNetworkConfiguration:
        """A VPC for the harness microVMs with HTTPS-only egress through a NAT (M024).

        What it enforces: runtimes have no public address; outbound traffic is restricted to
        TCP/443 by the security group, so plain-HTTP downloads, SSH, and arbitrary-port
        exfiltration are blocked; the AgentCore data plane, ECR, S3, and CloudWatch Logs are
        reached through VPC endpoints as AWS requires for VPC-mode container agents; and VPC
        Flow Logs record every connection. What it does NOT enforce: a destination allowlist —
        an agent can still reach any HTTPS host, including GitHub itself. A deployer who needs
        that adds AWS Network Firewall (or an egress proxy) in front of the NAT with a domain
        rule group (github.com, api.github.com, the model endpoints, their package registries,
        docs.aws.amazon.com); that is deliberately left out of the sample because the right
        list is per-deployer and a wrong one breaks every job that installs a dependency.

        VERIFY ON DEPLOY: (1) a job actually starts — AgentCore's VPC mode needs the ECR, S3
        and Logs endpoints below, and a missing one fails the session with no clear error;
        (2) `/ping` stays healthy, i.e. the runtime reaches the AgentCore data-plane endpoint
        through the interface endpoint; (3) a job's `curl http://example.com` (port 80) fails
        while `curl https://api.github.com` succeeds, proving the 443-only egress; (4) Flow
        Logs appear in the log group. NAT and interface endpoints carry hourly cost.
        """
        vpc = ec2.Vpc(
            self,
            "EgressVpc",
            vpc_name=self.config.resource_name("egress"),
            max_azs=2,
            # One NAT is enough for a dev stage; raise for a prod stage that cannot tolerate an
            # AZ loss stalling jobs.
            nat_gateways=1,
            subnet_configuration=[
                ec2.SubnetConfiguration(
                    name="public", subnet_type=ec2.SubnetType.PUBLIC, cidr_mask=24
                ),
                ec2.SubnetConfiguration(
                    name="runtime", subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS, cidr_mask=22
                ),
            ],
        )
        flow_logs = logs.LogGroup(
            self,
            "EgressFlowLogs",
            log_group_name=f"/aws/vpc/{self.config.resource_name('egress')}",
            retention=_retention(self.config.log_retention_days),
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )
        vpc.add_flow_log(
            "FlowLog",
            destination=ec2.FlowLogDestination.to_cloud_watch_logs(flow_logs),
            traffic_type=ec2.FlowLogTrafficType.ALL,
        )

        runtime_sg = ec2.SecurityGroup(
            self,
            "RuntimeEgressSg",
            vpc=vpc,
            security_group_name=self.config.resource_name("runtime-egress"),
            description="Harness runtimes: HTTPS-only egress (threat-model M024)",
            allow_all_outbound=False,
        )
        runtime_sg.add_egress_rule(
            ec2.Peer.any_ipv4(), ec2.Port.tcp(443), "HTTPS to the internet via NAT"
        )

        # Required by AgentCore for VPC-mode container agents (runtime-security-best-practices
        # §Network security): image pull and log delivery must not depend on the NAT path.
        endpoint_sg = ec2.SecurityGroup(
            self,
            "EndpointSg",
            vpc=vpc,
            description="Interface endpoints reachable from the runtime subnets",
            allow_all_outbound=False,
        )
        endpoint_sg.add_ingress_rule(runtime_sg, ec2.Port.tcp(443), "runtimes -> endpoints")
        private = ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS)
        vpc.add_gateway_endpoint(
            "S3Endpoint", service=ec2.GatewayVpcEndpointAwsService.S3, subnets=[private]
        )
        for name, service in (
            ("EcrApi", ec2.InterfaceVpcEndpointAwsService.ECR),
            ("EcrDocker", ec2.InterfaceVpcEndpointAwsService.ECR_DOCKER),
            ("Logs", ec2.InterfaceVpcEndpointAwsService.CLOUDWATCH_LOGS),
            # The container's own control traffic (status to DynamoDB, secrets, S3 artifacts)
            # stays inside AWS too; DynamoDB is a gateway endpoint, the rest are interfaces.
            ("SecretsManager", ec2.InterfaceVpcEndpointAwsService.SECRETS_MANAGER),
            ("Sts", ec2.InterfaceVpcEndpointAwsService.STS),
        ):
            vpc.add_interface_endpoint(
                f"{name}Endpoint",
                service=service,
                subnets=private,
                security_groups=[endpoint_sg],
                private_dns_enabled=True,
            )
        vpc.add_gateway_endpoint(
            "DynamoDbEndpoint",
            service=ec2.GatewayVpcEndpointAwsService.DYNAMODB,
            subnets=[private],
        )

        return agentcore.RuntimeNetworkConfiguration.using_vpc(
            self,
            vpc=vpc,
            security_groups=[runtime_sg],
            vpc_subnets=private,
        )

    def _build_git_broker(
        self,
        jobs_table: dynamodb.ITable,
        artifacts_bucket: s3.IBucket,
        data_key: kms.IKey,
        secrets_key: kms.IKey,
        git_secret: secretsmanager.ISecret,
    ) -> lambda_.Function:
        """The git credential broker (threat-model T001 / M019, ADR-0011).

        Harness runtime roles hold no grant on the git secret; they may only invoke this
        function, which reads the job's META record, refuses unless the job is live and targets
        the requested repository, and returns a one-hour single-repository installation token
        (App mode) or the PAT (legacy). The GitHub App private key therefore never enters a
        microVM, and what a prompt-injected harness can obtain is bounded to what its job
        already legitimately holds. See lambdas/broker/handler.py.
        """
        log_group = logs.LogGroup(
            self,
            "GitBrokerLogs",
            log_group_name=f"/aws/lambda/{self.config.resource_name('git-broker')}",
            retention=_retention(self.config.log_retention_days),
            encryption_key=data_key,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )
        function = lambda_.Function(
            self,
            "GitBroker",
            function_name=self.config.resource_name("git-broker"),
            runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.ARM_64,
            handler="handler.lambda_handler",
            code=python_lambda_code("lambdas/broker"),
            # One GetItem, one GetSecretValue (cached warm), one GitHub call.
            timeout=cdk.Duration.seconds(30),
            memory_size=256,
            log_group=log_group,
            environment={
                "FORGE_JOBS_TABLE": jobs_table.table_name,
                "FORGE_GIT_SECRET_ARN": git_secret.secret_arn,
                # The stage allowlist again, at the point a token is minted (T018): a job record
                # is not the only thing standing between a job and another repository's token.
                **(
                    {"FORGE_ALLOWED_REPOS": ",".join(self.config.allowed_repos)}
                    if self.config.allowed_repos
                    else {}
                ),
                **self._attestation_env(artifacts_bucket),
            },
            # No reserved concurrency: a mint is cheap and a job blocked on a throttled broker
            # would fail its clone. The per-job cadence is one mint at clone plus one per push/PR.
        )
        self._grant_attestation_read(function, artifacts_bucket)
        # GetItem on META only — the broker never lists, queries, or writes.
        function.add_to_role_policy(
            iam.PolicyStatement(
                sid="ReadJobMeta",
                actions=["dynamodb:GetItem"],
                resources=[jobs_table.table_arn],
            )
        )
        function.add_to_role_policy(
            iam.PolicyStatement(
                sid="ReadGitSecret",
                actions=["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
                resources=[git_secret.secret_arn, f"{git_secret.secret_arn}-??????"],
            )
        )
        function.add_to_role_policy(
            iam.PolicyStatement(
                sid="DecryptWithStageKeys",
                actions=["kms:Decrypt", "kms:DescribeKey"],
                resources=[data_key.key_arn, secrets_key.key_arn],
            )
        )
        return function

    def _attestation_env(self, artifacts_bucket: s3.IBucket) -> dict[str, str]:
        """Env that tells a platform Lambda whether to demand a session attestation (ADR-0012).

        The attestation (an object under ``jobs/<jobId>/.attest/``) proves something only when
        S3 is session-scoped, so it is required exactly when ``sessionScopedIam`` is on.
        """
        return {
            "FORGE_ARTIFACTS_BUCKET": artifacts_bucket.bucket_name,
            "FORGE_REQUIRE_ATTESTATION": "true" if self.config.session_scoped_iam else "false",
        }

    def _grant_attestation_read(
        self, function: lambda_.Function, artifacts_bucket: s3.IBucket
    ) -> None:
        """HeadObject on attestation objects only — never on the artifacts themselves."""
        function.add_to_role_policy(
            iam.PolicyStatement(
                sid="ReadAttestations",
                actions=["s3:GetObject"],
                resources=[f"{artifacts_bucket.bucket_arn}/jobs/*/.attest/*"],
            )
        )

    def _build_job_lookup(
        self, jobs_table: dynamodb.ITable, artifacts_bucket: s3.IBucket, data_key: kms.IKey
    ) -> lambda_.Function:
        """Read-only cross-job lookups for the runner (ADR-0012, M018).

        Session-scoped runtime roles reach only their own JOB# items. The runner's three
        legitimate cross-job reads (prior job of a chain, newest job on a branch, newest job
        with a PR) go through this function, which binds every answer to the caller's own
        repository and verifies the caller's session attestation. See lambdas/lookup/handler.py.
        """
        log_group = logs.LogGroup(
            self,
            "JobLookupLogs",
            log_group_name=f"/aws/lambda/{self.config.resource_name('job-lookup')}",
            retention=_retention(self.config.log_retention_days),
            encryption_key=data_key,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )
        function = lambda_.Function(
            self,
            "JobLookup",
            function_name=self.config.resource_name("job-lookup"),
            runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.ARM_64,
            handler="handler.lambda_handler",
            code=python_lambda_code("lambdas/lookup"),
            timeout=cdk.Duration.seconds(15),
            memory_size=256,
            log_group=log_group,
            environment={
                "FORGE_JOBS_TABLE": jobs_table.table_name,
                **self._attestation_env(artifacts_bucket),
            },
        )
        function.add_to_role_policy(
            iam.PolicyStatement(
                sid="ReadJobRecords",
                actions=["dynamodb:GetItem"],
                resources=[jobs_table.table_arn],
            )
        )
        function.add_to_role_policy(
            iam.PolicyStatement(
                sid="QueryJobsByRepo",
                actions=["dynamodb:Query"],
                resources=[f"{jobs_table.table_arn}/index/gsi2"],
            )
        )
        function.add_to_role_policy(
            iam.PolicyStatement(
                sid="DecryptWithDataKey",
                actions=["kms:Decrypt", "kms:DescribeKey"],
                resources=[data_key.key_arn],
            )
        )
        self._grant_attestation_read(function, artifacts_bucket)
        return function

    def _build_dispatcher(
        self, jobs_table: dynamodb.ITable, data_key: kms.IKey
    ) -> lambda_.Function:
        log_group = logs.LogGroup(
            self,
            "DispatcherLogs",
            log_group_name=f"/aws/lambda/{self.config.resource_name('dispatcher')}",
            retention=_retention(self.config.log_retention_days),
            encryption_key=data_key,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )

        function = lambda_.Function(
            self,
            "Dispatcher",
            function_name=self.config.resource_name("dispatcher"),
            runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.ARM_64,
            handler="handler.handler",
            # Bundled, not plain-zipped: the handler imports aws-lambda-powertools, which a
            # bare `from_asset` would not install.
            code=python_lambda_code("lambdas/dispatcher"),
            # The dispatcher only needs to hand a job off; the container then runs for hours.
            # A short timeout keeps a wiring failure fast and obvious.
            timeout=cdk.Duration.seconds(60),
            memory_size=512,
            log_group=log_group,
            environment={
                "FORGE_APP": self.config.app_name,
                "FORGE_STAGE": self.config.stage,
                "FORGE_JOBS_TABLE": jobs_table.table_name,
                "FORGE_RUNTIME_ARNS": ",".join(
                    f"{harness}={runtime.runtime_arn}"
                    for harness, runtime in self.runtimes.items()
                ),
                "POWERTOOLS_SERVICE_NAME": "forge-dispatcher",
                "POWERTOOLS_LOG_LEVEL": "INFO",
            },
            tracing=lambda_.Tracing.ACTIVE,
            # One retry: InvokeAgentRuntime can fail with RetryableConflictException while a
            # session is being established. More than one risks starting the same job twice.
            retry_attempts=1,
        )

        # The dispatcher moves a job PENDING -> DISPATCHING (or -> FAILED when the handoff
        # fails) and records the session id. It never reads other jobs.
        jobs_table.grant(
            function,
            "dynamodb:GetItem",
            "dynamodb:UpdateItem",
            "dynamodb:PutItem",
        )
        data_key.grant_encrypt_decrypt(function)

        return function

    def _outputs(self) -> None:
        for harness, runtime in self.runtimes.items():
            cdk.CfnOutput(
                self,
                f"RuntimeArn{harness.capitalize()}",
                value=runtime.runtime_arn,
                description=f"AgentCore Runtime executing {harness} jobs",
            )
        cdk.CfnOutput(self, "DispatcherFunctionName", value=self.dispatcher.function_name)
        cdk.CfnOutput(self, "GitBrokerFunctionName", value=self.git_broker.function_name)
        cdk.CfnOutput(self, "JobLookupFunctionName", value=self.job_lookup.function_name)
        ssm.StringParameter(
            self,
            "EnabledHarnessesParam",
            parameter_name=self.config.ssm_path("harnesses"),
            string_value=",".join(self.config.harnesses),
            description="Harnesses deployed in this stage",
        )


def _retention(days: int) -> logs.RetentionDays:
    """Map a day count onto the nearest supported CloudWatch retention.

    Never returns INFINITE: an unbounded log group holding agent transcripts is both a cost and
    a data-retention problem (security invariant 7).
    """
    supported = {
        1: logs.RetentionDays.ONE_DAY,
        3: logs.RetentionDays.THREE_DAYS,
        5: logs.RetentionDays.FIVE_DAYS,
        7: logs.RetentionDays.ONE_WEEK,
        14: logs.RetentionDays.TWO_WEEKS,
        30: logs.RetentionDays.ONE_MONTH,
        60: logs.RetentionDays.TWO_MONTHS,
        90: logs.RetentionDays.THREE_MONTHS,
        120: logs.RetentionDays.FOUR_MONTHS,
        150: logs.RetentionDays.FIVE_MONTHS,
        180: logs.RetentionDays.SIX_MONTHS,
        365: logs.RetentionDays.ONE_YEAR,
    }
    if days in supported:
        return supported[days]
    nearest = min(supported, key=lambda candidate: abs(candidate - days))
    return supported[nearest]
