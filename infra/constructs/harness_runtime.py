# SPDX-License-Identifier: MIT-0
"""One AgentCore Runtime per coding harness (ADR-0002).

This construct is instantiated once per enabled harness. Everything that differs between
harnesses is a prop; everything that is the same — the container contract, the lifecycle
configuration, the baseline IAM, the observability wiring — lives here and is therefore
identical across all three. That is what makes adding a fourth harness a configuration change
rather than an engineering project.

Why the runtime name uses underscores: AgentCore validates ``agentRuntimeName`` against
``^[a-zA-Z][a-zA-Z0-9_]{0,47}$``, which excludes the hyphens used everywhere else in this
project's naming. :func:`runtime_name_for` does that translation in one place.
"""

from __future__ import annotations

import re

import aws_cdk as cdk
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ecr_assets as ecr_assets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_secretsmanager as secretsmanager
from aws_cdk import aws_ssm as ssm
from constructs import Construct

from infra.config import ForgeConfig

RUNTIME_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,47}$")

# AgentCore terminates a session that reports `Healthy` for this long. The container reports
# `HealthyBusy` for the whole time a job runs, so this only governs how quickly an idle warm
# session is reclaimed after a job finishes (ADR-0004).
IDLE_SESSION_TIMEOUT = cdk.Duration.minutes(15)

#: META attributes only the API writes (lambdas/api/submission.py, record_ci, cancel) and that
#: other components trust; the runtime role is explicitly denied writing any of them (T003/T004,
#: see DenyJobTrustAttributeWrites). Never add an attribute container/forge/store.py writes —
#: the Deny would fail that write.
TRUST_ATTRIBUTES: tuple[str, ...] = (
    "repo",
    "gsi1sk",
    "gsi2pk",
    "gsi2sk",
    "jobId",
    "sessionKey",
    "harness",
    "baseRef",
    "prompt",
    "specPath",
    "jobType",
    "reviewPr",
    "createdAt",
    "createdBy",
    "artifactPrefix",
    "attempt",
    "eventSeq",
    "triggeredBy",
    "cancelRequestedAt",
    "ci",
)


def sandbox_role_arn(config: ForgeConfig) -> str:
    """ARN of the sandbox-account role an agent may assume, or ``""`` when no sandbox is set.

    The naming convention is a cross-account contract: ``sandbox/sandbox_stack.py`` creates the
    role as ``<app>-<stage>-sandbox-agent`` inside the account given by the ``sandboxAccount``
    context, and this is the only place the platform side spells that ARN out (ADR-0009).
    """
    if not config.sandbox_account:
        return ""
    return (
        f"arn:aws:iam::{config.sandbox_account}:role/"
        f"{config.resource_name('sandbox-agent')}"
    )


def runtime_name_for(config: ForgeConfig, harness: str) -> str:
    """``agentRuntimeName`` for a harness, satisfying AgentCore's stricter charset.

    Raises rather than silently truncating: a name collision between two stages would make two
    deployments fight over one runtime, which is worse than a failed synth.
    """
    name = f"{config.app_name}_{config.stage}_{harness}".replace("-", "_")
    if not RUNTIME_NAME_RE.fullmatch(name):
        raise ValueError(
            f"derived runtime name {name!r} does not match AgentCore's required pattern "
            f"{RUNTIME_NAME_RE.pattern}; shorten appName or stage"
        )
    return name


class HarnessRuntime(Construct):
    """An AgentCore Runtime, its execution role, and its container image for one harness."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        config: ForgeConfig,
        harness: str,
        container_dir: str,
        jobs_table: dynamodb.ITable,
        artifacts_bucket: s3.IBucket,
        data_key: kms.IKey,
        secrets_key: kms.IKey,
        git_broker: lambda_.IFunction,
        job_lookup: lambda_.IFunction,
        harness_secret: secretsmanager.ISecret | None,
        network: agentcore.RuntimeNetworkConfiguration | None = None,
    ) -> None:
        super().__init__(scope, construct_id)
        self.config = config
        self.harness = harness
        opts = config.harness_opts(harness)

        self.execution_role = self._build_execution_role(
            jobs_table=jobs_table,
            artifacts_bucket=artifacts_bucket,
            data_key=data_key,
            secrets_key=secrets_key,
            git_broker=git_broker,
            job_lookup=job_lookup,
            harness_secret=harness_secret,
            uses_bedrock=bool(opts["uses_bedrock"]),
        )

        # One Dockerfile per harness in the shared container directory, so the three images
        # share every layer below the harness-specific install step.
        self.image_asset_platform = ecr_assets.Platform.LINUX_ARM64

        self.runtime = agentcore.Runtime(
            self,
            "Runtime",
            runtime_name=runtime_name_for(config, harness),
            description=f"{config.app_name} {config.stage} — autonomous dev jobs on {harness}",
            agent_runtime_artifact=agentcore.AgentRuntimeArtifact.from_asset(
                container_dir,
                file=f"Dockerfile.{harness}",
                # AgentCore runs on Graviton; an x86 image does not start at all.
                platform=self.image_asset_platform,
                asset_name=f"{config.app_name}-{harness}",
                exclude=["**/__pycache__", "**/*.pyc", "**/.venv", "**/.pytest_cache"],
            ),
            execution_role=self.execution_role,
            # The container speaks plain HTTP on 8080 with /ping and /invocations.
            protocol_configuration=agentcore.ProtocolType.HTTP,
            platform_version=agentcore.PlatformVersion.V2,
            # SigV4. Only the dispatcher's role is granted invoke, so there is no
            # unauthenticated path to a runtime (security invariant 3).
            authorizer_configuration=agentcore.RuntimeAuthorizerConfiguration.using_iam(),
            # PUBLIC by default: the agent needs GitHub, package registries and model vendors,
            # and a VPC+NAT costs money the sample should not impose. `-c vpcEgress=true` swaps
            # in the RuntimeStack's HTTPS-only VPC (M024); AWS Config rule
            # bedrockagentcore-runtime-private-network-required flags the default mode.
            network_configuration=(
                network
                if network is not None
                else agentcore.RuntimeNetworkConfiguration.using_public_network()
            ),
            lifecycle_configuration=agentcore.LifecycleConfiguration(
                idle_runtime_session_timeout=IDLE_SESSION_TIMEOUT,
                # A job may legitimately run for hours; this is the ceiling that stops a
                # runaway agent from holding a session forever.
                max_lifetime=cdk.Duration.seconds(config.max_job_duration_sec),
            ),
            environment_variables=self._environment(
                jobs_table=jobs_table,
                artifacts_bucket=artifacts_bucket,
                git_broker=git_broker,
                job_lookup=job_lookup,
                harness_secret=harness_secret,
                default_model=str(opts["default_model"]),
            ),
            tracing_enabled=True,
            tags=dict(config.tags, Harness=harness),
        )

        self._publish_discovery_parameters()

    @property
    def runtime_arn(self) -> str:
        return self.runtime.agent_runtime_arn

    # MMDSv2 (threat-model M025) is deliberately NOT set here. From 2026-06-30 AgentCore
    # requires `metadataConfiguration.requireMMDSV2=true`, but neither aws-cdk-lib 2.275 nor
    # the live CloudFormation schema for AWS::BedrockAgentCore::Runtime exposes the property
    # (verified with `describe-type` on 2026-11-12), and an AwsCustomResource calling
    # UpdateAgentRuntime is not viable: that API is a full-replacement update (artifact, role
    # and network are required), so the custom resource would have to mirror the runtime's
    # entire definition and silently revert any drift. Run `scripts/require_mmdsv2.py` after
    # each deploy instead; it copies the live definition and re-submits it with the flag set.

    def grant_invoke(self, grantee: iam.IGrantable) -> None:
        """Allow a principal to start and stop jobs on this runtime.

        ``Runtime.grant_invoke`` covers ``InvokeAgentRuntime``. Cancellation also needs
        ``StopRuntimeSession``, which the L2 does not bundle — and note that ``Runtime.grant``
        is NOT the helper for this: its signature is ``grant(actions, resources)`` and it adds
        to the runtime's own execution role, not to a caller's. So the extra action is granted
        to the principal directly.
        """
        self.runtime.grant_invoke(grantee)
        iam.Grant.add_to_principal(
            grantee=grantee,
            actions=["bedrock-agentcore:StopRuntimeSession"],
            # Both forms: the runtime itself, and its endpoints/versions, which carry the ARN
            # as a prefix.
            resource_arns=[self.runtime_arn, f"{self.runtime_arn}/*"],
        )

    def _environment(
        self,
        *,
        jobs_table: dynamodb.ITable,
        artifacts_bucket: s3.IBucket,
        git_broker: lambda_.IFunction,
        job_lookup: lambda_.IFunction,
        harness_secret: secretsmanager.ISecret | None,
        default_model: str,
    ) -> dict[str, str]:
        """Non-sensitive configuration only — ARNs, never secret values (invariant 1)."""
        return {
            "FORGE_HARNESS": self.harness,
            "FORGE_APP": self.config.app_name,
            "FORGE_STAGE": self.config.stage,
            "FORGE_JOBS_TABLE": jobs_table.table_name,
            "FORGE_ARTIFACTS_BUCKET": artifacts_bucket.bucket_name,
            # The git secret's ARN is deliberately absent: the container asks the broker for a
            # job-bound credential and never reads the secret itself (threat-model M019).
            "FORGE_GIT_BROKER_ARN": git_broker.function_arn,
            # Cross-job reads the session-scoped role cannot make itself (ADR-0012).
            "FORGE_JOB_LOOKUP_ARN": job_lookup.function_arn,
            "FORGE_HARNESS_SECRET_ARN": harness_secret.secret_arn if harness_secret else "",
            "FORGE_MODEL_DEFAULT": default_model,
            "FORGE_HEARTBEAT_SEC": "30",
            "FORGE_MAX_DURATION_SEC": str(self.config.max_job_duration_sec),
            # Empty when no sandbox account is configured. Not a secret: it is a role ARN, and
            # holding it grants nothing — only the AssumeSandboxRole statement on this harness's
            # execution role (below) makes it usable (ADR-0009).
            "FORGE_SANDBOX_ROLE_ARN": sandbox_role_arn(self.config),
        }

    def _build_execution_role(
        self,
        *,
        jobs_table: dynamodb.ITable,
        artifacts_bucket: s3.IBucket,
        data_key: kms.IKey,
        secrets_key: kms.IKey,
        git_broker: lambda_.IFunction,
        job_lookup: lambda_.IFunction,
        harness_secret: secretsmanager.ISecret | None,
        uses_bedrock: bool,
    ) -> iam.Role:
        """Least-privilege execution role, one per harness (ADR-0002 rationale 1).

        The L2 attaches AgentCore's own baseline (ECR pull, CloudWatch Logs, X-Ray, workload
        identity). Everything added here is what *this* harness needs and nothing more — most
        visibly, ``bedrock:InvokeModel`` exists only on the Bedrock-authenticated harness.
        """
        role = iam.Role(
            self,
            "ExecutionRole",
            role_name=self.config.resource_name(f"runtime-{self.harness}"),
            assumed_by=iam.ServicePrincipal(
                "bedrock-agentcore.amazonaws.com",
                conditions={
                    # Confused-deputy protection: this role is only assumable on behalf of
                    # resources in this account.
                    "StringEquals": {"aws:SourceAccount": cdk.Aws.ACCOUNT_ID},
                    "ArnLike": {
                        "aws:SourceArn": cdk.Arn.format(
                            cdk.ArnComponents(
                                service="bedrock-agentcore",
                                resource="*",
                            ),
                            cdk.Stack.of(self),
                        )
                    },
                },
            ),
            description=f"Execution role for the {self.harness} agent-forge runtime",
        )

        # Permissions are written as explicit identity-based statements rather than with the
        # convenience `grant_*` helpers, for a structural reason worth recording:
        #
        # `Table.grant`, `Bucket.grant_read_write`, `Key.grant_*` and `Secret.grant_read` all
        # write back into the *granted resource's* policy (a KMS key policy, a secret resource
        # policy). Those resources live in StorageStack and SecretsStack while this role lives
        # in RuntimeStack, which already references them — so the write-back closes a cycle and
        # CDK refuses to synth. Identity-only statements reference the ARNs one-directionally.
        #
        # This is safe because both CMKs keep CDK's default key policy, which delegates to IAM
        # by granting the account root, so an identity policy is sufficient to use them.
        # It is also more auditable: every permission this autonomous agent holds is visible in
        # one place rather than spread across helper side effects.
        # Session scoping (ADR-0012, threat-model M018 / T003 / T004). AgentCore vends every
        # session's credentials with aws:AgentCoreRuntimeSourceSid = the runtimeSessionId, and
        # the dispatcher makes that id the job id, so the conditions below confine a session to
        # its own JOB#<id> items and its own jobs/<id>/ prefix. Anything inside the microVM
        # (the harness, the repo's own build) still holds this role — it just reaches one job.
        # The runner's three legitimate cross-job reads go through the lookup Lambda, and
        # sessions/<harness>/ + caches/<harness>/ stay harness-wide because a chain of jobs
        # shares them by design (CONTRACT §3). `-c sessionScopedIam=false` restores the
        # pre-ADR-0012 table-wide and jobs/*-wide grants.
        scoped = self.config.session_scoped_iam
        sid = "${aws:AgentCoreRuntimeSourceSid}"
        role.add_to_policy(
            iam.PolicyStatement(
                sid="JobRecordAccess",
                # The container is the authoritative writer of job status and events. No
                # DeleteItem and no Scan: a job may never erase its own audit trail.
                actions=[
                    "dynamodb:GetItem",
                    "dynamodb:PutItem",
                    "dynamodb:UpdateItem",
                    "dynamodb:Query",
                    "dynamodb:BatchWriteItem",
                ],
                # No index access when scoped: gsi1/gsi2 are repo- and status-keyed, so a
                # LeadingKeys condition cannot apply to them; the lookup Lambda queries gsi2.
                resources=[jobs_table.table_arn]
                if scoped
                else [jobs_table.table_arn, f"{jobs_table.table_arn}/index/*"],
                conditions=(
                    {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": [f"JOB#{sid}"]}}
                    if scoped
                    else None
                ),
            )
        )
        # LeadingKeys confines a session to its own JOB#<id> items, but not to the attributes
        # it may write on them (T003/T004/T006). The broker (repo), the lookup Lambda (caller's
        # repo, gsi2), the webhook resume path (sessionKey, harness, baseRef) and the API's
        # ownership checks (createdBy) all trust attributes of this job's META item that only
        # the API writes at submission, so a hostile job must not be able to rewrite them —
        # e.g. set its own `repo` to another repository and be vended that repository's token.
        # The container's own writes (forge/store.py) name only status, gsi1pk, startedAt,
        # runtimeSessionId, runtimeArn, finishedAt, result, usage, needsAttention, error,
        # progress, model, authorModel and workBranch on META, and pk, sk, seq, at, type,
        # message, data, ttl on EVENT# items; none is listed here. For UpdateItem,
        # dynamodb:Attributes is the attributes the update names, and for PutItem every
        # attribute of the item; pk/sk always appear, so they are not listed. Residual: a
        # PutItem may still *replace* META with an item that carries none of these, which
        # erases rather than forges them (the broker then refuses: requested repo != META repo).
        role.add_to_policy(
            iam.PolicyStatement(
                sid="DenyJobTrustAttributeWrites",
                effect=iam.Effect.DENY,
                actions=[
                    "dynamodb:PutItem",
                    "dynamodb:UpdateItem",
                    "dynamodb:BatchWriteItem",
                ],
                resources=[jobs_table.table_arn],
                conditions={
                    "ForAnyValue:StringEquals": {"dynamodb:Attributes": list(TRUST_ATTRIBUTES)}
                },
            )
        )
        # Shared prefixes, writer-scoped (T006). sessions/<harness>/ and caches/<harness>/ are
        # read harness-wide because a chain of jobs shares them (CONTRACT §3), but when scoped a
        # session may only WRITE under a key segment equal to its own id:
        # `<kind>/<harness>/<hash>/<jobId>/...`. That makes the job id in a key the writer, and
        # forge/artifacts.py restores only from a writer the lookup Lambda confirms is a job of
        # the same repository — so a job on repository A can no longer plant hooks, settings or
        # a poisoned node_modules into repository B's next job. The `*` before `${sid}` matches
        # across `/` too, which is why the restore side accepts only the exact
        # `<prefix><uuid>/<leaf>` shape.
        shared_writes = (
            [
                f"{artifacts_bucket.bucket_arn}/sessions/{self.harness}/*/{sid}/*",
                f"{artifacts_bucket.bucket_arn}/caches/{self.harness}/*/{sid}/*",
            ]
            if scoped
            else [
                f"{artifacts_bucket.bucket_arn}/sessions/{self.harness}/*",
                f"{artifacts_bucket.bucket_arn}/caches/{self.harness}/*",
            ]
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="ArtifactAccess",
                actions=[
                    "s3:GetObject",
                    "s3:PutObject",
                    "s3:AbortMultipartUpload",
                    "s3:ListMultipartUploadParts",
                ],
                # Prefix-scoped: this job's artifacts (its own prefix only, when scoped) and its
                # own writes to this harness's session state and caches, never another
                # harness's (CONTRACT §3).
                resources=[f"{artifacts_bucket.bucket_arn}/jobs/{sid if scoped else '*'}/*"]
                + shared_writes,
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="SharedStateRead",
                actions=["s3:GetObject"],
                # Every writer's checkpoints and caches on this harness: provenance is checked
                # by the reader, not by IAM, because the reader is what knows its repository.
                resources=[
                    f"{artifacts_bucket.bucket_arn}/sessions/{self.harness}/*",
                    f"{artifacts_bucket.bucket_arn}/caches/{self.harness}/*",
                ],
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="ArtifactBucketList",
                actions=["s3:ListBucket"],
                resources=[artifacts_bucket.bucket_arn],
                conditions={
                    "StringLike": {
                        "s3:prefix": [
                            f"jobs/{sid if scoped else '*'}/*",
                            f"sessions/{self.harness}/*",
                            f"caches/{self.harness}/*",
                        ]
                    }
                },
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="LookUpChainJobs",
                actions=["lambda:InvokeFunction"],
                resources=[job_lookup.function_arn],
            )
        )
        # The git credential is NOT readable by this role (threat-model T001 / M019, ADR-0011).
        # Anything inside the microVM can use this role's credentials, so a GetSecretValue grant
        # on the git secret would hand a prompt-injected harness the GitHub App's private key.
        # The role may only ask the broker, which vends a one-hour single-repository token for
        # the job that is actually running.
        role.add_to_policy(
            iam.PolicyStatement(
                sid="FetchJobGitCredential",
                actions=["lambda:InvokeFunction"],
                resources=[git_broker.function_arn],
            )
        )
        if harness_secret is not None:
            # The vendor API key has to be in the harness process environment (CONTRACT §10.1),
            # so there is no equivalent indirection for it; T002 is bounded by M024/M027.
            role.add_to_policy(
                iam.PolicyStatement(
                    sid="ResolveHarnessCredential",
                    actions=["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
                    # Trailing wildcard: Secrets Manager appends a random 6-character suffix to
                    # a secret's ARN, and a cross-stack reference may resolve to either form.
                    resources=[
                        harness_secret.secret_arn,
                        f"{harness_secret.secret_arn}-??????",
                    ],
                )
            )
        role.add_to_policy(
            iam.PolicyStatement(
                sid="UseDataAndSecretKeys",
                actions=[
                    "kms:Decrypt",
                    "kms:Encrypt",
                    "kms:ReEncrypt*",
                    "kms:GenerateDataKey*",
                    "kms:DescribeKey",
                ],
                # The secrets key only when this harness has a secret to decrypt with it; a
                # Bedrock-authenticated harness never touches Secrets Manager at all now.
                resources=[data_key.key_arn]
                + ([secrets_key.key_arn] if harness_secret is not None else []),
            )
        )

        if self.config.sandbox_account:
            # ADR-0005 boundary 3, enforced (ADR-0009): the ONLY cross-account capability a
            # harness runtime ever holds is assuming the one agent role in the one designated
            # sandbox account. When `sandboxAccount` is unset this statement does not exist, so
            # `forge-sandbox-creds` in the container fails closed rather than falling back to
            # the runtime role's own (platform-account) credentials.
            role.add_to_policy(
                iam.PolicyStatement(
                    sid="AssumeSandboxAgentRole",
                    actions=["sts:AssumeRole"],
                    resources=[sandbox_role_arn(self.config)],
                )
            )

        if uses_bedrock:
            # Claude Code authenticates to Bedrock with this role instead of an API key. Scoped
            # to foundation models and inference profiles — not `bedrock:*`.
            #
            # The two profile reads are not optional: Claude Code resolves cross-region model
            # ids (the `us.` prefix) through inference profiles at startup, and without them it
            # fails before running the task rather than falling back.
            role.add_to_policy(
                iam.PolicyStatement(
                    sid="InvokeBedrockModels",
                    actions=[
                        "bedrock:InvokeModel",
                        "bedrock:InvokeModelWithResponseStream",
                        "bedrock:ListInferenceProfiles",
                        "bedrock:GetInferenceProfile",
                    ],
                    resources=[
                        cdk.Arn.format(
                            cdk.ArnComponents(
                                service="bedrock",
                                region="*",
                                account="",
                                resource="foundation-model",
                                resource_name="*",
                            ),
                            cdk.Stack.of(self),
                        ),
                        cdk.Arn.format(
                            cdk.ArnComponents(
                                service="bedrock",
                                region="*",
                                resource="inference-profile",
                                resource_name="*",
                            ),
                            cdk.Stack.of(self),
                        ),
                    ],
                )
            )

        return role

    def _publish_discovery_parameters(self) -> None:
        # The dispatcher resolves harness -> runtime ARN from SSM, so enabling a new harness
        # needs no dispatcher code change (ADR-0002 consequences).
        ssm.StringParameter(
            self,
            "RuntimeArnParam",
            parameter_name=self.config.ssm_path("runtime-arn", self.harness),
            string_value=self.runtime_arn,
            description=f"AgentCore Runtime ARN executing {self.harness} jobs",
        )
