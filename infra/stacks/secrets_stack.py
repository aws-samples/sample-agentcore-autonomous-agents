# SPDX-License-Identifier: MIT-0
"""Secret placeholders for git and per-harness vendor credentials.

CDK creates the secrets EMPTY and an operator populates them out of band. Secret *values* are
never in this source tree, in CDK context, or in a container environment variable — the
container resolves them at runtime by ARN (security invariant 1, docs/CONTRACT.md §10).
"""

from __future__ import annotations

from typing import Any

import aws_cdk as cdk
from aws_cdk import aws_kms as kms
from aws_cdk import aws_secretsmanager as secretsmanager
from aws_cdk import aws_ssm as ssm
from constructs import Construct

from infra.config import ForgeConfig


class SecretsStack(cdk.Stack):
    """One git secret for the platform, plus one API-key secret per harness that needs one."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        config: ForgeConfig,
        **kwargs: Any,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config
        is_prod = config.stage == "prod"
        removal = cdk.RemovalPolicy.RETAIN if is_prod else cdk.RemovalPolicy.DESTROY

        # Dedicated CMK: these secrets are the keys to a git remote and to paid model APIs, so
        # they get a key whose grants are separate from the data-plane key in StorageStack.
        self.key = kms.Key(
            self,
            "SecretsKey",
            alias=f"alias/{config.resource_name('secrets')}",
            description=f"{config.app_name} {config.stage} — git and harness credentials",
            enable_key_rotation=True,
            removal_policy=removal,
        )

        # Shape documented in docs/CONTRACT.md §4.4. `generate_secret_string` is deliberately
        # NOT used: these are externally issued credentials, so there is nothing to generate.
        # The template exists only so the console shows an operator which keys to fill in.
        self.git_secret = secretsmanager.Secret(
            self,
            "GitCredentials",
            secret_name=config.resource_name("git-credentials"),
            description=(
                "Git credentials used by agent jobs to clone and push work branches. "
                "Token MUST be scoped to push branches and open PRs only — never to "
                "force-push or merge the default branch (invariant 4)."
            ),
            encryption_key=self.key,
            removal_policy=removal,
            secret_object_value={
                "provider": cdk.SecretValue.unsafe_plain_text("github"),
                "token": cdk.SecretValue.unsafe_plain_text("REPLACE_ME"),
                "userName": cdk.SecretValue.unsafe_plain_text("agent-forge[bot]"),
                "userEmail": cdk.SecretValue.unsafe_plain_text(
                    "agent-forge@users.noreply.github.com"
                ),
            },
        )

        # The §6.2 webhook HMAC secret, in its OWN secret rather than a field of the git
        # credential (threat-model T008): the webhook Lambda is the only principal that reads
        # it, so it is out of reach of the runtime roles and the read/submit Lambdas that must
        # read the git secret. Provisioned by `forge configure --webhook` (generated when not
        # supplied); created empty here.
        self.webhook_secret = secretsmanager.Secret(
            self,
            "WebhookSecret",
            secret_name=config.resource_name("webhook-secret"),
            description=(
                "Shared secret GitHub signs webhook deliveries with (X-Hub-Signature-256). "
                "Read only by the webhook ingress Lambda."
            ),
            encryption_key=self.key,
            removal_policy=removal,
            secret_object_value={
                "webhookSecret": cdk.SecretValue.unsafe_plain_text("REPLACE_ME"),
            },
        )

        # Per-harness vendor API keys. Only harnesses that cannot authenticate with IAM get
        # one; Claude Code authenticates to Bedrock with its runtime role and so has no secret
        # at all, which is why `needs_api_key` gates this (ADR-0002).
        self.harness_secrets: dict[str, secretsmanager.Secret] = {}
        for harness in config.harnesses:
            if not config.harness_opts(harness)["needs_api_key"]:
                continue
            env_var = {"codex": "OPENAI_API_KEY", "kiro": "KIRO_API_KEY"}[harness]
            self.harness_secrets[harness] = secretsmanager.Secret(
                self,
                f"HarnessCredentials{harness.capitalize()}",
                secret_name=config.resource_name(f"harness-{harness}"),
                description=(
                    f"API key for the {harness} harness, injected as {env_var} into that "
                    "harness's runtime only."
                ),
                encryption_key=self.key,
                removal_policy=removal,
                secret_object_value={
                    env_var: cdk.SecretValue.unsafe_plain_text("REPLACE_ME"),
                },
            )

        self._publish_discovery_parameters()
        self._outputs()

    def secret_arn_for(self, harness: str) -> str:
        """ARN of the harness's API-key secret, or empty string when it uses IAM auth.

        The container treats an empty ``FORGE_HARNESS_SECRET_ARN`` as "no vendor key needed".
        """
        secret = self.harness_secrets.get(harness)
        return secret.secret_arn if secret else ""

    def _publish_discovery_parameters(self) -> None:
        # ARNs, not values. Publishing an ARN to SSM is safe; publishing a secret is not.
        ssm.StringParameter(
            self,
            "GitSecretArnParam",
            parameter_name=self.config.ssm_path("git-secret-arn"),
            string_value=self.git_secret.secret_arn,
            description="Secrets Manager ARN of the git credentials used by agent jobs",
        )
        ssm.StringParameter(
            self,
            "WebhookSecretArnParam",
            parameter_name=self.config.ssm_path("webhook-secret-arn"),
            string_value=self.webhook_secret.secret_arn,
            description="Secrets Manager ARN of the §6.2 webhook HMAC secret",
        )
        for harness, secret in self.harness_secrets.items():
            ssm.StringParameter(
                self,
                f"HarnessSecretArnParam{harness.capitalize()}",
                parameter_name=self.config.ssm_path("harness-secret-arn", harness),
                string_value=secret.secret_arn,
                description=f"Secrets Manager ARN of the {harness} harness API key",
            )

    def _outputs(self) -> None:
        cdk.CfnOutput(self, "GitSecretArn", value=self.git_secret.secret_arn)
        cdk.CfnOutput(
            self,
            "PopulateSecretsHint",
            value=(
                "Populate with: aws secretsmanager put-secret-value --secret-id "
                f"{self.git_secret.secret_name} --secret-string '{{\"provider\":\"github\",...}}'"
            ),
            description="Secrets are created empty; an operator must populate them out of band",
        )
