# SPDX-License-Identifier: MIT-0
"""Secrets Manager resolution, cached for the container's lifetime.

Secrets arrive as ARNs in the environment and values are fetched here (security invariant 1).
Cached because a container serves many jobs and the values do not change within its lifetime;
the cache is in-process only and never written to disk.
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from typing import Any

import boto3
from botocore.config import Config

logger = logging.getLogger(__name__)

_BOTO_CONFIG = Config(retries={"max_attempts": 5, "mode": "adaptive"})


class SecretError(RuntimeError):
    """A required secret is missing, unreadable, or not valid JSON.

    Deliberately carries no secret material: the message names the ARN and the failure mode,
    never the value or any fragment of it.
    """


class SecretResolver:
    """Fetches and caches JSON secrets by ARN."""

    def __init__(self, *, client: Any | None = None) -> None:
        self._client = client or boto3.client("secretsmanager", config=_BOTO_CONFIG)
        self._cache: dict[str, dict[str, str]] = {}

    def get_json(self, arn: str) -> dict[str, str]:
        """Resolve an ARN to a flat string-to-string mapping.

        An empty ARN returns an empty mapping rather than raising: a harness that authenticates
        with its IAM role has no secret, and that is a valid configuration, not an error
        (docs/CONTRACT.md §4.3).
        """
        if not arn:
            return {}
        if arn in self._cache:
            return self._cache[arn]

        try:
            response = self._client.get_secret_value(SecretId=arn)
        except Exception as error:
            raise SecretError(
                f"could not read secret {arn}: {type(error).__name__}. Check the runtime "
                "role's secretsmanager:GetSecretValue grant and the secret's KMS key policy."
            ) from None

        raw = response.get("SecretString")
        if not raw:
            raise SecretError(f"secret {arn} has no SecretString (binary secrets unsupported)")

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            # `from None` throughout: a JSONDecodeError's own message quotes the document it
            # failed to parse, which here is the secret.
            raise SecretError(f"secret {arn} is not valid JSON") from None

        if not isinstance(parsed, dict):
            raise SecretError(f"secret {arn} must be a JSON object of string values")

        value = {str(k): str(v) for k, v in parsed.items()}
        self._cache[arn] = value
        return value

    def require(self, arn: str, key: str) -> str:
        """Fetch one required key, raising if it is absent or still a placeholder."""
        secret = self.get_json(arn)
        value = secret.get(key, "")
        if not value or value == "REPLACE_ME":
            raise SecretError(
                f"secret {arn} is missing a populated {key!r}; an operator must set it before "
                "jobs on this harness can run"
            )
        return value


@lru_cache(maxsize=1)
def default_resolver() -> SecretResolver:
    return SecretResolver()
