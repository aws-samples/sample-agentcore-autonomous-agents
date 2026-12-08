# SPDX-License-Identifier: MIT-0
"""``forge configure`` — provision the git and harness credentials (docs/CONTRACT.md §9).

CDK creates every secret with its credential-shaped keys set to the literal ``REPLACE_ME``
(§9, ``infra/stacks/secrets_stack.py``), so a deploy succeeds while jobs are still unrunnable.
This module closes that gap, and what it *refuses* to do matters as much as what it does:

* **No secret ever reaches argv.** There is deliberately no ``--token`` / ``--api-key`` option:
  a value comes from a no-echo prompt, from the §9.2 environment variables, or from stdin.
  A flag would put the credential in shell history and in ``ps`` output (§9.1 rule 1). The
  GitHub App private key (the preferred git mode, ADR-0008) is collected as a **file path** and
  read from disk, so the PEM itself is never typed, echoed, or exported.
* **No secret is ever rendered.** Not in a table, not in an error, not truncated, not masked
  with a visible prefix. Only :func:`_validate_*` and :func:`_put_secret_value` see a value and
  both hand it straight to a header or an API parameter; text derived from an exception is run
  through :func:`_redact` as a backstop (§9.1 rule 2).
* **Physical names are never constructed here.** Targets are discovered from the §1 SSM
  parameters, so a rename in CDK cannot leave the CLI writing to a secret that no longer
  exists, and the operator never has to know a secret's name (§9.1 rule 3).
* **A git token carrying more than "push a branch, open a PR" is rejected, not warned about.**
  This is the one place security invariant 4 / ADR-0005 boundary 2 is mechanically enforced
  rather than documented, so there is deliberately no override flag (§9.1 rule 5).

``--check`` is the authoritative readiness answer (§9.3): it runs with the operator's own
credentials and inspects the actual values, where ``GET /harnesses`` can only report the
advisory ``forge:credential-state`` tag.

The command itself is declared in :mod:`forge_cli.main` next to the other verbs, which imports
this module lazily from the command body; this module can therefore import main's exit codes,
consoles, and renderers in the normal way without an import cycle.
"""

from __future__ import annotations

import getpass
import json as jsonlib
import os
import secrets as pysecrets
import shutil
import subprocess  # nosec B404
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

import httpx
import jwt
import typer
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from rich.table import Table
from rich.text import Text

from .config import DEFAULT_APP, DEFAULT_STAGE, ConfigError, make_client, ssm_path
from .main import (
    EXIT_AUTH,
    EXIT_JOB_FAILED,
    EXIT_OK,
    _emit_json,
    _err,
    _out,
    _print_error,
    _UsageError,
)

# The placeholder CDK writes into every credential-shaped key (§9). A value equal to this is
# "not configured", which is what makes `--check` able to answer honestly without a tag.
PLACEHOLDER: Final[str] = "REPLACE_ME"

# §9.3. Advisory only: it records that `forge configure` ran, not that the value still works.
CREDENTIAL_STATE_TAG: Final[str] = "forge:credential-state"
CREDENTIAL_STATE_CONFIGURED: Final[str] = "configured"

# §4.4. Mirrors `infra.config.HARNESS_DEFAULTS[h]["needs_api_key"]` plus the env-var mapping in
# `secrets_stack.py`: a harness absent from this map authenticates with IAM and has no secret.
# The CLI cannot import `infra`, so the one fact it duplicates is this table — and discovery
# still cross-checks it against the SSM parameters CDK actually published.
HARNESS_SECRET_FIELD: Final[dict[str, str]] = {
    "codex": "OPENAI_API_KEY",
    "kiro": "KIRO_API_KEY",
}

GIT_TOKEN_FIELD: Final[str] = "token"

# §4.4's second git secret shape: a GitHub App instead of a PAT. Preferred (§9, ADR-0008)
# because the installation bounds reachable repositories, the container mints per-job
# single-repository tokens that expire in an hour, and revocation is "uninstall the App".
GIT_PROVIDER_APP: Final[str] = "github-app"
GIT_APP_FIELDS: Final[tuple[str, ...]] = ("appId", "installationId", "privateKey")

# §9.2 environment variables, used by `--from-env`.
ENV_GIT_TOKEN: Final[str] = "FORGE_GIT_TOKEN"
# App mode (§9.2): the key arrives as a FILE PATH, never as a value — a multi-line PEM in an
# environment variable gets mangled by shells and would tempt people into `ps`-visible exports.
ENV_GIT_APP_ID: Final[str] = "FORGE_GIT_APP_ID"
ENV_GIT_INSTALLATION_ID: Final[str] = "FORGE_GIT_INSTALLATION_ID"
ENV_GIT_APP_KEY_FILE: Final[str] = "FORGE_GIT_APP_PRIVATE_KEY_FILE"
ENV_GIT_APP_VARS: Final[tuple[str, ...]] = (
    ENV_GIT_APP_ID,
    ENV_GIT_INSTALLATION_ID,
    ENV_GIT_APP_KEY_FILE,
)
ENV_HARNESS_KEY: Final[dict[str, str]] = {
    "codex": "FORGE_CODEX_API_KEY",
    "kiro": "FORGE_KIRO_API_KEY",
}
# Git identity is not a credential, so it *may* come from the environment in any mode.
ENV_GIT_IDENTITY: Final[dict[str, str]] = {
    "userName": "FORGE_GIT_USER_NAME",
    "userEmail": "FORGE_GIT_USER_EMAIL",
    "provider": "FORGE_GIT_PROVIDER",
}
DEFAULT_GIT_PROVIDER: Final[str] = "github"

# Scopes that would let the token do more than push a branch and open a PR. Possession of any
# one of these is a hard stop with no override (§9.1 rule 5).
DANGEROUS_GITHUB_SCOPES: Final[frozenset[str]] = frozenset(
    {
        "admin:org",
        "admin:enterprise",
        "admin:repo_hook",
        "delete_repo",
        "site_admin",
        "workflow",
    }
)

GITHUB_USER_URL: Final[str] = "https://api.github.com/user"
# App-mode validation (§9.1 rule 4): GET /app with an app JWT proves the appId and private key
# match; GET /app/installations/{id} proves the installation exists. Both are free.
GITHUB_APP_URL: Final[str] = "https://api.github.com/app"
GITHUB_APP_INSTALLATION_URL: Final[str] = "https://api.github.com/app/installations/{id}"
# Listing models is the cheapest authenticated OpenAI call and consumes no model quota.
OPENAI_MODELS_URL: Final[str] = "https://api.openai.com/v1/models"

# Short on purpose: a restricted network should surface as "could not verify" in seconds, not
# hang an operator or a CI step.
HTTP_TIMEOUT_SEC: Final[float] = 10.0

_FINE_GRAINED_ADVICE: Final[str] = (
    "Recommended token: a fine-grained PAT limited to the target repositories with "
    "Contents: read and write and Pull requests: read and write, and nothing else."
)

Outcome = Literal["valid", "invalid", "refused", "unverifiable", "unchecked"]
Action = Literal[
    "no-secret", "configured", "unconfigured", "written", "skipped", "refused", "failed"
]


class CredentialAccessError(RuntimeError):
    """The operator's AWS credentials cannot do what this command needs (exit 3).

    The message always names the exact IAM action and resource, because "AccessDenied" on its
    own costs the operator a round-trip to CloudTrail.
    """


class ConfigureFailure(RuntimeError):
    """A write or validation failed in a way the operator can act on (exit 1)."""


# --- discovery (CONTRACT §1) -----------------------------------------------------------------


@dataclass(frozen=True)
class Target:
    """One secret field this command can populate."""

    key: str
    label: str
    arn: str
    field_name: str
    env_var: str
    harness: str | None = None


@dataclass(frozen=True)
class StageSecrets:
    """What one deployed stage needs credentials for."""

    app: str
    stage: str
    region: str | None
    harnesses: tuple[str, ...]
    targets: tuple[Target, ...]
    # Harnesses that authenticate with IAM and so have no secret at all (currently `claude`).
    iam_auth_harnesses: tuple[str, ...]
    # ARN of the §6.2 webhook secret (its own secret, not a git field — threat-model T008).
    # None on a stage deployed before the split, so --webhook/--check degrade gracefully.
    webhook_arn: str | None = None
    # The §6.2 ingress URL (`webhook-url`), what the GitHub App's webhook must point at.
    webhook_url: str | None = None

    def target(self, key: str) -> Target | None:
        return next((t for t in self.targets if t.key == key), None)


def discover_stage_secrets(
    *, app: str | None, stage: str | None, region: str | None, profile: str | None
) -> StageSecrets:
    """Resolve the stage's secret targets from SSM.

    Deliberately separate from :func:`forge_cli.config.resolve_config`: that function resolves
    the *API* wiring (and caches it for an hour), while this one resolves ARNs for a command
    that must never act on a stale answer, and it needs parameters ``resolve_config`` does not
    read. Keeping them apart means ``forge configure`` cannot change the shape of the config
    every other command depends on.
    """
    app = app or os.environ.get("FORGE_APP") or DEFAULT_APP
    stage = stage or os.environ.get("FORGE_STAGE") or DEFAULT_STAGE
    region = region or os.environ.get("FORGE_REGION") or None

    ssm = make_client("ssm", region=region, profile=profile)
    resolved_region: str | None = getattr(ssm.meta, "region_name", None) or region

    harnesses_path = ssm_path(app, stage, "harnesses")
    git_arn_path = ssm_path(app, stage, "git-secret-arn")
    webhook_arn_path = ssm_path(app, stage, "webhook-secret-arn")
    webhook_url_path = ssm_path(app, stage, "webhook-url")
    found = _get_parameters(
        ssm,
        [harnesses_path, git_arn_path, webhook_arn_path, webhook_url_path],
        app=app,
        stage=stage,
    )

    raw_harnesses = found.get(harnesses_path)
    if raw_harnesses is None:
        raise _not_deployed(harnesses_path, app=app, stage=stage, region=resolved_region)
    harnesses = tuple(h.strip() for h in raw_harnesses.split(",") if h.strip())

    git_arn = found.get(git_arn_path)
    if not git_arn:
        raise _not_deployed(git_arn_path, app=app, stage=stage, region=resolved_region)
    # Captured now, before `found` is reassigned by the harness-ARN lookup below.
    webhook_arn = found.get(webhook_arn_path)
    webhook_url = found.get(webhook_url_path)

    targets: list[Target] = [
        Target(
            key="git",
            label="git token",
            arn=git_arn,
            field_name=GIT_TOKEN_FIELD,
            env_var=ENV_GIT_TOKEN,
        )
    ]

    needs_key = [h for h in harnesses if h in HARNESS_SECRET_FIELD]
    arn_paths = {h: ssm_path(app, stage, "harness-secret-arn", h) for h in needs_key}
    if arn_paths:
        found = _get_parameters(ssm, list(arn_paths.values()), app=app, stage=stage)
        for harness, path in arn_paths.items():
            arn = found.get(path)
            if not arn:
                raise _not_deployed(path, app=app, stage=stage, region=resolved_region)
            targets.append(
                Target(
                    key=harness,
                    label=f"{harness} API key",
                    arn=arn,
                    field_name=HARNESS_SECRET_FIELD[harness],
                    env_var=ENV_HARNESS_KEY[harness],
                    harness=harness,
                )
            )

    return StageSecrets(
        app=app,
        stage=stage,
        region=resolved_region,
        harnesses=harnesses,
        targets=tuple(targets),
        iam_auth_harnesses=tuple(h for h in harnesses if h not in HARNESS_SECRET_FIELD),
        webhook_arn=webhook_arn,
        webhook_url=webhook_url,
    )


def _get_parameters(ssm: Any, names: Sequence[str], *, app: str, stage: str) -> dict[str, str]:
    """One ``GetParameters`` call, with credential problems translated to exit code 3."""
    try:
        response = ssm.get_parameters(Names=list(names))
    except NoCredentialsError as exc:
        raise CredentialAccessError(
            "No AWS credentials found. `forge configure` writes Secrets Manager with your own "
            "credentials, so set AWS_PROFILE / run your SSO login first."
        ) from exc
    except ClientError as exc:
        code = _error_code(exc)
        if code in {"AccessDeniedException", "AccessDenied"}:
            raise CredentialAccessError(
                f"Access denied reading {ssm_path(app, stage, '*')}. Your credentials need "
                f"ssm:GetParameters on arn:aws:ssm:<region>:<account-id>:parameter"
                f"{ssm_path(app, stage, '*')}."
            ) from exc
        raise ConfigError(f"Could not read SSM parameters ({code}): {exc}") from exc
    except BotoCoreError as exc:
        raise ConfigError(f"Could not read SSM parameters: {exc}") from exc

    parameters: list[dict[str, Any]] = response.get("Parameters", [])
    return {str(p["Name"]): str(p["Value"]) for p in parameters}


def _not_deployed(path: str, *, app: str, stage: str, region: str | None) -> ConfigError:
    return ConfigError(
        f"{path} is not in SSM, so app {app!r} stage {stage!r} does not look fully deployed in "
        f"{region or 'this region'}.\n"
        "Check --app/--stage/--region, or deploy with: "
        f"cdk deploy --all -c appName={app} -c stage={stage}"
    )


# --- reading current state -------------------------------------------------------------------


@dataclass
class SecretState:
    """What a secret currently holds — never the value itself."""

    name: str
    configured: bool
    detail: str
    tag: str | None = None
    # The decoded JSON object, kept only so a write can merge instead of overwrite (rule 6).
    # Treated as secret material: never rendered, never logged.
    payload: dict[str, Any] = field(default_factory=dict)


def inspect_secret(sm: Any, target: Target) -> SecretState:
    """Read one secret's real state: the authoritative answer `--check` reports (§9.3)."""
    described = _secrets_call(
        sm.describe_secret, target, "secretsmanager:DescribeSecret", SecretId=target.arn
    )
    tags: list[dict[str, Any]] = described.get("Tags") or []
    tag = next((str(t.get("Value")) for t in tags if t.get("Key") == CREDENTIAL_STATE_TAG), None)
    name = str(described.get("Name") or target.arn.rsplit(":", 1)[-1])

    current = _secrets_call(
        sm.get_secret_value, target, "secretsmanager:GetSecretValue", SecretId=target.arn
    )
    raw = current.get("SecretString")
    if not isinstance(raw, str):
        return SecretState(
            name=name,
            configured=False,
            detail="binary secret, not the §4.4 JSON shape",
            tag=tag,
        )
    try:
        decoded = jsonlib.loads(raw)
    except ValueError:
        # The content could be anything, including a bare token, so it is never echoed.
        return SecretState(name=name, configured=False, detail="value is not JSON (§4.4)", tag=tag)
    if not isinstance(decoded, dict):
        return SecretState(
            name=name, configured=False, detail="value is not a JSON object (§4.4)", tag=tag
        )

    if target.key == "git" and decoded.get("provider") == GIT_PROVIDER_APP:
        # §4.4's App shape holds signing material instead of a token, so readiness is judged on
        # its own three fields — a leftover placeholder `token` from before the switch is inert.
        missing = [
            key
            for key in GIT_APP_FIELDS
            if not isinstance(decoded.get(key), str)
            or not str(decoded[key]).strip()
            or decoded[key] == PLACEHOLDER
        ]
        if missing:
            detail, configured = f"github-app mode, but {', '.join(missing)} missing", False
        else:
            detail, configured = "github-app credentials are set", True
        return SecretState(
            name=name, configured=configured, detail=detail, tag=tag, payload=decoded
        )

    value = decoded.get(target.field_name)
    if value is None:
        detail, configured = f"{target.field_name} key is absent", False
    elif not isinstance(value, str) or not value.strip():
        detail, configured = f"{target.field_name} is empty", False
    elif value == PLACEHOLDER:
        detail, configured = f"{target.field_name} is still {PLACEHOLDER}", False
    else:
        detail, configured = f"{target.field_name} is set", True
    return SecretState(name=name, configured=configured, detail=detail, tag=tag, payload=decoded)


def _secrets_call(
    operation: Callable[..., Any], target: Target, action: str, **kwargs: Any
) -> dict[str, Any]:
    """Call one Secrets Manager operation, naming the IAM action if it is denied."""
    try:
        response: dict[str, Any] = operation(**kwargs)
    except NoCredentialsError as exc:
        raise CredentialAccessError(
            "No AWS credentials found. `forge configure` needs your own AWS credentials to "
            "read and write Secrets Manager."
        ) from exc
    except ClientError as exc:
        code = _error_code(exc)
        if code in {"AccessDeniedException", "AccessDenied"}:
            raise CredentialAccessError(
                f"Access denied on the {target.label} secret. Your credentials need "
                f"{action} on {target.arn}."
            ) from exc
        if code in {"DecryptionFailure", "KMSAccessDeniedException"}:
            raise CredentialAccessError(
                f"Secrets Manager could not use the CMK for the {target.label} secret. Your "
                f"credentials need kms:Decrypt (and kms:GenerateDataKey for a write) on the "
                f"key encrypting {target.arn}."
            ) from exc
        if code == "ResourceNotFoundException":
            raise ConfigError(
                f"The {target.label} secret ({target.arn}) does not exist. SSM still advertises "
                "it, so the stage was most likely partially destroyed — redeploy the secrets "
                "stack."
            ) from exc
        raise ConfigureFailure(f"{action} failed for the {target.label} secret ({code}).") from exc
    except BotoCoreError as exc:
        # Deliberately not interpolating `exc`: a client-side botocore error can stringify the
        # parameters it was given, which for a write would include the credential.
        raise ConfigureFailure(
            f"{action} failed for the {target.label} secret ({type(exc).__name__})."
        ) from exc
    return response


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


# --- validation (CONTRACT §9.1 rule 4) -------------------------------------------------------


@dataclass(frozen=True)
class Validation:
    """The verdict on a credential, with no trace of the credential in it."""

    outcome: Outcome
    summary: str
    notes: tuple[str, ...] = ()


def validate_git_token(token: str) -> Validation:
    """``GET /user`` to prove liveness, then the scope header to enforce invariant 4."""
    response, failure = _http_get(GITHUB_USER_URL, token)
    if response is None:
        return Validation("unverifiable", f"Could not reach api.github.com: {failure}")
    if response.status_code == 401:
        return Validation("invalid", "GitHub rejected the token (401 on GET /user).")
    if response.status_code in {403, 429}:
        return Validation(
            "unverifiable",
            f"GitHub answered {response.status_code} (rate limited or blocked), so the token "
            "could not be verified.",
        )
    if response.status_code != 200:
        return Validation("unverifiable", f"GitHub answered {response.status_code} on GET /user.")

    login = _json_field(response, "login") or "an unknown account"
    summary = f"GitHub accepted the token as {login}."
    identity_note = (
        f"Confirm {login} is the bot account you want jobs to push as, not your own user."
    )

    raw_scopes = response.headers.get("x-oauth-scopes")
    if raw_scopes is None or not raw_scopes.strip():
        # Fine-grained PATs carry no scope header; permissions cannot be enumerated over the
        # API, so liveness is all that can honestly be claimed.
        return Validation(
            "valid",
            summary,
            (
                identity_note,
                "No x-oauth-scopes header, so this looks like a fine-grained token and its "
                "permissions could NOT be verified automatically. Check them by hand.",
                _FINE_GRAINED_ADVICE,
            ),
        )

    scopes = {s.strip() for s in raw_scopes.split(",") if s.strip()}
    dangerous = sorted(scopes & DANGEROUS_GITHUB_SCOPES)
    if dangerous:
        return Validation(
            "refused",
            f"Refusing to store this token: it carries {', '.join(dangerous)}.",
            (
                "A job's git token may push branches and open pull requests, nothing more "
                "(CONTRACT §10 invariant 4, ADR-0005 boundary 2). There is no override flag.",
                f"Issue a new token without {', '.join(dangerous)} and re-run.",
                _FINE_GRAINED_ADVICE,
            ),
        )
    notes = [identity_note, f"classic token, scopes: {', '.join(sorted(scopes))}"]
    if "repo" in scopes:
        notes.append(
            "The broad `repo` scope also grants write access to every repository this account "
            "can reach. Prefer a fine-grained token: " + _FINE_GRAINED_ADVICE
        )
    return Validation("valid", summary, tuple(notes))


@dataclass(frozen=True)
class GitAppInput:
    """The three GitHub App values. ``private_key`` is secret material: never rendered."""

    app_id: str
    installation_id: str
    private_key: str


def _private_key_problem(pem: str) -> str | None:
    """Why the PEM is unusable, or None. Names the parser's exception type, never the content."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    try:
        key = load_pem_private_key(pem.encode(), password=None)
    except Exception as exc:  # noqa: BLE001 - cryptography raises several unrelated types
        return (
            f"the file does not contain a parseable, unencrypted PEM private key "
            f"({type(exc).__name__}). Download the App's key from GitHub → the App's settings "
            "→ Private keys, and point at that .pem file."
        )
    if not isinstance(key, rsa.RSAPrivateKey):
        return (
            f"the key is {type(key).__name__}, but a GitHub App private key is RSA. "
            "Point at the .pem GitHub generated for the App."
        )
    return None


def _github_app_jwt(app_id: str, private_key: str) -> str:
    """A short-lived RS256 JWT authenticating as the App (iss = appId), for the §9.1 checks."""
    now = int(time.time())
    # iat backdated 60s against clock skew; exp well inside GitHub's 10-minute ceiling.
    return jwt.encode(
        {"iat": now - 60, "exp": now + 540, "iss": app_id}, private_key, algorithm="RS256"
    )


def validate_github_app(creds: GitAppInput) -> Validation:
    """``GET /app`` proves the appId/private key pair; ``GET /app/installations/{id}`` the id."""
    try:
        app_jwt = _github_app_jwt(creds.app_id, creds.private_key)
    except Exception as exc:  # noqa: BLE001 - PyJWT raises several unrelated types
        # No exception text: PyJWT/cryptography errors can quote the material they rejected.
        return Validation(
            "invalid", f"The private key could not sign an App JWT ({type(exc).__name__})."
        )

    response, failure = _http_get(GITHUB_APP_URL, app_jwt)
    if response is None:
        return Validation("unverifiable", f"Could not reach api.github.com: {failure}")
    if response.status_code == 401:
        return Validation(
            "invalid",
            "GitHub rejected the App JWT (401 on GET /app): the App id and private key do not "
            "match an active GitHub App.",
            (
                "Check the numeric App id on the App's settings page, and re-download its "
                "private key if in doubt.",
            ),
        )
    if response.status_code != 200:
        return Validation("unverifiable", f"GitHub answered {response.status_code} on GET /app.")
    app_name = _json_field(response, "slug") or _json_field(response, "name") or "the App"

    inst, failure = _http_get(GITHUB_APP_INSTALLATION_URL.format(id=creds.installation_id), app_jwt)
    if inst is None:
        return Validation("unverifiable", f"Could not reach api.github.com: {failure}")
    if inst.status_code == 404:
        return Validation(
            "invalid",
            f"GitHub accepted the key as App {app_name}, but installation "
            f"{creds.installation_id} was not found for it (404 on GET /app/installations).",
            (
                "Use the id from the installation's URL (Settings → Integrations → the App → "
                "`installations/<id>`), and make sure the App is installed on the account that "
                "owns the target repositories.",
            ),
        )
    if inst.status_code != 200:
        return Validation(
            "unverifiable",
            f"GitHub answered {inst.status_code} on GET /app/installations/"
            f"{creds.installation_id}.",
        )

    account = "an unknown account"
    try:
        body = inst.json()
        if isinstance(body, dict) and isinstance(body.get("account"), dict):
            account = str(body["account"].get("login") or account)
    except ValueError:
        pass
    return Validation(
        "valid",
        f"GitHub accepted the key as App {app_name}; installation {creds.installation_id} "
        f"is on {account}.",
        (
            "Jobs will mint per-job tokens scoped to the one repository each job targets, "
            "expiring after an hour (ADR-0008).",
            "Make sure the App is installed on every repository jobs should reach, with "
            "Contents: read and write, Pull requests: read and write, and Commit statuses: "
            "read and write (plus Checks: read-only for the review loop).",
        ),
    )


def validate_codex_key(key: str) -> Validation:
    """``GET /v1/models`` — authenticated, and it consumes no model quota."""
    response, failure = _http_get(OPENAI_MODELS_URL, key)
    if response is None:
        return Validation("unverifiable", f"Could not reach api.openai.com: {failure}")
    if response.status_code == 200:
        return Validation(
            "valid",
            "OpenAI accepted the key (GET /v1/models).",
            ("Listing models consumes no model quota, so this check costs nothing.",),
        )
    if response.status_code == 401:
        return Validation("invalid", "OpenAI rejected the key (401 on GET /v1/models).")
    if response.status_code in {403, 429}:
        return Validation(
            "unverifiable",
            f"OpenAI answered {response.status_code}, which means rate limited or not "
            "entitled rather than invalid.",
        )
    return Validation("unverifiable", f"OpenAI answered {response.status_code} on GET /v1/models.")


def validate_kiro_key(_key: str) -> Validation:
    """No endpoint is documented for a ``KIRO_API_KEY``, so claim nothing beyond a sanity check.

    Inventing one would be worse than admitting the gap: a check against a guessed URL would
    report a confident, meaningless verdict.
    """
    return Validation(
        "unchecked",
        "Kiro keys cannot be verified: there is no documented public endpoint for it.",
        (
            "The CLI only checked that the value is present and is not the "
            f"{PLACEHOLDER} placeholder.",
            "Whether the key works will first be known when a kiro job runs — watch the first "
            "job's events.",
        ),
    )


VALIDATORS: Final[dict[str, Callable[[str], Validation]]] = {
    "git": validate_git_token,
    "codex": validate_codex_key,
    "kiro": validate_kiro_key,
}


def _http_get(url: str, bearer: str) -> tuple[httpx.Response | None, str]:
    """GET with a bearer token. Returns ``(None, reason)`` when the network is the problem."""
    try:
        with httpx.Client(timeout=HTTP_TIMEOUT_SEC, follow_redirects=False) as client:
            return (
                client.get(
                    url,
                    headers={
                        "Authorization": f"Bearer {bearer}",
                        "Accept": "application/json",
                        # Pins GitHub's response shape; harmless to OpenAI.
                        "X-GitHub-Api-Version": "2022-11-28",
                    },
                ),
                "",
            )
    except httpx.HTTPError as exc:
        # `_redact` is a backstop: httpx does not put request headers in its exception text,
        # and this guarantees a future version cannot start.
        return None, _redact(f"{type(exc).__name__}: {exc}", bearer)


def _json_field(response: httpx.Response, key: str) -> str | None:
    try:
        body = response.json()
    except ValueError:
        return None
    if isinstance(body, dict) and isinstance(body.get(key), str):
        return str(body[key])
    return None


def _redact(text: str, secret: str) -> str:
    """Last line of defence: never let a credential ride out inside borrowed text."""
    if not secret:
        return text
    return text.replace(secret, "***")


# --- writing ---------------------------------------------------------------------------------


def merge_secret_payload(
    existing: dict[str, Any], target: Target, value: str, extra: dict[str, str]
) -> dict[str, Any]:
    """Replace only the credential field, keeping everything the operator set before (rule 6).

    ``extra`` carries the explicitly supplied git identity; nothing else is touched, so a
    ``userName``/``userEmail`` edited in the console survives a token rotation.
    """
    merged: dict[str, Any] = dict(existing)
    merged[target.field_name] = value
    for key, supplied in extra.items():
        if supplied:
            merged[key] = supplied
    if target.key == "git":
        merged.setdefault("provider", DEFAULT_GIT_PROVIDER)
    return merged


def merge_git_app_payload(
    existing: dict[str, Any], creds: GitAppInput, extra: dict[str, str]
) -> dict[str, Any]:
    """The §4.4 App shape, merged over what is already stored (rule 6, like the PAT path).

    ``provider`` is forced to ``github-app`` — that is the whole point of the write — but a
    ``userName``/``userEmail`` the operator set before, and any leftover ``token``, survive
    untouched; the container dispatches on ``provider``, so a stale token is inert.
    """
    merged: dict[str, Any] = dict(existing)
    merged["provider"] = GIT_PROVIDER_APP
    merged["appId"] = creds.app_id
    merged["installationId"] = creds.installation_id
    merged["privateKey"] = creds.private_key
    for key, supplied in extra.items():
        if supplied and key != "provider":
            merged[key] = supplied
    return merged


def put_secret(sm: Any, target: Target, payload: dict[str, Any]) -> None:
    _secrets_call(
        sm.put_secret_value,
        target,
        "secretsmanager:PutSecretValue",
        SecretId=target.arn,
        SecretString=jsonlib.dumps(payload),
    )


def tag_configured(sm: Any, target: Target) -> str | None:
    """Apply §9.3's tag. Returns a note when tagging failed but the write already succeeded."""
    try:
        sm.tag_resource(
            SecretId=target.arn,
            Tags=[{"Key": CREDENTIAL_STATE_TAG, "Value": CREDENTIAL_STATE_CONFIGURED}],
        )
    except (ClientError, BotoCoreError) as exc:
        code = _error_code(exc) if isinstance(exc, ClientError) else type(exc).__name__
        return (
            f"The value was stored, but tagging {CREDENTIAL_STATE_TAG}="
            f"{CREDENTIAL_STATE_CONFIGURED} failed ({code}), so GET /harnesses may keep "
            "reporting this harness as unconfigured. Grant secretsmanager:TagResource on "
            f"{target.arn} and re-run, or ignore it — `forge configure --check` reads the "
            "value, not the tag."
        )
    return None


# --- input (CONTRACT §9.1 rule 1) ------------------------------------------------------------


def _stdin_is_tty() -> bool:
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):  # pragma: no cover - closed stdin
        return False


def _prompt_secret(label: str) -> str:
    """No-echo prompt. ``getpass`` writes to the tty, so the value never touches stdout."""
    return getpass.getpass(f"{label} (input hidden): ")


def _read_stdin_value() -> str:
    return sys.stdin.read().strip()


def _confirm(question: str) -> bool:
    return bool(typer.confirm(question, default=False))


def _git_identity_from_env() -> dict[str, str]:
    """Only keys the operator explicitly exported; everything else keeps its stored value."""
    return {
        field_name: value
        for field_name, env_var in ENV_GIT_IDENTITY.items()
        if (value := (os.environ.get(env_var) or "").strip())
    }


# --- GitHub App input (the preferred git mode, ADR-0008) ---------------------------------------


def _read_private_key_file(path: str) -> str:
    """Read the App's .pem by path. A file path keeps the key off argv and out of `ps` output."""
    try:
        return Path(path).expanduser().read_text()
    except OSError as exc:
        raise ConfigureFailure(
            f"could not read the private key file {path!r} ({type(exc).__name__}). "
            "Point at the .pem downloaded from the App's settings page."
        ) from exc


def _git_app_from_env() -> GitAppInput | None:
    """The §9.2 App variables, or None when none are set (PAT mode). Partial sets are an error."""
    values = {name: (os.environ.get(name) or "").strip() for name in ENV_GIT_APP_VARS}
    if not any(values.values()):
        return None
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise _UsageError(
            f"GitHub App mode needs all three of {', '.join(ENV_GIT_APP_VARS)}; "
            f"{', '.join(missing)} {'is' if len(missing) == 1 else 'are'} not set. "
            "Export the rest, or unset them all to use FORGE_GIT_TOKEN (PAT mode)."
        )
    return GitAppInput(
        app_id=values[ENV_GIT_APP_ID],
        installation_id=values[ENV_GIT_INSTALLATION_ID],
        private_key=_read_private_key_file(values[ENV_GIT_APP_KEY_FILE]),
    )


def _prompt_git_mode() -> Literal["app", "pat"]:
    """Which git credential mode an interactive operator wants. App is the default (ADR-0008)."""
    answer = (
        typer.prompt(
            "Git credential mode — GitHub App (recommended) or personal access token? [app/pat]",
            default="app",
        )
        .strip()
        .lower()
    )
    return "pat" if answer in {"pat", "token", "p", "t", "2"} else "app"


def _prompt_git_app() -> GitAppInput:
    """Collect the three App values interactively. None of the prompts is a secret: the key
    arrives as a file path and is read from disk, never typed or echoed."""
    app_id = typer.prompt("GitHub App id (numeric, from the App's settings page)").strip()
    installation_id = typer.prompt(
        "Installation id (from the installation URL: .../installations/<id>)"
    ).strip()
    key_path = typer.prompt("Path to the App's private key .pem file").strip()
    return GitAppInput(
        app_id=app_id,
        installation_id=installation_id,
        private_key=_read_private_key_file(key_path),
    )


def _acquire_git_app(*, from_env: bool, interactive: bool) -> GitAppInput | None:
    """The App credentials for this run, or None meaning the PAT path handles the git target.

    Piped stdin stays PAT-only: a single piped value can only sensibly be a token, and the App
    mode's three values plus a key file have the env route for non-interactive use.
    """
    if from_env:
        return _git_app_from_env()
    if interactive:
        return _prompt_git_app() if _prompt_git_mode() == "app" else None
    return None


# --- the command -----------------------------------------------------------------------------


@dataclass
class Row:
    """One line of the report. Holds no credential material."""

    target_key: str
    label: str
    secret_name: str
    action: Action
    detail: str
    tag: str | None = None
    configured: bool = False
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "credential": self.target_key,
            "label": self.label,
            "secretName": self.secret_name,
            "configured": self.configured,
            "action": self.action,
            "state": self.detail,
            "credentialStateTag": self.tag,
            "notes": list(self.notes),
        }


def run_configure(
    *,
    harnesses: Sequence[str] | None = None,
    git: bool = False,
    webhook: bool = False,
    check: bool = False,
    repo: str | None = None,
    from_env: bool = False,
    no_validate: bool = False,
    assume_yes: bool = False,
    json_output: bool = False,
    app: str | None = None,
    stage: str | None = None,
    region: str | None = None,
    profile: str | None = None,
) -> None:
    """Entry point called by ``forge configure``; always exits via :class:`typer.Exit`."""
    try:
        _run(
            harnesses=harnesses or [],
            git=git,
            webhook=webhook,
            check=check,
            repo=repo,
            from_env=from_env,
            no_validate=no_validate,
            assume_yes=assume_yes,
            json_output=json_output,
            app=app,
            stage=stage,
            region=region,
            profile=profile,
        )
    except CredentialAccessError as exc:
        _print_error("aws auth error", str(exc))
        raise typer.Exit(EXIT_AUTH) from exc
    except ConfigureFailure as exc:
        _print_error("error", str(exc))
        raise typer.Exit(EXIT_JOB_FAILED) from exc


def _run(
    *,
    harnesses: Sequence[str],
    git: bool,
    webhook: bool,
    check: bool,
    repo: str | None,
    from_env: bool,
    no_validate: bool,
    assume_yes: bool,
    json_output: bool,
    app: str | None,
    stage: str | None,
    region: str | None,
    profile: str | None,
) -> None:
    if check and (from_env or assume_yes or no_validate):
        raise _UsageError(
            "--check is read-only, so --from-env, --yes and --no-validate have nothing to do. "
            "Drop them, or drop --check to write."
        )
    if repo and not check:
        raise _UsageError("--repo is a --check probe; add --check.")
    if webhook and (check or harnesses):
        raise _UsageError(
            "--webhook provisions the webhook secret only; use it on its own "
            "(`forge configure --webhook`), or `--check` to see whether it is already set."
        )

    discovered = discover_stage_secrets(app=app, stage=stage, region=region, profile=profile)
    selected = _select(discovered, harnesses=harnesses, git=git)
    explicit = bool(harnesses) or git

    sm = make_client("secretsmanager", region=discovered.region, profile=profile)

    if webhook:
        row = _write_webhook_secret(sm, discovered, rotate=assume_yes)
        if row.configured:
            row.notes.extend(_sync_github_app_webhook(sm, discovered))
        _report(discovered, [row], mode="write", json_output=json_output, complete=row.configured)
        raise typer.Exit(EXIT_OK if row.configured else EXIT_JOB_FAILED)

    if check:
        rows = _check_rows(sm, discovered, selected, explicit=explicit)
        complete = all(row.configured for row in rows)
        # The webhook secret is advisory (webhooks are optional), so it is reported but does
        # not gate the exit code — appended after `complete` is computed.
        webhook_row = _webhook_check_row(sm, discovered)
        if webhook_row is not None:
            rows.append(webhook_row)
        if repo:
            repo_ok = _check_repo_access(sm, discovered, repo, json_output=json_output)
            complete = complete and repo_ok
        _report(discovered, rows, mode="check", json_output=json_output, complete=complete)
        raise typer.Exit(EXIT_OK if complete else EXIT_JOB_FAILED)

    rows = _write_rows(
        sm,
        discovered,
        selected,
        explicit=explicit,
        from_env=from_env,
        no_validate=no_validate,
        assume_yes=assume_yes,
    )
    complete = all(row.configured for row in rows)
    _report(discovered, rows, mode="write", json_output=json_output, complete=complete)
    raise typer.Exit(EXIT_OK if complete else EXIT_JOB_FAILED)


def _select(discovered: StageSecrets, *, harnesses: Sequence[str], git: bool) -> tuple[Target, ...]:
    """Turn ``--harness``/``--git`` into targets, explaining every way they can be wrong."""
    if not harnesses and not git:
        return discovered.targets

    chosen: list[Target] = []
    if git:
        target = discovered.target("git")
        if target is None:  # pragma: no cover - discovery raises first
            raise _UsageError("This stage has no git secret.")
        chosen.append(target)

    for name in harnesses:
        harness = name.strip().lower()
        if harness in discovered.iam_auth_harnesses:
            raise _UsageError(
                f"Harness {harness!r} has no secret to configure, by design: it authenticates "
                "to Bedrock with its runtime's IAM role (CONTRACT §4.4, ADR-0002), so there is "
                "no API key to store. It always reports as configured. Nothing to do."
            )
        target = discovered.target(harness)
        if target is None:
            raise _UsageError(
                f"Harness {harness!r} is not deployed in {discovered.app}/{discovered.stage}. "
                f"Deployed: {', '.join(discovered.harnesses) or 'none'}."
            )
        if target not in chosen:
            chosen.append(target)
    return tuple(chosen)


def _check_rows(
    sm: Any, discovered: StageSecrets, selected: tuple[Target, ...], *, explicit: bool
) -> list[Row]:
    """Read-only: the only calls made here are ``DescribeSecret`` and ``GetSecretValue``."""
    rows: list[Row] = []
    if not explicit:
        rows.extend(_iam_auth_row(h) for h in discovered.iam_auth_harnesses)
    for target in selected:
        state = inspect_secret(sm, target)
        rows.append(
            Row(
                target_key=target.key,
                label=target.label,
                secret_name=state.name,
                action="configured" if state.configured else "unconfigured",
                detail=state.detail,
                tag=state.tag,
                configured=state.configured,
                notes=[] if state.configured else [_how_to_fix(target)],
            )
        )
    return rows


def _iam_auth_row(harness: str) -> Row:
    return Row(
        target_key=harness,
        label=f"{harness} (IAM auth)",
        secret_name="-",  # nosec B106 - a rendered table placeholder, not a credential
        action="no-secret",
        detail="configured by design — no secret",
        configured=True,
        notes=[
            f"{harness} authenticates to Bedrock with its runtime role, so it has no API key "  # noqa: E501  # nosemgrep: string-concat-in-list
            "(CONTRACT §4.4) and always reports configured (§9.3)."
        ],
    )


def _how_to_fix(target: Target) -> str:
    flag = "--git" if target.key == "git" else f"--harness {target.key}"
    return f"Set it with: forge configure {flag}  (or export {target.env_var} and --from-env)"


def _write_rows(
    sm: Any,
    discovered: StageSecrets,
    selected: tuple[Target, ...],
    *,
    explicit: bool,
    from_env: bool,
    no_validate: bool,
    assume_yes: bool,
) -> list[Row]:
    """Walk the selected targets, prompting or reading the environment, validating, writing."""
    rows: list[Row] = []
    if not explicit:
        rows.extend(_iam_auth_row(h) for h in discovered.iam_auth_harnesses)

    states = {target.key: inspect_secret(sm, target) for target in selected}
    # Explicit selection means "set this one"; otherwise only the gaps are walked, unless
    # --yes asks for a rotation of everything.
    todo = [
        target for target in selected if explicit or assume_yes or not states[target.key].configured
    ]
    interactive = not from_env and _stdin_is_tty()
    stdin_value: str | None = None
    if not from_env and not interactive:
        if len(todo) > 1:
            raise _UsageError(
                "stdin is not a terminal, so at most one value can be read from it. Select one "
                "target (--git, or a single --harness), or use --from-env in CI."
            )
        if todo:
            stdin_value = _read_stdin_value()
            if not stdin_value:
                raise _UsageError(
                    f"Nothing on stdin and no terminal to prompt on. Pipe the {todo[0].label} "
                    f"in, or export {todo[0].env_var} and pass --from-env."
                )

    identity = _git_identity_from_env()
    for target in selected:
        state = states[target.key]
        if target not in todo:
            rows.append(
                Row(
                    target_key=target.key,
                    label=target.label,
                    secret_name=state.name,
                    action="configured",
                    detail="already configured",
                    tag=state.tag,
                    configured=True,
                    notes=["Re-run with --yes to replace it."],
                )
            )
            continue

        # The git target has two §4.4 shapes. App mode (preferred, ADR-0008) is taken when the
        # three FORGE_GIT_APP_* variables are exported or an interactive operator picks it;
        # everything else — including a piped stdin value — is the legacy PAT path, unchanged.
        app_creds = (
            _acquire_git_app(from_env=from_env, interactive=interactive)
            if target.key == "git"
            else None
        )
        if app_creds is not None:
            row = _configure_git_app(
                sm,
                target,
                state,
                creds=app_creds,
                identity=identity,
                no_validate=no_validate,
                assume_yes=assume_yes or from_env,
                interactive=interactive,
            )
        else:
            row = _configure_one(
                sm,
                target,
                state,
                value=_acquire(target, from_env=from_env, stdin_value=stdin_value),
                identity=identity if target.key == "git" else {},
                no_validate=no_validate,
                assume_yes=assume_yes or from_env,
                interactive=interactive,
            )
        rows.append(row)
        if row.action in {"refused", "failed"}:
            # Validation failure is a hard stop (§9.1 rule 4): stop before touching the rest.
            rows.extend(
                Row(
                    target_key=t.key,
                    label=t.label,
                    secret_name=states[t.key].name,
                    action="skipped",
                    detail="not reached — the run stopped at the refused credential",
                    tag=states[t.key].tag,
                    configured=states[t.key].configured,
                )
                for t in todo[todo.index(target) + 1 :]
            )
            break
    return rows


def _acquire(target: Target, *, from_env: bool, stdin_value: str | None) -> str | None:
    """Get the value from the one source this mode allows. Never from argv."""
    if from_env:
        raw = os.environ.get(target.env_var)
        return raw.strip() if raw else None
    if stdin_value is not None:
        return stdin_value
    return _prompt_secret(target.label).strip()


def _configure_one(
    sm: Any,
    target: Target,
    state: SecretState,
    *,
    value: str | None,
    identity: dict[str, str],
    no_validate: bool,
    assume_yes: bool,
    interactive: bool,
) -> Row:
    row = Row(
        target_key=target.key,
        label=target.label,
        secret_name=state.name,
        action="skipped",
        detail="skipped",
        tag=state.tag,
        configured=state.configured,
    )
    if value is None:
        row.detail = f"{target.env_var} is not set"
        row.notes.append(
            f"--from-env skipped the {target.label}: export {target.env_var} to configure it."
        )
        return row
    if not value or value == PLACEHOLDER:
        row.action = "failed"
        row.configured = False
        row.detail = f"the supplied value is empty or the literal {PLACEHOLDER}"
        row.notes.append("Nothing was written.")
        return row

    if no_validate:
        verdict = _skipped_validation()
    else:
        verdict = VALIDATORS[target.key](value)
    if not _apply_verdict(
        row, verdict, label=target.label, assume_yes=assume_yes, interactive=interactive
    ):
        return row

    payload = merge_secret_payload(state.payload, target, value, identity)
    return _finish_write(sm, target, row, payload, verdict, detail=f"{target.field_name} written")


def _configure_git_app(
    sm: Any,
    target: Target,
    state: SecretState,
    *,
    creds: GitAppInput,
    identity: dict[str, str],
    no_validate: bool,
    assume_yes: bool,
    interactive: bool,
) -> Row:
    """Validate and store the §4.4 App shape. The counterpart of :func:`_configure_one`."""
    row = Row(
        target_key=target.key,
        label="git credentials (GitHub App)",
        secret_name=state.name,
        action="skipped",
        detail="skipped",
        tag=state.tag,
        configured=state.configured,
    )
    for name, value in (("App id", creds.app_id), ("installation id", creds.installation_id)):
        if not value or value == PLACEHOLDER:
            row.action = "failed"
            row.configured = False
            row.detail = f"the supplied {name} is empty or the literal {PLACEHOLDER}"
            row.notes.append("Nothing was written.")
            return row

    # The PEM must parse as an RSA key before anything else happens: a key that cannot even be
    # parsed would otherwise be stored under --no-validate and fail only when a job runs.
    problem = _private_key_problem(creds.private_key)
    if problem:
        row.action = "failed"
        row.configured = False
        row.detail = "the private key was refused"
        row.notes.extend([problem, "Nothing was written."])
        return row

    verdict = _skipped_validation() if no_validate else validate_github_app(creds)
    if not _apply_verdict(
        row,
        verdict,
        label="GitHub App credentials",
        assume_yes=assume_yes,
        interactive=interactive,
    ):
        return row

    payload = merge_git_app_payload(state.payload, creds, identity)
    return _finish_write(
        sm,
        target,
        row,
        payload,
        verdict,
        detail="provider, appId, installationId, privateKey written",
    )


def _skipped_validation() -> Validation:
    return Validation(
        "unchecked",
        "Validation skipped (--no-validate).",
        ("Nothing checked that this credential works; the first job will find out.",),
    )


def _apply_verdict(
    row: Row, verdict: Validation, *, label: str, assume_yes: bool, interactive: bool
) -> bool:
    """Record the verdict on the row. Returns False when nothing may be written (§9.1 rule 4)."""
    row.notes.append(verdict.summary)
    row.notes.extend(verdict.notes)

    if verdict.outcome == "refused":
        row.action = "refused"
        row.configured = False
        row.detail = "refused — scope exceeds push-a-branch/open-a-PR"
        row.notes.append("Nothing was written.")
        return False
    if verdict.outcome == "invalid":
        row.action = "failed"
        row.configured = False
        row.detail = "the vendor rejected the credential"
        row.notes.append("Nothing was written.")
        return False
    if verdict.outcome == "unverifiable" and not assume_yes:
        if not interactive:
            row.action = "failed"
            row.configured = False
            row.detail = "could not verify, and there is no terminal to ask on"
            row.notes.append("Nothing was written. Re-run with --yes to store it anyway.")
            return False
        if not _confirm(f"Store the {label} anyway?"):
            row.detail = "could not verify; you chose not to store it"
            return False
    return True


def _finish_write(
    sm: Any, target: Target, row: Row, payload: dict[str, Any], verdict: Validation, *, detail: str
) -> Row:
    """The write plus the §9.3 tag, shared by the PAT and App paths."""
    put_secret(sm, target, payload)
    row.action = "written"
    row.configured = True
    row.detail = detail
    if verdict.outcome == "unverifiable":
        row.notes.append("Stored without verification — watch the first job that uses it.")
    tag_note = tag_configured(sm, target)
    if tag_note:
        row.notes.append(tag_note)
    else:
        row.tag = CREDENTIAL_STATE_CONFIGURED
    return row


def _write_webhook_secret(sm: Any, discovered: StageSecrets, *, rotate: bool) -> Row:
    """Provision (or rotate with ``--yes``) the §6.2 webhook secret — its own secret (T008).

    Separate from the git write so enabling webhooks never re-handles a working git credential,
    and so the HMAC secret is readable by the webhook Lambda alone, out of reach of the runtime
    roles and the read/submit Lambdas. An existing value is kept unless ``--yes`` asks for a
    rotation, because regenerating it silently breaks the webhook GitHub is already signing for.
    """
    target = _webhook_target(discovered)
    if target is None:
        raise _UsageError(
            "This stage has no webhook secret. Redeploy the Secrets stack (built from the "
            "current CDK) so the webhook secret and its SSM parameter exist, then retry."
        )
    state = inspect_secret(sm, target)
    payload = dict(state.payload or {})
    row = Row(
        target_key="webhook",
        label="git webhook secret",
        secret_name=state.name,
        action="skipped",
        detail="",
    )
    existing = payload.get("webhookSecret")
    already_set = isinstance(existing, str) and existing.strip() and existing != PLACEHOLDER
    if already_set and not rotate:
        row.action = "configured"
        row.configured = True
        row.detail = "webhookSecret is already set; pass --yes to rotate it"
        row.notes.append(
            "Rotating invalidates the webhook GitHub currently signs with — you would have to "
            "paste the new value into the webhook settings."
        )
        return row

    supplied = os.environ.get("FORGE_GIT_WEBHOOK_SECRET", "").strip()
    value = supplied or pysecrets.token_hex(32)
    payload["webhookSecret"] = value
    put_secret(sm, target, payload)
    row.action = "written"
    row.configured = True
    row.detail = "webhookSecret rotated" if already_set else "webhookSecret provisioned"
    if not supplied and not _git_is_app_mode(sm, discovered):
        # PAT mode has no App to write the webhook into, so the operator pastes it. Printed
        # once, at generation: it is otherwise only retrievable by reading the secret back.
        # App mode never prints it — `_sync_github_app_webhook` writes it to the App directly.
        row.notes.append(
            "Paste this into the GitHub webhook's Secret field (payload URL = this stage's "
            f"webhook-url SSM parameter, content type application/json):\n    {value}\n"
            "Subscribe the webhook to: Pull requests, Pull request reviews, Issue comments, "
            "and Check suites (the last attaches the repo's CI verdict to each job record)."
        )
    tag_note = tag_configured(sm, target)
    if tag_note:
        row.notes.append(tag_note)
    else:
        row.tag = CREDENTIAL_STATE_CONFIGURED
    return row


def _webhook_target(discovered: StageSecrets) -> Target | None:
    """The §6.2 webhook secret as a write/inspect target, or None on a pre-split stage."""
    if not discovered.webhook_arn:
        return None
    return Target(
        key="webhook",
        label="git webhook secret",
        arn=discovered.webhook_arn,
        field_name="webhookSecret",
        env_var="FORGE_GIT_WEBHOOK_SECRET",
    )


#: Events the §6.2 ingress acts on. Anything else GitHub sends is acknowledged and ignored, and
#: an App subscribed to none of these delivers nothing the platform uses.
REQUIRED_WEBHOOK_EVENTS: Final[frozenset[str]] = frozenset(
    {"pull_request", "pull_request_review", "issue_comment", "check_suite"}
)
GITHUB_APP_HOOK_CONFIG_URL: Final[str] = "https://api.github.com/app/hook/config"


def _git_app_payload(sm: Any, discovered: StageSecrets) -> dict[str, Any] | None:
    """The stored github-app secret payload, or None when the stage is in PAT mode / unset."""
    target = discovered.target("git")
    if target is None:
        return None
    payload = inspect_secret(sm, target).payload or {}
    if payload.get("provider") != "github-app":
        return None
    if any(not payload.get(k) or payload.get(k) == PLACEHOLDER for k in ("appId", "privateKey")):
        return None
    return payload


def _git_is_app_mode(sm: Any, discovered: StageSecrets) -> bool:
    return _git_app_payload(sm, discovered) is not None


def _sync_github_app_webhook(sm: Any, discovered: StageSecrets) -> list[str]:
    """Point the GitHub App's webhook at this stage and give it this stage's secret (T030).

    ``PATCH /app/hook/config`` is authenticated as the App itself, so the stored App key is
    enough — no admin PAT, no browser. This is what makes a from-scratch redeploy safe: the API
    id (and so the URL) changes, and re-running ``forge configure --webhook`` fixes GitHub to
    match. What the API cannot change is the App's **event subscriptions** and whether the
    webhook is **Active**, so those are checked and reported, not set.

    Returns operator notes. Never raises: the secret is already provisioned, and a GitHub-side
    failure must not undo that.
    """
    payload = _git_app_payload(sm, discovered)
    if payload is None:
        note = (
            "Git is in PAT mode (or unset), so the GitHub webhook has to be configured by "
            "hand: see README 'Enable the review loop'."
        )
        return [note]
    if not discovered.webhook_url:
        note = (
            "This stage publishes no webhook-url SSM parameter (Api stack predates it); "
            "redeploy, then re-run `forge configure --webhook` to sync the GitHub App."
        )
        return [note]
    target = _webhook_target(discovered)
    assert target is not None  # nosec B101 - caller provisioned it just now
    secret_value = str((inspect_secret(sm, target).payload or {}).get("webhookSecret") or "")
    if not secret_value or secret_value == PLACEHOLDER:
        return ["webhookSecret is not set; nothing to sync to the GitHub App."]

    try:
        app_jwt = _github_app_jwt(str(payload.get("appId")), str(payload.get("privateKey")))
    except ConfigureFailure as exc:
        return [f"Could not sign as the GitHub App, webhook not synced: {exc}"]

    notes: list[str] = []
    try:
        with httpx.Client(timeout=HTTP_TIMEOUT_SEC, follow_redirects=False) as client:
            headers = {
                "Authorization": f"Bearer {app_jwt}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            patched = client.patch(
                GITHUB_APP_HOOK_CONFIG_URL,
                headers=headers,
                json={
                    "url": discovered.webhook_url,
                    "content_type": "json",
                    "secret": secret_value,
                    "insecure_ssl": "0",
                },
            )
            if patched.status_code != 200:
                note = (
                    f"GitHub answered {patched.status_code} updating the App's webhook config; "
                    f"set the URL to {discovered.webhook_url} and the secret by hand "
                    "(App settings → General → Webhook)."
                )
                return [note]
            notes.append(
                f"GitHub App webhook synced: URL = {discovered.webhook_url}, secret = this "
                "stage's webhookSecret."
            )
            app_response = client.get(GITHUB_APP_URL, headers=headers)
    except httpx.HTTPError as exc:
        return notes + [
            _redact(f"Could not reach GitHub to verify the App ({type(exc).__name__}).", app_jwt)
        ]

    if app_response.status_code == 200:
        events = set(app_response.json().get("events") or [])
        missing = sorted(REQUIRED_WEBHOOK_EVENTS - events)
        if missing:
            notes.append(
                "The App is not subscribed to: " + ", ".join(missing) + ". GitHub has no API "
                "for this — App settings → Permissions & events → Subscribe to events, then "
                "accept the new permissions on the installation. Until then the review loop "
                "receives nothing."
            )
    return notes


def _github_app_webhook_check(sm: Any, discovered: StageSecrets) -> list[str]:
    """Read-only (--check): does the App's webhook point here, and is it subscribed? (T030)"""
    payload = _git_app_payload(sm, discovered)
    if payload is None or not discovered.webhook_url:
        return []
    try:
        app_jwt = _github_app_jwt(str(payload.get("appId")), str(payload.get("privateKey")))
    except ConfigureFailure:
        return []
    config, failure = _http_get(GITHUB_APP_HOOK_CONFIG_URL, app_jwt)
    if config is None or config.status_code != 200:
        reason = failure if config is None else str(config.status_code)
        return [f"Could not read the GitHub App's webhook config ({reason})."]
    notes: list[str] = []
    current = str(config.json().get("url") or "")
    if current != discovered.webhook_url:
        notes.append(
            f"GitHub App webhook URL is {current or '(unset)'}, this stage is "
            f"{discovered.webhook_url}: run `forge configure --webhook` to sync it."
        )
    app_response, _ = _http_get(GITHUB_APP_URL, app_jwt)
    if app_response is not None and app_response.status_code == 200:
        missing = sorted(REQUIRED_WEBHOOK_EVENTS - set(app_response.json().get("events") or []))
        if missing:
            notes.append(
                "GitHub App is not subscribed to: "
                + ", ".join(missing)
                + " (App settings → Permissions & events)."
            )
    return notes


def _webhook_check_row(sm: Any, discovered: StageSecrets) -> Row | None:
    """An advisory --check row for the webhook secret (not gating: webhooks are optional)."""
    target = _webhook_target(discovered)
    if target is None:
        return None
    state = inspect_secret(sm, target)
    detail = (
        "webhookSecret set"
        if state.configured
        else "webhookSecret NOT set (run `forge configure --webhook`)"
    )
    notes = (
        _github_app_webhook_check(sm, discovered)
        if state.configured
        else ["Provision it with: forge configure --webhook"]
    )
    return Row(
        target_key="webhook",
        label="git webhook secret",
        secret_name=state.name,
        action="configured" if state.configured else "unconfigured",
        detail=detail,
        tag=state.tag,
        configured=state.configured,
        notes=notes,
    )


def _check_repo_access(sm: Any, discovered: StageSecrets, repo: str, *, json_output: bool) -> bool:
    """Probe the stored git credential against one repository (CONTRACT §7).

    Three answers an operator needs BEFORE spending a job on a repo the credential cannot
    reach (the first job of the first field evaluation failed exactly there): can it read
    (a real ``git ls-remote``), can it push, can it open PRs.
    """
    target = discovered.target("git")
    if target is None:
        _print_error("error", "This stage has no git secret to probe with.")
        return False
    state = inspect_secret(sm, target)
    payload = state.payload or {}
    checks: list[tuple[str, bool, str]] = []

    try:
        token, pr_capable, write_hint = _probe_token(payload, repo)
    except ConfigureFailure as exc:
        checks.append(("credential", False, str(exc)))
        _render_repo_checks(repo, checks, json_output=json_output)
        return False

    checks.append(("read (ls-remote)", *_ls_remote(repo, token)))

    response, error = _http_get(f"https://api.github.com/repos/{repo}", token)
    if response is None or response.status_code != 200:
        status = response.status_code if response is not None else error
        checks.append(
            (
                "write",
                False,
                f"GET /repos/{repo} answered {status} — the credential cannot see the repo",
            )
        )
    else:
        permissions = response.json().get("permissions") or {}
        can_push = bool(permissions.get("push")) or write_hint
        checks.append(("write", can_push, "push permission" if can_push else "no push permission"))
        checks.append(
            (
                "pull requests",
                pr_capable if pr_capable is not None else can_push,
                "PR permission granted"
                if (pr_capable if pr_capable is not None else can_push)
                else "no pull-request permission",
            )
        )

    _render_repo_checks(repo, checks, json_output=json_output)
    return all(ok for _, ok, _ in checks)


def _probe_token(payload: dict[str, Any], repo: str) -> tuple[str, bool | None, bool]:
    """A usable token for ``repo`` from the stored payload.

    Returns ``(token, pr_capable, write_hint)`` — App mode learns both capabilities from the
    mint response's granted permissions; PAT mode learns them from ``GET /repos`` instead
    (``None``/``False`` here).
    """
    if payload.get("provider") == GIT_PROVIDER_APP:
        token_response = httpx.post(
            "https://api.github.com/app/installations/"
            f"{payload.get('installationId')}/access_tokens",
            headers={
                "Authorization": "Bearer "
                + _github_app_jwt(str(payload.get("appId")), str(payload.get("privateKey"))),
                "Accept": "application/vnd.github+json",
            },
            json={"repositories": [repo.split("/", 1)[1]]},
            timeout=15,
        )
        if token_response.status_code not in (200, 201):
            raise ConfigureFailure(
                f"could not mint an installation token for {repo} "
                f"(GitHub answered {token_response.status_code}); is the App installed on it?"
            )
        body = token_response.json()
        granted = body.get("permissions") or {}
        return (
            str(body.get("token") or ""),
            granted.get("pull_requests") in ("write", "admin"),
            granted.get("contents") in ("write", "admin"),
        )
    token = str(payload.get("token") or "")
    if not token or token == PLACEHOLDER:
        raise ConfigureFailure("the git secret holds no usable token; run `forge configure --git`")
    return token, None, False


def _ls_remote(repo: str, token: str) -> tuple[bool, str]:
    """A real read with the real tool. The token travels via GIT_ASKPASS, never argv."""
    # which() is only the availability check for the friendly skip message; the run below
    # names the program literally and lets the OS resolve it from the same PATH.
    if shutil.which("git") is None:
        return True, "skipped: git is not on PATH here (the API probe below still ran)"
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as askpass:
        askpass.write('#!/bin/sh\nprintf %s "$FORGE_GIT_TOKEN"\n')
        askpass_path = askpass.name  # nosemgrep: tempfile-without-flush
    os.chmod(askpass_path, 0o700)  # nosemgrep: insecure-file-permissions
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell  # nosec B603 B607
            ["git", "ls-remote", "--heads", f"https://x-access-token@github.com/{repo}.git"],
            env={
                **os.environ,
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_ASKPASS": askpass_path,
                "FORGE_GIT_TOKEN": token,
            },
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"ls-remote could not run: {type(exc).__name__}"
    finally:
        os.unlink(askpass_path)
    if completed.returncode == 0:
        return True, "repository readable"
    return False, "ls-remote refused — the credential cannot read this repository"


def _render_repo_checks(
    repo: str, checks: list[tuple[str, bool, str]], *, json_output: bool
) -> None:
    if json_output:
        _out.print(
            jsonlib.dumps(
                {
                    "repo": repo,
                    "checks": [
                        {"check": name, "ok": ok, "detail": detail} for name, ok, detail in checks
                    ],
                }
            )
        )
        return
    table = Table(title=f"git credential vs {repo}", header_style="bold")
    table.add_column("check")
    table.add_column("ok", no_wrap=True)
    table.add_column("detail")
    for name, ok, detail in checks:
        table.add_row(
            Text(name),
            Text("yes" if ok else "NO", style="green" if ok else "bold red"),
            Text(detail),
        )
    _err.print(table)


# --- rendering -------------------------------------------------------------------------------


def _report(
    discovered: StageSecrets,
    rows: Sequence[Row],
    *,
    mode: str,
    json_output: bool,
    complete: bool,
) -> None:
    if json_output:
        _emit_json(
            {
                "app": discovered.app,
                "stage": discovered.stage,
                "region": discovered.region,
                "mode": mode,
                "complete": complete,
                "items": [row.to_json() for row in rows],
            }
        )
        return

    table = Table(title=f"Credentials — {discovered.app}/{discovered.stage}", header_style="bold")
    table.add_column("credential", no_wrap=True)
    table.add_column("secret", no_wrap=True)
    table.add_column("state", no_wrap=True)
    table.add_column(CREDENTIAL_STATE_TAG, no_wrap=True)
    table.add_column("detail", overflow="fold")
    for row in rows:
        table.add_row(
            Text(row.label),
            Text(row.secret_name),
            _action_text(row),
            Text(row.tag or "-", style="dim"),
            Text(row.detail),
        )
    _out.print(table)

    for row in rows:
        for note in row.notes:
            # Built as spans, never markup: vendor text could contain `[...]`.
            line = Text()
            line.append(f"{row.label}: ", style="dim")
            line.append(note)
            _err.print(line)

    if mode == "check":
        if complete:
            _err.print("[green]Everything this stage needs is configured.[/]")
        else:
            _err.print(
                "[bold red]incomplete:[/] some credentials are still unconfigured, so jobs "
                "that need them will fail."
            )
        return

    written = [row for row in rows if row.action == "written"]
    if not written and complete:
        _err.print(
            "[green]Nothing to do[/] — everything selected is already configured. "
            "Use --yes to replace a configured credential."
        )
    elif complete:
        _err.print(f"[green]Done.[/] Wrote {len(written)} credential(s).")
    else:
        _err.print(
            "[bold red]incomplete:[/] not every selected credential is configured. "
            "Re-check with: forge configure --check"
        )


def _action_text(row: Row) -> Text:
    styles: dict[Action, tuple[str, str]] = {
        "no-secret": ("n/a", "dim"),
        "configured": ("configured", "green"),
        "unconfigured": ("NOT configured", "bold red"),
        "written": ("written", "bold green"),
        "skipped": ("skipped", "yellow"),
        "refused": ("REFUSED", "bold red"),
        "failed": ("failed", "bold red"),
    }
    label, style = styles[row.action]
    return Text(label, style=style)
