# SPDX-License-Identifier: MIT-0
"""Discovery of the deployed stack from SSM Parameter Store (docs/CONTRACT.md §1).

The CLI is installed with ``pipx`` on laptops and CI runners that already have AWS
credentials, so there is nothing to configure beyond ``AWS_PROFILE`` and ``--stage``: the API
URL is read from ``/<app>/<stage>/api-url`` rather than baked into a config file that would
rot the moment the stack is redeployed. Since the API authorizes with IAM (§6), the same
credentials that read this parameter are the ones that sign the requests — there is nothing
else to discover and nothing to log in to.

Discovery costs an SSM read, which is wasteful for a CLI people run in a loop, so a resolved
config is cached in ``~/.forge/config.json`` with a TTL. The cache is keyed by
app/stage/region/profile because one operator routinely drives several stages, and it stores
only non-secret identifiers: no credential of any kind is ever written here.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Final

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, NoRegionError
from pydantic import BaseModel, ConfigDict, Field

# Defaults mirror infra/config.py so `forge` with no flags talks to a `cdk deploy` with no
# context overrides.
DEFAULT_APP: Final[str] = "agent-forge"
DEFAULT_STAGE: Final[str] = "dev"

# A stack's API URL changes only on redeploy, so an hour of staleness is cheap next to an SSM
# round-trip on every `forge status`. `--refresh` and FORGE_CONFIG_TTL=0 opt out.
DEFAULT_CACHE_TTL_SEC: Final[int] = 3600

# Bumped when a cached entry changes meaning: a v1 entry predates IAM auth and carries no
# `profile`, which now selects the credentials that sign every request — reading one would
# sign as the wrong identity, so stale entries are discarded rather than migrated.
_CACHE_VERSION: Final[int] = 2

# Keep the CLI responsive: a missing parameter should fail in seconds, not hang a CI job.
_SSM_BOTO_CONFIG: Final[BotoConfig] = BotoConfig(
    connect_timeout=5,
    read_timeout=10,
    retries={"max_attempts": 3, "mode": "standard"},
)


class ConfigError(RuntimeError):
    """Discovery failed in a way the user can fix (no credentials, stack not deployed)."""


class ForgeCliConfig(BaseModel):
    """Everything the CLI needs to reach one deployed stage.

    ``profile`` is carried along rather than re-read from the environment because it selects
    the credentials that sign every API request (§6), and an error message has to be able to
    name it: ``aws sso login --profile <profile>`` is only actionable if it says which one.
    """

    model_config = ConfigDict(frozen=True)

    app: str
    stage: str
    region: str | None = None
    api_url: str
    # The ``--profile`` / ``AWS_PROFILE`` the caller selected, or None for the default chain.
    profile: str | None = None
    # Epoch seconds, used only to expire the on-disk cache entry.
    fetched_at: float = Field(default_factory=time.time)

    @property
    def user_policy_path(self) -> str:
        """SSM path of the managed policy that grants a human the use of this stage (§6)."""
        return ssm_path(self.app, self.stage, "user-policy-arn")


def ssm_path(app: str, stage: str, *segments: str) -> str:
    """Mirror of ``infra.config.ForgeConfig.ssm_path`` — the contract's discovery namespace."""
    return "/" + "/".join([app, stage, *segments])


def forge_home() -> Path:
    """Directory for cached config and tokens, ``FORGE_HOME`` overridable for tests and CI.

    Created 0700: the token store next to it is per-user secret material.
    """
    home = Path(os.environ.get("FORGE_HOME") or Path.home() / ".forge").expanduser()
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    return home


def config_cache_path() -> Path:
    return forge_home() / "config.json"


def cache_key(app: str, stage: str, region: str | None, profile: str | None) -> str:
    """Identity of a resolved config: the same app/stage in two accounts is two entries."""
    return f"{app}/{stage}@{region or '-'}#{profile or '-'}"


def cache_ttl_sec() -> int:
    """TTL in seconds; ``FORGE_CONFIG_TTL=0`` disables the cache entirely."""
    raw = os.environ.get("FORGE_CONFIG_TTL")
    if raw is None or raw == "":
        return DEFAULT_CACHE_TTL_SEC
    try:
        return max(0, int(raw))
    except ValueError as exc:
        raise ConfigError(
            f"FORGE_CONFIG_TTL must be an integer number of seconds, got {raw!r}"
        ) from exc


def make_client(service: str, *, region: str | None, profile: str | None) -> Any:
    """Build a boto3 client, surfacing credential problems as actionable ``ConfigError``."""
    try:
        session = boto3.Session(profile_name=profile, region_name=region)
        return session.client(service, config=_SSM_BOTO_CONFIG)
    except NoRegionError as exc:
        raise ConfigError(
            "No AWS region configured. Pass --region, set AWS_REGION, or configure the profile."
        ) from exc
    except (BotoCoreError, ClientError) as exc:
        raise ConfigError(f"Could not create an AWS {service} client: {exc}") from exc


def resolve_config(
    *,
    app: str | None = None,
    stage: str | None = None,
    region: str | None = None,
    profile: str | None = None,
    refresh: bool = False,
) -> ForgeCliConfig:
    """Resolve the config for one stage, reading the cache unless it is stale or ``refresh``.

    Precedence: explicit flags → ``FORGE_*`` env vars → defaults. ``FORGE_API_URL`` short-
    circuits SSM so a developer can target a local or pre-release endpoint.
    """
    app = app or os.environ.get("FORGE_APP") or DEFAULT_APP
    stage = stage or os.environ.get("FORGE_STAGE") or DEFAULT_STAGE
    region = region or os.environ.get("FORGE_REGION") or _default_region(profile)

    api_url_override = os.environ.get("FORGE_API_URL")
    if api_url_override:
        # Fully env-driven mode: no SSM read at all, so a caller who can invoke the API but
        # cannot read `/<app>/<stage>/*` still gets a working CLI. Requests are signed exactly
        # as they are in discovered mode — this skips discovery, not authorization.
        return ForgeCliConfig(
            app=app,
            stage=stage,
            region=region,
            api_url=api_url_override.rstrip("/"),
            profile=profile,
        )

    key = cache_key(app, stage, region, profile)
    ttl = cache_ttl_sec()
    if not refresh and ttl > 0:
        cached = _read_cache_entry(key, ttl)
        if cached is not None:
            return cached

    resolved = _discover_from_ssm(app=app, stage=stage, region=region, profile=profile)
    if ttl > 0:
        _write_cache_entry(key, resolved)
    return resolved


def _default_region(profile: str | None) -> str | None:
    """Region from the profile/environment, or None — not every command needs AWS."""
    try:
        region: str | None = boto3.Session(profile_name=profile).region_name
        return region
    except (BotoCoreError, ClientError):
        return os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")


def _discover_from_ssm(
    *, app: str, stage: str, region: str | None, profile: str | None
) -> ForgeCliConfig:
    """One ``GetParameters`` call for the one parameter the CLI still needs (§1).

    IAM authorization collapsed discovery to a single value: with Cognito gone there are no
    pool ids to resolve, and ``/<app>/<stage>/user-policy-arn`` is an administrator's concern
    (it is named in error messages, never read here).
    """
    names = {"api_url": ssm_path(app, stage, "api-url")}
    ssm = make_client("ssm", region=region, profile=profile)
    try:
        response = ssm.get_parameters(Names=list(names.values()))
    except NoCredentialsError as exc:
        raise ConfigError(
            "No AWS credentials found. Run "
            f"`aws sso login{f' --profile {profile}' if profile else ''}` (or set AWS_PROFILE), "
            "or set FORGE_API_URL to skip SSM discovery."
        ) from exc
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        if code in {"AccessDeniedException", "AccessDenied"}:
            raise ConfigError(
                f"Access denied reading {ssm_path(app, stage, '*')}. Your credentials need "
                "ssm:GetParameters on that path."
            ) from exc
        raise ConfigError(f"Could not read SSM parameters ({code}): {exc}") from exc

    values = {p["Name"]: p["Value"] for p in response.get("Parameters", [])}
    api_url = values.get(names["api_url"])
    if not api_url:
        raise ConfigError(
            f"{names['api_url']} is not in SSM, so app {app!r} stage {stage!r} does not look "
            f"deployed in {region or 'this region'}.\n"
            "Check --app/--stage/--region, or deploy with: "
            f"cdk deploy --all -c appName={app} -c stage={stage}"
        )

    return ForgeCliConfig(
        app=app, stage=stage, region=region, api_url=api_url.rstrip("/"), profile=profile
    )


def _read_cache_file() -> dict[str, Any]:
    path = config_cache_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError):
        # A corrupt cache is never worth an error: discovery can always rebuild it.
        return {}
    if not isinstance(raw, dict) or raw.get("version") != _CACHE_VERSION:
        return {}
    entries = raw.get("entries")
    return entries if isinstance(entries, dict) else {}


def _read_cache_entry(key: str, ttl: int) -> ForgeCliConfig | None:
    entry = _read_cache_file().get(key)
    if not isinstance(entry, dict):
        return None
    try:
        config = ForgeCliConfig.model_validate(entry)
    except ValueError:
        return None
    if time.time() - config.fetched_at > ttl:
        return None
    return config


def _write_cache_entry(key: str, config: ForgeCliConfig) -> None:
    """Best-effort cache write: a read-only HOME must not break the command."""
    entries = _read_cache_file()
    entries[key] = config.model_dump(mode="json")
    payload = json.dumps({"version": _CACHE_VERSION, "entries": entries}, indent=2)
    path = config_cache_path()
    tmp = path.with_suffix(".json.tmp")
    try:
        # Write-then-rename so a concurrent reader never sees a half-written file.
        tmp.write_text(payload, encoding="utf-8")
        tmp.chmod(0o600)
        tmp.replace(path)
    except OSError:
        tmp.unlink(missing_ok=True)
