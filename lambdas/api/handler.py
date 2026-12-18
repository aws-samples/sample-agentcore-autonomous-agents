# SPDX-License-Identifier: MIT-0
"""The job API: every route in docs/CONTRACT.md §6, served by one module.

One module, three deployments. ``infra/stacks/api_stack.py`` runs this bundle as three Lambdas
with three different IAM roles (read, submit, cancel) and routes each path to exactly one of
them, so a read request physically cannot reach a role that may write. The handler itself is
role-agnostic: a route simply fails closed with ``AccessDenied`` if it is ever wired to the
wrong function, which the stack's route assertions would catch first.

Request bodies and query strings are validated with Pydantic rather than hand-rolled checks, and
unknown fields are rejected, so a typo in a CLI flag is a 400 and never a silently ignored
parameter. Writes that change status always go through ``repository``, which carries the §2.2
condition expressions.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from decimal import Decimal
from typing import Any

import boto3
import github_client
import repository
import submission as submission_module
from aws_lambda_powertools import Logger, Metrics, Tracer
from aws_lambda_powertools.event_handler import APIGatewayHttpResolver, Response
from aws_lambda_powertools.logging import correlation_paths
from aws_lambda_powertools.metrics import MetricUnit
from aws_lambda_powertools.utilities.typing import LambdaContext
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)
from repository import (
    JOB_STATUSES,
    PENDING,
    JobRepository,
    build_event,
    clamp_limit,
    repo_is_allowed,
)

JSON_CONTENT_TYPE = "application/json"

# docs/CONTRACT.md §4.1.
#
# `$` is safe HERE and only here: Pydantic matches with the Rust regex engine, whose `$` means
# end-of-haystack, so "owner/name\n" is rejected (verified). Python's `re` would accept it,
# because there `$` also matches immediately before a single trailing newline — the bug that was
# fixed in the container's validators by switching to `\Z` + `fullmatch`. If this ever moves to
# Python `re`, change the anchor at the same time or the newline-smuggling hole reopens silently.
REPO_PATTERN = r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$"
# The Python-`re` twin of REPO_PATTERN for non-Pydantic validation: `\Z` + fullmatch, because
# in Python `$` also matches before a trailing newline (see the warning above).
_REPO_RE = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
MAX_PROMPT_CHARS = 32768
MAX_DURATION_CEILING_SEC = 28800
MIN_DURATION_SEC = 60
# §4.1: per-job spend cap. Enforced natively by the claude harness only; advisory for codex and
# kiro, whose CLIs expose no budget flag. The ceiling guards against typos, not real budgets.
MAX_BUDGET_CEILING_USD = 1000

# Internal attributes that exist only to make the single-table design work. Stripped from
# responses so the published job shape stays the §2.1 record and callers never learn the key
# layout well enough to depend on it.
INTERNAL_ATTRIBUTES = frozenset({"pk", "sk", "gsi1pk", "gsi1sk", "gsi2pk", "gsi2sk", "eventSeq"})

# Short enough that a link copied out of the dashboard is useless by the time it leaks.
ARTIFACT_LINK_TTL_SEC = 900
MAX_ARTIFACT_LINKS = 50

# docs/CONTRACT.md §9.3 — `forge configure` sets this after a successful write, and it is the
# only thing this Lambda reads to decide readiness.
CREDENTIAL_STATE_TAG = "forge:credential-state"
CREDENTIAL_STATE_CONFIGURED = "configured"

# Fields of `requestContext.authorizer.iam` that name the caller, most legible first. `userArn`
# is the principal ARN (`arn:aws:sts::...:assumed-role/<role>/<session>`) and is the one §6 asks
# for; `callerId` and `userId` are the unique-id spelling of the same principal
# (`AROAEXAMPLE:<session>`), kept as fallbacks. `accountId` is deliberately not here: an account
# is not a principal, and recording one as `createdBy` would look like an answer while naming
# nobody.
IAM_IDENTITY_FIELDS: tuple[str, ...] = ("userArn", "callerId", "userId")

# What `createdBy` says when the request context carried no identity at all. A recognisable
# sentinel beats a 500 on a route the caller was already authorized to reach.
UNKNOWN_PRINCIPAL = "unknown"

# `createdBy` written by an operator seeding a record by hand (e.g. a job inserted straight into
# DynamoDB while debugging). Like `unknown`, it names nobody — so a job carrying either value is
# owner-less and only an admin may cancel it. Nothing here writes this value; the constant exists
# so the ownership rule has one spelling of the marker to reason about.
MANUAL_SUBMIT_MARKER = "manual"

logger = Logger()
tracer = Tracer()
metrics = Metrics(namespace=os.environ.get("POWERTOOLS_METRICS_NAMESPACE", "agent-forge"))
app = APIGatewayHttpResolver()

_repository: JobRepository | None = None
_lambda_client: Any = None
_s3_client: Any = None
_secrets_client: Any = None

# Readiness is cached per warm container: `GET /harnesses` runs on every `forge run`, and a
# DescribeSecret per harness per call would add latency and throttling risk to answer a question
# whose answer changes about once per account.
_CONFIGURED_CACHE_TTL_SEC = 60
_configured_cache: dict[str, Any] = {"at": 0.0, "value": {}}


# --------------------------------------------------------------------- environment


def _stage() -> str:
    return os.environ.get("FORGE_STAGE", "dev")


def _supported_harnesses() -> tuple[str, ...]:
    return _split_env("FORGE_SUPPORTED_HARNESSES", "claude,codex,kiro")


def _deployed_harnesses() -> tuple[str, ...]:
    return _split_env("FORGE_HARNESSES", ",".join(_supported_harnesses()))


def _allowed_repos() -> tuple[str, ...]:
    """The stage's repository allowlist (globs), or empty for no restriction (T018)."""
    return _split_env("FORGE_ALLOWED_REPOS", "")


def _harness_secret_arns() -> dict[str, str]:
    """Harness -> Secrets Manager ARN, for the harnesses that need a vendor key at all."""
    raw = os.environ.get("FORGE_HARNESS_SECRET_ARNS", "{}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("FORGE_HARNESS_SECRET_ARNS is not valid JSON; reporting unknown readiness")
        return {}
    return {str(k): str(v) for k, v in parsed.items() if v} if isinstance(parsed, dict) else {}


def _configured_harnesses() -> dict[str, bool]:
    """Which harnesses have had their credentials provisioned (docs/CONTRACT.md §9.3).

    Derived from the ``forge:credential-state`` tag, read with ``DescribeSecret``. This Lambda
    deliberately holds no ``GetSecretValue`` on these secrets: it is internet-facing, and reading
    a vendor API key to answer a readiness question would trade a real security boundary for a
    cosmetic one.

    Consequence: this is **advisory**. It says "someone ran `forge configure`", not "the value in
    there works" — a credential rotated by hand in the console leaves the tag untouched. The
    authoritative check is ``forge configure --check``, which runs with an operator's credentials.

    A harness needing no key reports ``True``: there is nothing to provision. Unknown readiness
    also reports ``True``, so a missing IAM grant or a tagging failure degrades to the previous
    behaviour (submit, then fail in the container) instead of blocking every job.
    """
    now = time.monotonic()
    cached = _configured_cache
    if cached["value"] and now - float(cached["at"]) < _CONFIGURED_CACHE_TTL_SEC:
        return dict(cached["value"])

    arns = _harness_secret_arns()
    state: dict[str, bool] = {}
    for harness in _supported_harnesses():
        arn = arns.get(harness)
        if not arn:
            state[harness] = True
            continue
        state[harness] = _secret_is_configured(arn)

    _configured_cache["at"] = now
    _configured_cache["value"] = state
    return dict(state)


def _secret_is_configured(arn: str) -> bool:
    global _secrets_client
    if _secrets_client is None:
        _secrets_client = boto3.client("secretsmanager")
    try:
        response = _secrets_client.describe_secret(SecretId=arn)
    except ClientError as error:
        # Fail open: a readiness hint must never be the reason the API stops working.
        logger.warning(
            "could not describe secret for readiness",
            extra={"code": error.response["Error"]["Code"]},
        )
        return True
    tags = {tag.get("Key"): tag.get("Value") for tag in response.get("Tags") or []}
    return tags.get(CREDENTIAL_STATE_TAG) == CREDENTIAL_STATE_CONFIGURED


def _harness_models() -> dict[str, str]:
    raw = os.environ.get("FORGE_HARNESS_MODELS", "{}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("FORGE_HARNESS_MODELS is not valid JSON; reporting no default models")
        return {}
    return {str(k): str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else {}


def _default_max_duration_sec() -> int:
    return int(os.environ.get("FORGE_MAX_JOB_DURATION_SEC", "10800"))


def _default_max_budget_usd() -> float:
    """Stage default applied when a submission omits --max-budget, so no job is unbounded."""
    return float(os.environ.get("FORGE_DEFAULT_MAX_BUDGET_USD", "10"))


def _max_budget_ceiling_usd() -> float:
    """Stage ceiling on what any caller may request. The schema's 1000 is the absolute bound;
    this is the operator's policy within it."""
    return float(os.environ.get("FORGE_MAX_BUDGET_CEILING_USD", "50"))


def _admin_principal_prefixes() -> tuple[str, ...]:
    """Principal-ARN prefixes that may cancel any job (docs/CONTRACT.md §6).

    Comma-separated, each validated at synth time to start with ``arn:``. The stack sets this
    env var on the cancel function only (least knowledge), so on every other function this is
    the empty tuple and nobody is an admin.
    """
    return _split_env("FORGE_ADMIN_PRINCIPAL_PREFIXES", "")


def _split_env(name: str, default: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in os.environ.get(name, default).split(",") if part.strip())


def get_repository() -> JobRepository:
    """Lazily build the repository so a cold start pays for it once."""
    global _repository
    if _repository is None:
        _repository = JobRepository(os.environ["FORGE_JOBS_TABLE"])
    return _repository


def _lambda() -> Any:
    global _lambda_client
    if _lambda_client is None:
        _lambda_client = boto3.client("lambda")
    return _lambda_client


def _s3() -> Any:
    global _s3_client
    if _s3_client is None:
        # SigV4 explicitly: this client exists to presign artifact GETs, and the artifacts
        # bucket is SSE-KMS (docs/CONTRACT.md §3). S3 refuses a legacy-signed URL
        # (`AWSAccessKeyId=...&Signature=...`) for a KMS-encrypted object with 400 "requests
        # specifying Server Side Encryption with AWS KMS managed keys require AWS Signature
        # Version 4" — which made every presigned link the dashboard handed out unusable.
        _s3_client = boto3.client("s3", config=BotoConfig(signature_version="s3v4"))
    return _s3_client


# -------------------------------------------------------------------------- errors


class ApiError(Exception):
    """An error with a contract-shaped representation (docs/CONTRACT.md §6)."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def _json_default(value: object) -> object:
    # DynamoDB hands back every number as Decimal; emit the JSON number the caller expects.
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    raise TypeError(f"{type(value).__name__} is not JSON serialisable")


def _json_response(status_code: int, body: object) -> Response:
    return Response(
        status_code=status_code,
        content_type=JSON_CONTENT_TYPE,
        body=json.dumps(body, default=_json_default),
    )


def _error_response(status_code: int, code: str, message: str) -> Response:
    metrics.add_metric(name="ApiErrors", unit=MetricUnit.Count, value=1)
    return _json_response(status_code, {"error": {"code": code, "message": message}})


@app.exception_handler(ApiError)
def handle_api_error(exc: ApiError) -> Response:
    logger.warning("request rejected", extra={"code": exc.code, "status": exc.status_code})
    return _error_response(exc.status_code, exc.code, exc.message)


@app.exception_handler(ValidationError)
def handle_validation_error(exc: ValidationError) -> Response:
    details = "; ".join(
        f"{'.'.join(str(part) for part in error['loc']) or 'body'}: {error['msg']}"
        for error in exc.errors()
    )
    return _error_response(400, "VALIDATION_ERROR", details or "request is not valid")


@app.exception_handler(repository.JobNotFound)
def handle_job_not_found(exc: repository.JobNotFound) -> Response:
    return _error_response(404, "JOB_NOT_FOUND", str(exc))


@app.exception_handler(repository.IllegalTransition)
def handle_illegal_transition(exc: repository.IllegalTransition) -> Response:
    return _error_response(409, "ILLEGAL_TRANSITION", str(exc))


@app.exception_handler(repository.JobAlreadyExists)
def handle_job_exists(exc: repository.JobAlreadyExists) -> Response:
    return _error_response(409, "JOB_ALREADY_EXISTS", str(exc))


@app.exception_handler(repository.InvalidCursor)
def handle_invalid_cursor(exc: repository.InvalidCursor) -> Response:
    return _error_response(400, "INVALID_CURSOR", str(exc))


@app.exception_handler(repository.NotJobOwner)
def handle_not_job_owner(exc: repository.NotJobOwner) -> Response:
    # The exception's message never names the job's owner (see repository.NotJobOwner): a 403
    # that said "this job belongs to arn:..." would leak the identity it exists to protect.
    return _error_response(403, "NOT_JOB_OWNER", str(exc))


@app.not_found
def handle_route_not_found(_: Exception) -> Response:
    return _error_response(404, "ROUTE_NOT_FOUND", "no such route")


@app.exception_handler(Exception)
def handle_unexpected(_: Exception) -> Response:
    # Never echo the exception text: it can quote prompt or repository content.
    logger.exception("unhandled error serving request")
    return _error_response(500, "INTERNAL_ERROR", "the request could not be completed")


# -------------------------------------------------------------------------- models


class SubmitJobRequest(BaseModel):
    """docs/CONTRACT.md §6 ``POST /jobs``: the §4.1 body minus the server-generated fields."""

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    harness: str
    prompt: str = Field(min_length=1, max_length=MAX_PROMPT_CHARS)
    repo: str = Field(pattern=REPO_PATTERN, max_length=256)
    base_ref: str = Field(default="main", alias="baseRef", min_length=1, max_length=255)
    spec_path: str | None = Field(default=None, alias="specPath", max_length=1024)
    model: str | None = Field(default=None, max_length=256)
    max_duration_sec: int | None = Field(
        default=None,
        alias="maxDurationSec",
        ge=MIN_DURATION_SEC,
        le=MAX_DURATION_CEILING_SEC,
    )
    max_budget_usd: float | None = Field(
        default=None,
        alias="maxBudgetUsd",
        # Floor of one cent, not merely >0: the claude adapter renders the cap as f"{v:.2f}",
        # so a sub-cent value would reach the CLI as "0.00" — a zero budget.
        ge=0.01,
        le=MAX_BUDGET_CEILING_USD,
    )
    session_key: str | None = Field(default=None, alias="sessionKey", max_length=256)
    resume: bool = False
    open_pr: bool = Field(default=True, alias="openPr")
    env: dict[str, str] = Field(default_factory=dict, max_length=32)
    # Review jobs (§4.6) and briefs (§4.1). Patterns use `$`, safe in Pydantic's Rust engine.
    job_type: str = Field(default="author", alias="jobType", pattern=r"^(author|review)$")
    review_pr: int | None = Field(default=None, alias="reviewPr", ge=1, le=1_000_000)
    rubric_path: str | None = Field(default=None, alias="rubricPath", max_length=1024)
    brief: str | None = Field(
        default=None, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
    )
    brief_vars: dict[str, str] = Field(default_factory=dict, alias="briefVars", max_length=32)

    @field_validator("harness")
    @classmethod
    def _known_harness(cls, value: str) -> str:
        if value not in _supported_harnesses():
            raise ValueError(f"must be one of {list(_supported_harnesses())}")
        return value

    @model_validator(mode="after")
    def _validate_review_shape(self) -> SubmitJobRequest:
        if self.job_type == "review":
            if self.review_pr is None:
                raise ValueError("a review job requires reviewPr")
            if self.resume:
                raise ValueError("a review job always runs a fresh session; resume is not valid")
        elif self.review_pr is not None:
            raise ValueError("reviewPr is only valid on a review job")
        return self


class ListJobsQuery(BaseModel):
    """docs/CONTRACT.md §6 ``GET /jobs`` query string."""

    model_config = ConfigDict(extra="forbid")

    status: str | None = None
    repo: str | None = Field(default=None, pattern=REPO_PATTERN, max_length=256)
    harness: str | None = None
    limit: int = repository.DEFAULT_LIMIT
    cursor: str | None = Field(default=None, max_length=2048)

    @field_validator("status")
    @classmethod
    def _known_status(cls, value: str | None) -> str | None:
        if value is not None and value not in JOB_STATUSES:
            raise ValueError(f"must be one of {list(JOB_STATUSES)}")
        return value

    @field_validator("harness")
    @classmethod
    def _known_harness(cls, value: str | None) -> str | None:
        if value is not None and value not in _supported_harnesses():
            raise ValueError(f"must be one of {list(_supported_harnesses())}")
        return value

    @field_validator("limit")
    @classmethod
    def _cap_limit(cls, value: int) -> int:
        # Capped rather than rejected: §6 states a ceiling, not a validation rule, and a client
        # asking for a bigger page should still get an answer. int() narrows the Any mypy sees
        # for the bundle-local bare import.
        return int(clamp_limit(value))


class ListEventsQuery(BaseModel):
    """docs/CONTRACT.md §6 ``GET /jobs/{jobId}/events`` query string."""

    model_config = ConfigDict(extra="forbid")

    since: int = Field(default=0, ge=0, le=repository.EVENT_SEQ_MAX)
    limit: int = repository.DEFAULT_LIMIT

    @field_validator("limit")
    @classmethod
    def _cap_limit(cls, value: int) -> int:
        return int(clamp_limit(value))


# --------------------------------------------------------------------- request help


def _request_body() -> dict[str, Any]:
    raw = app.current_event.decoded_body
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ApiError(400, "MALFORMED_BODY", "request body is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise ApiError(400, "MALFORMED_BODY", "request body must be a JSON object")
    return parsed


def _query_parameters() -> dict[str, str]:
    return dict(app.current_event.query_string_parameters or {})


def _caller_principal() -> str:
    """The signed caller's IAM principal (docs/CONTRACT.md §2.1 ``createdBy``).

    The API is IAM-authorized, so payload format 2.0 puts the identity API Gateway verified the
    SigV4 signature against under ``requestContext.authorizer.iam``. ``userArn`` is the full
    principal ARN and is what an audit of "who ran this job" actually wants; the remaining
    fields are opaque unique ids for the same principal, tried in turn only because a field
    AWS documents as optional may be absent.

    Never raises. A request that reached a route at all was already authorized by API Gateway —
    inventing a 401 here would turn a shape surprise in the request context into a failed job
    submission, so the identity is recorded as a sentinel and the anomaly is logged instead.
    """
    context: dict[str, Any] = app.current_event.raw_event.get("requestContext") or {}
    authorizer = context.get("authorizer") or {}
    identity = authorizer.get("iam") if isinstance(authorizer, dict) else None
    if isinstance(identity, dict):
        for field in IAM_IDENTITY_FIELDS:
            value = identity.get(field)
            if value:
                return str(value)
    # WARNING rather than silence: an empty `authorizer` means the route lost its authorizer or
    # the payload format changed, and that must be visible in the logs rather than show up as a
    # fleet of jobs owned by nobody.
    logger.warning(
        "request carried no IAM identity; recording an unknown principal",
        extra={"routeKey": context.get("routeKey")},
    )
    return UNKNOWN_PRINCIPAL


def _is_admin(principal: str) -> bool:
    """True when ``principal`` starts with any configured admin prefix (docs/CONTRACT.md §6).

    A prefix match rather than equality so one entry can cover every session of an assumed role
    (``.../assumed-role/ForgeAdmin_...`` matches any session name). The sentinels can never match:
    every prefix is validated at synth time to start with ``arn:``, and no sentinel does.
    """
    return any(principal.startswith(prefix) for prefix in _admin_principal_prefixes())


def _validate_job_id(job_id: str) -> str:
    try:
        uuid.UUID(job_id)
    except ValueError as exc:
        raise ApiError(400, "INVALID_JOB_ID", "jobId must be a UUID") from exc
    return job_id


def _public_job(item: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in item.items() if key not in INTERNAL_ATTRIBUTES}


# --------------------------------------------------------------------------- routes


@app.post("/jobs")
@tracer.capture_method
def submit_job() -> Response:
    """Accept a job: persist it as ``PENDING``, then hand it to the dispatcher."""
    request = SubmitJobRequest.model_validate(_request_body())
    if request.harness not in _deployed_harnesses():
        raise ApiError(
            400,
            "HARNESS_NOT_DEPLOYED",
            f"harness {request.harness!r} is not deployed in stage {_stage()}",
        )
    if not repo_is_allowed(request.repo, _allowed_repos()):
        # The stage's allowlist bounds a submitter's reach beyond the GitHub App's install
        # scope (T018). A 403 names the policy, not the allowlist contents.
        raise ApiError(
            403,
            "REPO_NOT_ALLOWED",
            f"repo {request.repo!r} is not in stage {_stage()}'s allowlist",
        )

    # Spend policy: the stage default lands when the caller omitted a cap, and the stage
    # ceiling bounds what anyone may request. 403/400 semantics: over-ceiling is a bad request
    # (the caller can fix it), not an authorization question.
    max_budget_usd = (
        request.max_budget_usd if request.max_budget_usd is not None else _default_max_budget_usd()
    )
    ceiling = _max_budget_ceiling_usd()
    if max_budget_usd > ceiling:
        raise ApiError(
            400,
            "BUDGET_ABOVE_CEILING",
            f"maxBudgetUsd {max_budget_usd} exceeds this stage's ceiling of {ceiling} USD",
        )

    if request.resume and not request.session_key:
        _refuse_ambiguous_resume(request.repo)

    try:
        job_id = submission_module.submit(
            get_repository(),
            _lambda(),
            os.environ.get("FORGE_DISPATCHER_FUNCTION", ""),
            submission_module.Submission(
                harness=request.harness,
                prompt=request.prompt,
                repo=request.repo,
                base_ref=request.base_ref,
                spec_path=request.spec_path,
                model=request.model,
                max_duration_sec=request.max_duration_sec or _default_max_duration_sec(),
                # The resolved value (stage default applied), never the raw request — a job
                # without a caller-chosen cap must still reach the harness bounded.
                max_budget_usd=max_budget_usd,
                session_key=request.session_key,
                resume=request.resume,
                open_pr=request.open_pr,
                env=request.env,
                job_type=request.job_type,
                review_pr=request.review_pr,
                rubric_path=request.rubric_path,
                brief=request.brief,
                brief_vars=request.brief_vars,
                created_by=_caller_principal(),
            ),
        )
    except submission_module.DispatchError as exc:
        raise ApiError(502, "DISPATCH_FAILED", "the job could not be dispatched") from exc

    logger.info("job accepted", extra={"jobId": job_id, "harness": request.harness})
    metrics.add_metric(name="JobsSubmitted", unit=MetricUnit.Count, value=1)
    return _json_response(201, {"jobId": job_id, "status": PENDING})


def _refuse_ambiguous_resume(repo: str) -> None:
    """§6.1: resume without a session key is refused when several forge PRs are open.

    A guard, not a dependency: an unreadable GitHub (or an unpopulated credential) lets the
    submission proceed — the pre-guard behaviour — because blocking every resume on GitHub's
    availability would be a worse failure mode than occasionally continuing the wrong chain.
    """
    try:
        secret = _git_secret()
        token = github_client.resolve_token(secret, repo=repo)
        open_prs = github_client.open_forge_prs(token, repo)
    except Exception:  # noqa: BLE001 - a guard, not a dependency (see docstring)
        logger.warning("resume-ambiguity guard skipped: GitHub or the git secret unreadable")
        return
    if len(open_prs) <= 1:
        return
    candidates = [
        {
            "branch": pr["branch"],
            "pr": pr["number"],
            "lastJobId": _last_job_id_for_branch(repo, pr["branch"]),
        }
        for pr in open_prs
    ]
    raise AmbiguousResume(candidates)


class AmbiguousResume(Exception):
    """§6.1 — carries the candidate list into the 409 body."""

    def __init__(self, candidates: list[dict[str, Any]]) -> None:
        super().__init__("resume is ambiguous")
        self.candidates = candidates


@app.exception_handler(AmbiguousResume)
def handle_ambiguous_resume(exc: AmbiguousResume) -> Response:
    metrics.add_metric(name="ApiErrors", unit=MetricUnit.Count, value=1)
    return _json_response(
        409,
        {
            "error": {
                "code": "RESUME_AMBIGUOUS",
                "message": (
                    "more than one open forge/* pull request exists on this repo; pass "
                    "--session-key to name the thread (see `forge list --open-prs`)"
                ),
                "candidates": exc.candidates,
            }
        },
    )


def _last_job_id_for_branch(repo: str, branch: str) -> str | None:
    page = get_repository().list_jobs(repo=repo, limit=100)
    for item in page.items:
        if item.get("workBranch") == branch:
            return str(item.get("jobId"))
    return None


@app.get("/prs")
@tracer.capture_method
def list_open_prs() -> Response:
    """Open forge/* PRs on a repo, joined to the newest job per branch (§6)."""
    repo = _query_parameters().get("repo", "")
    if not _REPO_RE.fullmatch(repo):
        raise ApiError(400, "VALIDATION_ERROR", "repo must be in 'owner/name' form")
    if not repo_is_allowed(repo, _allowed_repos()):
        # Same bound as POST /jobs (T018): the platform credential is not used on a repo the
        # stage does not permit, even just to list its pull requests.
        raise ApiError(
            403, "REPO_NOT_ALLOWED", f"repo {repo!r} is not in stage {_stage()}'s allowlist"
        )
    try:
        token = github_client.resolve_token(_git_secret(), repo=repo)
        open_prs = github_client.open_forge_prs(token, repo)
    except github_client.GitHubUnavailable as exc:
        raise ApiError(502, "GITHUB_UNAVAILABLE", str(exc)) from exc
    items = [
        {**pr, "lastJobId": _last_job_id_for_branch(repo, pr["branch"])} for pr in open_prs
    ]
    return _json_response(200, {"items": items})


_git_secret_cache: dict[str, Any] = {"at": 0.0, "value": None}
_GIT_SECRET_CACHE_TTL_SEC = 300


def _git_secret() -> dict[str, str]:
    """The §4.4 git secret value, cached per warm container.

    This read is why the submit and read roles hold ``GetSecretValue`` on the git secret — a
    deliberate, documented widening (§6.1/§6): the ambiguity guard and ``GET /prs`` cannot ask
    GitHub anything without it. Harness vendor secrets remain Describe-only (§9.3).
    """
    now = time.monotonic()
    if (
        _git_secret_cache["value"] is not None
        and now - float(_git_secret_cache["at"]) < _GIT_SECRET_CACHE_TTL_SEC
    ):
        return dict(_git_secret_cache["value"])
    global _secrets_client
    if _secrets_client is None:
        _secrets_client = boto3.client("secretsmanager")
    response = _secrets_client.get_secret_value(SecretId=os.environ["FORGE_GIT_SECRET_ARN"])
    parsed = json.loads(response.get("SecretString") or "{}")
    value = {str(k): str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else {}
    _git_secret_cache["at"] = now
    _git_secret_cache["value"] = value
    return dict(value)


@app.get("/jobs")
@tracer.capture_method
def list_jobs() -> Response:
    """List job records, newest first, with an opaque cursor for the next page."""
    query = ListJobsQuery.model_validate(_query_parameters())
    page = get_repository().list_jobs(
        status=query.status,
        repo=query.repo,
        harness=query.harness,
        limit=query.limit,
        cursor=query.cursor,
    )
    return _json_response(
        200, {"items": [_public_job(item) for item in page.items], "cursor": page.cursor}
    )


@app.get("/jobs/<job_id>")
@tracer.capture_method
def get_job(job_id: str) -> Response:
    """One job record, plus — only on request — short-lived links to its artifacts.

    The links are opt-in (``?artifacts=true``) rather than always presigned: a presigned URL
    embeds credentials, and this response is routinely pasted into logs, CI transcripts, and
    chat by callers who only wanted the status. Only a caller who asked for the links gets
    something that must be handled as a secret.
    """
    _validate_job_id(job_id)
    job = get_repository().get_job(job_id)
    if job is None:
        raise ApiError(404, "JOB_NOT_FOUND", f"no job {job_id}")
    body = _public_job(job)
    if _wants_artifacts():
        artifacts = _artifact_links(job)
        if artifacts:
            # Additive to the §2.1 record: the dashboard's job detail view needs artifact
            # links, and presigning them here keeps the bucket unreachable from the browser.
            body["artifacts"] = artifacts
    return _json_response(200, body)


def _wants_artifacts() -> bool:
    """Whether this request opted into presigned artifact links (docs/CONTRACT.md §6).

    Exactly ``true`` or ``1``: anything else — including a bare ``?artifacts`` — is treated as
    "no", because the fail-safe reading of an ambiguous value is the one without credentials.
    """
    return _query_parameters().get("artifacts", "").lower() in {"true", "1"}


@app.get("/jobs/<job_id>/events")
@tracer.capture_method
def list_events(job_id: str) -> Response:
    """The event log after ``since``.

    An unknown job reads as an empty log rather than a 404, so a poller that starts before the
    record is visible does not have to special-case it.
    """
    _validate_job_id(job_id)
    query = ListEventsQuery.model_validate(_query_parameters())
    items, last_seq = get_repository().list_events(job_id, since=query.since, limit=query.limit)
    return _json_response(200, {"items": items, "lastSeq": last_seq})


@app.post("/jobs/<job_id>/cancel")
@tracer.capture_method
def cancel_job(job_id: str) -> Response:
    """Request cancellation. 202, because a running job stops when its container notices.

    Only the job's submitter — or an admin — may cancel it (docs/CONTRACT.md §6). Ownership is
    an exact string match between the caller's principal ARN and the job's ``createdBy``,
    enforced inside the repository's condition expression because the cancel role cannot read
    the record. The exact match rests on an Identity Center property: the assumed-role session
    name is the username, so one user's ARN is stable across sessions and self-cancel works. A
    user who authenticates through different tooling may carry a different session name and
    lose self-cancel — the admin override exists to cover exactly that, plus owner-less jobs
    (``createdBy`` of ``unknown`` or the manual-submit marker).
    """
    _validate_job_id(job_id)
    requested_by = _caller_principal()
    is_admin = _is_admin(requested_by)
    if not is_admin and not requested_by.startswith("arn:"):
        # A caller the request context could not name owns nothing. Refused here so the
        # `unknown` sentinel can never satisfy the equality check against a job whose
        # `createdBy` is that same sentinel.
        raise repository.NotJobOwner()
    status, seq = get_repository().request_cancel(
        job_id, required_owner=None if is_admin else requested_by
    )
    get_repository().append_event(
        build_event(
            job_id,
            seq,
            "CANCEL_REQUESTED",
            message=f"Cancellation requested by {requested_by}",
            data={"requestedBy": requested_by, "resultingStatus": status},
        )
    )
    logger.info("cancel requested", extra={"jobId": job_id, "status": status})
    metrics.add_metric(name="JobCancelsRequested", unit=MetricUnit.Count, value=1)
    return _json_response(202, {"status": status})


@app.get("/harnesses")
@tracer.capture_method
def list_harnesses() -> Response:
    """Every harness this build knows about, whether this stage runs it, and whether it is ready.

    ``configured`` exists so the CLI can refuse a job at submission time instead of accepting one
    that is certain to fail inside the container on an unpopulated secret. See
    :func:`_configured_harnesses` for why it is advisory rather than authoritative.
    """
    deployed = _deployed_harnesses()
    models = _harness_models()
    configured = _configured_harnesses()
    return _json_response(
        200,
        {
            "items": [
                {
                    "name": harness,
                    "deployed": harness in deployed,
                    "configured": configured.get(harness, True),
                    "defaultModel": models.get(harness, ""),
                }
                for harness in _supported_harnesses()
            ]
        },
    )


@app.get("/config")
@tracer.capture_method
def get_config() -> Response:
    """Dashboard bootstrap (docs/CONTRACT.md §6)."""
    return _json_response(
        200,
        {
            "stage": _stage(),
            "harnesses": list(_deployed_harnesses()),
            "region": os.environ.get("AWS_REGION", ""),
        },
    )


# ------------------------------------------------------------------------- helpers


def _artifact_links(job: dict[str, Any]) -> dict[str, str]:
    """Presigned GET links for the job's artifacts, keyed by file name (docs/CONTRACT.md §3)."""
    bucket = os.environ.get("FORGE_ARTIFACTS_BUCKET")
    prefix = str(job.get("artifactPrefix") or "")
    if not bucket or not prefix:
        return {}
    client = _s3()
    try:
        listing = client.list_objects_v2(Bucket=bucket, Prefix=prefix, MaxKeys=MAX_ARTIFACT_LINKS)
    except ClientError:
        # A missing or unreadable artifact prefix must not take down the job detail view.
        logger.warning("could not list artifacts", extra={"prefix": prefix})
        return {}
    links: dict[str, str] = {}
    for entry in listing.get("Contents", []):
        key = str(entry["Key"])
        name = key[len(prefix) :]
        # Dot-prefixed names are platform bookkeeping (`.attest/<nonce>`, ADR-0012), not
        # artifacts; they are never linked.
        if not name or name.startswith("."):
            continue
        links[name] = client.generate_presigned_url(
            "get_object",
            Params={"Bucket": bucket, "Key": key},
            ExpiresIn=ARTIFACT_LINK_TTL_SEC,
        )
    return links


@logger.inject_lambda_context(correlation_id_path=correlation_paths.API_GATEWAY_HTTP)
@tracer.capture_lambda_handler
@metrics.log_metrics
def lambda_handler(event: dict[str, Any], context: LambdaContext) -> dict[str, Any]:
    # Counted here rather than per route, so request volume is reported even for a path that
    # never reaches a handler (an unknown route, a rejected body).
    metrics.add_metric(name="ApiRequests", unit=MetricUnit.Count, value=1)
    return app.resolve(event, context)
