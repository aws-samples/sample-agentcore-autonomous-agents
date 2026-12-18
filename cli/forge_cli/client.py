# SPDX-License-Identifier: MIT-0
"""Typed HTTP client for the agent-forge API (docs/CONTRACT.md §6).

Every response is parsed into a Pydantic model so a contract change breaks here, with the
offending field named, instead of surfacing as a ``KeyError`` inside a progress renderer. The
models allow unknown fields (``extra="allow"``) because the API may add attributes before the
CLI learns about them — forward compatibility matters more than strictness on the read path.

Every request is signed with **SigV4** for service ``execute-api`` (§6): the API Gateway is
configured with ``AWS_IAM`` authorization, so the caller's ordinary AWS credentials are the
only identity involved. There is no token, no token store, and nothing to log in to — which
is why a credential problem here must name ``aws sso login``, not ``forge login``.

Retries exist because a long ``--watch`` is a few thousand requests against a throttled API
Gateway: 429 and 5xx are retried with exponential backoff plus jitter (and ``Retry-After``
when the server sends it), while 4xx fails immediately — retrying a validation error only
wastes the user's time. Each attempt is signed afresh: a signature covers the ``X-Amz-Date``
it was made with, so replaying one after a backoff risks a skew rejection.
"""

from __future__ import annotations

import random
import re
import time
from collections.abc import Callable, Mapping
from enum import StrEnum
from types import TracebackType
from typing import Any, Final, Protocol

import boto3
import httpx
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import BotoCoreError, ClientError
from pydantic import BaseModel, ConfigDict

from . import __version__

# Statuses worth another attempt: throttling and transient gateway/server faults.
RETRY_STATUSES: Final[frozenset[int]] = frozenset({408, 429, 500, 502, 503, 504})

DEFAULT_TIMEOUT: Final[float] = 30.0
DEFAULT_MAX_RETRIES: Final[int] = 4
_BACKOFF_BASE_SEC: Final[float] = 0.5
_BACKOFF_CAP_SEC: Final[float] = 8.0
# A server-supplied Retry-After is obeyed, but not beyond this, so Ctrl-C stays responsive.
_RETRY_AFTER_CAP_SEC: Final[float] = 30.0

# The service name API Gateway's IAM authorizer signs against.
SIGNING_SERVICE: Final[str] = "execute-api"

# Named in a 403 when the concrete path is unknown (§1, §6).
DEFAULT_USER_POLICY_PATH: Final[str] = "/<app>/<stage>/user-policy-arn"

# What the API says when the signature itself is wrong rather than the policy. Treated exactly
# like a 403: both mean "fix your credentials", and both arrive as an opaque failure otherwise.
_SIGNATURE_ERROR_CODES: Final[frozenset[str]] = frozenset(
    {"InvalidSignatureException", "IncompleteSignatureException", "MissingAuthenticationToken"}
)


class JobStatus(StrEnum):
    """The contract's status enum (§2.2). Models keep ``status`` as ``str`` so an unknown
    future value renders instead of failing validation."""

    PENDING = "PENDING"
    DISPATCHING = "DISPATCHING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"


TERMINAL_STATUSES: Final[frozenset[str]] = frozenset(
    {JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.TIMED_OUT, JobStatus.CANCELLED}
)


class ApiError(RuntimeError):
    """A non-retryable API response, carrying the contract's ``{"error":{code,message}}``."""

    def __init__(self, message: str, *, status_code: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class AuthError(RuntimeError):
    """The caller cannot authenticate to the API (exit 3).

    Raised both when there are no local credentials to sign with and when the API rejects a
    signed request. The message always names the command that fixes it, because the raw
    failure — ``NoCredentialsError``, or a bare ``403`` with an empty body — tells the user
    nothing about which of the two problems they have.
    """


# --- signing (CONTRACT §6) --------------------------------------------------------------------


class RequestSigner(Protocol):
    """Produces the headers that authorize one exact request.

    A protocol rather than a concrete class so the dashboard proxy and the tests can supply
    their own signer, and so ``ForgeClient`` has no opinion about where credentials come from.
    """

    def sign(self, method: str, url: str, body: bytes) -> Mapping[str, str]:
        """Return headers to add to this request. Raises :class:`AuthError` if it cannot."""

    def credential_hint(self) -> str:
        """One actionable sentence naming how to obtain credentials."""


def credential_hint(profile: str | None) -> str:
    """The sentence every credential failure ends with."""
    if profile:
        return f"Run: aws sso login --profile {profile}"
    return (
        "Run: aws sso login --profile <profile>  (then export AWS_PROFILE=<profile> or pass "
        "--profile), or configure static credentials with: aws configure"
    )


class SigV4Signer:
    """Signs requests with the caller's resolved AWS credentials.

    Credentials are fetched from the session on every call rather than frozen once at
    construction: botocore's provider chain refreshes SSO and role credentials behind
    ``get_frozen_credentials()``, so a ``--watch`` that outlives a one-hour session keeps
    working instead of failing an hour in.
    """

    def __init__(
        self,
        *,
        region: str | None,
        profile: str | None = None,
        service: str = SIGNING_SERVICE,
        session: Any | None = None,
    ) -> None:
        self._profile = profile
        self._service = service
        self._session = session if session is not None else _boto_session(profile, region)
        # The signature's credential scope must name the API's own region, so an explicit
        # --region wins over whatever the profile happens to default to.
        self._region = region or getattr(self._session, "region_name", None)

    @property
    def region(self) -> str | None:
        return self._region

    def credential_hint(self) -> str:
        return credential_hint(self._profile)

    def ensure_credentials(self) -> None:
        """Resolve credentials now, so a dead session fails before a server starts listening.

        Used by ``forge dashboard``: without it an expired SSO session shows up as a browser
        full of 503s from the proxy instead of one sentence in the terminal.
        """
        if not self._region:
            raise AuthError(
                "No AWS region to sign for. Pass --region, set AWS_REGION, or set a region on "
                "your profile."
            )
        self._credentials()

    def sign(self, method: str, url: str, body: bytes) -> Mapping[str, str]:
        """Sign exactly this method, URL (including its query) and body.

        Only the headers botocore itself needs are presented for signing, so the ``SignedHeaders``
        list stays `host;x-amz-date[;x-amz-security-token]`. Anything the HTTP client adds
        afterwards (``user-agent``, ``accept``, ``content-type``) is therefore outside the
        signature and cannot invalidate it — the body still is inside it, because SigV4 always
        hashes the payload into the canonical request.
        """
        if not self._region:
            raise AuthError(
                "No AWS region to sign for. Pass --region, set AWS_REGION, or set a region on "
                "your profile."
            )
        credentials = self._credentials()
        request = AWSRequest(method=method.upper(), url=url, data=body)
        SigV4Auth(credentials, self._service, self._region).add_auth(request)
        # `add_auth` mutates the request in place; these are the only headers it added.
        return {str(name): str(value) for name, value in request.headers.items()}

    def _credentials(self) -> Any:
        try:
            credentials = self._session.get_credentials()
            if credentials is None:
                raise AuthError(self._no_credentials_message())
            # Resolving to frozen credentials is what actually triggers an SSO refresh, so an
            # expired session surfaces here rather than as a 403 from the API.
            return credentials.get_frozen_credentials()
        except (BotoCoreError, ClientError) as exc:
            raise AuthError(
                f"{self._no_credentials_message()}\n(underlying error: {type(exc).__name__}: "
                f"{exc})"
            ) from exc

    def _no_credentials_message(self) -> str:
        scope = f" for profile {self._profile!r}" if self._profile else ""
        return (
            f"No usable AWS credentials{scope}. The agent-forge API authorizes with IAM "
            "(docs/CONTRACT.md §6), so every call is signed with your own credentials and "
            "there is nothing to log in to.\n" + self.credential_hint()
        )


def _boto_session(profile: str | None, region: str | None) -> Any:
    try:
        return boto3.Session(profile_name=profile, region_name=region)
    except (BotoCoreError, ClientError) as exc:
        # Almost always ProfileNotFound: a typo in --profile / AWS_PROFILE.
        raise AuthError(f"Could not use the AWS profile {profile!r}: {exc}") from exc


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(word[:1].upper() + word[1:] for word in rest)


class _ApiModel(BaseModel):
    """Base for wire models: snake_case in Python, camelCase on the wire."""

    model_config = ConfigDict(
        alias_generator=_camel,
        populate_by_name=True,
        extra="allow",
    )


class Harness(_ApiModel):
    name: str
    deployed: bool = False
    # Whether the harness's credentials have been provisioned (docs/CONTRACT.md §9.3).
    # Defaults True so an older API that does not send the field is not read as "nothing is
    # configured" — an absent field means unknown, and unknown must not block submission.
    configured: bool = True
    default_model: str | None = None


class HarnessList(_ApiModel):
    items: list[Harness] = []


class JobProgress(_ApiModel):
    total_tasks: int | None = None
    completed_tasks: int | None = None
    current_task: str | None = None


class JobResult(_ApiModel):
    pr_url: str | None = None
    commit_sha: str | None = None
    files_changed: int | None = None
    summary: str | None = None
    # The agent's structured self-report (§4.5/§4.6): {status, summary, details}. None when the
    # run reported no outcome, and absent from older records.
    outcome: dict[str, Any] | None = None

    @property
    def outcome_status(self) -> str | None:
        if isinstance(self.outcome, dict):
            value = self.outcome.get("status")
            return str(value) if value else None
        return None


class JobUsage(_ApiModel):
    input_tokens: int | None = None
    output_tokens: int | None = None
    # The slice of input_tokens served from prompt cache (§2.1). Absent from older records.
    cache_read_input_tokens: int | None = None
    # The slice of input_tokens written to the prompt cache (§2.1). Absent from older records.
    cache_creation_input_tokens: int | None = None
    # Decimal-as-string on the wire (§2.1) to keep cents exact through DynamoDB.
    cost_usd: str | None = None
    # Cumulative spend of the resumed session this job belongs to (§2.1). Absent from older
    # records; equals cost_usd for an unresumed job.
    session_cost_usd: str | None = None
    duration_sec: int | None = None


class JobErrorInfo(_ApiModel):
    code: str | None = None
    message: str | None = None
    retryable: bool | None = None


class Job(_ApiModel):
    """The job META item (§2.1). Only ``jobId`` and ``status`` are guaranteed present."""

    job_id: str
    status: str
    harness: str | None = None
    # `author` (absent on older records) or `review` (§4.6).
    job_type: str | None = None
    review_pr: int | None = None
    session_key: str | None = None
    model: str | None = None
    prompt: str | None = None
    repo: str | None = None
    base_ref: str | None = None
    work_branch: str | None = None
    spec_path: str | None = None
    created_at: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    created_by: str | None = None
    runtime_session_id: str | None = None
    runtime_arn: str | None = None
    progress: JobProgress | None = None
    result: JobResult | None = None
    usage: JobUsage | None = None
    error: JobErrorInfo | None = None
    artifact_prefix: str | None = None
    attempt: int | None = None
    # One-field triage (§2.1): True when a human or orchestrator must act — the job failed,
    # timed out, reported itself blocked, or its repo CI concluded red. Absent on older records.
    needs_attention: bool | None = None
    # The repo's own CI verdict for the pushed head, copied from GitHub's check_suite webhook:
    # {sha, conclusion, app, completedAt}. Absent until a suite completes (§6.2 rule 4).
    ci: dict[str, Any] | None = None
    # Presigned S3 links keyed by file name. Only present when the job was fetched with
    # `get_job(..., artifacts=True)` (§6); the URLs embed credentials and expire in 15 minutes,
    # so treat a dump of this model as sensitive while they are live.
    artifacts: dict[str, str] | None = None

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES

    @property
    def succeeded(self) -> bool:
        return self.status == JobStatus.SUCCEEDED


class JobPage(_ApiModel):
    items: list[Job] = []
    cursor: str | None = None


class JobEvent(_ApiModel):
    """One event item (§2.3)."""

    seq: int
    at: str | None = None
    type: str | None = None
    message: str | None = None
    data: dict[str, Any] | None = None


class EventPage(_ApiModel):
    items: list[JobEvent] = []
    last_seq: int | None = None


class SubmitJobRequest(_ApiModel):
    """``POST /jobs`` body: §4.1 minus the server-generated ``jobId``/``workBranch``."""

    harness: str
    prompt: str
    repo: str
    base_ref: str = "main"
    spec_path: str | None = None
    model: str | None = None
    max_duration_sec: int | None = None
    # Spend cap in USD (§4.1 `maxBudgetUsd`): enforced for claude, ignored by codex/kiro.
    max_budget_usd: float | None = None
    session_key: str | None = None
    resume: bool = False
    open_pr: bool = True
    env: dict[str, str] = {}
    # None (not "author") so an author submission against an older API serialises without the
    # field at all — the API model rejects unknown fields (§4.1 is additive, requests must be).
    job_type: str | None = None
    review_pr: int | None = None
    rubric_path: str | None = None
    brief: str | None = None
    brief_vars: dict[str, str] | None = None


class OpenPullRequest(_ApiModel):
    """One row of ``GET /prs`` (§6): an open forge/* PR joined to its newest job."""

    branch: str
    number: int
    url: str | None = None
    title: str | None = None
    last_job_id: str | None = None


class OpenPullRequestPage(_ApiModel):
    items: list[OpenPullRequest] = []


class SubmitJobResponse(_ApiModel):
    job_id: str
    status: str


class CancelResponse(_ApiModel):
    status: str


class ApiConfig(_ApiModel):
    """``GET /config`` — the dashboard bootstrap, also handy for `forge` diagnostics."""

    stage: str | None = None
    region: str | None = None
    harnesses: list[str] = []


class ForgeClient:
    """Thin, retrying, typed wrapper over the API.

    ``signer`` is an object rather than a header value because a signature is per-request: it
    covers the method, the URL with its query string, the body, and the minute it was made in.
    """

    def __init__(
        self,
        base_url: str,
        signer: RequestSigner,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
        transport: httpx.BaseTransport | None = None,
        # SSM path of the stage's managed user policy, named in a 403 (§6). Optional because
        # FORGE_API_URL mode knows the endpoint without knowing the discovery namespace.
        user_policy_path: str | None = None,
        # Injected in tests so retry assertions do not spend real seconds.
        sleep: Callable[[float], None] = time.sleep,
        # Called ONCE, with no arguments, when the API host cannot be reached at all; returns
        # a fresh base URL to retry against, or None to give up. The CLI wires this to a
        # cache-bypassing SSM re-read so a stale ~/.forge/config.json (an API redeployed with a
        # new id) heals itself instead of failing on a dead hostname (found 2026-11-12).
        rediscover: Callable[[], str | None] | None = None,
    ) -> None:
        self._signer = signer
        self._max_retries = max_retries
        self._user_policy_path = user_policy_path
        self._sleep = sleep
        self._rediscover = rediscover
        self._rediscovered = False
        self._timeout = timeout
        self._transport = transport
        self._client = self._build_http(base_url)

    def _build_http(self, base_url: str) -> httpx.Client:
        return httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=httpx.Timeout(self._timeout, connect=10.0),
            transport=self._transport,
            headers={"User-Agent": f"agent-forge-cli/{__version__}", "Accept": "application/json"},
            follow_redirects=False,
        )

    @property
    def base_url(self) -> str:
        return str(self._client.base_url).rstrip("/")

    def __enter__(self) -> ForgeClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    # --- API surface (CONTRACT §6) -------------------------------------------------------

    def submit_job(self, request: SubmitJobRequest) -> SubmitJobResponse:
        payload = request.model_dump(mode="json", by_alias=True, exclude_none=True)
        return SubmitJobResponse.model_validate(self._request("POST", "/jobs", json=payload))

    def get_job(self, job_id: str, *, artifacts: bool = False) -> Job:
        """One job record; presigned artifact links only when ``artifacts`` is set (§6).

        Opt-in on purpose: the links embed credentials and expire in 15 minutes, and a status
        check is routinely pasted into logs and CI transcripts. Nothing is sent when the flag is
        off, so an older API behaves identically.
        """
        params = {"artifacts": "true"} if artifacts else None
        return Job.model_validate(self._request("GET", f"/jobs/{job_id}", params=params))

    def list_jobs(
        self,
        *,
        status: str | None = None,
        repo: str | None = None,
        harness: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> JobPage:
        params = _params(status=status, repo=repo, harness=harness, limit=limit, cursor=cursor)
        return JobPage.model_validate(self._request("GET", "/jobs", params=params))

    def get_events(
        self, job_id: str, *, since: int | None = None, limit: int | None = None
    ) -> EventPage:
        params = _params(since=since, limit=limit)
        return EventPage.model_validate(
            self._request("GET", f"/jobs/{job_id}/events", params=params)
        )

    def cancel_job(self, job_id: str) -> CancelResponse:
        return CancelResponse.model_validate(self._request("POST", f"/jobs/{job_id}/cancel"))

    def harnesses(self) -> list[Harness]:
        return HarnessList.model_validate(self._request("GET", "/harnesses")).items

    def open_prs(self, repo: str) -> list[OpenPullRequest]:
        """Open forge/* PRs on ``repo`` (§6) — the view that disambiguates a refused resume."""
        return OpenPullRequestPage.model_validate(
            self._request("GET", "/prs", params={"repo": repo})
        ).items

    def get_config(self) -> ApiConfig:
        return ApiConfig.model_validate(self._request("GET", "/config"))

    # --- transport ----------------------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json: Any | None = None,
    ) -> dict[str, Any]:
        last_error: Exception | None = None
        for attempt in range(self._max_retries + 1):
            # Composed first, signed second: the signature must cover the method, the absolute
            # URL with its final query string, and the exact bytes httpx will put on the wire.
            # Signing a request built from the *arguments* instead drifts the moment httpx
            # normalises a URL or serialises JSON differently, and fails only intermittently.
            request = self._client.build_request(method, path, params=params, json=json)
            request.headers.update(
                self._signer.sign(request.method, str(request.url), request.read())
            )
            try:
                response = self._client.send(request)
            except httpx.TimeoutException:
                last_error = ApiError(f"{method} {path} timed out.")
            except httpx.TransportError as exc:
                last_error = ApiError(f"Could not reach the API ({exc}).")
                # A host that cannot be reached at all is most often a stale discovery cache
                # pointing at a redeployed API's old hostname. Re-resolve exactly once; if the
                # URL actually changed, swap endpoints and retry immediately. Same URL (a real
                # outage) or no rediscovery hook falls through to the normal backoff.
                if self._rediscover is not None and not self._rediscovered:
                    self._rediscovered = True
                    fresh = self._rediscover()
                    if fresh and fresh.rstrip("/") != self.base_url:
                        self._client.close()
                        self._client = self._build_http(fresh)
                        continue
            else:
                if response.status_code in RETRY_STATUSES and attempt < self._max_retries:
                    self._sleep(self._delay(attempt, response))
                    continue
                return self._parse(response)

            if attempt >= self._max_retries:
                break
            self._sleep(self._delay(attempt, None))

        raise last_error or ApiError(f"{method} {path} failed for an unknown reason.")

    def _delay(self, attempt: int, response: httpx.Response | None) -> float:
        """Exponential backoff with full jitter; a sane ``Retry-After`` wins if present."""
        if response is not None:
            retry_after = _retry_after_seconds(response)
            if retry_after is not None:
                return min(retry_after, _RETRY_AFTER_CAP_SEC)
        window = min(_BACKOFF_CAP_SEC, _BACKOFF_BASE_SEC * (2**attempt))
        # Full jitter: spreads a CI fleet that all got throttled in the same second.
        return random.uniform(0.0, window)  # noqa: S311 - jitter, not cryptography  # nosec B311 - retry jitter, not cryptography

    def _auth_failure_message(self, status_code: int, code: str) -> str:
        """Turn a bare 403 into the two things it can actually mean.

        API Gateway's IAM authorizer does not distinguish "your signature is wrong" from "your
        policy does not allow this", so both candidates are named. The second one is the common
        case on a working laptop: the credentials are fine, the stage's user policy was never
        attached to them.
        """
        reason = f"HTTP {status_code}" + (f" {code}" if code else "")
        lines = [
            f"The API rejected your signed request ({reason}). The API authorizes with IAM "  # noqa: E501  # nosemgrep: string-concat-in-list
            "(docs/CONTRACT.md §6), so this is a credentials or policy problem — not a login.",
            "Either your credentials are expired: " + self._signer.credential_hint(),
        ]
        lines.append(
            "or your caller is missing this stage's user policy — the managed policy published "
            f"at {self._user_policy_path or DEFAULT_USER_POLICY_PATH} must be attached to your "
            "role or Identity Center permission set."
        )
        return "\n".join(lines)

    def _parse(self, response: httpx.Response) -> dict[str, Any]:
        code, message = _error_fields(response) if response.status_code >= 400 else ("", "")
        # An application-level 403 is not a credentials problem: NOT_JOB_OWNER means the
        # signature was accepted and the API made an authorization decision about the job.
        # Routing it through the auth guidance told a correctly-authenticated user to re-run
        # `aws sso login`, which cannot help (found live, 2026-10-27).
        if code == "NOT_JOB_OWNER":
            raise ApiError(
                f"{response.request.method} {response.request.url.path} refused "
                f"(403 {code}): {message}",
                status_code=response.status_code,
                code=code,
            )
        if response.status_code in {401, 403} or code in _SIGNATURE_ERROR_CODES:
            raise AuthError(self._auth_failure_message(response.status_code, code))
        if code == "RESUME_AMBIGUOUS":
            # §6.1: the refusal carries the candidate threads; render them so the fix (pick a
            # --session-key) is in the error itself, not a second lookup away.
            raise ApiError(
                message + _render_resume_candidates(response),
                status_code=response.status_code,
                code=code,
            )
        if response.status_code >= 400:
            raise ApiError(
                f"{response.request.method} {response.request.url.path} failed "
                f"({response.status_code} {code}): {message}",
                status_code=response.status_code,
                code=code,
            )
        if response.status_code == 204 or not response.content:
            return {}
        try:
            body = _json(response)
        except ValueError as exc:
            raise ApiError(
                f"The API returned non-JSON content for {response.request.url.path}."
            ) from exc
        if not isinstance(body, dict):
            raise ApiError(f"Expected a JSON object from {response.request.url.path}.")
        return body


#: C0 controls except tab and newline, DEL, and C1 controls. Job events, summaries and PR
#: titles are written by the harness — that is, by whatever runs in a job's microVM — and a
#: raw ESC/OSC sequence printed to a terminal can retitle it, hide or rewrite earlier output,
#: plant a fake hyperlink, or (OSC 52) write the clipboard. Rich passes them through, so every
#: string the API returns is cleaned once, here, before any renderer sees it.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def strip_controls(text: str) -> str:
    return _CONTROL_CHARS.sub("", text)


def _clean(value: Any) -> Any:
    if isinstance(value, str):
        return strip_controls(value)
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, dict):
        return {_clean(key): _clean(item) for key, item in value.items()}
    return value


def _json(response: httpx.Response) -> Any:
    """``response.json()`` with every string stripped of terminal control characters."""
    return _clean(response.json())


def _render_resume_candidates(response: httpx.Response) -> str:
    try:
        candidates = _json(response)["error"]["candidates"]
    except Exception:  # noqa: BLE001 - rendering detail must never mask the refusal itself
        return ""
    if not isinstance(candidates, list) or not candidates:
        return ""
    lines = ["", "Open forge PRs on this repo:"]
    for entry in candidates:
        if isinstance(entry, dict):
            lines.append(
                f"  - PR #{entry.get('pr')} on {entry.get('branch')} "
                f"(last job {entry.get('lastJobId') or 'unknown'})"
            )
    return "\n".join(lines)


def _params(**kwargs: Any) -> dict[str, Any]:
    return {key: value for key, value in kwargs.items() if value is not None}


def _retry_after_seconds(response: httpx.Response) -> float | None:
    raw = response.headers.get("retry-after")
    if not raw:
        return None
    try:
        # Only the delta-seconds form is honoured; an HTTP-date is rare here and the jittered
        # backoff is a perfectly good fallback.
        return max(0.0, float(raw.strip()))
    except ValueError:
        return None


def _error_fields(response: httpx.Response) -> tuple[str, str]:
    try:
        body = _json(response)
    except ValueError:
        return "HttpError", strip_controls(response.text.strip()[:500]) or response.reason_phrase
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            return str(error.get("code") or "HttpError"), str(error.get("message") or "")
        if "message" in body:
            return "HttpError", str(body["message"])
    return "HttpError", str(body)[:500]
