# SPDX-License-Identifier: MIT-0
"""Git credential broker: the only principal in the execution plane that reads the git secret.

Threat-model T001 / M019 (ADR-0011). Any code inside an AgentCore microVM — the harness, the
target repository's own ``npm test``, or a prompt-injected tool call — can read the runtime
role's credentials from the metadata service. If that role could ``GetSecretValue`` on the git
secret, one injected instruction would hand out the GitHub App's *private key*: mint tokens for
every installed repository, forever, outside any job.

So the runtime roles hold no grant on the git secret at all. Instead they may invoke this one
function, which:

1. loads the job's META record and refuses unless the job is ``DISPATCHING`` or ``RUNNING`` and
   the requested ``repo`` is exactly the job's ``repo``;
2. in GitHub App mode mints an installation token restricted to that one repository (GitHub
   expires it after an hour), and in PAT mode returns the stored token;
3. returns a credential the container uses for ``git`` and the GitHub API — never the signing
   key, never the whole secret.

What a hijacked microVM can now get is a one-hour, single-repository token for a job that is
currently running — the same thing the job legitimately holds — instead of the key.

Binding to *this* job, not merely *a* running job (ADR-0012, M018): the request carries an
attestation nonce, the name of an object the caller wrote under ``jobs/<jobId>/.attest/``. With
session-scoped IAM that prefix is writable only by the session whose ``runtimeSessionId`` is the
job id, so the object's existence proves the caller holds that job's own credentials. Stages
that disable session scoping (``-c sessionScopedIam=false``) set FORGE_REQUIRE_ATTESTATION=false
and fall back to job-id binding.

Hygiene: the private key, the minted token, and the PAT never reach a log line or an error
message. Errors are returned as a structured ``{"error": {...}}`` object rather than raised, so
the container gets a code and a remedy instead of a Lambda ``FunctionError`` wrapper.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import os
import re
import time
import urllib.error
import urllib.request
from typing import Any

import boto3
import jwt
from botocore.config import Config
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

TABLE = os.environ["FORGE_JOBS_TABLE"]
GIT_SECRET_ARN = os.environ["FORGE_GIT_SECRET_ARN"]
BUCKET = os.environ.get("FORGE_ARTIFACTS_BUCKET", "")
REQUIRE_ATTESTATION = os.environ.get("FORGE_REQUIRE_ATTESTATION", "false").lower() == "true"
#: The stage allowlist (``allowedRepos`` context, T018), the same globs the submit API and the
#: webhook enforce. Empty means unrestricted. Checked here too so a tampered job record cannot
#: turn the broker into a minter for any repository the GitHub App can reach.
ALLOWED_REPOS = tuple(
    r.strip() for r in os.environ.get("FORGE_ALLOWED_REPOS", "").split(",") if r.strip()
)

GITHUB_API = "https://api.github.com"
JWT_IAT_SKEW_SEC = 60
JWT_TTL_SEC = 9 * 60
HTTP_TIMEOUT_SEC = 20

#: A token is vended only while the job is live. PENDING has no session yet; every terminal
#: status means the container has nothing left to do with git.
ACTIVE_STATUSES = frozenset({"DISPATCHING", "RUNNING"})

_JOB_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_NONCE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")

_config = Config(retries={"max_attempts": 3, "mode": "adaptive"})
_ddb = boto3.client("dynamodb", config=_config)
_sm = boto3.client("secretsmanager", config=_config)
_s3 = boto3.client("s3", config=_config)

# The secret changes only when an operator re-runs `forge configure --git`; a warm container
# re-reading it on every mint would only inflate the audit trail that M032 alarms on.
_secret_cache: dict[str, str] | None = None


class BrokerRefusal(Exception):
    """A request this broker will not serve. ``code`` is stable; ``message`` is for operators."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    job_id = str(event.get("jobId") or "")
    repo = str(event.get("repo") or "")
    try:
        credential = _vend(job_id, repo, str(event.get("nonce") or ""))
    except BrokerRefusal as refusal:
        logger.warning(
            "refused", extra={"jobId": job_id, "repo": repo, "code": refusal.code}
        )
        return {"error": {"code": refusal.code, "message": str(refusal)}}
    logger.info(
        "vended",
        extra={"jobId": job_id, "repo": repo, "provider": credential["provider"]},
    )
    return credential


def _vend(job_id: str, repo: str, nonce: str) -> dict[str, str]:
    if not _JOB_ID.match(job_id):
        raise BrokerRefusal("BadRequest", "jobId must be a UUID")
    if not _REPO.match(repo):
        raise BrokerRefusal("BadRequest", "repo must be owner/name")
    if ALLOWED_REPOS and not any(fnmatch.fnmatchcase(repo, p) for p in ALLOWED_REPOS):
        raise BrokerRefusal("RepoNotAllowed", f"{repo} is not in this stage's allowedRepos")
    _attest(job_id, nonce)

    job = _load_job(job_id)
    if job is None:
        raise BrokerRefusal("JobNotFound", f"no job {job_id}")
    status = job.get("status", "")
    if status not in ACTIVE_STATUSES:
        raise BrokerRefusal(
            "JobNotActive", f"job {job_id} is {status or 'unknown'}; tokens are vended only "
            f"while a job is {' or '.join(sorted(ACTIVE_STATUSES))}"
        )
    if job.get("repo") != repo:
        # Deliberately does not echo the job's real repo: the caller asked for one it is not
        # entitled to, and learning the right answer is not part of the refusal.
        raise BrokerRefusal("RepoMismatch", f"job {job_id} does not target {repo}")

    secret = _git_secret()
    provider = secret.get("provider", "github")
    # Identity defaults are the container's business (they differ by provider); the broker
    # passes through whatever the operator stored, possibly nothing.
    user_name = secret.get("userName", "")
    user_email = secret.get("userEmail", "")

    if provider == "github-app":
        # A review job reads code and writes a review and a status; it never pushes. Its token
        # carries no Contents write, so code from the reviewed PR that the reviewer runs (T-006
        # class) cannot turn the review's credential into a push. jobType is one of the
        # attributes the runtime role may not write (DenyJobTrustAttributeWrites).
        permissions = REVIEW_TOKEN_PERMISSIONS if job.get("jobType") == "review" else None
        token, expires_at = _mint_installation_token(secret, repo=repo, permissions=permissions)
    else:
        token = secret.get("token", "")
        if not token or token == "REPLACE_ME":  # nosec B105 - placeholder literal
            raise BrokerRefusal(
                "CredentialUnset",
                "the git secret has no populated `token`; run `forge configure --git`",
            )
        expires_at = ""

    return {
        "provider": provider,
        "token": token,
        "expiresAt": expires_at,
        "userName": user_name,
        "userEmail": user_email,
    }


def _attest(job_id: str, nonce: str) -> None:
    """Prove the caller holds job_id's own session credentials (module docstring)."""
    if not REQUIRE_ATTESTATION:
        return
    if not _NONCE.match(nonce):
        raise BrokerRefusal("AttestationMissing", "an attestation nonce is required")
    try:
        _s3.head_object(Bucket=BUCKET, Key=f"jobs/{job_id}/.attest/{nonce}")
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "")
        if code in ("404", "NoSuchKey", "NotFound", "403", "Forbidden"):
            raise BrokerRefusal(
                "AttestationInvalid",
                f"no attestation object for job {job_id}; only the job's own session can write it",
            ) from None
        raise


def _load_job(job_id: str) -> dict[str, str] | None:
    response = _ddb.get_item(
        TableName=TABLE,
        Key={"pk": {"S": f"JOB#{job_id}"}, "sk": {"S": "META"}},
        ProjectionExpression="#s, repo, jobType",
        ExpressionAttributeNames={"#s": "status"},
        ConsistentRead=True,
    )
    item = response.get("Item")
    if not item:
        return None
    return {key: value.get("S", "") for key, value in item.items()}


def _git_secret() -> dict[str, str]:
    global _secret_cache
    if _secret_cache is None:
        try:
            raw = _sm.get_secret_value(SecretId=GIT_SECRET_ARN).get("SecretString") or ""
            parsed = json.loads(raw)
        except Exception as error:  # noqa: BLE001 - the message must not carry the document
            raise BrokerRefusal(
                "CredentialUnreadable",
                f"could not read or parse the git secret ({type(error).__name__})",
            ) from None
        if not isinstance(parsed, dict):
            raise BrokerRefusal("CredentialUnreadable", "the git secret is not a JSON object")
        _secret_cache = {str(k): str(v) for k, v in parsed.items()}
    return _secret_cache


#: What a review job's installation token may do: clone and fetch the PR ref (contents read),
#: read the PR and post the review or its comment fallback (pull_requests write), and set the
#: forge/review commit status (statuses write). Metadata read is implicit.
REVIEW_TOKEN_PERMISSIONS: dict[str, str] = {
    "contents": "read",
    "pull_requests": "write",
    "statuses": "write",
}


def _mint_installation_token(
    secret: dict[str, str], *, repo: str, permissions: dict[str, str] | None = None
) -> tuple[str, str]:
    """Mint a one-hour token for ``repo``, narrowed to ``permissions`` when given.

    GitHub answers 422 when a requested permission exceeds what the App was granted. The App
    setup asks for Commit statuses but does not enforce it, so a narrowed request that is
    refused is retried once without ``statuses``: the review then posts with no status, which
    is what such an App got before (the runner reports the unset status). It is never retried
    with wider permissions.
    """
    try:
        return _mint_once(secret, repo=repo, permissions=permissions)
    except _MintHttpError as error:
        if error.status == 422 and permissions and "statuses" in permissions:
            narrower = {k: v for k, v in permissions.items() if k != "statuses"}
            try:
                return _mint_once(secret, repo=repo, permissions=narrower)
            except _MintHttpError as retry_error:
                error = retry_error
        raise BrokerRefusal("GitHubRefused", _mint_failure(error.status, repo=repo)) from None


class _MintHttpError(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


def _mint_once(
    secret: dict[str, str], *, repo: str, permissions: dict[str, str] | None
) -> tuple[str, str]:
    app_id = secret.get("appId", "")
    installation_id = secret.get("installationId", "")
    private_key = secret.get("privateKey", "")
    if not all((app_id, installation_id, private_key)) or "REPLACE_ME" in (
        app_id,
        installation_id,
        private_key,
    ):
        raise BrokerRefusal(
            "CredentialUnset",
            "the github-app git secret is not fully populated; run `forge configure --git`",
        )
    now = int(time.time())
    try:
        app_jwt = jwt.encode(
            {"iat": now - JWT_IAT_SKEW_SEC, "exp": now + JWT_TTL_SEC, "iss": app_id},
            private_key,
            algorithm="RS256",
        )
    except Exception as error:  # noqa: BLE001 - never interpolate key-adjacent errors
        raise BrokerRefusal(
            "CredentialInvalid",
            f"could not sign the GitHub App JWT ({type(error).__name__}); re-run "
            "`forge configure --git`",
        ) from None

    repo_name = repo.split("/", 1)[1]
    request = urllib.request.Request(  # noqa: S310 - fixed https host
        f"{GITHUB_API}/app/installations/{installation_id}/access_tokens",
        data=json.dumps(
            {"repositories": [repo_name], **({"permissions": permissions} if permissions else {})}
        ).encode(),
        method="POST",
        headers={
            "Authorization": f"Bearer {app_jwt}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "agent-forge-broker",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SEC) as response:  # noqa: S310  # nosec B310 - fixed https URL to the GitHub API  # nosemgrep: dynamic-urllib-use-detected
            body = json.loads(response.read())
    except urllib.error.HTTPError as error:
        raise _MintHttpError(error.code) from None
    except urllib.error.URLError as error:
        raise BrokerRefusal(
            "GitHubUnreachable",
            f"could not reach api.github.com: {getattr(error, 'reason', 'network error')}",
        ) from None

    token = body.get("token")
    if not isinstance(token, str) or not token:
        raise BrokerRefusal("GitHubRefused", "GitHub's access_tokens response carried no token")
    return token, str(body.get("expires_at", ""))


def _mint_failure(status: int, *, repo: str) -> str:
    if status == 401:
        return (
            "GitHub rejected the App JWT (401): the `appId` and `privateKey` in the git secret "
            "do not match an active GitHub App. Re-run `forge configure --git`."
        )
    if status == 404:
        return (
            "GitHub answered 404 for the installation: the `installationId` is wrong or the "
            f"App is not installed where {repo} lives."
        )
    if status == 422:
        return (
            f"GitHub answered 422: {repo} is not in the installation's repository selection. "
            "Install the App on it or widen the selection."
        )
    return f"GitHub answered {status} minting an installation token for {repo}."
