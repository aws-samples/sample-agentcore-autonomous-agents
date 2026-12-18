# SPDX-License-Identifier: MIT-0
"""GitHub webhook ingress (docs/CONTRACT.md §6.2) — the one unauthenticated-by-IAM route.

Authentication is the ``X-Hub-Signature-256`` HMAC over the raw body, verified against the
``webhookSecret`` in the git secret with a constant-time compare. Everything else fails closed:
no signature, no secret, unparseable body, unknown event — acknowledge (or 401) and do nothing.

Rules implemented here, in CONTRACT order:
1. ``pull_request`` opened/synchronize on a ``forge/*`` head → start a review job, once per SHA.
2. ``pull_request_review`` (changes_requested) or ``issue_comment`` carrying ``@forge address``
   on a ``forge/*`` PR → resume the author session with the feedback as the prompt.
3. A per-PR loop bound: once webhook-triggered jobs for a PR reach the stage limit, publish
   ``LOOP_EXHAUSTED`` (§6.3) instead of starting another job.
4. ``check_suite`` completed on a ``forge/*`` head → copy the repo's own CI conclusion onto the
   job record (``ci``) and its event stream, closing the sandbox verification gap.

This Lambda runs the same bundle as the API but under its own role: jobs-table writes, the git
secret, the dispatcher, and the notifications topic — and no artifact or harness-secret access.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any

import boto3
import github_client
import submission as submission_module
from repository import JobRepository, build_event, repo_is_allowed

logger = logging.getLogger()
logger.setLevel(logging.INFO)

SIGNATURE_HEADER = "x-hub-signature-256"
EVENT_HEADER = "x-github-event"
DELIVERY_HEADER = "x-github-delivery"
RESUME_MARKER = "@forge address"
FORGE_BRANCH_PREFIX = "forge/"

#: GitHub ``author_association`` values trusted to steer a forge resume. Anyone else
#: (CONTRIBUTOR, FIRST_TIME_CONTRIBUTOR, NONE) can be any account on a public repository, so
#: their review or ``@forge address`` comment is acknowledged but never started (threat-model
#: T007). Compared upper-cased, since GitHub sends these in upper case.
_TRUSTED_ASSOCIATIONS = github_client.TRUSTED_ASSOCIATIONS

#: Idempotency and loop-bound bookkeeping live in the jobs table under their own key prefixes,
#: TTL'd like events so they cannot accumulate forever.
MARKER_TTL_SEC = 90 * 24 * 60 * 60

_repository: JobRepository | None = None
_clients: dict[str, Any] = {}
# Lambda-memory cache of the webhook HMAC secret (see _webhook_secret).
_webhook_secret_cache: str | None = None


def _client(name: str) -> Any:
    if name not in _clients:
        _clients[name] = boto3.client(name)
    return _clients[name]


def _repo_client() -> JobRepository:
    global _repository
    if _repository is None:
        _repository = JobRepository(os.environ["FORGE_JOBS_TABLE"])
    return _repository


def _loop_limit() -> int:
    return int(os.environ.get("FORGE_WEBHOOK_LOOP_LIMIT", "2"))


def _review_harness() -> str:
    return os.environ.get("FORGE_REVIEW_HARNESS", "claude")


def _allowed_repos() -> tuple[str, ...]:
    """The stage's repository allowlist (globs), or empty for no restriction (T018)."""
    raw = os.environ.get("FORGE_ALLOWED_REPOS", "")
    return tuple(r.strip() for r in raw.split(",") if r.strip())


def _git_secret() -> dict[str, str]:
    response = _client("secretsmanager").get_secret_value(
        SecretId=os.environ["FORGE_GIT_SECRET_ARN"]
    )
    parsed = json.loads(response.get("SecretString") or "{}")
    return {str(k): str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else {}


def _webhook_secret() -> str:
    """The §6.2 HMAC secret, from its OWN Secrets Manager secret (threat-model T008/T010).

    Separate from the git secret so the webhook secret is readable by this one Lambda and
    nothing else — not the runtime roles, not the read/submit Lambdas. Cached in Lambda memory
    across warm invocations so an unauthenticated flood of deliveries cannot trigger a
    GetSecretValue per request; the HMAC is checked against this value before the git secret is
    ever touched. A rotation takes effect on the next cold start, which is acceptable because
    rotating already means re-pasting the value into the GitHub webhook (`forge configure
    --webhook --yes`).
    """
    global _webhook_secret_cache
    if _webhook_secret_cache is None:
        response = _client("secretsmanager").get_secret_value(
            SecretId=os.environ["FORGE_WEBHOOK_SECRET_ARN"]
        )
        parsed = json.loads(response.get("SecretString") or "{}")
        _webhook_secret_cache = (
            str(parsed.get("webhookSecret", "")) if isinstance(parsed, dict) else ""
        )
    return _webhook_secret_cache


# ------------------------------------------------------------------ http plumbing


def _response(status: int, message: str) -> dict[str, Any]:
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"message": message}),
    }


def _raw_body(event: dict[str, Any]) -> bytes:
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        try:
            return base64.b64decode(body)
        except Exception:  # noqa: BLE001
            return b""
    return body.encode()


def _header(event: dict[str, Any], name: str) -> str:
    headers = event.get("headers") or {}
    for key, value in headers.items():
        if str(key).lower() == name:
            return str(value)
    return ""


def _signature_valid(secret: str, body: bytes, header: str) -> bool:
    """Constant-time verification of GitHub's HMAC header (§6.2). Fails closed throughout."""
    if not secret or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


# ------------------------------------------------------------------- bookkeeping


def _claim_sha(repo: str, sha: str) -> bool:
    """True exactly once per (repo, sha) — the review-job idempotency key (§6.2 rule 1)."""
    return bool(
        _repo_client().claim_marker(
            f"WEBHOOK#{repo}#{sha}", ttl_epoch=int(time.time()) + MARKER_TTL_SEC
        )
    )


def _claim_delivery(delivery_id: str) -> bool:
    """True exactly once per webhook delivery id.

    Defeats replay of a captured signed delivery (threat-model T009): the same body, signature,
    and delivery id are acknowledged without acting a second time. A manual GitHub redelivery is
    issued with a fresh id and proceeds normally.
    """
    return bool(
        _repo_client().claim_marker(
            f"DELIVERY#{delivery_id}", ttl_epoch=int(time.time()) + MARKER_TTL_SEC
        )
    )


def _count_round(repo: str, pr_number: int) -> int:
    """Atomically increment and return the webhook-triggered round counter for a PR."""
    return int(
        _repo_client().increment_counter(
            f"LOOP#{repo}#PR{pr_number}", ttl_epoch=int(time.time()) + MARKER_TTL_SEC
        )
    )


def _publish_loop_exhausted(
    repo: str, pr_number: int, pr_url: str, rounds: int, secret: dict[str, str]
) -> None:
    summary = (
        f"PR #{pr_number} on {repo} has used {rounds - 1} webhook-triggered rounds — the "
        f"stage limit is {_loop_limit()}. No further jobs will start for it automatically; "
        "a human should look, then delete the LOOP marker or raise webhookLoopLimit."
    )
    # On the PR itself first: SNS is the guaranteed channel, but the person deciding what to do
    # with a parked PR is looking at GitHub, not at a topic (architecture review, 2026-10-29).
    try:
        token = github_client.resolve_token(secret, repo=repo)
        github_client.post_issue_comment(
            token,
            repo,
            pr_number,
            "**agent-forge: review loop exhausted.** " + summary + "\n\n"
            "_This PR is parked: address it manually, or comment `@forge address` after "
            "raising the limit._",
        )
    except Exception:  # noqa: BLE001 - the notification below must still go out
        logger.warning("could not post the LOOP_EXHAUSTED comment on %s#%s", repo, pr_number)

    topic = os.environ.get("FORGE_NOTIFICATIONS_TOPIC_ARN", "")
    if not topic:
        return
    payload = {
        "event": "LOOP_EXHAUSTED",
        "jobId": None,
        "repo": repo,
        "branch": None,
        "prUrl": pr_url,
        "outcomeStatus": None,
        "costUsd": None,
        "sessionCostUsd": None,
        "durationSec": None,
        "summary": summary[:500],
    }
    _client("sns").publish(
        TopicArn=topic,
        Subject=f"forge: review loop exhausted on {repo}#{pr_number}"[:100],
        Message=json.dumps(payload),
        MessageAttributes={
            "event": {"DataType": "String", "StringValue": "LOOP_EXHAUSTED"},
            "repo": {"DataType": "String", "StringValue": repo},
        },
    )


def _within_loop_bound(repo: str, pr_number: int, pr_url: str, secret: dict[str, str]) -> bool:
    rounds = _count_round(repo, pr_number)
    limit = _loop_limit()
    if rounds <= limit:
        return True
    if rounds == limit + 1:
        # Published exactly once, at the first refusal; later duplicates are silent skips.
        _publish_loop_exhausted(repo, pr_number, pr_url, rounds, secret)
    logger.info("loop bound reached for %s#%s (round %s)", repo, pr_number, rounds)
    return False


# ------------------------------------------------------------------------ rules


def _start_review(repo: str, pr_number: int, head_ref: str, head_sha: str, pr_url: str) -> str:
    job_id = submission_module.submit(
        _repo_client(),
        _client("lambda"),
        os.environ.get("FORGE_DISPATCHER_FUNCTION", ""),
        submission_module.Submission(
            harness=_review_harness(),
            prompt=f"Review PR #{pr_number} on {repo} (head {head_sha[:12]})",
            repo=repo,
            base_ref="main",
            max_duration_sec=int(os.environ.get("FORGE_MAX_JOB_DURATION_SEC", "10800")),
            max_budget_usd=float(os.environ.get("FORGE_DEFAULT_MAX_BUDGET_USD", "10")),
            created_by="webhook:github",
            open_pr=False,
            job_type="review",
            review_pr=pr_number,
            triggered_by="webhook:github",
        ),
    )
    logger.info("review job %s started for %s#%s@%s", job_id, repo, pr_number, head_sha[:12])
    return str(job_id)


def _resume_author(repo: str, pr_number: int, head_ref: str, feedback: str) -> str:
    prior = _repo_client().latest_job_for_branch(repo, head_ref) or {}
    harness = str(prior.get("harness") or _review_harness())
    session_key = str(prior.get("sessionKey") or repo)
    prompt = (
        f"Address the review feedback on PR #{pr_number} of {repo} "
        f"(branch {head_ref}). The feedback, verbatim:\n\n{feedback}"
    )[:30_000]
    job_id = submission_module.submit(
        _repo_client(),
        _client("lambda"),
        os.environ.get("FORGE_DISPATCHER_FUNCTION", ""),
        submission_module.Submission(
            harness=harness,
            prompt=prompt,
            repo=repo,
            base_ref=str(prior.get("baseRef") or "main"),
            max_duration_sec=int(os.environ.get("FORGE_MAX_JOB_DURATION_SEC", "10800")),
            max_budget_usd=float(os.environ.get("FORGE_DEFAULT_MAX_BUDGET_USD", "10")),
            created_by="webhook:github",
            session_key=session_key,
            resume=True,
            triggered_by="webhook:github",
        ),
    )
    logger.info("resume job %s started for %s#%s", job_id, repo, pr_number)
    return str(job_id)


#: ``check_suite`` conclusions that mean a human (or orchestrator) must look. Everything else —
#: success, neutral, skipped, stale, cancelled — leaves the job's own flag alone.
_CI_ATTENTION_CONCLUSIONS = frozenset(
    {"failure", "timed_out", "action_required", "startup_failure"}
)


def _handle_check_suite(payload: dict[str, Any]) -> dict[str, Any]:
    """Attach the repo's own CI verdict to the job that pushed the branch (§6.2 rule 4).

    The sandbox cannot run most repos' full verification (no Docker, no AWS, bounded disk), so
    "SUCCEEDED" alone never meant "mergeable" — every PR cost a local test run to find out
    (field feedback, 2026-10-31). GitHub already runs the authoritative suite on the pushed
    branch; this handler copies its conclusion onto the job record (``ci``) and the event
    stream, so ``forge status``/``forge wait`` and the dashboard answer "did the real tests
    pass?" without a checkout.

    Per-SHA sticky failure: a repo may run several apps' suites against one head (Actions plus
    a third-party checker), and a later green suite from one app must not mask another's red —
    for the same sha, only a failure may overwrite a failure. A new sha starts clean.
    """
    if str(payload.get("action") or "") != "completed":
        return _response(200, "ignored: check_suite action is not completed")
    suite = payload.get("check_suite") or {}
    branch = str(suite.get("head_branch") or "")
    sha = str(suite.get("head_sha") or "")
    conclusion = str(suite.get("conclusion") or "")
    repo = str((payload.get("repository") or {}).get("full_name") or "")
    if not branch.startswith(FORGE_BRANCH_PREFIX) or not (repo and sha and conclusion):
        return _response(200, "ignored: not a completed suite on a forge branch")

    job = _repo_client().latest_job_for_branch(repo, branch)
    if job is None:
        return _response(200, f"ignored: no job found for {repo}@{branch}")
    job_id = str(job.get("jobId") or "")
    # The branch NAME is public (forge/<8 chars of the job id>) and a fork can run CI on a
    # branch of the same name, so the name alone would let anyone overwrite a job's CI
    # verdict. Only a suite on the commit this job itself pushed is that job's CI.
    result = job.get("result") if isinstance(job.get("result"), dict) else {}
    if not sha or str(result.get("commitSha") or "") != sha:
        return _response(200, f"ignored: {sha[:12]} is not the commit job {job_id} pushed")

    existing = job.get("ci") if isinstance(job.get("ci"), dict) else {}
    if (
        existing.get("sha") == sha
        and existing.get("conclusion") in _CI_ATTENTION_CONCLUSIONS
        and conclusion not in _CI_ATTENTION_CONCLUSIONS
    ):
        return _response(200, "kept: an earlier suite on this sha failed; not masking it")

    app = str(((suite.get("app") or {}).get("slug")) or "unknown")
    ci = {
        "sha": sha,
        "conclusion": conclusion,
        "app": app,
        "completedAt": str(suite.get("updated_at") or ""),
    }
    repository = _repo_client()
    seq = repository.record_ci(
        job_id, ci, needs_attention=conclusion in _CI_ATTENTION_CONCLUSIONS
    )
    repository.append_event(
        build_event(
            job_id,
            seq,
            "CI_RESULT",
            message=f"CI ({app}) concluded {conclusion} on {sha[:12]}",
            data=ci,
        )
    )
    return _response(202, f"ci {conclusion} recorded on job {job_id}")


def _handle_pull_request(payload: dict[str, Any], secret: dict[str, str]) -> dict[str, Any]:
    action = str(payload.get("action") or "")
    if action not in ("opened", "synchronize"):
        return _response(200, f"ignored: action {action}")
    pr = payload.get("pull_request") or {}
    head = pr.get("head") or {}
    head_ref = str(head.get("ref") or "")
    head_sha = str(head.get("sha") or "")
    repo = str((payload.get("repository") or {}).get("full_name") or "")
    if not head_ref.startswith(FORGE_BRANCH_PREFIX) or not (repo and head_sha):
        return _response(200, "ignored: not a forge branch")
    # The branch NAME is attacker-chosen: anyone can open a PR from a fork whose branch is
    # called forge/*. Only a head in this repository itself (where only forge and write
    # collaborators can push) may start a review; a reviewer runs Bash against the checked-out
    # head, so a fork head would be untrusted code executed with the job's credentials.
    # Missing head repo (fork deleted) fails closed.
    head_repo = str((head.get("repo") or {}).get("full_name") or "")
    if head_repo.lower() != repo.lower():
        return _response(200, "ignored: PR head is not in this repository (fork)")
    pr_number = int(pr.get("number") or 0)
    pr_url = str(pr.get("html_url") or "")
    if not _claim_sha(repo, head_sha):
        return _response(200, "duplicate delivery: this head sha was already reviewed")
    if not _within_loop_bound(repo, pr_number, pr_url, secret):
        return _response(200, "loop bound reached; LOOP_EXHAUSTED published")
    job_id = _start_review(repo, pr_number, head_ref, head_sha, pr_url)
    return _response(202, f"review job {job_id} started")


def _handle_feedback(
    event_name: str, payload: dict[str, Any], secret: dict[str, str]
) -> dict[str, Any]:
    repo = str((payload.get("repository") or {}).get("full_name") or "")
    bot = github_client.bot_login(secret)

    if event_name == "pull_request_review":
        review = payload.get("review") or {}
        if str(review.get("state") or "").lower() != "changes_requested":
            return _response(200, "ignored: review state is not changes_requested")
        if str((review.get("user") or {}).get("login") or "") == bot:
            return _response(200, "ignored: forge's own review")
        if str(review.get("author_association") or "").upper() not in _TRUSTED_ASSOCIATIONS:
            # On a public repo any account can leave a changes_requested review; only a
            # collaborator's may drive an autonomous resume (threat-model T007).
            return _response(200, "ignored: reviewer is not a trusted collaborator")
        pr = payload.get("pull_request") or {}
        head_ref = str((pr.get("head") or {}).get("ref") or "")
        head_repo = str(((pr.get("head") or {}).get("repo") or {}).get("full_name") or "")
        pr_number = int(pr.get("number") or 0)
    else:  # issue_comment
        comment = payload.get("comment") or {}
        if RESUME_MARKER not in str(comment.get("body") or ""):
            return _response(200, "ignored: no @forge address marker")
        if str((comment.get("user") or {}).get("login") or "") == bot:
            return _response(200, "ignored: forge's own comment")
        if str(comment.get("author_association") or "").upper() not in _TRUSTED_ASSOCIATIONS:
            return _response(200, "ignored: commenter is not a trusted collaborator")
        issue = payload.get("issue") or {}
        if not isinstance(issue.get("pull_request"), dict):
            return _response(200, "ignored: comment is not on a pull request")
        pr_number = int(issue.get("number") or 0)
        # The issue payload has no head ref; one PR read resolves it.
        token = github_client.resolve_token(secret, repo=repo)
        pr_read = github_client.pull_request(token, repo, pr_number)
        head_ref = pr_read["headRef"]
        head_repo = pr_read["headRepo"]

    if not head_ref.startswith(FORGE_BRANCH_PREFIX) or not (repo and pr_number):
        return _response(200, "ignored: not a forge branch")
    # Same rule as the review trigger: a forge/* NAME on a fork's branch is not a forge PR.
    if head_repo.lower() != repo.lower():
        return _response(200, "ignored: PR head is not in this repository (fork)")
    pr_url = f"https://github.com/{repo}/pull/{pr_number}"
    if not _within_loop_bound(repo, pr_number, pr_url, secret):
        return _response(200, "loop bound reached; LOOP_EXHAUSTED published")

    token = github_client.resolve_token(secret, repo=repo)
    feedback = github_client.review_feedback(token, repo, pr_number, ignore_login=bot)
    if not feedback.strip():
        return _response(200, "ignored: no human feedback to address")
    job_id = _resume_author(repo, pr_number, head_ref, feedback)
    return _response(202, f"resume job {job_id} started")


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    body = _raw_body(event)
    try:
        webhook_secret = _webhook_secret()
    except Exception:  # noqa: BLE001 - fail closed, never leak why
        logger.exception("webhook secret unreadable; refusing the delivery")
        return _response(401, "signature could not be verified")
    if not _signature_valid(webhook_secret, body, _header(event, SIGNATURE_HEADER)):
        logger.warning("webhook delivery with a missing or invalid signature")
        return _response(401, "signature could not be verified")

    try:
        payload = json.loads(body)
    except ValueError:
        return _response(400, "body is not valid JSON")
    if not isinstance(payload, dict):
        return _response(400, "body is not a JSON object")

    # Replay defence (§6.2): a signed delivery is acted on at most once. Done after the
    # signature check so an unauthenticated caller can never write a marker, and only for
    # deliveries that carry an id (all real GitHub deliveries do).
    delivery_id = _header(event, DELIVERY_HEADER)
    if delivery_id and not _claim_delivery(delivery_id):
        return _response(200, "duplicate delivery")

    # Stage repository allowlist (T018): the same bound the submit API applies, so a webhook
    # cannot start work on a repo the stage does not permit even though the App can reach it.
    repo = str((payload.get("repository") or {}).get("full_name") or "")
    if repo and not repo_is_allowed(repo, _allowed_repos()):
        return _response(200, "ignored: repo not in this stage's allowlist")

    event_name = _header(event, EVENT_HEADER).lower()
    try:
        if event_name == "check_suite":
            # Needs no git credential — it only copies the CI verdict onto the job record.
            return _handle_check_suite(payload)
        if event_name not in ("pull_request", "pull_request_review", "issue_comment"):
            return _response(200, f"ignored: event {event_name or 'unknown'}")
        # Only these reach GitHub, so the git secret is read only here — after the HMAC check,
        # so an unauthenticated flood never triggers a GetSecretValue on it (T010).
        secret = _git_secret()
        if event_name == "pull_request":
            return _handle_pull_request(payload, secret)
        return _handle_feedback(event_name, payload, secret)
    except submission_module.DispatchError:
        return _response(502, "the job could not be dispatched")
    except github_client.GitHubUnavailable as error:
        logger.warning("GitHub unavailable while handling %s: %s", event_name, error)
        return _response(502, "GitHub could not be read")
