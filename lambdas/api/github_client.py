# SPDX-License-Identifier: MIT-0
"""GitHub reads the control plane performs with the platform credential.

Three callers, three reasons (docs/CONTRACT.md):
- the submit path's resume-ambiguity guard lists a repo's open ``forge/*`` PRs (§6.1);
- ``GET /prs`` serves the same listing to the CLI (§6);
- the webhook ingress fetches PR metadata and review comments to build a resume prompt (§6.2).

The credential comes from the §4.4 git secret: a PAT is used as-is, App mode mints an
installation token scoped to the one repository being asked about (the same restriction the
container applies — ``lambdas`` and ``container`` deliberately do not share code, so the mint is
reimplemented here against the same contract section). Nothing in this module ever logs or
returns token material; failures surface as :class:`GitHubUnavailable` so callers can decide
whether the read is a guard (degrade) or a dependency (fail).
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import jwt

GITHUB_API = "https://api.github.com"
HTTP_TIMEOUT_SEC = 10
JWT_IAT_SKEW_SEC = 60
JWT_TTL_SEC = 9 * 60
FORGE_BRANCH_PREFIX = "forge/"


class GitHubUnavailable(Exception):
    """GitHub could not be read with the stored credential. Message is status + remedy only."""


def resolve_token(secret: dict[str, str], *, repo: str) -> str:
    """A usable bearer token for ``repo`` from the §4.4 git secret, either mode."""
    if secret.get("provider", "github") == "github-app":
        return _mint_installation_token(secret, repo=repo)
    token = secret.get("token", "")
    if not token or token == "REPLACE_ME":  # nosec B105 - placeholder literal, never a real secret
        raise GitHubUnavailable(
            "the git credentials secret is not populated; run `forge configure --git`"
        )
    return token


def bot_login(secret: dict[str, str]) -> str:
    """The identity forge's own comments and reviews appear under — ignored by the webhook
    rules so the loop cannot feed itself (§6.2)."""
    return secret.get("userName") or "agent-forge[bot]"


def _mint_installation_token(secret: dict[str, str], *, repo: str) -> str:
    app_id = secret.get("appId", "")
    installation_id = secret.get("installationId", "")
    private_key = secret.get("privateKey", "")
    if not all((app_id, installation_id, private_key)) or "REPLACE_ME" in (
        app_id,
        installation_id,
        private_key,
    ):
        raise GitHubUnavailable(
            "the github-app git secret is not fully populated; run `forge configure --git`"
        )
    now = int(time.time())
    try:
        app_jwt = jwt.encode(
            {"iat": now - JWT_IAT_SKEW_SEC, "exp": now + JWT_TTL_SEC, "iss": app_id},
            private_key,
            algorithm="RS256",
        )
    except Exception as error:  # noqa: BLE001 - never interpolate key-adjacent errors
        raise GitHubUnavailable(
            f"could not sign the GitHub App JWT ({type(error).__name__}); re-run "
            "`forge configure --git`"
        ) from None
    repo_name = repo.split("/", 1)[1] if "/" in repo else repo
    status, body = _raw_request(
        f"{GITHUB_API}/app/installations/{installation_id}/access_tokens",
        method="POST",
        token=app_jwt,
        payload={"repositories": [repo_name]},
    )
    if not 200 <= status < 300:
        raise GitHubUnavailable(f"GitHub answered {status} minting an installation token")
    try:
        token = json.loads(body).get("token")
    except ValueError:
        token = None
    if not isinstance(token, str) or not token:
        raise GitHubUnavailable("GitHub's access_tokens response carried no token")
    return token


def _raw_request(
    url: str,
    *,
    token: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
) -> tuple[int, bytes]:
    request = urllib.request.Request(  # noqa: S310 - fixed https host
        url,
        data=json.dumps(payload).encode() if payload is not None else None,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "agent-forge",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SEC) as response:  # noqa: S310  # nosec B310 - fixed https URL to the GitHub API  # nosemgrep: dynamic-urllib-use-detected
            return int(response.status), response.read()
    except urllib.error.HTTPError as error:
        return int(error.code), error.read()
    except Exception as error:  # noqa: BLE001
        raise GitHubUnavailable(f"could not reach api.github.com: {type(error).__name__}") from None


def _get_json(token: str, path: str) -> Any:
    status, body = _raw_request(f"{GITHUB_API}{path}", token=token)
    if not 200 <= status < 300:
        raise GitHubUnavailable(f"GitHub answered {status} for {path.split('?')[0]}")
    try:
        return json.loads(body)
    except ValueError as error:
        raise GitHubUnavailable("GitHub returned a non-JSON body") from error


def open_forge_prs(token: str, repo: str) -> list[dict[str, Any]]:
    """Open PRs whose head branch is ``forge/*``: ``[{branch, number, url, title}]`` (§6)."""
    items = _get_json(token, f"/repos/{repo}/pulls?state=open&per_page=100")
    if not isinstance(items, list):
        return []
    results = []
    for item in items:
        if not isinstance(item, dict):
            continue
        head = item.get("head") or {}
        branch = str(head.get("ref") or "")
        if not branch.startswith(FORGE_BRANCH_PREFIX):
            continue
        results.append(
            {
                "branch": branch,
                "number": int(item.get("number") or 0),
                "url": str(item.get("html_url") or ""),
                "title": str(item.get("title") or ""),
            }
        )
    return results


def pull_request(token: str, repo: str, number: int) -> dict[str, Any]:
    """Head branch/sha and body for one PR — what the webhook rules key off (§6.2)."""
    data = _get_json(token, f"/repos/{repo}/pulls/{number}")
    if not isinstance(data, dict):
        raise GitHubUnavailable(f"pull request #{number} could not be read")
    head = data.get("head") or {}
    return {
        "number": number,
        "url": str(data.get("html_url") or ""),
        "title": str(data.get("title") or ""),
        "headRef": str(head.get("ref") or ""),
        "headSha": str(head.get("sha") or ""),
        # Empty when the head repository is gone (a deleted fork): callers fail closed on it.
        "headRepo": str((head.get("repo") or {}).get("full_name") or ""),
    }


def post_issue_comment(token: str, repo: str, number: int, body: str) -> bool:
    """Post a PR/issue comment — how LOOP_EXHAUSTED becomes visible ON the pull request (§6.2).

    Best effort by contract: the SNS notification is the guaranteed channel, the comment is the
    one a human looking at GitHub actually sees, and a failure to post it must not fail the
    delivery that triggered it.
    """
    status, _ = _raw_request(
        f"{GITHUB_API}/repos/{repo}/issues/{number}/comments",
        method="POST",
        token=token,
        payload={"body": body[:60_000]},
    )
    return 200 <= status < 300


#: ``author_association`` values whose feedback may enter a resume prompt. On a public
#: repository anyone can comment on a PR; the webhook only lets a collaborator TRIGGER a
#: resume, so without this filter an outsider's comment would still be quoted verbatim into
#: the prompt of an agent that runs Bash and pushes (threat-model T007, prompt injection).
TRUSTED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})


def review_feedback(token: str, repo: str, number: int, *, ignore_login: str) -> str:
    """Every piece of trusted human feedback on a PR, verbatim with author and timestamp (§6.2).

    Reviews (their top-level bodies), inline review comments, and issue comments are all
    collected; entries authored by ``ignore_login`` — forge's own identity — are dropped so a
    resume prompt never quotes the platform back at itself, and so is every entry whose
    ``author_association`` is not in ``TRUSTED_ASSOCIATIONS`` (missing counts as untrusted).
    """
    sections: list[str] = []

    def _author(entry: dict[str, Any]) -> str:
        return str((entry.get("user") or {}).get("login") or "unknown")

    def _add(kind: str, entry: dict[str, Any], body: str, location: str = "") -> None:
        if not body.strip() or _author(entry) == ignore_login:
            return
        if str(entry.get("author_association") or "").upper() not in TRUSTED_ASSOCIATIONS:
            return
        stamp = str(entry.get("submitted_at") or entry.get("created_at") or "")
        where = f" on {location}" if location else ""
        sections.append(f"[{kind} by {_author(entry)} at {stamp}{where}]\n{body.strip()}")

    reviews = _get_json(token, f"/repos/{repo}/pulls/{number}/reviews?per_page=50")
    if isinstance(reviews, list):
        for review in reviews:
            if isinstance(review, dict):
                _add(f"review ({review.get('state', '')})", review, str(review.get("body") or ""))

    comments = _get_json(token, f"/repos/{repo}/pulls/{number}/comments?per_page=100")
    if isinstance(comments, list):
        for comment in comments:
            if isinstance(comment, dict):
                _add(
                    "inline comment",
                    comment,
                    str(comment.get("body") or ""),
                    location=f"{comment.get('path', '')}:{comment.get('line') or ''}",
                )

    issue_comments = _get_json(token, f"/repos/{repo}/issues/{number}/comments?per_page=100")
    if isinstance(issue_comments, list):
        for comment in issue_comments:
            if isinstance(comment, dict):
                _add("comment", comment, str(comment.get("body") or ""))

    return "\n\n".join(sections)
