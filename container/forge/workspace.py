# SPDX-License-Identifier: MIT-0
"""Git workspace lifecycle: clone, commit, push a work branch, open a pull request.

Every job's durable code output is a branch and a PR — never a direct write to the default
branch (ADR-0003, security invariant 4). That constraint is enforced here rather than trusted
to the harness's good behaviour, because the harness is an autonomous agent and this is the
layer that holds the credential.

The git token never appears in an argv, in a remote URL stored on disk, or in any log line. It
is passed to git through a credential helper reading an environment variable, so it does not
land in ``.git/config`` where a subsequent harness ``cat`` could surface it.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess  # nosec B404
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, TypeGuard

logger = logging.getLogger(__name__)

GIT_TIMEOUT = 600
# Branches a job may never push to, whatever the harness decides to do. `workBranch` is always
# generated as `forge/<id>`, so a value in this set means something upstream is wrong.
# Stored lowercase and compared lowercased, so every spelling of a default branch — `HEAD`,
# `head`, `Main` — is caught by the protected-branch rule and gets its specific error message,
# rather than falling through to the more general `forge/` namespace rule.
PROTECTED_BRANCHES = frozenset({"main", "master", "develop", "trunk", "release", "head"})
# `\Z`, not `$`: in Python `$` also matches immediately before a single trailing newline, so
# `^...$` would accept "forge/x\n" — a value that passes this charset check and then reaches
# git as a different ref than the one validated. Matched with `fullmatch` as well, so the
# anchoring does not depend on reading the pattern carefully.
_BRANCH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,254}\Z")

# Both providers speak the GitHub API. A GitHub App installation token authenticates exactly like
# a PAT — `x-access-token` basic-auth for git, `Bearer` for the REST API — so everything
# downstream of the mint (askpass, redaction, the PR endpoints) is shared between the two modes.
GITHUB_PROVIDERS = frozenset({"github", "github-app"})
# App mode commits as the App's bot identity unless the secret says otherwise (CONTRACT §4.4).
APP_DEFAULT_USER_NAME = "agent-forge[bot]"
APP_DEFAULT_USER_EMAIL = "agent-forge[bot]@users.noreply.github.com"
PAT_DEFAULT_USER_NAME = "agent-forge[bot]"
PAT_DEFAULT_USER_EMAIL = "agent-forge@users.noreply.github.com"


class WorkspaceError(RuntimeError):
    """A git or forge-API operation failed in a way the job cannot recover from."""


@dataclass(frozen=True)
class GitIdentity:
    """Resolved git credentials (docs/CONTRACT.md §4.4)."""

    provider: str
    token: str
    user_name: str
    user_email: str

    @classmethod
    def from_credential(cls, credential: dict[str, str]) -> GitIdentity:
        """Build an identity from a broker-vended credential (``forge.git_broker``).

        Both providers arrive the same way — a usable ``token`` plus optional identity fields —
        because the broker already did the provider-specific work (minting, in App mode).
        """
        token = credential.get("token", "")
        if not token or token == "REPLACE_ME":  # nosec B105 - placeholder literal, never a real secret
            raise WorkspaceError(
                "git credentials are not populated; an operator must run `forge configure --git` "
                "before jobs can run"
            )
        provider = credential.get("provider") or "github"
        if provider == "github-app":
            default_name, default_email = APP_DEFAULT_USER_NAME, APP_DEFAULT_USER_EMAIL
        else:
            default_name, default_email = PAT_DEFAULT_USER_NAME, PAT_DEFAULT_USER_EMAIL
        return cls(
            provider=provider,
            token=token,
            user_name=credential.get("userName") or default_name,
            user_email=credential.get("userEmail") or default_email,
        )


def resolve_git_identity(
    fetch_credential: Callable[[], dict[str, str]],
) -> tuple[GitIdentity, Callable[[], str] | None]:
    """Build the job's git identity from the credential broker (ADR-0011).

    ``fetch_credential`` asks the stage's broker for this job's credential (see
    ``forge.git_broker``). Returns ``(identity, refresh_token)``. For the legacy PAT provider
    ``refresh_token`` is ``None`` — a PAT does not expire mid-job. For ``github-app`` the broker
    minted a token scoped to the job's repository alone, and the returned callable fetches a
    fresh one; :class:`Workspace` calls it just before ``push`` and ``open_pull_request``
    because GitHub caps an installation token's life at one hour while a job may run eight.
    """
    identity = GitIdentity.from_credential(fetch_credential())
    if identity.provider != "github-app":
        return identity, None

    def refresh() -> str:
        return GitIdentity.from_credential(fetch_credential()).token

    return identity, refresh


@dataclass(frozen=True)
class PushResult:
    commit_sha: str
    files_changed: int
    diff: str


@dataclass(frozen=True)
class PullRequest:
    """A pull request now covering the work branch — freshly opened, or pre-existing."""

    url: str
    # True when the PR already existed and the job's push updated it (the resumed review-loop
    # case); the runner emits PR_UPDATED instead of PR_OPENED so the log reads honestly.
    updated: bool = False


@dataclass(frozen=True)
class CommitStatusResult:
    """Whether the ``forge/review`` commit status was set, and why not when it was not."""

    ok: bool
    http_status: int = 0
    reason: str = ""


#: Why a commit-status write failed, in the terms an operator can act on. Keyed by HTTP status.
_COMMIT_STATUS_REASONS: dict[int, str] = {
    403: (
        "the git credential may not write commit statuses. A GitHub App needs the "
        "`statuses: write` permission; a classic PAT needs `repo:status`, which forge's "
        "minimum-scope rule (CONTRACT §9.1 rule 5) deliberately refuses — so the commit-status "
        "gate requires App mode. The verdict itself is recorded and posted on the PR."
    ),
    404: (
        "GitHub answered 404 for the commit status, which for this endpoint also means "
        "'not permitted': grant the App `statuses: write` (or check the head sha exists)."
    ),
    422: "GitHub rejected the commit status payload (422); the sha may not belong to this repo.",
}


class Workspace:
    """One cloned repository for the duration of one job."""

    def __init__(
        self,
        root: Path,
        repo: str,
        identity: GitIdentity,
        refresh_token: Callable[[], str] | None = None,
    ) -> None:
        self.root = root
        self.repo = repo
        self.identity = identity
        # github-app mode only: re-mints the hour-capped installation token. PAT mode leaves it
        # None. See resolve_git_identity and the forge.git_broker module docstring.
        self.refresh_token = refresh_token

    # ---- process plumbing -----------------------------------------------------

    def _git_env(self) -> dict[str, str]:
        """Environment for a git subprocess, with the token reachable but not persisted.

        ``GIT_ASKPASS`` pointing at a tiny helper is used instead of embedding the token in the
        remote URL: an embedded token would be written into ``.git/config`` inside a workspace
        the agent can read and could end up echoed into a transcript that lands in S3.
        """
        env = dict(os.environ)
        env.update(
            {
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_ASKPASS": str(self._askpass_path),
                "FORGE_GIT_TOKEN": self.identity.token,
                "GIT_AUTHOR_NAME": self.identity.user_name,
                "GIT_AUTHOR_EMAIL": self.identity.user_email,
                "GIT_COMMITTER_NAME": self.identity.user_name,
                "GIT_COMMITTER_EMAIL": self.identity.user_email,
                # Keep the agent's own config out of the way so job behaviour is reproducible.
                "GIT_CONFIG_NOSYSTEM": "1",
            }
        )
        return env

    @property
    def _askpass_path(self) -> Path:
        return Path("/usr/local/bin/forge-askpass")

    def _run(
        self, *args: str, cwd: Path | None = None, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(  # noqa: S603 - fixed argv list, never shell=True  # nosec B603 B607
            ["git", *args],
            cwd=str(cwd or self.root),
            env=self._git_env(),
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT,
        )
        if check and result.returncode != 0:
            raise WorkspaceError(
                f"git {args[0]} failed with exit {result.returncode}: "
                f"{_redact(result.stderr.strip(), self.identity.token)}"
            )
        return result

    # ---- lifecycle ------------------------------------------------------------

    def clone(self, base_ref: str) -> None:
        """Shallow-clone the base ref.

        Shallow because a job needs the current tree, not history; depth 1 turns a large
        repository's clone from minutes into seconds on a cold container.
        """
        self.root.mkdir(parents=True, exist_ok=True)
        url = f"https://{self._host}/{self.repo}.git"
        self._run(
            "clone",
            "--depth",
            "1",
            "--branch",
            base_ref,
            url,
            str(self.root),
            cwd=self.root.parent,
        )
        self._run("config", "user.name", self.identity.user_name)
        self._run("config", "user.email", self.identity.user_email)

    def create_branch(self, branch: str) -> None:
        _validate_branch(branch)
        self._run("checkout", "-B", branch)

    def checkout_remote_branch(self, branch: str) -> bool:
        """Fetch and check out an existing remote branch — a prior job's work branch on resume.

        Returns ``False`` when the branch no longer exists on the remote (merged and deleted,
        or never pushed), so the caller can fall back to a fresh branch; a resume must not fail
        a job over a branch that legitimately finished its life. The branch name is validated
        first even though it comes from our own session manifest: the manifest lives in object
        storage, and invariant 4 must not depend on a stored value staying honest.

        The clone is shallow and single-branch (``--depth 1 --branch <base>``), so its fetch
        refspec covers only the base ref; the explicit refspec here is what makes
        ``origin/<branch>`` exist afterwards. No credential re-mint: this runs seconds after
        the clone, inside the token's one-hour life.
        """
        _validate_branch(branch)
        fetched = self._run(
            "fetch",
            "--depth",
            "1",
            "origin",
            f"{branch}:refs/remotes/origin/{branch}",
            check=False,
        )
        if fetched.returncode != 0:
            return False
        checked_out = self._run("checkout", "-B", branch, f"origin/{branch}", check=False)
        return checked_out.returncode == 0

    def exclude_locally(self, paths: Iterable[str]) -> None:
        """Hide platform-generated files from git without touching the repository's own files.

        The platform writes instruction files (``AGENTS.md``) into the workspace so the harness
        picks up project steering. Those are scaffolding, not the job's output, and
        ``commit_all``'s ``git add -A`` swept them into the first real job's commit — the PR said
        "2 files changed" when the agent had authored one.

        ``.git/info/exclude`` is the right mechanism: it is per-clone, never committed, and
        invisible to the diff — unlike ``.gitignore``, which belongs to the repository and whose
        modification would itself show up in the PR. The harness can still read the files; git
        simply stops offering them for staging.
        """
        entries = [p for p in paths if p]
        if not entries:
            return
        exclude_file = self.root / ".git" / "info" / "exclude"
        exclude_file.parent.mkdir(parents=True, exist_ok=True)
        existing = exclude_file.read_text() if exclude_file.exists() else ""
        lines = [
            "",
            "# agent-forge: platform scaffolding, never part of a job's commit",
            *(f"/{entry}" for entry in entries if f"/{entry}" not in existing),
        ]
        with exclude_file.open("a") as handle:
            handle.write("\n".join(lines) + "\n")

    def has_changes(self) -> bool:
        return bool(self._run("status", "--porcelain").stdout.strip())

    def tracked_paths(self, *pathspecs: str) -> list[str]:
        """The tracked files matching ``pathspecs`` at HEAD's index, e.g. a committed verdict.

        Tracked status matters because ``.git/info/exclude`` hides only UNTRACKED files: a file
        the PR head commits is in the checkout whatever the exclude list says (CONTRACT §4.6).
        """
        if not pathspecs:
            return []
        listed = self._run("ls-files", "-z", "--", *pathspecs)
        return [path for path in listed.stdout.split("\0") if path]

    def hide_local_deletions(self, paths: Iterable[str]) -> None:
        """Keep files the platform deleted from a review checkout out of ``git status``.

        A review deletes the PR's harness config before the reviewer starts (§4.6). Left alone,
        each tracked deletion shows as `` D`` and a reviewer running ``git status`` would
        reasonably report "this PR deletes CLAUDE.md". ``--skip-worktree`` tells git to stop
        comparing those index entries with the working tree. Index-local, like the exclude
        file: nothing here can be pushed, and a review never commits.
        """
        literal = [f":(literal){path}" for path in paths if path]
        if not literal:
            return
        tracked = self.tracked_paths(*literal)
        # Chunked so a large deleted tree cannot overflow the argv limit.
        for start in range(0, len(tracked), 200):
            self._run("update-index", "--skip-worktree", "--", *tracked[start : start + 200])

    def commit_all(self, message: str) -> str | None:
        """Stage and commit everything. Returns the commit sha, or None if nothing changed."""
        if not self.has_changes():
            return None
        self._run("add", "-A")
        # `-m` via argv, so a message containing shell metacharacters or newlines is safe.
        self._run("commit", "-m", message, "--no-verify")
        return self._run("rev-parse", "HEAD").stdout.strip()

    def head_sha(self) -> str:
        """The current HEAD commit — recorded at workspace-ready as this job's diff base.

        Everything the job produces is measured from this commit, NOT from ``origin/<baseRef>``:
        on a resumed branch the shallow clone shares no merge base with the base ref, so a
        three-dot diff against it silently evaluates empty — a real review-loop fix reported
        ``filesChanged: 0`` and a 0-byte ``diff.patch`` for a 43-line commit (2026-10-28). The
        per-job delta is also what the §4.5 honesty rule needs: "did THIS run change anything"
        must not be answered by commits inherited from the chain.
        """
        return self._run("rev-parse", "HEAD").stdout.strip()

    def head_if_moved(self, start_sha: str) -> str | None:
        """HEAD's sha when it no longer equals the job's starting commit, else None.

        Covers the harness-committed case: an agent allowed to run git (Kiro under
        ``--trust-all-tools``) commits its own work, so the working tree is clean while HEAD
        has moved. Those commits are the job's output and must be pushed like any other — the
        first Kiro LICENSE job lost its commit to this gap (2026-10-26). Compared against the
        start sha rather than ``origin/<baseRef>``: a resumed branch is always ahead of the
        base ref, which would make every resumed no-op look like work.
        """
        head = self._run("rev-parse", "HEAD", check=False).stdout.strip()
        if not head or head == start_sha:
            return None
        return head

    def diff_since(self, start_sha: str) -> str:
        result = self._run("diff", f"{start_sha}..HEAD", check=False)
        return result.stdout if result.returncode == 0 else ""

    def changed_files_since(self, start_sha: str) -> int:
        result = self._run("diff", "--name-only", f"{start_sha}..HEAD", check=False)
        if result.returncode != 0:
            return 0
        return len([line for line in result.stdout.splitlines() if line.strip()])

    def assert_bot_authored(self, start_sha: str) -> None:
        """Refuse to push if any commit in ``start_sha..HEAD`` was not authored AND committed by
        the configured platform identity.

        A harness permitted to run git (Kiro under ``--trust-all-tools``, or any harness granted
        Bash) can forge authorship with ``git commit --author`` or its own ``git config`` and
        make its commits read as a human's in review and ``git blame`` (threat-model T027). The
        platform sets the identity at clone time; this verifies nothing overrode it. Only THIS
        job's new commits are checked — anything at or before ``start_sha`` was pushed by an
        earlier job and is already on the PR.
        """
        sep = "\x1f"
        result = self._run("log", f"--format=%ae{sep}%ce", f"{start_sha}..HEAD", check=False)
        if result.returncode != 0:
            # No valid range to inspect (e.g. a resumed branch carrying no new commit yet).
            # The genuinely-empty case is handled by the no-change path before push.
            return
        expected = self.identity.user_email
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            author_email, _, committer_email = line.partition(sep)
            if author_email != expected or committer_email != expected:
                raise WorkspaceError(
                    f"refusing to push: a commit in this job is authored/committed as "
                    f"{author_email!r}/{committer_email!r}, not the platform identity "
                    f"{expected!r} — agent-made commits must not be misattributed to a human"
                )

    def push(self, branch: str, *, force: bool = True) -> None:
        """Push the work branch.

        ``force=True`` (the default) uses ``--force-with-lease`` rather than ``--force``: a
        retried job legitimately replaces its own branch, but must still lose if something else
        advanced that ref in the meantime.

        ``force=False`` is for a resumed job continuing a *prior* job's branch: there the new
        commits must land as a fast-forward on top of the prior job's work, which the open PR
        already shows. Even ``--force-with-lease`` would replace that history if the two
        diverged (the lease only protects refs advanced since our fetch — and we fetched the
        prior branch at job start), so a plain push is used and divergence fails loudly instead
        of silently rewriting a PR a human may be mid-review on.
        """
        _validate_branch(branch)
        # After validation, so a refused branch never costs a token mint.
        self._refresh_credential()
        args = ["push", "--force-with-lease"] if force else ["push"]
        self._run(*args, "origin", f"HEAD:refs/heads/{branch}")

    def _refresh_credential(self) -> None:
        """Re-mint the installation token immediately before a network write (ADR-0008).

        In App mode the token minted at clone time is capped at one hour while the harness may
        run for most of a day, so by push time it is usually expired. Re-minting here is one
        cheap API call; ``_git_env`` reads ``self.identity.token`` per git invocation, so the
        fresh token flows to the subprocess with no further plumbing. PAT mode is a no-op.
        """
        if self.refresh_token is None:
            return
        self.identity = replace(self.identity, token=self.refresh_token())

    # ---- pull request ---------------------------------------------------------

    def open_pull_request(
        self, *, branch: str, base_ref: str, title: str, body: str
    ) -> PullRequest | None:
        """Open a PR for the work branch, or find the one that already covers it.

        Returns the PR's URL plus whether it already existed — the event log tells the two
        apart (``PR_UPDATED`` vs ``PR_OPENED``, CONTRACT §2.3), because a resumed review-loop
        push that said "opened <existing PR>" read as a second PR when none was created
        (2026-10-28). Only GitHub is implemented. Other providers return None rather than
        failing the job: the branch is pushed either way, so a human can open the PR and no
        work is lost.
        """
        _validate_branch(branch)
        if self.identity.provider not in GITHUB_PROVIDERS:
            logger.info("PR creation not implemented for provider %s", self.identity.provider)
            return None
        # An installation token minted at job start may have expired during a long harness run;
        # the PR call authenticates with a fresh one (ADR-0008). PAT mode is a no-op.
        self._refresh_credential()

        payload = json.dumps(
            {"title": title[:256], "head": branch, "base": base_ref, "body": body[:60_000]}
        ).encode()
        request = urllib.request.Request(  # noqa: S310 - fixed https host
            f"https://api.github.com/repos/{self.repo}/pulls",
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.identity.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
                "User-Agent": "agent-forge",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310  # nosec B310 - https-only, host fixed to the git provider API  # nosemgrep: dynamic-urllib-use-detected
                return PullRequest(url=str(json.loads(response.read())["html_url"]))
        except urllib.error.HTTPError as error:
            detail = _redact(error.read().decode("utf-8", "replace"), self.identity.token)
            # A 422 usually means "a PR for this branch already exists", which is the expected
            # outcome of a retried or resumed job and must not be treated as a failure — the
            # push already updated that PR, so it is reported as updated, not opened.
            if error.code == 422:
                logger.info("pull request already exists for %s: %s", branch, detail[:200])
                existing = self._find_existing_pr(branch)
                return PullRequest(url=existing, updated=True) if existing else None
            logger.warning("failed to open pull request: %s %s", error.code, detail[:500])
            return None
        except Exception:
            logger.warning("failed to open pull request for %s", branch)
            return None

    def _find_existing_pr(self, branch: str) -> str | None:
        owner = self.repo.split("/")[0]
        items = self._github_json(f"/pulls?head={owner}:{branch}&state=open")
        if isinstance(items, list) and items:
            return str(items[0].get("html_url") or "") or None
        return None

    # ---- review support (CONTRACT §4.6) ----------------------------------------
    # All of these run with the platform's credential: the reviewing agent itself has none,
    # which is exactly why verdict publication is the platform's job.

    def _github_request(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: dict[str, Any] | None = None,
        accept: str = "application/vnd.github+json",
        timeout: int = 60,
    ) -> tuple[int, bytes]:
        """One GitHub API call against this repository. Returns (status, body) and never the
        token: errors are redacted by the callers before they travel anywhere."""
        self._refresh_credential()
        request = urllib.request.Request(  # noqa: S310 - fixed https host
            f"https://api.github.com/repos/{self.repo}{path}",
            data=json.dumps(payload).encode() if payload is not None else None,
            method=method,
            headers={
                "Authorization": f"Bearer {self.identity.token}",
                "Accept": accept,
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
                "User-Agent": "agent-forge",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310  # nosec B310 - https-only, host fixed to the git provider API  # nosemgrep: dynamic-urllib-use-detected
                return int(response.status), response.read()
        except urllib.error.HTTPError as error:
            return int(error.code), error.read()
        except Exception:
            return 0, b""

    def _github_json(self, path: str, **kwargs: Any) -> Any:
        status, body = self._github_request(path, **kwargs)
        if not 200 <= status < 300:
            return None
        try:
            return json.loads(body)
        except ValueError:
            return None

    def get_pull_request(self, number: int) -> dict[str, Any]:
        """The PR's head/base/body, as the review flow needs them. Raises on failure: a review
        job without its PR has nothing to review."""
        data = self._github_json(f"/pulls/{number}")
        if not isinstance(data, dict):
            raise WorkspaceError(f"could not read pull request #{number} on {self.repo}")
        head = data.get("head") or {}
        user = data.get("user") or {}
        return {
            "number": number,
            "url": str(data.get("html_url") or ""),
            "title": str(data.get("title") or ""),
            "body": str(data.get("body") or ""),
            "headRef": str(head.get("ref") or ""),
            "headSha": str(head.get("sha") or ""),
            "headRepo": str((head.get("repo") or {}).get("full_name") or ""),
            "baseRef": str((data.get("base") or {}).get("ref") or ""),
            "authorLogin": str(user.get("login") or ""),
        }

    def get_pull_request_diff(self, number: int) -> str:
        """The PR's unified diff, from the provider rather than from git: the shallow clone has
        no merge base between base and head, so a local three-dot diff is silently empty — the
        same trap the per-job diff fix closed (CONTRACT §3)."""
        status, body = self._github_request(
            f"/pulls/{number}", accept="application/vnd.github.v3.diff"
        )
        if not 200 <= status < 300:
            raise WorkspaceError(f"could not fetch the diff of pull request #{number}")
        return body.decode("utf-8", "replace")

    def checkout_pull_request_head(self, number: int) -> str:
        """Check out the PR's head detached, via ``refs/pull/<n>/head``. Returns the head sha.

        Detached and via the pull ref deliberately: a review job only reads, so it needs no
        branch — and no branch means the forge/* push validation never has to make an exception
        for it (invariant 4 stays intact: nothing here is pushable).
        """
        fetched = self._run(
            "fetch", "--depth", "50", "origin", f"pull/{int(number)}/head", check=False
        )
        if fetched.returncode != 0:
            raise WorkspaceError(f"could not fetch pull request #{number} from origin")
        self._run("checkout", "--detach", "FETCH_HEAD")
        return self._run("rev-parse", "HEAD").stdout.strip()

    def post_pull_request_review(self, number: int, *, approve: bool, body: str) -> str:
        """Post the verdict as a PR review; fall back to a comment when GitHub refuses.

        GitHub rejects a self-review (the PR's author and the reviewer are the same identity —
        exactly our case when one App both authors and reviews) with 422. The comment fallback
        keeps the verdict visible on the PR; the commit status (set separately) is the
        machine-readable gate either way. Returns how it was published: "review" | "comment" |
        "failed".
        """
        event = "APPROVE" if approve else "REQUEST_CHANGES"
        status, _ = self._github_request(
            f"/pulls/{number}/reviews",
            method="POST",
            payload={"event": event, "body": body[:60_000]},
        )
        if 200 <= status < 300:
            return "review"
        logger.info("PR review refused (%s); falling back to a comment", status)
        status, _ = self._github_request(
            f"/issues/{number}/comments", method="POST", payload={"body": body[:60_000]}
        )
        return "comment" if 200 <= status < 300 else "failed"

    def set_commit_status(
        self, sha: str, *, success: bool, context: str, description: str
    ) -> CommitStatusResult:
        """Set a commit status — the machine-readable half of the verdict (CONTRACT §4.6).

        Reports WHY it failed rather than a bare boolean. Writing a commit status needs a
        permission beyond "push branches and open PRs": `statuses: write` for a GitHub App,
        `repo:status` for a classic PAT — and §9.1 rule 5 deliberately refuses a PAT carrying
        more than the minimum, so in PAT mode this call is expected to be forbidden. The first
        live review on dev returned a silent `false` for exactly that reason (2026-10-29), so
        the reason now travels into the job record and the review body: a gate that is not
        there must never look like a gate that passed.
        """
        status, body = self._github_request(
            f"/statuses/{sha}",
            method="POST",
            payload={
                "state": "success" if success else "failure",
                "context": context,
                "description": description[:140],
            },
        )
        if 200 <= status < 300:
            return CommitStatusResult(ok=True, http_status=status)
        reason = _COMMIT_STATUS_REASONS.get(
            status,
            f"GitHub answered {status} for POST /statuses; the verdict is in the job record and "
            "on the pull request, but no commit status was set.",
        )
        logger.warning("could not set the %s commit status: %s", context, reason)
        return CommitStatusResult(ok=False, http_status=status, reason=reason)

    @property
    def _host(self) -> str:
        if self.identity.provider in GITHUB_PROVIDERS:
            return "github.com"
        return self.identity.provider


def _validate_branch(branch: str) -> None:
    """Reject a push to anything that is not a job's own work branch (invariant 4).

    This is a hard stop, not a warning: the whole safety story of letting an agent run
    unattended is that its output can only ever arrive as a reviewable branch, so this function
    is the guarantee behind that claim.

    It deliberately re-implements the parts of ``git check-ref-format`` that matter instead of
    letting git reject a bad ref later. A name like ``forge/../main`` satisfies the charset,
    is not literally a protected name, and does start with ``forge/`` — yet it does not
    *resolve* to a branch under ``forge/``. Relying on git to catch that would make the safety
    property depend on a downstream tool's validation rather than on our own.
    """
    if not _BRANCH_RE.fullmatch(branch):
        raise WorkspaceError(f"invalid branch name {branch!r}")

    components = branch.split("/")
    # Path traversal, empty components (`a//b`), and git's own component rules. Any of these
    # mean the ref that git ultimately writes is not the one validated here.
    if any(component in ("", ".", "..") for component in components):
        raise WorkspaceError(
            f"refusing to push to {branch!r}: a branch name may not contain empty or "
            "relative path components"
        )
    if any(
        component.startswith(".") or component.endswith(".lock") for component in components
    ):
        raise WorkspaceError(
            f"refusing to push to {branch!r}: git rejects ref components that begin with "
            "'.' or end with '.lock'"
        )
    if "@{" in branch or branch.endswith("."):
        raise WorkspaceError(f"refusing to push to {branch!r}: not a valid git ref name")

    if branch.lower() in PROTECTED_BRANCHES:
        raise WorkspaceError(
            f"refusing to push to protected branch {branch!r}; agent jobs may only push "
            "their own forge/* work branch"
        )
    # Checked after the component rules above, so a traversal cannot satisfy it spuriously.
    if not branch.startswith("forge/") or len(components) < 2:
        raise WorkspaceError(
            f"refusing to push to {branch!r}: agent job branches must be namespaced under "
            "'forge/' so they are always distinguishable from human branches"
        )


def is_valid_work_branch(branch: object) -> TypeGuard[str]:
    """Whether ``branch`` is a well-formed ``forge/*`` work branch name, without raising.

    The predicate form of :func:`_validate_branch`, for callers that *screen* stored values
    rather than enforce an invariant at a push. The runner's resume cascade reads candidate
    branch names out of an S3 manifest and DynamoDB records; a corrupt or hostile value there
    must simply be skipped as "not a candidate", not allowed to raise mid-restore and fail the
    job the cascade exists to save.
    """
    if not isinstance(branch, str) or not branch:
        return False
    try:
        _validate_branch(branch)
    except WorkspaceError:
        return False
    return True


def _redact(text: str, token: str) -> str:
    """Strip a credential from text destined for a log or an exception message."""
    if token and token in text:
        text = text.replace(token, "***")
    # Also catch a token embedded in a URL by git's own error formatting.
    return re.sub(r"(https://)[^@/\s]+@", r"\1***@", text)
