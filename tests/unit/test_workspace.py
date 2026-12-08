# SPDX-License-Identifier: MIT-0
"""Branch protection and credential hygiene in ``forge.workspace``.

ADR-0005 boundary 1 is the load-bearing safety property of this whole platform: the agent runs
with every approval prompt disabled, and what makes that acceptable is that its *only* possible
output is a reviewable ``forge/*`` branch. ``_validate_branch`` is the function that guarantees
it, so it is tested harder than anything else here.

No test in this module may invoke real git or touch the network: every subprocess is a fake, and
the push/PR tests additionally assert that the fake was never called.
"""

from __future__ import annotations

import subprocess  # nosec B404
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from subprocess import CompletedProcess  # nosec B404

import pytest
from forge import workspace as workspace_module
from forge.platform_calls import PlatformCallError as GitBrokerError
from forge.workspace import (
    PROTECTED_BRANCHES,
    GitIdentity,
    Workspace,
    WorkspaceError,
    _redact,
    _validate_branch,
    is_valid_work_branch,
    resolve_git_identity,
)


class _GitResult(CompletedProcess[str]):
    """A CompletedProcess built through a subclass constructor.

    The same object at runtime (isinstance and attributes hold); the point is that a fake's
    canned result never needs to CALL a `subprocess` member — security scanners audit every
    such call, and there is nothing to audit in a test double that executes nothing.
    """

    def __init__(
        self,
        args: list[str] | None = None,
        returncode: int = 0,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(args or ["git"], returncode, stdout=stdout, stderr=stderr)


TOKEN = "ghp_" "AaBbCc0011223344556677889900aAbBcC"  # noqa: S105 - split fake so scanners cannot match  # nosec B105

# Branch names refused by the protected-set rule specifically (ADR-0005 boundary 1).
PROTECTED_CASES = (
    "main",
    "master",
    "MAIN",
    "Master",
    "develop",
    "DEVELOP",
    "trunk",
    "release",
    "Release",
    "HEAD",
)

# Every branch name ADR-0005 says an agent job may never push to, by whichever rule catches it.
REFUSED_CASES = (*PROTECTED_CASES, "head", "Head")


@dataclass
class FakeGit:
    """Records every git argv it is handed and replays canned results."""

    results: dict[str, subprocess.CompletedProcess[str]] = field(default_factory=dict)
    calls: list[list[str]] = field(default_factory=list)

    def __call__(self, argv: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        # argv is always ["git", <subcommand>, ...]; key canned results off the subcommand.
        key = argv[1] if len(argv) > 1 else ""
        return self.results.get(
            key, _GitResult(argv)
        )

    @property
    def subcommands(self) -> list[str]:
        return [call[1] for call in self.calls if len(call) > 1]


@pytest.fixture
def identity() -> GitIdentity:
    return GitIdentity.from_credential(
        {
            "provider": "github",
            "token": TOKEN,
            "userName": "agent-forge[bot]",
            "userEmail": "agent-forge@users.noreply.github.com",
        }
    )


@pytest.fixture
def fake_git(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeGit]:
    """Replace ``subprocess.run`` inside the workspace module. No real git ever runs."""
    fake = FakeGit()
    monkeypatch.setattr(workspace_module.subprocess, "run", fake)
    yield fake


@pytest.fixture
def workspace(tmp_path: Path, identity: GitIdentity, fake_git: FakeGit) -> Workspace:
    return Workspace(tmp_path / "repo", "owner/name", identity)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make any attempt to reach the network an immediate, loud failure."""

    def _boom(*_: object, **__: object) -> None:
        raise AssertionError("a test attempted a real network call")

    monkeypatch.setattr(workspace_module.urllib.request, "urlopen", _boom)


# ------------------------------------------------------- _validate_branch (ADR-0005 #1)


@pytest.mark.parametrize("branch", PROTECTED_CASES)
def test_validate_branch_refuses_every_protected_branch_case_insensitively(branch: str) -> None:
    # ADR-0005 boundary 1: the protected set is refused outright, whatever its casing.
    with pytest.raises(WorkspaceError, match="protected branch"):
        _validate_branch(branch)


@pytest.mark.parametrize("branch", REFUSED_CASES)
def test_validate_branch_refuses_every_default_branch_spelling(branch: str) -> None:
    # Every spelling is refused, and since PROTECTED_BRANCHES is now stored lowercase and
    # compared against `branch.lower()`, each one is refused by the protected-branch rule
    # itself rather than falling through to the general `forge/` namespace rule — so the error
    # message names the actual reason.
    with pytest.raises(WorkspaceError, match="protected branch"):
        _validate_branch(branch)


def test_protected_branch_set_matches_adr_0005() -> None:
    # ADR-0005 boundary 1 names this set explicitly; a silent shrink here would widen what an
    # unattended agent may overwrite.
    #
    # Every entry must be lowercase, because the check compares `branch.lower()`. An entry in
    # any other case would be unreachable — which is exactly how `HEAD` used to miss the
    # protected-branch rule and fall through to the more general `forge/` namespace rule.
    assert PROTECTED_BRANCHES == frozenset(
        {"main", "master", "develop", "trunk", "release", "head"}
    )
    assert all(name == name.lower() for name in PROTECTED_BRANCHES)


@pytest.mark.parametrize(
    "branch",
    [
        "feature/x",  # a plausible human branch
        "forge-123",  # hyphen, not the required `forge/` namespace
        "fix",
        "wip/forge/x",  # `forge/` must be a prefix, not a substring
        "Forge/x",  # the namespace is lowercase
        "forgery/x",
        "refs/heads/forge/x",
    ],
)
def test_validate_branch_refuses_any_branch_outside_the_forge_namespace(branch: str) -> None:
    # ADR-0005 boundary 1: "agent job branches must be namespaced under 'forge/'".
    with pytest.raises(WorkspaceError, match="forge/"):
        _validate_branch(branch)


@pytest.mark.parametrize(
    "branch",
    [
        "",  # empty
        "-forge/x",  # must start alphanumeric
        "/forge/x",
        ".forge/x",
        "forge/x y",  # space
        "forge/x;rm -rf /",  # shell metacharacters
        "forge/x$(whoami)",
        "forge/x\ty",
        "forge/x~1",
        "forge/x^",
        "forge/x:y",
        "forge/x?",
        "forge/x*",
        "forge/é",  # non-ASCII
    ],
)
def test_validate_branch_refuses_an_invalid_charset(branch: str) -> None:
    with pytest.raises(WorkspaceError, match="invalid branch name|forge/|protected"):
        _validate_branch(branch)


@pytest.mark.parametrize(
    "branch",
    [
        # The dangerous one: satisfies the charset, is not literally a protected name, and does
        # start with `forge/` — yet the ref git would write is `main`.
        "forge/../main",
        "forge/../../main",
        "forge/..",
        "forge/.",
        "../main",
        "./main",
        "forge/a/../../main",
    ],
)
def test_validate_branch_refuses_a_traversal_that_escapes_the_forge_namespace(
    branch: str,
) -> None:
    # ADR-0005 boundary 1 is only a guarantee if the validated name is the name git writes.
    with pytest.raises(WorkspaceError):
        _validate_branch(branch)


@pytest.mark.parametrize(
    "branch",
    [
        "forge/",  # trailing empty component
        "forge//x",  # empty interior component
        "forge/x//y",
        "forge/.hidden",  # git rejects a component beginning with '.'
        "forge/.git",
        "forge/x.lock",  # git rejects a component ending with '.lock'
        "forge/a/b.lock",
        "forge/x@{1}",  # git rejects '@{'
        "forge/x.",  # git rejects a trailing '.'
        "forge",  # fewer than two components
    ],
)
def test_validate_branch_refuses_a_name_git_check_ref_format_would_reject(branch: str) -> None:
    # Re-implemented locally rather than left to git: relying on a downstream tool to reject a
    # bad ref would make the safety property depend on that tool's validation, not on ours.
    with pytest.raises(WorkspaceError):
        _validate_branch(branch)


@pytest.mark.parametrize("branch", ["forge/ab12cd34", "forge/a/b", "forge/retry.2", "forge/a"])
def test_validate_branch_still_accepts_a_well_formed_work_branch(branch: str) -> None:
    assert _validate_branch(branch) is None


@pytest.mark.parametrize("branch", ["forge/x\n", "forge/work\n", "forge/x\n\n", "\nforge/x"])
def test_validate_branch_refuses_a_trailing_newline(branch: str) -> None:
    # Regression guard. `$` in Python also matches immediately before a single trailing newline,
    # so a `$`-anchored pattern accepts `forge/x\n`; `\Z` plus `fullmatch` does not. A ref name
    # with an embedded newline is exactly the kind of value that breaks downstream parsers.
    with pytest.raises(WorkspaceError, match="invalid branch name"):
        _validate_branch(branch)


def test_validate_branch_refuses_an_over_length_name() -> None:
    assert _validate_branch("forge/" + "a" * 249) is None  # 255 chars: the limit
    with pytest.raises(WorkspaceError, match="invalid branch name"):
        _validate_branch("forge/" + "a" * 250)  # 256 chars


@pytest.mark.parametrize(
    "branch",
    [
        "forge/ab12cd34",  # CONTRACT §2.1: workBranch is `forge/<jobId-short>`
        "forge/11111111-2222-3333-4444-555555555555",
        "forge/retry.2",
        "forge/nested/path",
        "forge/a",
    ],
)
def test_validate_branch_accepts_a_forge_work_branch(branch: str) -> None:
    assert _validate_branch(branch) is None


# --------------------------------------------- push / PR refuse a protected branch


@pytest.mark.parametrize("branch", REFUSED_CASES)
def test_push_refuses_protected_branch(
    workspace: Workspace, fake_git: FakeGit, branch: str
) -> None:
    # ADR-0005 boundary 1: enforced before any git process starts, so there is no window in
    # which a protected ref could be updated.
    with pytest.raises(WorkspaceError):
        workspace.push(branch)
    assert fake_git.calls == []


@pytest.mark.parametrize("branch", ["feature/x", "forge-123", "", "forge/x y"])
def test_push_refuses_any_branch_outside_the_forge_namespace(
    workspace: Workspace, fake_git: FakeGit, branch: str
) -> None:
    with pytest.raises(WorkspaceError):
        workspace.push(branch)
    assert fake_git.calls == []


def test_push_uses_force_with_lease_and_an_explicit_refspec(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    # ADR-0005 boundary 1: `--force-with-lease`, never `--force`, so a retried job can replace
    # its own branch but still loses to anything that advanced the ref meanwhile.
    workspace.push("forge/ab12cd34")
    assert fake_git.calls == [
        ["git", "push", "--force-with-lease", "origin", "HEAD:refs/heads/forge/ab12cd34"]
    ]
    assert "--force" not in fake_git.calls[0][3:]


def test_push_without_force_is_a_plain_push(workspace: Workspace, fake_git: FakeGit) -> None:
    # The resumed-branch case: the new commits must land as a fast-forward on top of the prior
    # job's history. Even --force-with-lease could replace a diverged history (the lease only
    # protects refs advanced since our fetch), so no force variant may appear — divergence has
    # to fail loudly rather than rewrite a PR a human may be mid-review on.
    workspace.push("forge/ab12cd34", force=False)
    assert fake_git.calls == [["git", "push", "origin", "HEAD:refs/heads/forge/ab12cd34"]]
    assert not any("force" in argument for argument in fake_git.calls[0])


# ------------------------------------------- checkout_remote_branch (resume, review loop)


def test_checkout_remote_branch_fetches_then_checks_out(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    # The clone is shallow and single-branch, so its fetch refspec covers only the base ref;
    # the explicit refspec is what makes `origin/<branch>` exist for the checkout.
    assert workspace.checkout_remote_branch("forge/ab12cd34") is True
    assert fake_git.calls == [
        [
            "git",
            "fetch",
            "--depth",
            "1",
            "origin",
            "forge/ab12cd34:refs/remotes/origin/forge/ab12cd34",
        ],
        ["git", "checkout", "-B", "forge/ab12cd34", "origin/forge/ab12cd34"],
    ]


def test_checkout_remote_branch_returns_false_when_the_remote_branch_is_gone(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    # Merged-and-deleted (or never pushed) is a legitimate end of a branch's life: the caller
    # falls back to a fresh branch and a fresh PR, so this must be a False, never an exception.
    fake_git.results["fetch"] = _GitResult(
        ["git", "fetch"], returncode=128, stdout="", stderr="couldn't find remote ref"
    )
    assert workspace.checkout_remote_branch("forge/ab12cd34") is False
    assert fake_git.subcommands == ["fetch"], "no checkout may run after a failed fetch"


def test_checkout_remote_branch_returns_false_when_the_checkout_fails(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    fake_git.results["checkout"] = _GitResult(
        ["git", "checkout"], returncode=1, stdout="", stderr="pathspec error"
    )
    assert workspace.checkout_remote_branch("forge/ab12cd34") is False
    assert fake_git.subcommands == ["fetch", "checkout"]


@pytest.mark.parametrize("branch", ["main", "feature/x", "forge/../main", "forge/x\n", ""])
def test_checkout_remote_branch_validates_the_name_before_touching_git(
    workspace: Workspace, fake_git: FakeGit, branch: str
) -> None:
    # The name comes from our own session manifest, but the manifest lives in object storage;
    # invariant 4 must not depend on a stored value staying honest.
    with pytest.raises(WorkspaceError):
        workspace.checkout_remote_branch(branch)
    assert fake_git.calls == []


@pytest.mark.parametrize("branch", REFUSED_CASES)
def test_open_pull_request_refuses_protected_branch(
    workspace: Workspace, fake_git: FakeGit, no_network: None, branch: str
) -> None:
    with pytest.raises(WorkspaceError):
        workspace.open_pull_request(branch=branch, base_ref="main", title="t", body="b")
    assert fake_git.calls == []


@pytest.mark.parametrize("branch", ["feature/x", "forge-123", "main "])
def test_open_pull_request_refuses_any_branch_outside_the_forge_namespace(
    workspace: Workspace, fake_git: FakeGit, no_network: None, branch: str
) -> None:
    with pytest.raises(WorkspaceError):
        workspace.open_pull_request(branch=branch, base_ref="main", title="t", body="b")


@pytest.mark.parametrize("branch", REFUSED_CASES)
def test_create_branch_refuses_protected_branch(
    workspace: Workspace, fake_git: FakeGit, branch: str
) -> None:
    with pytest.raises(WorkspaceError):
        workspace.create_branch(branch)
    assert fake_git.calls == []


def test_open_pull_request_returns_none_for_a_non_github_provider(
    tmp_path: Path, fake_git: FakeGit, no_network: None
) -> None:
    # The branch is pushed either way, so an unimplemented provider loses no work.
    identity = GitIdentity.from_credential({"provider": "gitlab", "token": TOKEN})
    workspace = Workspace(tmp_path / "repo", "owner/name", identity)
    assert (
        workspace.open_pull_request(
            branch="forge/ab12cd34", base_ref="main", title="t", body="b"
        )
        is None
    )


# ------------------------------------------------------------------- commit_all


def test_commit_all_returns_none_when_there_are_no_changes(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    fake_git.results["status"] = _GitResult(
        ["git", "status"], returncode=0, stdout="   \n", stderr=""
    )
    assert workspace.commit_all("no-op") is None
    # Nothing beyond the status probe ran: no empty commit, no push.
    assert fake_git.subcommands == ["status"]


def test_commit_all_returns_the_commit_sha_when_the_tree_is_dirty(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    fake_git.results["status"] = _GitResult(
        ["git", "status"], returncode=0, stdout=" M src/app.py\n?? new.py\n", stderr=""
    )
    fake_git.results["rev-parse"] = _GitResult(
        ["git", "rev-parse"], returncode=0, stdout="deadbeefcafe\n", stderr=""
    )
    assert workspace.commit_all("feat: work") == "deadbeefcafe"
    assert fake_git.subcommands == ["status", "add", "commit", "rev-parse"]
    # The message travels as its own argv element, so metacharacters are never shell-expanded.
    commit = next(call for call in fake_git.calls if call[1] == "commit")
    assert commit[2:] == ["-m", "feat: work", "--no-verify"]


def test_has_changes_reflects_porcelain_output(workspace: Workspace, fake_git: FakeGit) -> None:
    assert workspace.has_changes() is False
    fake_git.results["status"] = _GitResult(
        ["git", "status"], returncode=0, stdout="?? x\n", stderr=""
    )
    assert workspace.has_changes() is True


def test_changed_files_since_returns_zero_when_the_diff_fails(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    fake_git.results["diff"] = _GitResult(
        ["git", "diff"], returncode=128, stdout="", stderr="bad revision"
    )
    assert workspace.changed_files_since("start0000") == 0
    assert workspace.diff_since("start0000") == ""


def test_changed_files_since_ignores_blank_lines(workspace: Workspace, fake_git: FakeGit) -> None:
    fake_git.results["diff"] = _GitResult(
        ["git", "diff"], returncode=0, stdout="a.py\n\nb/c.py\n   \n", stderr=""
    )
    assert workspace.changed_files_since("start0000") == 2


def test_the_job_diff_is_measured_from_the_start_sha_not_the_base_ref(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    # CONTRACT §3: on a resumed branch the shallow clone shares no merge base with
    # origin/<baseRef>, so a base-ref diff silently evaluates empty — a 43-line review-loop fix
    # reported filesChanged 0 and a 0-byte diff.patch (2026-10-28). The per-job delta is a
    # two-dot diff from the tip recorded at workspace-ready.
    workspace.diff_since("start0000")
    workspace.changed_files_since("start0000")
    diff_calls = [argv for argv in fake_git.calls if argv[1] == "diff"]
    assert diff_calls == [
        ["git", "diff", "start0000..HEAD"],
        ["git", "diff", "--name-only", "start0000..HEAD"],
    ]


def test_head_if_moved_reports_nothing_when_head_still_equals_the_start_sha(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    # A resumed branch is always ahead of the base ref, so "ahead of origin/<baseRef>" would
    # call every resumed no-op job "work". Only HEAD moving past the job's own start counts.
    fake_git.results["rev-parse"] = _GitResult(
        ["git", "rev-parse"], returncode=0, stdout="start0000\n", stderr=""
    )
    assert workspace.head_if_moved("start0000") is None


def test_head_if_moved_reports_the_new_head_when_the_harness_committed(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    fake_git.results["rev-parse"] = _GitResult(
        ["git", "rev-parse"], returncode=0, stdout="newhead99\n", stderr=""
    )
    assert workspace.head_if_moved("start0000") == "newhead99"


# ----------------------------------------------------------- credential hygiene


def test_failed_git_command_redacts_the_token_from_its_error_message(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    fake_git.results["push"] = _GitResult(
        ["git", "push"],
        returncode=128,
        stdout="",
        stderr=f"remote: denied for https://x-access-token:{TOKEN}@github.com/owner/name",
    )
    with pytest.raises(WorkspaceError) as caught:
        workspace.push("forge/ab12cd34")
    assert TOKEN not in str(caught.value)
    assert "***" in str(caught.value)


def test_git_env_never_puts_the_token_in_an_argv_or_a_remote_url(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    # The token reaches git through GIT_ASKPASS reading FORGE_GIT_TOKEN, so it is never written
    # into .git/config where a subsequent harness `cat` could surface it.
    workspace.push("forge/ab12cd34")
    assert all(TOKEN not in argument for call in fake_git.calls for argument in call)
    env = workspace._git_env()
    assert env["FORGE_GIT_TOKEN"] == TOKEN
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_ASKPASS"].endswith("forge-askpass")


def test_redact_removes_the_token_from_text() -> None:
    assert _redact(f"fatal: bad credentials {TOKEN}", TOKEN) == "fatal: bad credentials ***"
    assert TOKEN not in _redact(f"{TOKEN} {TOKEN}", TOKEN)


def test_redact_strips_https_userinfo_credentials() -> None:
    # git formats its own errors with the credential embedded in the URL.
    assert (
        _redact("could not read https://user:hunter2@github.com/owner/name", "unrelated")
        == "could not read https://***@github.com/owner/name"
    )
    assert _redact("https://x-access-token:abc@github.com/o/n", "") == (
        "https://***@github.com/o/n"
    )


def test_redact_is_a_no_op_for_clean_text() -> None:
    assert _redact("nothing secret here", TOKEN) == "nothing secret here"
    assert _redact("", TOKEN) == ""


# -------------------------------------------------------------- GitIdentity


def test_git_identity_raises_when_the_token_is_absent() -> None:
    # CONTRACT §4.4: the git secret is created empty and populated out of band; a job must fail
    # with an actionable message rather than attempt an unauthenticated push.
    with pytest.raises(WorkspaceError, match="not populated"):
        GitIdentity.from_credential({})
    with pytest.raises(WorkspaceError, match="not populated"):
        GitIdentity.from_credential({"provider": "github", "token": ""})


def test_git_identity_raises_when_the_token_is_still_the_placeholder() -> None:
    with pytest.raises(WorkspaceError, match="not populated"):
        GitIdentity.from_credential({"provider": "github", "token": "REPLACE_ME"})


def test_git_identity_error_message_never_contains_the_token() -> None:
    with pytest.raises(WorkspaceError) as caught:
        GitIdentity.from_credential({"token": "REPLACE_ME"})
    assert "REPLACE_ME" not in str(caught.value)


def test_git_identity_defaults_the_bot_identity_and_provider() -> None:
    identity = GitIdentity.from_credential({"token": TOKEN})
    assert identity.provider == "github"
    assert identity.user_name == "agent-forge[bot]"
    assert identity.user_email == "agent-forge@users.noreply.github.com"


# ------------------------------- resolve_git_identity (broker-vended credentials, ADR-0011)


class FakeBroker:
    """Stands in for ``GitCredentialBroker.fetch``, numbering each vended App token."""

    def __init__(self, provider: str = "github-app", **identity: str) -> None:
        self.provider = provider
        self.identity = identity
        self.calls = 0
        self.error: GitBrokerError | None = None

    def fetch(self) -> dict[str, str]:
        self.calls += 1
        if self.error is not None:
            raise self.error
        token = f"ghs_minted_{self.calls}" if self.provider == "github-app" else TOKEN
        return {"provider": self.provider, "token": token, "expiresAt": "", **self.identity}

    @property
    def count(self) -> int:
        return self.calls


@pytest.fixture
def fake_mint() -> FakeBroker:
    return FakeBroker()


def test_resolve_pat_mode_matches_from_credential_and_has_no_refresher() -> None:
    # The legacy path: same identity, and nothing to re-fetch because a PAT does not expire
    # mid-job.
    broker = FakeBroker(provider="github")
    identity, refresh = resolve_git_identity(broker.fetch)
    assert identity == GitIdentity.from_credential({"provider": "github", "token": TOKEN})
    assert refresh is None
    assert broker.count == 1


def test_resolve_app_mode_uses_the_vended_token_and_refetches_on_refresh(
    fake_mint: FakeBroker,
) -> None:
    identity, refresh = resolve_git_identity(fake_mint.fetch)

    assert identity.provider == "github-app"
    assert identity.token == "ghs_minted_1"  # nosec B105
    assert fake_mint.count == 1
    # The refresher asks the broker again, for the pre-push/pre-PR refresh.
    assert refresh is not None
    assert refresh() == "ghs_minted_2"
    assert fake_mint.count == 2


def test_resolve_app_mode_defaults_the_app_bot_identity() -> None:
    identity, _ = resolve_git_identity(FakeBroker().fetch)
    assert identity.user_name == "agent-forge[bot]"
    assert identity.user_email == "agent-forge[bot]@users.noreply.github.com"

    custom = FakeBroker(userName="custom-bot", userEmail="custom@example.test")
    identity, _ = resolve_git_identity(custom.fetch)
    assert identity.user_name == "custom-bot"
    assert identity.user_email == "custom@example.test"


def test_an_empty_vended_token_is_a_workspace_error() -> None:
    def fetch() -> dict[str, str]:
        return {"provider": "github-app", "token": ""}

    with pytest.raises(WorkspaceError, match="forge configure --git"):
        resolve_git_identity(fetch)


def test_a_broker_refusal_propagates_with_its_code_and_without_material(
    fake_mint: FakeBroker,
) -> None:
    # GitBrokerError is one of the runner's recorded failure types; the message is the broker's
    # code and remedy, never key or token material.
    fake_mint.error = GitBrokerError("RepoMismatch", "job does not target acme/widgets")
    with pytest.raises(GitBrokerError, match="RepoMismatch") as caught:
        resolve_git_identity(fake_mint.fetch)
    assert "sentinel-key" not in str(caught.value)
    assert "ghs_" not in str(caught.value)


# ------------------------------------------- the pre-push / pre-PR re-mint (ADR-0008)


@pytest.fixture
def app_workspace(tmp_path: Path, fake_git: FakeGit, fake_mint: FakeBroker) -> Workspace:
    identity, refresh = resolve_git_identity(fake_mint.fetch)
    return Workspace(tmp_path / "repo", "acme/widgets", identity, refresh_token=refresh)


def test_push_re_mints_the_token_first_so_an_hour_old_one_is_never_used(
    app_workspace: Workspace, fake_git: FakeGit, fake_mint: FakeBroker
) -> None:
    assert app_workspace.identity.token == "ghs_minted_1"  # minted at job start, for the clone  # nosec B105

    app_workspace.push("forge/ab12cd34")

    # One re-mint happened before the push, and the git env sees the fresh token.
    assert fake_mint.count == 2
    assert app_workspace.identity.token == "ghs_minted_2"  # nosec B105
    assert app_workspace._git_env()["FORGE_GIT_TOKEN"] == "ghs_minted_2"
    assert fake_git.subcommands == ["push"]


def test_a_refused_branch_never_costs_a_mint(
    app_workspace: Workspace, fake_git: FakeGit, fake_mint: FakeBroker
) -> None:
    with pytest.raises(WorkspaceError):
        app_workspace.push("main")
    assert fake_mint.count == 1, "validation failed, so no re-mint should have happened"
    assert fake_git.calls == []


def test_open_pull_request_re_mints_and_sends_the_fresh_token(
    app_workspace: Workspace, fake_mint: FakeBroker, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[str] = []

    class FakeResponse:
        def read(self) -> bytes:
            return b'{"html_url": "https://github.com/acme/widgets/pull/7"}'

        def __enter__(self) -> FakeResponse:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def fake_urlopen(request: object, timeout: float = 0) -> FakeResponse:
        captured.append(request.get_header("Authorization"))  # type: ignore[attr-defined]
        return FakeResponse()

    monkeypatch.setattr(workspace_module.urllib.request, "urlopen", fake_urlopen)

    pr = app_workspace.open_pull_request(
        branch="forge/ab12cd34", base_ref="main", title="t", body="b"
    )

    # App mode opens PRs exactly like PAT mode — installation tokens use the same Bearer header.
    assert pr is not None
    assert pr.url == "https://github.com/acme/widgets/pull/7"
    assert pr.updated is False
    assert fake_mint.count == 2
    assert captured == ["Bearer ghs_minted_2"]


def test_pat_mode_workspace_has_no_refresher_and_pushes_unchanged(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    # The legacy regression in one line: no refresh_token, same push argv as always.
    assert workspace.refresh_token is None
    workspace.push("forge/ab12cd34")
    assert workspace.identity.token == TOKEN
    assert fake_git.calls == [
        ["git", "push", "--force-with-lease", "origin", "HEAD:refs/heads/forge/ab12cd34"]
    ]


# ------------------------------------------------- platform scaffolding (regression, 2026-10-24)


def test_exclude_locally_hides_generated_files_from_git(
    tmp_path: Path, identity: GitIdentity
) -> None:
    """The first real job committed the platform's AGENTS.md alongside the agent's own work.

    Scaffolding must never appear in a job's diff, and the exclusion must live in
    `.git/info/exclude` rather than `.gitignore` — modifying the repository's own ignore file
    would itself show up in the pull request.
    """
    root = tmp_path / "repo"
    (root / ".git" / "info").mkdir(parents=True)
    workspace = Workspace(root, "acme/widgets", identity)

    workspace.exclude_locally(["AGENTS.md", ".claude/rules/forge.md"])

    content = (root / ".git" / "info" / "exclude").read_text()
    assert "/AGENTS.md" in content
    assert "/.claude/rules/forge.md" in content
    assert not (root / ".gitignore").exists(), "must not touch the repository's own ignore file"


def test_exclude_locally_is_idempotent(tmp_path: Path, identity: GitIdentity) -> None:
    root = tmp_path / "repo"
    (root / ".git" / "info").mkdir(parents=True)
    workspace = Workspace(root, "acme/widgets", identity)

    workspace.exclude_locally(["AGENTS.md"])
    workspace.exclude_locally(["AGENTS.md"])

    content = (root / ".git" / "info" / "exclude").read_text()
    assert content.count("/AGENTS.md") == 1


def test_exclude_locally_covers_the_forge_outcome_directory(
    tmp_path: Path, identity: GitIdentity
) -> None:
    # The runner excludes `.forge` so the outcome protocol's channel (CONTRACT §4.5) can never
    # ride into a commit via `git add -A`; the rooted pattern is what git's exclude machinery
    # needs to cover the directory and everything under it (outcome.json included).
    root = tmp_path / "repo"
    (root / ".git" / "info").mkdir(parents=True)
    workspace = Workspace(root, "acme/widgets", identity)

    workspace.exclude_locally(["AGENTS.md", ".forge"])

    content = (root / ".git" / "info" / "exclude").read_text()
    assert "/.forge" in content


# ------------------------------------------------- stored-value screening (resume cascade)


@pytest.mark.parametrize("branch", ["forge/ab12cd34", "forge/retry/2"])
def test_is_valid_work_branch_accepts_well_formed_forge_branches(branch: str) -> None:
    assert is_valid_work_branch(branch) is True


@pytest.mark.parametrize(
    "value",
    ["main", "forge/../main", "", None, 42, "feature/x", "forge/x\n", {"workBranch": "forge/x"}],
)
def test_is_valid_work_branch_screens_out_anything_else_without_raising(value: object) -> None:
    # The predicate form of _validate_branch: cascade candidates come from object storage and
    # DynamoDB, and a hostile or corrupt value must be skipped, never raised on.
    assert is_valid_work_branch(value) is False


def test_exclude_locally_tolerates_no_paths(tmp_path: Path, identity: GitIdentity) -> None:
    root = tmp_path / "repo"
    (root / ".git" / "info").mkdir(parents=True)
    workspace = Workspace(root, "acme/widgets", identity)

    workspace.exclude_locally([])

    assert not (root / ".git" / "info" / "exclude").exists()


# ------------------------------------------------- assert_bot_authored (threat-model T027)


def test_assert_bot_authored_passes_when_every_commit_is_the_platform_identity(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    email = "agent-forge@users.noreply.github.com"
    fake_git.results["log"] = _GitResult(
        ["git", "log"], stdout=f"{email}\x1f{email}\n{email}\x1f{email}\n"
    )
    # Two legitimate commits by the bot — must not raise.
    workspace.assert_bot_authored("deadbeef")


def test_assert_bot_authored_refuses_a_forged_author(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    email = "agent-forge@users.noreply.github.com"
    fake_git.results["log"] = _GitResult(
        ["git", "log"], stdout=f"victim@example.com\x1f{email}\n"
    )
    with pytest.raises(WorkspaceError, match="misattributed"):
        workspace.assert_bot_authored("deadbeef")


def test_assert_bot_authored_refuses_a_forged_committer(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    email = "agent-forge@users.noreply.github.com"
    fake_git.results["log"] = _GitResult(
        ["git", "log"], stdout=f"{email}\x1fattacker@example.com\n"
    )
    with pytest.raises(WorkspaceError, match="misattributed"):
        workspace.assert_bot_authored("deadbeef")


def test_assert_bot_authored_is_silent_when_the_range_is_invalid(
    workspace: Workspace, fake_git: FakeGit
) -> None:
    # A non-zero `git log` (no such range, e.g. a resumed branch with no new commit) is not a
    # misattribution — the genuinely-empty case is handled on the no-change path before push.
    fake_git.results["log"] = _GitResult(["git", "log"], returncode=128, stderr="bad revision")
    workspace.assert_bot_authored("deadbeef")
