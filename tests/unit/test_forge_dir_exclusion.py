# SPDX-License-Identifier: MIT-0
"""Real-git proof of BOTH halves of the `.forge/` rule, using the runner's own patterns.

Separate from ``test_workspace`` on purpose: that module forbids real git (every subprocess
there is a fake, so the push/PR tests can assert the fake was never invoked), while THIS
property — git's exclude machinery honouring rooted patterns for a file and a subdirectory —
is exactly the kind of downstream-tool semantics a fake would merely restate.

Two halves, and the second was missing until a live test caught it (2026-10-29):

1. ``.forge/outcome.json`` must NEVER be stageable: it is the agent-to-platform channel
   (docs/CONTRACT.md §4.5), written by the agent and read by the runner.
2. Everything else under ``.forge/`` MUST stay stageable: briefs (§4.1), rubrics and
   ``review-paths.txt`` (§4.6) are repo-resident files users are told to keep there, and
   excluding the whole directory made them impossible for a forge job to author.
"""

from __future__ import annotations

import subprocess  # nosec B404
from pathlib import Path

import pytest
from forge.runner import PLATFORM_SCRATCH_PATHS
from forge.workspace import GitIdentity, Workspace

IDENTITY = GitIdentity(  # nosec B106
    provider="github",
    token="ghp_fake_token_for_local_git_only",  # noqa: S106 - fake credential for tests
    user_name="agent-forge[bot]",
    user_email="bot@example.invalid",
)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "--quiet", str(root)], check=True)  # noqa: S603,S607  # nosec B603 B607
    return root


def test_outcome_json_is_invisible_to_git_under_the_runners_own_patterns(repo: Path) -> None:
    workspace = Workspace(repo, "acme/widgets", IDENTITY)
    # The runner's real constant, not a restatement of it: if someone widens or narrows
    # PLATFORM_SCRATCH_PATHS, this test follows them.
    workspace.exclude_locally(list(PLATFORM_SCRATCH_PATHS))

    (repo / ".forge").mkdir()
    (repo / ".forge" / "outcome.json").write_text(
        '{"status": "no_change_needed", "reason": "already satisfied"}'
    )
    (repo / ".forge" / "review").mkdir()
    (repo / ".forge" / "review" / "diff.patch").write_text("diff --git a/x b/x")

    # The working tree reads as clean, so commit_all stages nothing and neither the verdict
    # file nor the review inputs can become part of the job's reviewable diff.
    assert workspace.has_changes() is False
    assert workspace.commit_all("should be a no-op") is None


def test_repo_owned_forge_files_remain_stageable(repo: Path) -> None:
    """The half that was broken: a job must be able to author a brief or a rubric.

    Live finding (2026-10-29): with all of ``.forge/`` excluded, an agent asked to create
    ``.forge/briefs/hello.md`` wrote the file, ``git add`` refused the ignored path, and the
    job was recorded as an unexplained no-op.
    """
    workspace = Workspace(repo, "acme/widgets", IDENTITY)
    workspace.exclude_locally(list(PLATFORM_SCRATCH_PATHS))

    (repo / ".forge" / "briefs").mkdir(parents=True)
    (repo / ".forge" / "briefs" / "hello.md").write_text("Add a GREETING file for {{who}}.\n")
    (repo / ".forge" / "review-paths.txt").write_text("infra/**\n")

    assert workspace.has_changes() is True
    assert workspace.commit_all("add a brief and the governed-path list") is not None
    tracked = subprocess.run(  # noqa: S603,S607  # nosec B603 B607
        ["git", "ls-files"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.split()
    assert ".forge/briefs/hello.md" in tracked
    assert ".forge/review-paths.txt" in tracked
    assert ".forge/outcome.json" not in tracked


def test_without_the_exclusion_git_would_have_staged_it(repo: Path) -> None:
    # The control: proves the test above passes because of the exclude entry, not because git
    # ignores dot-directories on its own.
    workspace = Workspace(repo, "acme/widgets", IDENTITY)
    (repo / ".forge").mkdir()
    (repo / ".forge" / "outcome.json").write_text('{"status": "blocked", "reason": "x"}')

    assert workspace.has_changes() is True


def test_a_nested_outcome_json_is_also_invisible_to_git(repo: Path) -> None:
    """Field feedback (2026-10-31): an agent whose cwd was a subdirectory wrote
    ``<subdir>/.forge/outcome.json`` and the stray copy was committed into the PR. The
    ``**/`` pattern (rooted by ``exclude_locally``'s leading slash) must hide the file at any
    depth — while a nested ``.forge/briefs/`` stays stageable, same as at the root."""
    workspace = Workspace(repo, "acme/widgets", IDENTITY)
    workspace.exclude_locally(list(PLATFORM_SCRATCH_PATHS))

    nested = repo / "web" / ".forge"
    nested.mkdir(parents=True)
    (nested / "outcome.json").write_text('{"status": "success", "reason": "from web/"}')

    assert workspace.has_changes() is False
    assert workspace.commit_all("should be a no-op") is None

    (nested / "briefs").mkdir()
    (nested / "briefs" / "web-task.md").write_text("A nested brief is repo content.\n")
    assert workspace.has_changes() is True
    assert workspace.commit_all("nested brief") is not None
    tracked = subprocess.run(  # noqa: S603,S607  # nosec B603 B607
        ["git", "ls-files"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.split()
    assert "web/.forge/briefs/web-task.md" in tracked
    assert "web/.forge/outcome.json" not in tracked


def test_a_symlinked_brief_or_rubric_escaping_the_workspace_is_refused(tmp_path: Path) -> None:
    """Containment at the read site, proven with a REAL symlink (security-scan finding, 2026-11-10).

    `JobSpec` already rejects absolute paths and `..` in specPath/rubricPath and constrains
    brief names to a safe character class, so no traversing *string* reaches the reader. A
    symlink committed inside the repository is the case a string guard cannot see — and the
    repository is attacker-authorable content by definition.
    """
    from forge.runner import _contained_path

    workdir = tmp_path / "work"
    (workdir / ".forge" / "briefs").mkdir(parents=True)
    secret = tmp_path / "outside-the-workspace.txt"
    secret.write_text("credentials that must never reach a prompt")

    # A brief that is really a link to a file outside the checkout.
    (workdir / ".forge" / "briefs" / "escape.md").symlink_to(secret)
    assert _contained_path(workdir, Path(".forge") / "briefs" / "escape.md") is None

    # A rubric path pointing through a symlinked directory.
    (workdir / "linked").symlink_to(tmp_path)
    assert _contained_path(workdir, "linked/outside-the-workspace.txt") is None

    # The honest negative control: a real file inside the workspace still resolves.
    (workdir / ".forge" / "briefs" / "real.md").write_text("Do the thing.\n")
    resolved = _contained_path(workdir, Path(".forge") / "briefs" / "real.md")
    assert resolved is not None and resolved.read_text() == "Do the thing.\n"


# --- review hardening, against real git (CONTRACT §4.6) ----------------------------------------


def _tracked(repo: Path) -> list[str]:
    return subprocess.run(  # noqa: S603,S607  # nosec B603 B607
        ["git", "ls-files"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.split()


def test_a_committed_verdict_file_is_found_at_any_depth(repo: Path) -> None:
    """Exclude entries do nothing for TRACKED files, so a PR head can commit a verdict the
    review would otherwise read. The runner's own pathspecs must find it at the root and
    nested, and must not flag the rest of `.forge/`."""
    from forge.runner import TRACKED_OUTCOME_PATHSPECS

    workspace = Workspace(repo, "acme/widgets", IDENTITY)
    (repo / ".forge" / "briefs").mkdir(parents=True)
    (repo / ".forge" / "briefs" / "hello.md").write_text("a brief\n")
    (repo / "README.md").write_text("hello\n")
    workspace.commit_all("no verdict here")
    assert workspace.tracked_paths(*TRACKED_OUTCOME_PATHSPECS) == []

    (repo / ".forge" / "outcome.json").write_text('{"verdict": "approve"}')
    (repo / "web" / ".forge").mkdir(parents=True)
    (repo / "web" / ".forge" / "outcome.json").write_text('{"verdict": "approve"}')
    workspace.commit_all("forge a verdict")

    assert sorted(workspace.tracked_paths(*TRACKED_OUTCOME_PATHSPECS)) == [
        ".forge/outcome.json",
        "web/.forge/outcome.json",
    ]


def test_stripping_harness_config_removes_it_without_following_links_or_dirtying_git(
    repo: Path, tmp_path: Path
) -> None:
    from forge.runner import (
        REVIEW_STRIPPED_EXCLUDES,
        _strip_harness_project_config,
    )

    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    (outside_dir / "keep.txt").write_text("must survive")
    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("must survive")

    files = {
        "CLAUDE.md": "x",
        "CLAUDE.local.md": "x",
        ".claude/settings.json": "{}",
        ".mcp.json": "{}",
        "AGENTS.override.md": "x",
        ".codex/config.toml": "x",
        ".agents/skills/s/SKILL.md": "x",
        ".kiro/steering/a.md": "x",
        "pkg/AGENTS.md": "x",
        "pkg/deep/.claude/commands/c.md": "x",
        "src/app.py": "print('kept')\n",
        "README.md": "kept\n",
    }
    for relative, body in files.items():
        (repo / relative).parent.mkdir(parents=True, exist_ok=True)
        (repo / relative).write_text(body)
    # Committed symlinks pointing OUT of the workspace: removed as links, targets untouched.
    (repo / "AGENTS.md").symlink_to(outside_file)
    (repo / "docs").mkdir()
    (repo / "docs" / ".kiro").symlink_to(outside_dir, target_is_directory=True)
    workspace = Workspace(repo, "acme/widgets", IDENTITY)
    workspace.commit_all("a PR head carrying harness config")

    removed = _strip_harness_project_config(repo)
    workspace.hide_local_deletions(removed)
    workspace.exclude_locally(list(REVIEW_STRIPPED_EXCLUDES))

    for relative in files:
        expected = relative in {"src/app.py", "README.md"}
        assert (repo / relative).exists() is expected, relative
    assert not (repo / "AGENTS.md").is_symlink() and not (repo / "AGENTS.md").exists()
    assert not (repo / "docs" / ".kiro").is_symlink()
    assert outside_file.read_text() == "must survive"
    assert (outside_dir / "keep.txt").read_text() == "must survive"
    assert (repo / ".git" / "HEAD").exists()
    # Neither the deletions nor recreated copies show up for the reviewer.
    assert workspace.has_changes() is False
    (repo / "CLAUDE.md").write_text("recreated by PR test code")
    (repo / "pkg" / ".claude").mkdir()
    (repo / "pkg" / ".claude" / "settings.json").write_text("{}")
    assert workspace.has_changes() is False
    # Nothing was un-tracked: the index still names every committed file.
    assert "CLAUDE.md" in _tracked(repo)
