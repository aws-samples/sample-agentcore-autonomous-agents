# SPDX-License-Identifier: MIT-0
"""Harness adapter registry, plus the handful of behaviours all three adapters share.

The registry exists so the container resolves its harness from one string — the baked-in
``FORGE_HARNESS`` env var (docs/CONTRACT.md §4.3) — instead of importing a specific adapter.
That is what keeps "add a fourth harness" to one new module plus one line here.

Three helpers live here rather than in :mod:`harness.base` because they are *policy* shared by
the concrete adapters, not part of the interface the rest of the container codes against:

``render_agents_md`` / ``steering_files``
    All three harnesses read ``AGENTS.md`` from the workspace root (Codex natively, Kiro as
    always-on steering, Claude Code in place of ``CLAUDE.md``). Synthesising that one file from
    the job is THE mechanism that lets a single repository drive every harness, so it must
    produce byte-identical steering regardless of which adapter asked for it.
``probe_version``
    One subprocess shape for every preflight, so no adapter can accidentally grow a shell.
``safe_json_object`` / ``resolve_model`` / ``clamp_bytes``
    Defensive parsing primitives used by every adapter's ``parse_event``.

Two methods beyond :class:`~harness.base.HarnessAdapter` are implemented consistently by all
three adapters and relied on by the runner:

``runtime_env(job)``
    Per-job environment, merged *over* :meth:`credentials_env`. Needed because the base
    interface hands ``credentials_env`` only the secret dict, while two harnesses require env
    derived from the job (Claude Code's ``ANTHROPIC_MODEL``, Kiro's headless timeout).
``run_succeeded(exit_code, lines)``
    Exit codes alone are not a reliable verdict for any of the three, so each adapter gates on
    its own terminal event as well.
"""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404
from collections.abc import Callable
from pathlib import Path
from typing import Any

from forge.models import JobSpec

from harness.base import HarnessAdapter, HarnessError, PreflightResult

__all__ = [
    "AGENTS_MD_FILENAME",
    "AGENTS_MD_MAX_BYTES",
    "ADAPTERS",
    "DEFAULT_WORKSPACE",
    "PREFLIGHT_TIMEOUT_SEC",
    "as_int",
    "clamp_bytes",
    "cost_string",
    "get_adapter",
    "probe_version",
    "render_agents_md",
    "resolve_model",
    "safe_json_object",
    "steering_files",
]

#: The one steering file every supported harness reads. Deliberately not ``CLAUDE.md``: a
#: single filename is what makes a repo portable across harnesses.
AGENTS_MD_FILENAME = "AGENTS.md"

#: Hard ceiling on the generated root ``AGENTS.md``. Codex caps *total* project docs at 32 KiB
#: and reads the root file first, so a fat root file silently starves nested ``AGENTS.md``
#: files that the repository's own authors wrote. 8 KiB leaves three quarters of the budget
#: for them.
AGENTS_MD_MAX_BYTES = 8 * 1024

#: How much of the prompt is quoted into the steering file. The full prompt is always in
#: ``request.json`` in S3 (docs/CONTRACT.md §3) and is also passed on argv, so this excerpt is
#: orientation, not the source of truth — capping it is what keeps the file inside the budget
#: even for a 32 KiB prompt.
PROMPT_EXCERPT_CHARS = 2_000

#: Preflight must not be able to wedge container startup; a CLI that cannot print its version
#: in this long is broken regardless of why.
PREFLIGHT_TIMEOUT_SEC = 15

#: Where the container clones the repository. Only used when a caller does not pass an explicit
#: workspace to ``instruction_files``; it matches ``CLAUDE_CODE_PROJECT_DIR_NAME=work``.
DEFAULT_WORKSPACE = Path("/work")


def safe_json_object(line: str) -> dict[str, Any] | None:
    """Parse one stream line as a JSON object, or return ``None``.

    Every adapter's ``parse_event`` funnels through this. A harness under load interleaves
    progress text, ANSI noise, and half-flushed lines with its JSON stream, and a parse failure
    must never abort a job that may already be an hour in — so this swallows everything and
    reports "not an event" instead.
    """
    try:
        text = line.strip()
        # Fast reject: JSONL events are always objects, so anything not starting with `{` is
        # log noise and not worth handing to the (recursive) JSON parser.
        if not text.startswith("{"):
            return None
        parsed = json.loads(text)
    # Deliberately total: see the docstring. Narrowing this to ValueError has bitten this
    # pattern before (a non-str line raises TypeError, a pathological nesting RecursionError).
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def clamp_bytes(text: str, limit: int) -> str:
    """Truncate ``text`` to at most ``limit`` UTF-8 bytes without emitting a broken code point.

    Byte limits, not character limits, are what the harnesses actually enforce on project docs.
    """
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text
    # Cutting mid-sequence is possible, so decode leniently to drop the partial code point.
    return encoded[:limit].decode("utf-8", errors="ignore")


def as_int(value: Any) -> int:
    """Coerce a harness-reported count to a non-negative int, or 0.

    Token counts are accounting inputs read while assembling a terminal job record. A surprising
    type or a negative there must degrade to "unknown" rather than raise and lose the record.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    try:
        number = int(value)
    except (ValueError, OverflowError):
        return 0
    return number if number > 0 else 0


def cost_string(value: Any) -> str:
    """Format a harness-reported USD cost as a fixed-precision string.

    A string because ``Usage.cost_usd`` is written to DynamoDB, where a float is a lossy ``N``
    and a ``Decimal`` round-trip hazard. Six decimal places because sub-cent totals are the
    common case for a short job and rounding them to zero would make per-job cost useless.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "0"
    number = float(value)
    # NaN and ±inf both survive float(); neither is a cost.
    if number != number or number in (float("inf"), float("-inf")) or number < 0:  # noqa: E501  # nosemgrep: useless-eqeq
        return "0"
    return f"{number:.6f}"


def resolve_model(job: JobSpec, default: str = "") -> str:
    """The model id for this run: the job's override, else the image's baked-in default.

    Returns ``""`` when neither is set, which every adapter treats as "omit ``--model``" so the
    CLI picks its own default. Kiro in particular ships an empty default model id, and passing
    ``--model ""`` to it is an argument error rather than a no-op.
    """
    if job.model:
        return job.model
    return default or os.environ.get("FORGE_MODEL_DEFAULT", "")


def probe_version(
    binary: str,
    run: Callable[[], subprocess.CompletedProcess[str]],
    *,
    timeout_sec: int = PREFLIGHT_TIMEOUT_SEC,
) -> PreflightResult:
    """Interpret a ``<binary> --version`` probe and report whether the CLI is usable.

    The adapter supplies ``run`` so the actual ``subprocess.run`` call sits in the adapter
    with a LITERAL program name — each adapter knows its binary at author time, and a literal
    argv head is auditable at a glance (and passes every subprocess audit rule) in a way a
    parameter never is. ``binary`` here is only for messages; ``timeout_sec`` only for the
    timeout message.

    Never raises: preflight's job is to turn "this image is broken" into a failed health check
    with a readable reason, so every failure mode becomes a ``PreflightResult``.
    """
    try:
        completed = run()
    except FileNotFoundError:
        return PreflightResult(ok=False, detail=f"{binary} is not on PATH")
    except subprocess.TimeoutExpired:
        return PreflightResult(
            ok=False, detail=f"{binary} --version did not return within {timeout_sec}s"
        )
    except OSError as exc:
        return PreflightResult(ok=False, detail=f"{binary} could not be executed: {exc}")

    stdout = completed.stdout or ""
    stderr = completed.stderr or ""
    if completed.returncode != 0:
        diagnostic = _first_line(stderr) or _first_line(stdout) or "no output"
        return PreflightResult(
            ok=False,
            detail=f"{binary} --version exited {completed.returncode}: {diagnostic}",
        )
    return PreflightResult(ok=True, version=_first_line(stdout) or _first_line(stderr))


def _first_line(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return ""


def render_agents_md(job: JobSpec, workspace: Path | None = None) -> str:
    """Synthesise the workspace-root ``AGENTS.md`` that steers whichever harness runs this job.

    Content is derived from the job rather than templated blindly so the harness reads the same
    intent the submitter typed: where the authoritative spec lives, which branch it is allowed
    to move, and the house rules that keep an unattended agent inside its blast radius. The
    rules are written as prohibitions with reasons because an agent that understands *why* a
    boundary exists is less likely to route around it.

    When the cloned repository (``workspace``) carries ``.kiro/steering/*.md``, a "Project
    steering" section points the agent at those files. Kiro reads ``.kiro/steering`` natively,
    so this section exists for claude/codex parity — without it, conventions a repository wrote
    for its Kiro runs silently never reach the other two harnesses. The render stays a pure
    function of (job, workspace contents), so it is still byte-identical across adapters.
    """
    excerpt = _prompt_excerpt(job.prompt)
    spec_section = (
        f"Read `{job.spec_path}` before you change anything. It is the authoritative statement\n"
        "of the work; the task above is only a summary. Where the two disagree, the spec wins."
        if job.spec_path
        else "No spec path was supplied, so the task statement above is authoritative. Look for\n"
        "existing design notes, ADRs, or tests that describe the intended behaviour before\n"
        "inventing new structure."
    )
    document = f"""# AGENTS.md

Generated by agent-forge for job `{job.job_id}` (harness `{job.harness}`). This is the single
steering file every supported harness reads, which is how one repository drives all of them.
Anything a human committed in a nested `AGENTS.md` is more specific than this file and wins.

## Task

{excerpt}

## Where the detail lives

{spec_section}
{_steering_section(workspace)}
## House rules

- **Stay inside this checkout.** Read and write only paths under the repository root. Nothing
  outside it is part of the task, and the container's credentials are scoped on the assumption
  that you do not try.
- **Make small, reviewable commits.** One logical change each, with a message that says *why*.
  A reviewer will read this as a pull request, not as a finished product to be trusted.
- **Commit locally and stop there — the platform publishes.** You have no git credentials by
  design. After you finish, the platform pushes your branch and opens or updates the pull
  request itself, so never treat "could not push" as a problem or report your work as unsaved.
- **Do not touch CI secrets or credentials.** Leave workflow files' secret references, token
  files, and `.env` contents exactly as they are. If the task appears to need a new secret,
  stop and say so instead of inventing or relocating one.
- **Run the project's own tests before you finish.** Use the commands the repository already
  documents; do not add a new test runner. A change you did not run is not done.
- **Work on `{job.work_branch}`, which is branched from `{job.base_ref}`.** Never commit to
  `{job.base_ref}` and never rewrite history that is already on it.
- **Prefer editing what exists over adding files.** New modules, new dependencies, and new
  configuration are all review burden; justify them in the commit message or skip them.
- **If you are blocked, stop and explain.** An honest "this spec is ambiguous here, and these
  are the two readings" is a useful result. A plausible-looking guess is not.

## Testing your work

Always: find the test command this repository documents (README, CONTRIBUTING, Makefile, CI
config), run it before you finish, and state the result — pass, fail, or could-not-run and
why — in your final summary. A change you did not run is not done.

## Reporting your outcome

Before you stop, ALWAYS write `.forge/outcome.json` **at the workspace root** (not relative to
whatever directory you happen to be in):

    {{"status": "<status>", "reason": "<one sentence>"}}

with exactly one of three statuses:

- `success` — you made the requested change; the reason is your one-line summary.
- `no_change_needed` — the request is already satisfied as-is.
- `blocked` — you could not do it; say what blocked you.

This file is the machine-readable half of your report and is never committed. It is how the
platform tells a deliberate no-op apart from a silent malfunction: a run that changes no files
and reports no outcome is recorded as a failure, and a `success` claim with no changed files is
recorded as a failure too.
{_toolchain_section()}{_sandbox_section()}"""
    # Defensive final clamp: the prompt excerpt is already bounded, but the job's own fields
    # (branch names, spec path) are caller-supplied and the budget is a hard harness limit.
    return clamp_bytes(document, AGENTS_MD_MAX_BYTES)


def _toolchain_section() -> str:
    """What this environment can and cannot run, so the agent reports limits instead of
    discovering them (CONTRACT §4.1, field feedback 2026-10-28).

    ``FORGE_TOOLCHAIN`` is baked into the image (Dockerfile), so like the sandbox section this
    render stays a deployment constant — identical for every job on the runtime. The Docker
    limitation is stated unconditionally: it is a property of the microVM, not of the image.
    """
    toolchain = os.environ.get("FORGE_TOOLCHAIN", "").strip()
    toolchain_line = f"- Available tools: {toolchain}.\n" if toolchain else ""
    return f"""
## This environment

{toolchain_line}- If the repository declares a Python version (`.python-version` or
  `requires-python`), the platform has already put that interpreter first on your PATH when the
  image carries it; `python3 --version` tells you what you actually got — state it when you
  report test results.
- **There is no Docker daemon here.** Container-image builds and Docker-based CDK asset
  bundling cannot run. Verify CDK changes with
  `cdk synth -c "aws:cdk:bundling-stacks=[]"`, and report anything needing a container build
  as **unverified** rather than attempting it.
"""


def _sandbox_section() -> str:
    """The real-AWS verification tier, rendered only when this deployment has a sandbox.

    Reading ``os.environ`` here is deliberate, not a layering leak: ``FORGE_SANDBOX_ROLE_ARN``
    is injected by the runtime *definition* (docs/CONTRACT.md §4.3), so it is a deployment
    constant — identical for every job and every adapter on this runtime, never per-job input.
    The render therefore stays deterministic and byte-identical across adapters, and the section
    simply does not exist on a stage with no sandbox account, so an agent is never told about a
    capability that `forge-sandbox-creds` would refuse anyway (ADR-0009).
    """
    if not os.environ.get("FORGE_SANDBOX_ROLE_ARN", "").strip():
        return ""
    return """
Additionally, this deployment has a disposable AWS **sandbox account** for verifying real
infrastructure changes end to end:

- Real-AWS verification is allowed **only** in the sandbox account. Obtain its credentials with
  `eval "$(forge-sandbox-creds)"` — never deploy or call AWS APIs with the container's ambient
  credentials, which belong to the platform, not to you.
- Name every CloudFormation stack you create with the prefix `agenttest-`.
- Destroy what you created when you are done verifying.
- Everything in the sandbox is disposable and swept nightly, so leave nothing there you need.
"""


#: How many ``.kiro/steering/*.md`` files the generated section lists. Ten keeps the section
#: well inside the 8 KiB budget even with long file names; a repo with more steering than that
#: still gets pointed at the directory itself by the listed paths.
MAX_STEERING_FILES = 10


def _steering_section(workspace: Path | None) -> str:
    """A pointer at the repository's own ``.kiro/steering/*.md``, or ``""`` when it has none.

    Kiro loads that directory natively; claude and codex do not, so without this section a
    repository's committed conventions steer only one of the three harnesses. Listed rather
    than inlined: the files stay the single source of truth and the budget stays intact.
    Sorted for a deterministic render, capped at :data:`MAX_STEERING_FILES`.
    """
    root = workspace if workspace is not None else DEFAULT_WORKSPACE
    try:
        files = sorted(path.name for path in (root / ".kiro" / "steering").glob("*.md"))
    except OSError:
        # Same stance as steering_files: an unreadable workspace is the runner's problem, and
        # this section is an enhancement, never a reason to fail the render.
        return ""
    if not files:
        return ""
    listing = "\n".join(f"- `.kiro/steering/{name}`" for name in files[:MAX_STEERING_FILES])
    return (
        "\n## Project steering\n\n"
        "Read these before starting; they are this repository's conventions.\n\n"
        f"{listing}\n"
    )


def _prompt_excerpt(prompt: str) -> str:
    collapsed = prompt.strip()
    if len(collapsed) <= PROMPT_EXCERPT_CHARS:
        return collapsed
    return (
        collapsed[:PROMPT_EXCERPT_CHARS].rstrip()
        + "\n\n_(Prompt truncated for this steering file; the full prompt was given to the"
        " harness directly.)_"
    )


def steering_files(job: JobSpec, workspace: Path | None = None) -> dict[str, str]:
    """The steering files to materialise in the workspace, keyed by workspace-relative path.

    Returns ``{}`` when the repository already ships its own ``AGENTS.md``: a hand-written
    steering file is a deliberate statement by the repository's owners and overwriting it would
    silently change how every future job behaves. In that case the harness still gets the
    prompt and spec path on argv, so nothing is lost but the generated preamble.
    """
    root = workspace if workspace is not None else DEFAULT_WORKSPACE
    try:
        if (root / AGENTS_MD_FILENAME).exists():
            return {}
    except OSError:
        # An unreadable workspace is the runner's problem, not ours; generating the file is the
        # safe default because writing it will fail loudly there if the path is really broken.
        pass
    return {AGENTS_MD_FILENAME: render_agents_md(job, workspace=root)}


def _build_registry() -> dict[str, type[HarnessAdapter]]:
    """Import the concrete adapters once, after the shared helpers above are defined.

    The adapters import those helpers from this module, so the import must happen here rather
    than at the top of the file: by the time this function runs, ``harness`` is far enough
    initialised for ``from harness import render_agents_md`` to resolve.
    """
    from harness.claude import ClaudeAdapter
    from harness.codex import CodexAdapter
    from harness.kiro import KiroAdapter

    return {cls.name: cls for cls in (ClaudeAdapter, CodexAdapter, KiroAdapter)}


#: Every harness this image knows how to run, keyed by the ``harness`` field of a JobSpec.
ADAPTERS: dict[str, type[HarnessAdapter]] = _build_registry()


def get_adapter(name: str) -> HarnessAdapter:
    """Instantiate the adapter for ``name``.

    Raises :class:`~harness.base.HarnessError` rather than ``KeyError`` so the container reports
    an unknown harness as the configuration fault it is — a mismatch between the image's
    ``FORGE_HARNESS`` and the job's ``harness`` is not retryable anywhere.
    """
    adapter_cls = ADAPTERS.get(name)
    if adapter_cls is None:
        known = ", ".join(sorted(ADAPTERS))
        raise HarnessError(f"unknown harness {name!r}; this image supports: {known}")
    return adapter_cls()
