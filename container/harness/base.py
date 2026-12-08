# SPDX-License-Identifier: MIT-0
"""The harness abstraction — the seam that makes this platform harness-agnostic.

Each supported coding agent (Claude Code, Codex CLI, Kiro CLI) is a headless CLI that takes a
prompt, edits a workspace, and emits a stream of events. They differ in flag names, auth
mechanism, output schema, state directory, and which project instruction file they read. This
module normalises all five of those differences behind one interface so the rest of the
container — job lifecycle, git, S3 checkpointing, status reporting — is written once.

Adding a fourth harness means adding one module here and one CDK runtime instantiation
(ADR-0002). Nothing else in the system changes.
"""

from __future__ import annotations

import abc
import subprocess  # nosec B404
from dataclasses import dataclass
from pathlib import Path

from forge.models import HarnessEvent, JobSpec, Usage


@dataclass(frozen=True)
class PreflightResult:
    """Outcome of verifying the CLI is installed and runnable."""

    ok: bool
    version: str = ""
    detail: str = ""


class HarnessError(RuntimeError):
    """Raised when a harness is misconfigured or its CLI is unusable.

    Distinct from a harness *job* failure: this means the container itself cannot run the
    harness, which is an infrastructure fault worth retrying elsewhere, not a code-change
    failure.
    """

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


class HarnessAdapter(abc.ABC):
    """Interface every harness implementation satisfies (docs/CONTRACT.md §5)."""

    #: Stable identifier; matches the `--harness` CLI argument and the runtime name.
    name: str

    #: Absolute path the CLI keeps its own session state in, e.g. ``/state/claude``.
    #: Checkpointed to S3 after a job and restored before a ``--resume`` job, because the
    #: container filesystem does not survive the job (ADR-0003).
    #:
    #: Absolute rather than relative to ``$HOME`` deliberately: each harness is pointed here by
    #: an environment variable baked into its image (``CLAUDE_CONFIG_DIR`` / ``CODEX_HOME`` /
    #: ``KIRO_HOME``), and an explicit path on a known-writable volume beats whatever ``$HOME``
    #: resolves to for the image's non-root user.
    state_subdir: str

    #: Project instruction filename this harness reads natively, e.g. ``CLAUDE.md``.
    instruction_filename: str

    #: Program name the CLI is invoked as; :meth:`spawn` writes it LITERALLY at argv[0].
    binary: str

    #: Whether the cost this harness reports (and enforces a budget against) is cumulative for
    #: the whole resumed session rather than for the one run. True for Claude Code: its final
    #: ``result`` line's ``total_cost_usd`` includes every prior turn of a resumed session, so
    #: the runner must subtract the session's prior cumulative spend to get the job's own cost,
    #: and offset ``--max-budget-usd`` by the same amount (docs/CONTRACT.md §2.1, §4.1).
    cost_is_session_cumulative: bool = False

    @abc.abstractmethod
    def preflight(self) -> PreflightResult:
        """Verify the CLI exists and can report its version. Called once at container start.

        Runs at startup rather than per job so a broken image fails its health check instead of
        failing every job it accepts.
        """

    @abc.abstractmethod
    def credentials_env(self, secrets: dict[str, str]) -> dict[str, str]:
        """Environment variables that authenticate the CLI.

        ``secrets`` is the resolved contents of this harness's Secrets Manager secret (empty
        for a harness that authenticates with the runtime's IAM role). Implementations MUST NOT
        log, echo, or include these values in any returned message.
        """

    @abc.abstractmethod
    def build_command(
        self,
        job: JobSpec,
        workdir: Path,
        *,
        resume_id: str | None,
        prior_session_cost_usd: float = 0.0,
    ) -> list[str]:
        """argv for one non-interactive run that emits machine-readable events.

        Must be fully unattended: no prompt for tool approval, no TTY requirement, and output
        in whatever streaming JSON format :meth:`parse_event` understands.

        ``prior_session_cost_usd`` is the resumed session's cumulative spend before this job
        (0.0 for a fresh session). An adapter whose budget counter is session-cumulative
        (:attr:`cost_is_session_cumulative`) adds it to the job's cap so ``maxBudgetUsd``
        bounds this job's increment; other adapters ignore it.
        """

    @abc.abstractmethod
    def spawn(
        self,
        job: JobSpec,
        workdir: Path,
        *,
        env: dict[str, str],
        resume_id: str | None,
        prior_session_cost_usd: float = 0.0,
    ) -> subprocess.Popen[str]:
        """Start the harness process and hand the handle to the runner.

        The process is spawned HERE rather than in the runner so argv[0] can be the adapter's
        literal program name — each adapter knows its binary at author time, and a literal
        head is auditable at a glance in a way a passed-through list never is. Implementations
        build the remaining arguments with :meth:`build_command` and MUST start the process
        with: ``cwd=str(workdir)``, the given ``env``, ``stdout=subprocess.PIPE``,
        ``stderr=subprocess.STDOUT``, ``text=True``, ``bufsize=1`` — the runner's streaming
        loop, silence heartbeat, and timeout handling all assume exactly that shape.
        """

    @abc.abstractmethod
    def parse_event(self, line: str) -> HarnessEvent | None:
        """Map one line of CLI output to a normalised event; ``None`` to ignore the line.

        Implementations must tolerate partial, non-JSON, and interleaved lines — a harness
        under load may emit progress text alongside its JSON stream, and a parse failure must
        never abort the job.
        """

    @abc.abstractmethod
    def extract_usage(self, lines: list[str]) -> Usage:
        """Pull token and cost totals out of the harness's final output."""

    @abc.abstractmethod
    def session_id_from_output(self, lines: list[str]) -> str | None:
        """The harness's own session id, if it reports one, for later ``--resume``."""

    def instruction_files(
        self, job: JobSpec, *, workspace: Path | None = None
    ) -> dict[str, str]:
        """Files to materialise in the workspace so this harness picks up project steering.

        ``workspace`` is the cloned repository, needed so an implementation can decline to
        generate a file the repository already ships — an agent must never clobber the user's
        own ``AGENTS.md``.

        The default generates the harness's native instruction file from the repository's
        canonical steering documents, which is what lets ONE repository drive all three
        harnesses: a repo carrying ``.kiro/steering/`` gets an equivalent ``CLAUDE.md`` or
        ``AGENTS.md`` synthesised at job time rather than having to maintain three copies.

        Returns a mapping of workspace-relative path to content. Implementations may override
        to add harness-specific config (e.g. a settings file enabling non-interactive tools).
        """
        return {}

    def runtime_env(self, job: JobSpec) -> dict[str, str]:
        """Per-job environment variables, as distinct from credentials.

        Separate from :meth:`credentials_env` because some settings are derived from the job
        rather than from a secret — a per-job model override (``ANTHROPIC_MODEL``) or a
        harness-level timeout (``KIRO_HEADLESS_WORKFLOW_TIMEOUT_SECS``). The runner merges this
        over ``credentials_env``, so a job can never redirect authentication through it.
        """
        return {}

    def exit_code_is_success(self, code: int) -> bool:
        """Whether an exit code alone means the task succeeded. Overridable per harness."""
        return code == 0

    def run_succeeded(self, exit_code: int, lines: list[str]) -> bool:
        """Whether the run succeeded, considering both the exit code and the event stream.

        This, not :meth:`exit_code_is_success`, is what the runner asks. The distinction earns
        its keep because the three harnesses have very different exit-code maturity: Kiro
        documents 0/1/3/4, Claude Code documents 0/non-zero plus 143 on SIGTERM, and Codex
        documents essentially nothing. For a harness whose exit codes are unreliable, the only
        trustworthy signal is a terminal success event in its own output.
        """
        return self.exit_code_is_success(exit_code)

    def exit_code_detail(self, code: int) -> str:
        """Human-readable explanation of an exit code, for the job's recorded error message."""
        return "completed successfully" if code == 0 else f"exited {code}"
