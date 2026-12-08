# SPDX-License-Identifier: MIT-0
"""Codex CLI adapter — headless `codex exec` with the sandbox set to workspace-write.

COST: Codex reports **tokens only, never a USD figure**. ``Usage.cost_usd`` is therefore always
``"0"`` from this adapter, and per-job spend has to be priced downstream from the token counts
and the model id (both are on the job record). Treating a zero here as "this job was free"
would understate Codex spend to nothing; the dashboard must price it or label it unpriced.

Flag choices worth knowing before editing :meth:`build_command`:

- ``--full-auto`` has been **removed** and ``--ask-for-approval untrusted`` **retired**. Either
  one makes the CLI exit on an argument error, so a well-meaning "restore the old flag" change
  breaks every job. ``--sandbox workspace-write`` plus ``--ask-for-approval never`` is the
  current spelling of the same intent.
- ``--skip-git-repo-check`` is required because the runner clones into a fresh workdir and
  ``codex exec`` otherwise refuses to run outside a repo it recognises.
- ``--output-last-message`` writes the agent's closing message to a file. It is written outside
  both the workspace (so it can never be committed) and the checkpointed state dir (so it never
  bloats the S3 session tarball).

Exit codes are **not documented** for ``codex exec``, so exit 0 is treated as necessary but not
sufficient; :meth:`run_succeeded` gates on the terminal event as well.
"""

from __future__ import annotations

import subprocess  # nosec B404
from pathlib import Path
from typing import Any

from forge.models import EventType, HarnessEvent, JobSpec, Usage

from harness import (
    AGENTS_MD_FILENAME,
    PREFLIGHT_TIMEOUT_SEC,
    as_int,
    probe_version,
    resolve_model,
    safe_json_object,
    steering_files,
)
from harness.base import HarnessAdapter, PreflightResult

BINARY = "codex"

#: Absolute path, pointed at by ``CODEX_HOME``, checkpointed to S3 between jobs.
STATE_DIR = "/state/codex"

# MCP: nothing on this argv. Codex discovers MCP servers from ``CODEX_HOME/config.toml``, which
# the image bakes from ``container/config/codex-config.toml`` — its ``[mcp_servers.aws_docs]``
# block is the docs-only AWS-documentation server (no AWS credentials, ADR-0007), marked
# ``required = false`` so a broken docs server degrades a job rather than blocking it.

#: Secrets Manager key (docs/CONTRACT.md §4.4) and the env var ``codex exec`` actually reads.
#: They differ: ``CODEX_API_KEY`` is read directly by ``codex exec``, whereas ``OPENAI_API_KEY``
#: only works after an interactive ``codex login --with-api-key`` pipe, which a container
#: cannot do. The contract names the secret key, so the mapping lives here.
SECRET_KEY = "OPENAI_API_KEY"  # nosec B105 - an env var NAME, not a value
API_KEY_ENV = "CODEX_API_KEY"

#: Deliberately neither inside the workspace nor inside ``CODEX_HOME``; see module docstring.
LAST_MESSAGE_DIR = Path("/tmp")  # nosec B108 - fixed state dir on the container volume, single-tenant microVM

#: Item types that represent the agent acting on the world, as opposed to narrating.
TOOL_ITEM_TYPES = frozenset({"command_execution", "mcp_tool_call", "file_change"})


def last_message_path(job: JobSpec) -> Path:
    """Where ``--output-last-message`` writes this job's closing message.

    Keyed by job id so two jobs sharing a container (sequentially) cannot read each other's.
    """
    return LAST_MESSAGE_DIR / f"codex-last-message-{job.job_id}.txt"


class CodexAdapter(HarnessAdapter):
    """Codex CLI. Authenticates with an API key from Secrets Manager."""

    name = "codex"
    state_subdir = STATE_DIR
    # Codex reads AGENTS.md natively; this is the filename the other two adapters conform to.
    instruction_filename = AGENTS_MD_FILENAME

    binary = BINARY

    def preflight(self) -> PreflightResult:
        # The program name is a LITERAL here on purpose: each adapter owns its binary, and a
        # literal argv head is auditable at a glance. probe_version interprets the outcome.
        return probe_version(
            self.binary,
            lambda: subprocess.run(  # noqa: S603, S607 - literal argv, no shell  # nosec B603 B607
                ["codex", "--version"],
                capture_output=True,
                text=True,
                timeout=PREFLIGHT_TIMEOUT_SEC,
                check=False,
            ),
        )

    def spawn(
        self,
        job: JobSpec,
        workdir: Path,
        *,
        env: dict[str, str],
        resume_id: str | None,
        prior_session_cost_usd: float = 0.0,
    ) -> subprocess.Popen[str]:
        """Start the CLI with its literal program name at argv[0] (see base.spawn)."""
        _, *args = self.build_command(
            job, workdir, resume_id=resume_id, prior_session_cost_usd=prior_session_cost_usd
        )
        return subprocess.Popen(  # noqa: S603, S607 - literal argv head, no shell  # nosec B603 B607
            ["codex", *args],
            cwd=str(workdir),
            env=env,
            # codex prints "Reading additional input from stdin..." and reads it when stdin is
            # anything but closed; an inherited pipe would block the run before the first turn.
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

    def credentials_env(self, secrets: dict[str, str]) -> dict[str, str]:
        """``CODEX_HOME`` plus the API key, if the secret carries one.

        A missing key yields an env *without* ``CODEX_API_KEY`` rather than an exception: the
        runner reports "harness secret is empty" from one place for all harnesses, and raising
        here risks a future maintainer putting the key in the message to make it debuggable.
        The value is only ever copied into the returned mapping — never formatted, logged, or
        compared in a way that could surface it.
        """
        env = {"CODEX_HOME": STATE_DIR}
        api_key = secrets.get(SECRET_KEY)
        if api_key:
            env[API_KEY_ENV] = api_key
        return env

    def runtime_env(self, job: JobSpec) -> dict[str, str]:
        """No per-job environment: the model and sandbox are both passed on argv."""
        return {}

    def build_command(
        self,
        job: JobSpec,
        workdir: Path,
        *,
        resume_id: str | None,
        prior_session_cost_usd: float = 0.0,
    ) -> list[str]:
        """argv for one unattended run, resuming ``resume_id`` when given.

        ``resume`` is a positional subcommand of ``exec``, so it has to come before the flags.

        BUDGET: ``job.max_budget_usd`` is deliberately NOT translated into anything here. The
        Codex CLI exposes no spend-cap flag, so a USD budget is unenforceable for this harness
        (docs/CONTRACT.md §4.1) — ``maxDurationSec`` remains its only cap, and the field is
        advisory metadata rather than a control.
        """
        # `--ask-for-approval` is a GLOBAL flag and must precede the subcommand: codex-cli
        # 0.167 (fetched 2026-11-16 from releases/latest) removed it from `exec`'s own option
        # set and rejects it there with "unexpected argument". `--sandbox` stayed on `exec`.
        # never: edits inside the workdir are automatic, everything else is refused outright
        # rather than queued for an approval nobody will answer.
        argv = [self.binary, "--ask-for-approval", "never", "exec"]
        if resume_id:
            argv += ["resume", resume_id]
        model = resolve_model(job)
        if model:
            argv += ["--model", model]
        argv += [
            "--sandbox",
            "workspace-write",
            "--skip-git-repo-check",
            "--cd",
            str(workdir),
            "--json",
            "--output-last-message",
            str(last_message_path(job)),
        ]
        # Prompt last, as its own argv element: never interpolated into a shell string.
        argv.append(job.prompt)
        return argv

    def parse_event(self, line: str) -> HarnessEvent | None:
        """Map one ``--json`` line to a normalised event.

        ``agent_message``, ``reasoning``, ``web_search``, and plan-update items return ``None``.
        The agent's prose is already captured in full by ``harness.jsonl`` and its closing
        message by ``--output-last-message``, so echoing it into the event log would bury the
        few events an operator actually scans for.
        """
        try:
            return self._parse(line)
        # Total by design: a malformed line must never end a job that may be an hour in.
        except Exception:
            return None

    def _parse(self, line: str) -> HarnessEvent | None:
        event = safe_json_object(line)
        if event is None:
            return None
        kind = event.get("type")

        if kind == "thread.started":
            thread_id = event.get("thread_id")
            return HarnessEvent(
                type=EventType.HARNESS_STARTED,
                message=f"codex thread {thread_id or 'started'}",
                data={"threadId": thread_id},
            )
        # Only `item.completed` becomes a TOOL_USED: emitting on `item.started` as well would
        # double-count every tool call, and completion is where the outcome is known.
        if kind == "item.completed":
            return self._parse_item(event)
        if kind == "turn.completed":
            return self._parse_turn_completed(event)
        if kind in ("turn.failed", "error"):
            return HarnessEvent(
                type=EventType.ERROR,
                message=_error_message(event) or f"codex reported {kind}",
                data={"fatal": True, "kind": kind},
            )
        return None

    def _parse_item(self, event: dict[str, Any]) -> HarnessEvent | None:
        raw_item = event.get("item")
        item = raw_item if isinstance(raw_item, dict) else {}
        item_type = item.get("type")
        if item_type not in TOOL_ITEM_TYPES:
            return None
        return HarnessEvent(
            type=EventType.TOOL_USED,
            message=_item_summary(item_type, item),
            data={"itemType": item_type, "itemId": item.get("id")},
        )

    def _parse_turn_completed(self, event: dict[str, Any]) -> HarnessEvent:
        raw_usage = event.get("usage")
        usage = raw_usage if isinstance(raw_usage, dict) else {}
        return HarnessEvent(
            type=EventType.HARNESS_FINISHED,
            message="codex turn completed",
            data={
                "inputTokens": as_int(usage.get("input_tokens")),
                "cachedInputTokens": as_int(usage.get("cached_input_tokens")),
                "outputTokens": as_int(usage.get("output_tokens")),
                "reasoningOutputTokens": as_int(usage.get("reasoning_output_tokens")),
            },
        )

    def extract_usage(self, lines: list[str]) -> Usage:
        """Sum the per-turn token counts from every ``turn.completed``.

        Two modelling decisions, both deliberate:

        * ``cached_input_tokens`` and ``reasoning_output_tokens`` are *not* added on. Following
          the OpenAI convention they are subsets of ``input_tokens`` and ``output_tokens``, so
          adding them would double-count. If a future Codex release reports them as disjoint,
          these totals understate rather than inflate — the safer direction for a cost figure.
        * Totals are summed rather than taken from the last turn, because ``codex exec resume``
          can produce several turns in one run. Input tokens then include re-sent context,
          which is what the provider bills for anyway.

        ``cost_usd`` stays ``"0"``: Codex reports no USD. See the module docstring.
        """
        input_tokens = 0
        output_tokens = 0
        for line in lines:
            event = safe_json_object(line)
            if event is None or event.get("type") != "turn.completed":
                continue
            raw_usage = event.get("usage")
            usage = raw_usage if isinstance(raw_usage, dict) else {}
            input_tokens += as_int(usage.get("input_tokens"))
            output_tokens += as_int(usage.get("output_tokens"))
        return Usage(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            # Not a real zero: Codex reports no cost, and this must be priced downstream from
            # the token counts above and the model id on the job record.
            cost_usd="0",
            # Codex reports no duration either; the runner measures wall clock itself.
            duration_sec=0,
        )

    def session_id_from_output(self, lines: list[str]) -> str | None:
        """The thread id, for ``codex exec resume``.

        Taken from the last ``thread.started`` seen, so a resumed run checkpoints under the
        thread it actually continued rather than the one it was asked to continue.
        """
        for line in reversed(lines):
            event = safe_json_object(line)
            if event is None or event.get("type") != "thread.started":
                continue
            thread_id = event.get("thread_id")
            if isinstance(thread_id, str) and thread_id:
                return thread_id
        return None

    def instruction_files(self, job: JobSpec, *, workspace: Path | None = None) -> dict[str, str]:
        """Just ``AGENTS.md`` — the file Codex reads natively."""
        return steering_files(job, workspace)

    def exit_code_is_success(self, code: int) -> bool:
        """Exit 0 only, and only as a precondition.

        ``codex exec`` publishes no exit-code table, so this cannot be the whole verdict:
        :meth:`run_succeeded` additionally requires the stream to have reached a completed turn.
        """
        return code == 0

    def run_succeeded(self, exit_code: int, lines: list[str]) -> bool:
        """Exit 0 **and** a ``turn.completed`` **and** no ``turn.failed``/``error`` anywhere.

        Event-based gating rather than exit-code-based because an undocumented exit code could
        change meaning between releases, while the event vocabulary is what the ``--json``
        contract actually promises. Requiring a completed turn also catches the case that worries
        us most: a process killed mid-stream that happens to exit 0.
        """
        if not self.exit_code_is_success(exit_code):
            return False
        completed = False
        for line in lines:
            event = safe_json_object(line)
            if event is None:
                continue
            kind = event.get("type")
            if kind in ("turn.failed", "error"):
                return False
            if kind == "turn.completed":
                completed = True
        return completed

    def exit_code_detail(self, code: int) -> str:
        """A human-readable reason for an exit code.

        Intentionally vague for nonzero codes: ``codex exec`` documents none, and inventing a
        meaning here would send operators chasing the wrong cause. The stream is the evidence.
        """
        if code == 0:
            return "codex exited cleanly"
        return (
            f"codex exited {code}; codex exec does not document its exit codes, so check "
            "harness.jsonl for a turn.failed or error event"
        )


def _item_summary(item_type: str, item: dict[str, Any]) -> str:
    """A one-line description of a tool item, preferring whichever field the item carries."""
    for key in ("command", "tool", "name", "path", "server"):
        value = item.get(key)
        if isinstance(value, str) and value:
            return f"{item_type}: {value}"
    return item_type


def _error_message(event: dict[str, Any]) -> str:
    """Best-effort human message from a failure event, whichever shape it arrived in."""
    for key in ("message", "error", "reason", "detail"):
        value = event.get(key)
        if isinstance(value, str) and value:
            return value
        if isinstance(value, dict):
            nested = value.get("message")
            if isinstance(nested, str) and nested:
                return nested
    return ""
