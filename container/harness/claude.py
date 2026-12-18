# SPDX-License-Identifier: MIT-0
"""Claude Code adapter — headless `claude -p` driving Bedrock with the runtime's IAM role.

Three things about this harness drive the shape of this module:

1. **Permission mode is load-bearing, not cosmetic.** Since v2.1.302 a `-p` run started with no
   explicit permission mode begins in Manual mode and *silently denies* every tool call: the
   process exits 0, the stream looks healthy, and nothing was edited. `--permission-mode
   acceptEdits` plus `--permission-prompts none` are therefore mandatory, not tuning knobs. We
   stop short of `--dangerously-skip-permissions` because the container plus its scoped IAM role
   is the isolation boundary (ADR-0002); `acceptEdits` auto-approves file edits, and an explicit
   `--allowedTools Bash,WebFetch,mcp__aws_docs` grants the rest — without it those tools were
   silently denied under `--permission-prompts none`, so agents could neither run tests nor use
   the baked docs MCP (found by the first real audit job, 2026-10-28). `--bare` is likewise not
   passed, because it would skip the `AGENTS.md` this platform generates to steer the run.
   Review jobs add `--setting-sources user` so the PR under review cannot configure its
   reviewer through `.claude/` settings (see :meth:`build_command`).
2. **We choose the session id.** `--session-id <uuid>` accepts a caller-supplied UUID, so the
   id is derived deterministically from `job_id`. That makes the S3 session checkpoint key and
   the harness's own session id the same value, so a resume never has to discover one from the
   other, and a crashed job's state is still addressable.
3. **Only the final `result` line can be trusted for accounting.** Per-step `output_tokens` on
   assistant messages is a placeholder the CLI fills in later. See :meth:`extract_usage`.

State lives in `/state/claude` via `CLAUDE_CONFIG_DIR` rather than `~/.claude` so the
checkpointed directory is an explicit, predictable path on a writable volume instead of
whatever `$HOME` resolves to for the image's non-root user (docs/CONTRACT.md §4.4, ADR-0003).
"""

from __future__ import annotations

import os
import re
import subprocess  # nosec B404
import uuid
from pathlib import Path
from typing import Any

from forge.models import EventType, HarnessEvent, JobSpec, Usage

from harness import (
    AGENTS_MD_FILENAME,
    PREFLIGHT_TIMEOUT_SEC,
    as_int,
    cost_string,
    probe_version,
    resolve_model,
    safe_json_object,
    steering_files,
)
from harness.base import HarnessAdapter, PreflightResult

BINARY = "claude"

#: Absolute path, pointed at by ``CLAUDE_CONFIG_DIR``, checkpointed to S3 between jobs.
STATE_DIR = "/state/claude"

#: The docs-only MCP config baked into the image (Dockerfile.claude). It names the
#: AWS-documentation server installed in ``/app/.venv`` — documentation lookup only, no AWS
#: credentials (ADR-0007). Under ``/etc/forge`` so it is neither committable from the workspace
#: nor writable by the non-root ``forge`` user; a test asserts no MCP flag points elsewhere.
MCP_CONFIG_PATH = "/etc/forge/mcp-aws-docs.json"

#: The CLI validates ``CLAUDE_CODE_PROJECT_DIR_NAME`` itself and *ignores* an invalid value,
#: which would scatter session state across paths derived from the clone directory and quietly
#: break resume. Validated at import so a future edit fails the image build, not a job.
_PROJECT_DIR_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

#: Runaway-loop backstop. Wall clock is bounded separately by ``maxDurationSec``, but a harness
#: stuck in a two-turn edit/revert cycle burns the whole budget without that being visible, so a
#: turn ceiling is the cheaper signal. Overridable per job via ``env.FORGE_MAX_TURNS``.
DEFAULT_MAX_TURNS = 200

#: Fixed namespace for ``uuid5(job_id)``. Changing this value orphans every existing session
#: checkpoint in S3, because the derived session id would no longer match the stored one.
SESSION_NAMESPACE = uuid.UUID("3f2a9c6e-5b1d-4f7a-8c0e-9d6b2a4f1e73")

#: SIGTERM. AgentCore sends it when a session is stopped (cancellation, or the 8 h lifetime
#: ceiling), so this is a cancellation/timeout signal rather than a harness fault.
EXIT_SIGTERM = 143


def _validated_project_dir_name(value: str) -> str:
    if not _PROJECT_DIR_RE.fullmatch(value):
        raise ValueError(
            "CLAUDE_CODE_PROJECT_DIR_NAME must be 1-64 characters of [A-Za-z0-9_-]; "
            "an invalid value is silently ignored by the CLI"
        )
    return value


#: Names the per-project subdirectory inside the config dir. Pinning it means the checkpoint
#: layout does not change when the clone path does. Requires CLAUDE_CONFIG_DIR to be set too.
PROJECT_DIR_NAME = _validated_project_dir_name("work")


def session_uuid(job_id: str) -> str:
    """The session id this job runs under — a pure function of ``job_id``.

    Deterministic rather than random so the checkpoint key, the resume argument, and the id in
    the harness's own output are all the same string without anyone having to persist a mapping.
    """
    return str(uuid.uuid5(SESSION_NAMESPACE, job_id))


class ClaudeAdapter(HarnessAdapter):
    """Claude Code via Amazon Bedrock. Authenticates with the runtime's IAM role, no API key."""

    name = "claude"
    state_subdir = STATE_DIR
    # The final `result` line's total_cost_usd is cumulative for the whole resumed session, and
    # --max-budget-usd enforces against that same counter: a four-job resumed session's per-job
    # reports summed to $11.57 against $4.53 actually spent (found 2026-10-28). The runner
    # subtracts the prior cumulative on the way out and this adapter adds it to the cap on the
    # way in (see build_command).
    cost_is_session_cumulative = True
    # Not ``CLAUDE.md``: Claude Code reads ``AGENTS.md`` too, and using the portable filename is
    # what lets the same repository steer Codex and Kiro unchanged.
    instruction_filename = AGENTS_MD_FILENAME

    binary = BINARY

    def preflight(self) -> PreflightResult:
        # The program name is a LITERAL here on purpose: each adapter owns its binary, and a
        # literal argv head is auditable at a glance. probe_version interprets the outcome.
        return probe_version(
            self.binary,
            lambda: subprocess.run(  # noqa: S603, S607 - literal argv, no shell  # nosec B603 B607
                ["claude", "--version"],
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
            ["claude", *args],
            cwd=str(workdir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

    def credentials_env(self, secrets: dict[str, str]) -> dict[str, str]:
        """Bedrock-mode environment. ``secrets`` is empty by contract §4.4 and is ignored.

        Ignored rather than merged on purpose: if an API key ever did land in this harness's
        secret by mistake, forwarding it would route prompts to the Anthropic API instead of to
        Bedrock under the job's audited role. Nothing from ``secrets`` reaches the returned
        mapping, so nothing from it can reach a log line or an exception message either.
        """
        env = {
            "CLAUDE_CODE_USE_BEDROCK": "1",
            "CLAUDE_CONFIG_DIR": STATE_DIR,
            "CLAUDE_CODE_PROJECT_DIR_NAME": PROJECT_DIR_NAME,
            # An unattended run must never spend its budget self-updating, and an update would
            # also invalidate the CLI behaviour this adapter is pinned against.
            "DISABLE_UPDATES": "1",
        }
        region = os.environ.get("AWS_REGION", "")
        if region:
            env["AWS_REGION"] = region
        return env

    def runtime_env(self, job: JobSpec) -> dict[str, str]:
        """Per-job environment, merged over :meth:`credentials_env` by the runner.

        In Bedrock mode the CLI reads the model from ``ANTHROPIC_MODEL`` as well as ``--model``;
        setting both keeps subagent spawns, which do not inherit argv, on the same model.
        """
        model = resolve_model(job)
        return {"ANTHROPIC_MODEL": model} if model else {}

    def build_command(
        self,
        job: JobSpec,
        workdir: Path,
        *,
        resume_id: str | None,
        prior_session_cost_usd: float = 0.0,
    ) -> list[str]:
        """argv for one unattended run.

        ``workdir`` itself does not appear in the result: Claude Code has no ``--cd`` and
        operates on the process cwd, so the runner launches this argv with ``cwd=workdir``.
        It is only probed for ``AGENTS.md``, whose path is passed *relative* for that reason.
        """
        argv = [
            self.binary,
            # The prompt is its own argv element and is never interpolated into a shell string.
            "-p",
            job.prompt,
            "--output-format",
            "stream-json",
            # stream-json without --verbose emits only the final result line, which would make
            # progress events impossible.
            "--verbose",
        ]
        model = resolve_model(job)
        if model:
            argv += ["--model", model]
        argv += [
            # Both of these are mandatory; see the module docstring. Without them the run
            # reports success having silently denied every tool call.
            "--permission-mode",
            "acceptEdits",
            "--permission-prompts",
            "none",
            # acceptEdits auto-approves FILE EDITS only. Everything else — Bash (pytest,
            # cdk synth), WebFetch, and the aws_docs MCP tools this image bakes in — was
            # silently DENIED under `--permission-prompts none`, which gutted two platform
            # promises on this harness: "agents run your test suite" and "agents consult live
            # AWS docs" (found by the first real audit job, 2026-10-28; every lookup came back
            # "not determined"). The explicit allow restores parity with the other harnesses
            # (Kiro runs --trust-all-tools, Codex workspace-write). Granting full Bash is safe
            # under ADR-0005: the container + scoped IAM role is the boundary. The git token
            # *variable* is withheld from the harness environment, which closes the casual push
            # path — but it is not a hard boundary: a harness can still reach the git secret
            # through the runtime role's own credentials (ADR-0009, tracked for the token-broker
            # fix). Publishing stays the platform's job regardless.
            "--allowedTools",
            "Bash,WebFetch,mcp__aws_docs",
            "--max-turns",
            str(_resolve_max_turns(job)),
            "--session-id",
            session_uuid(job.job_id),
            # Docs-only MCP tier (ADR-0007): AWS-documentation lookup from the config baked
            # into the image, so agents consult current APIs instead of training data.
            "--mcp-config",
            MCP_CONFIG_PATH,
            # Strict on purpose: without it the CLI would also load MCP config from the cloned
            # repository (.mcp.json). Project-scoped servers need an interactive trust approval
            # this unattended run can never give — they would be skipped or stall, never work —
            # so strictness forfeits no legitimate capability, while it does guarantee the
            # job's tool surface is exactly what the image bakes: deterministic across jobs,
            # auditable from this file, and never chosen by whatever repository was checked out.
            "--strict-mcp-config",
        ]
        if job.is_review:  # nosemgrep: is-function-without-parentheses
            # Review jobs only (CONTRACT §4.6): the checkout is the PR head, which the reviewed
            # change controls. Project and local settings (`.claude/settings.json`,
            # `.claude/settings.local.json`) can carry hooks, permission rules and env, so
            # loading them would let the PR under review reconfigure its own reviewer. `user`
            # keeps the image's own config under CLAUDE_CONFIG_DIR. The runner also deletes
            # those files from the review checkout; this flag is the second layer. Author jobs
            # keep the default sources: a repository's own Claude config is a feature there.
            argv += ["--setting-sources", "user"]
        if (workdir / self.instruction_filename).exists():
            # Steering is passed explicitly, never left to discovery. Transcript forensics on
            # job ac971b1e (2026-10-28, 501 records) found ZERO occurrences of any distinctive
            # string from the platform-generated AGENTS.md ("Testing your work", "Project
            # steering", ...): a `-p` run did not auto-load it — plausibly because the runner
            # lists it in .git/info/exclude, or because -p mode skips AGENTS.md discovery
            # outright. Kiro reads the file natively; this harness gets it appended to the
            # system prompt instead. The runner writes instruction files BEFORE building this
            # argv and launches it with cwd=workdir, so an existence check here is sound and
            # covers both the generated file and a repository's own tracked AGENTS.md, and the
            # relative path resolves inside the job's workspace.
            argv += ["--append-system-prompt-file", self.instruction_filename]
        if job.max_budget_usd is not None:
            # Enforced by the CLI itself: the run stops once total spend crosses the cap, and
            # the final `result` line reports subtype `error_max_budget_usd` (docs/CONTRACT.md
            # §4.1). The CLI's counter is session-cumulative, so a resumed job's cap is offset
            # by the session's prior spend — otherwise the chain would hit the cap after a few
            # rounds regardless of what each round cost (found 2026-10-28). Formatted as a
            # plain decimal string — an f-string `:.2f` can never produce the scientific
            # notation that `str(float)` would emit for tiny values.
            cap = job.max_budget_usd
            if resume_id and prior_session_cost_usd > 0:
                cap += prior_session_cost_usd
            argv += ["--max-budget-usd", f"{cap:.2f}"]
        if resume_id:
            # `--fork-session` is mandatory here: Claude Code refuses `--session-id` combined
            # with `--resume` without it ("Error: --session-id can only be used with --continue
            # or --resume if --fork-session is also specified" — found by the first real resume
            # job, 2026-10-26). Forking is also exactly our model: continue the restored
            # conversation under THIS job's deterministic session id, leaving the prior job's
            # transcript untouched in its own checkpoint.
            argv += ["--resume", resume_id, "--fork-session"]
        return argv

    def parse_event(self, line: str) -> HarnessEvent | None:
        """Map one stream-json line to a normalised event.

        Text-only assistant turns, tool results (``user``), and ``stream_event`` deltas return
        ``None``: they are the bulk of the stream, the full transcript is already persisted to
        ``harness.jsonl`` in S3, and mirroring them into DynamoDB would turn a progress log into
        a transcript nobody can page through.
        """
        try:
            return self._parse(line)
        # Total by design: parse_event runs once per output line of an hours-long job, and no
        # malformed line is worth failing that job over.
        except Exception:
            return None

    def _parse(self, line: str) -> HarnessEvent | None:
        event = safe_json_object(line)
        if event is None:
            return None
        kind = event.get("type")

        if kind == "system":
            return self._parse_system(event)
        if kind == "assistant":
            return self._parse_assistant(event)
        if kind == "permission_denied":
            return self._tool_denied(event)
        if kind == "result":
            return self._parse_result(event)
        return None

    def _parse_system(self, event: dict[str, Any]) -> HarnessEvent | None:
        subtype = event.get("subtype")
        if subtype == "init":
            tools = event.get("tools")
            return HarnessEvent(
                type=EventType.HARNESS_STARTED,
                message=f"claude session started on {event.get('model') or 'default model'}",
                data={
                    "model": event.get("model"),
                    "toolCount": len(tools) if isinstance(tools, list) else None,
                    # Surfaced because a failed MCP server otherwise degrades the run silently.
                    "mcpServerErrors": event.get("mcp_server_errors") or [],
                    "sessionId": event.get("session_id"),
                },
            )
        if subtype == "api_retry":
            # A liveness signal, not a failure: the CLI is backing off and will continue.
            return HarnessEvent(
                type=EventType.HEARTBEAT,
                message="claude is retrying a throttled or failed API call",
                data={"subtype": subtype},
            )
        if subtype == "permission_denied":
            return self._tool_denied(event)
        return None

    @staticmethod
    def _tool_denied(event: dict[str, Any]) -> HarnessEvent:
        """A tool call the CLI's own permission layer refused.

        TOOL_DENIED, not ERROR: the harness carries on and the final ``result`` decides the
        outcome, so the job may still succeed. It is surfaced because a denial is nearly always
        a misconfiguration of this adapter's ``--allowedTools`` that we want to see (the first
        real audit job lost every docs lookup to exactly that, 2026-10-28). Handled for both
        observed stream shapes — a top-level ``permission_denied`` line and a ``system`` line
        with that subtype — because the CLI has moved messages under ``system`` before.
        """
        return HarnessEvent(
            type=EventType.TOOL_DENIED,
            message=f"permission denied for {event.get('tool_name') or 'a tool call'}",
            data={"fatal": False, "toolName": event.get("tool_name")},
        )

    def _parse_assistant(self, event: dict[str, Any]) -> HarnessEvent | None:
        message = event.get("message")
        blocks = message.get("content") if isinstance(message, dict) else None
        if not isinstance(blocks, list):
            return None
        calls = [
            block
            for block in blocks
            if isinstance(block, dict)
            and block.get("type") == "tool_use"
            and isinstance(block.get("name"), str)
            and block["name"]
        ]
        if not calls:
            return None
        named = [block["name"] for block in calls]
        data: dict[str, Any] = {
            "tools": named,
            # Set when this turn belongs to a subagent, which is the only way to tell
            # subagent activity apart from the main loop's.
            "parentToolUseId": event.get("parent_tool_use_id"),
        }
        # The first call's salient input, truncated (CONTRACT §2.3): enough for
        # `forge logs --verbose` to say WHICH command or file, without mirroring prompts
        # or file contents into DynamoDB.
        tool_input = _salient_tool_input(calls[0].get("input"))
        if tool_input:
            data["toolInput"] = tool_input
        return HarnessEvent(type=EventType.TOOL_USED, message=", ".join(named), data=data)

    def _parse_result(self, event: dict[str, Any]) -> HarnessEvent:
        """The final line. Reported as HARNESS_FINISHED even when the run failed.

        The runner, not the parser, decides the job's status: it also holds the exit code, and a
        failed harness run is still a *finished* harness run as far as the event log is
        concerned. ``isError`` and ``subtype`` carry the verdict.
        """
        subtype = event.get("subtype")
        data: dict[str, Any] = {
            "subtype": subtype,
            "isError": bool(event.get("is_error")),
            "numTurns": event.get("num_turns"),
            "sessionId": event.get("session_id"),
            "durationMs": event.get("duration_ms"),
            "totalCostUsd": event.get("total_cost_usd"),
        }
        denials = _denial_summary(event.get("permission_denials"))
        if denials is not None:
            # The count plus deduped tool names, not the raw list: each raw entry carries the
            # full tool_input, which can be kilobytes of prompt-adjacent content per denial.
            data["permissionDenials"] = denials
        return HarnessEvent(
            type=EventType.HARNESS_FINISHED,
            message=str(event.get("result") or f"claude finished ({subtype})"),
            data=data,
        )

    def extract_usage(self, lines: list[str]) -> Usage:
        """Token and cost totals, read only from the final ``result`` line.

        Per-step ``output_tokens`` on assistant messages is a placeholder, so summing the stream
        produces a number that looks plausible and is wrong. Two further asymmetries worth
        knowing: ``usage`` counts the main loop only while ``total_cost_usd`` and ``modelUsage``
        include subagents, and Anthropic's ``input_tokens`` *excludes* cache reads and writes —
        so those are added in here to make ``input_tokens`` mean "tokens the model consumed".
        """
        result = self._final_result(lines)
        if result is None:
            return Usage()
        raw = result.get("usage")
        usage = raw if isinstance(raw, dict) else {}
        return Usage(
            input_tokens=(
                as_int(usage.get("input_tokens"))
                + as_int(usage.get("cache_read_input_tokens"))
                + as_int(usage.get("cache_creation_input_tokens"))
            ),
            output_tokens=as_int(usage.get("output_tokens")),
            # Also broken out on their own: cache reads are billed at a fraction of fresh input
            # and cache writes at a premium over it, so the two slices are what explain a cheap
            # bill (big reads) or a surprisingly dear one (big writes nothing reused).
            cache_read_input_tokens=as_int(usage.get("cache_read_input_tokens")),
            cache_creation_input_tokens=as_int(usage.get("cache_creation_input_tokens")),
            cost_usd=cost_string(result.get("total_cost_usd")),
            duration_sec=as_int(result.get("duration_ms")) // 1000,
        )

    def session_id_from_output(self, lines: list[str]) -> str | None:
        """The session id to checkpoint and later resume with.

        Read back from the output rather than recomputed from ``job_id`` so a CLI that ignored
        or replaced our ``--session-id`` cannot leave us checkpointing under a dead id. Falls
        back to the ``init`` line because a job killed mid-run never emits a ``result``.
        """
        for finder in (self._final_result, self._init_event):
            event = finder(lines)
            if event is None:
                continue
            session_id = event.get("session_id")
            if isinstance(session_id, str) and session_id:
                return session_id
        return None

    def instruction_files(self, job: JobSpec, *, workspace: Path | None = None) -> dict[str, str]:
        """Just ``AGENTS.md``.

        No ``CLAUDE.md`` is generated: Claude Code reads ``AGENTS.md``, so emitting both would
        create two sources of steering truth that drift apart.
        """
        return steering_files(job, workspace)

    def exit_code_is_success(self, code: int) -> bool:
        """Exit 0 only — necessary but not sufficient; see :meth:`run_succeeded`.

        Exit 143 is SIGTERM, meaning the session was stopped (cancel, or the AgentCore lifetime
        ceiling) rather than that the task failed. Still not success: the runner maps it to
        CANCELLED/TIMED_OUT from the job record rather than to FAILED.
        """
        return code == 0

    def run_succeeded(self, exit_code: int, lines: list[str]) -> bool:
        """Whether the task actually succeeded: exit 0 *and* a clean final ``result``.

        The exit code alone is not enough — a run that exhausted ``--max-turns`` or hit an API
        error still exits 0, with the failure recorded only in the ``result`` line.
        """
        if not self.exit_code_is_success(exit_code):
            return False
        result = self._final_result(lines)
        if result is None:
            return False
        return result.get("subtype") == "success" and not result.get("is_error")

    def exit_code_detail(self, code: int) -> str:
        """A human-readable reason for an exit code, for the job record's error message."""
        if code == 0:
            return "claude exited cleanly"
        if code == EXIT_SIGTERM:
            return "claude was terminated by SIGTERM (session stopped or duration ceiling hit)"
        return f"claude exited {code}"

    @staticmethod
    def _final_result(lines: list[str]) -> dict[str, Any] | None:
        # Scan backwards: `result` is the last line, and a resumed or retried stream can hold
        # more than one, of which the last is the live one.
        for line in reversed(lines):
            event = safe_json_object(line)
            if event is not None and event.get("type") == "result":
                return event
        return None

    @staticmethod
    def _init_event(lines: list[str]) -> dict[str, Any] | None:
        for line in lines:
            event = safe_json_object(line)
            if event is None or event.get("type") != "system":
                continue
            if event.get("subtype") == "init":
                return event
        return None


#: How many distinct denied tool names HARNESS_FINISHED carries. The count is always exact;
#: the name list is orientation, and ten is plenty to spot the misconfigured grant.
MAX_DENIED_TOOL_NAMES = 10

#: Ceiling on the TOOL_USED input excerpt (CONTRACT §2.3).
TOOL_INPUT_EXCERPT_CHARS = 160

#: Input fields worth excerpting, most identifying first. Deliberately short: `prompt`-like
#: fields are excluded because they can carry whole documents.
_SALIENT_INPUT_FIELDS = ("command", "file_path", "path", "url", "pattern", "query")


def _salient_tool_input(tool_input: Any) -> str:
    """The first identifying field of a tool call's input, truncated for the event log."""
    if not isinstance(tool_input, dict):
        return ""
    for field in _SALIENT_INPUT_FIELDS:
        value = tool_input.get(field)
        if isinstance(value, str) and value.strip():
            excerpt = value.strip()
            if len(excerpt) > TOOL_INPUT_EXCERPT_CHARS:
                excerpt = excerpt[: TOOL_INPUT_EXCERPT_CHARS - 1] + "…"
            return excerpt
    return ""


def _denial_summary(denials: Any) -> dict[str, Any] | None:
    """Condense the final result line's ``permission_denials`` list, or ``None`` when empty.

    Each entry is documented as an object carrying ``tool_name`` (plus the full ``tool_input``),
    but a bare string is tolerated too — this reads a stream we do not control, and a shape
    surprise must cost detail, never the HARNESS_FINISHED event.
    """
    if not isinstance(denials, list) or not denials:
        return None
    names: list[str] = []
    for entry in denials:
        name = entry.get("tool_name") if isinstance(entry, dict) else entry
        if isinstance(name, str) and name and name not in names:
            names.append(name)
    return {"count": len(denials), "tools": names[:MAX_DENIED_TOOL_NAMES]}


def _resolve_max_turns(job: JobSpec) -> int:
    """The turn ceiling for this job, honouring ``env.FORGE_MAX_TURNS`` when it is sane.

    A malformed or non-positive override falls back to the default rather than failing the job:
    a typo in an optional tuning knob should not cost a submission.
    """
    try:
        override = int(job.env.get("FORGE_MAX_TURNS", ""))
    except (TypeError, ValueError):
        return DEFAULT_MAX_TURNS
    return override if override > 0 else DEFAULT_MAX_TURNS
