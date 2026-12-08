# SPDX-License-Identifier: MIT-0
"""Kiro CLI adapter — headless `kiro-cli chat` in V3 mode.

**The event schema is characterised from a production transcript, no longer guessed.** This
module originally pattern-matched on plausible keys because no real output existed; the first
full production run (job 2703f417, 2026-10-26 — 103 stdout lines) replaced that guesswork.
Kiro v3 emits ACP (Agent Client Protocol) as JSONL: top-level ``{"type": ..., "data": {...}}``
where ``type`` is ``runStarted``, ``sessionUpdate``, or ``runFinished``, interleaved with
non-JSON ``[INFO] kas.server...`` log lines (14 of the 103), which the parser skips silently.
``sessionUpdate`` carries a ``data.update.sessionUpdate`` subtype, and the volume lives there:
51 of the 103 lines were ``agent_message_chunk`` (one token of the reply each — the full text
arrives again in ``runFinished.finalText``) and 23 were ``session_info_update`` (context
occupancy). Mapping those to events, even HEARTBEATs, floods the dashboard — the
pre-characterisation parser did exactly that. Unknown *subtypes* therefore return ``None``,
while an unknown *top-level* type earns one HEARTBEAT, because the top level is where a schema
change would announce itself. Re-read the stream in ``harness.jsonl`` after any Kiro CLI
upgrade and re-characterise against that transcript.

**The runner must consume the entire stdout stream.** Kiro CLI exits *nonzero* if stdout closes
before the run completes, so piping this process into anything that short-circuits (`head`, a
reader that stops at the first terminal-looking event, a bounded buffer that is not drained)
turns a successful job into a failed one. Read to EOF, then reap.

Other constraints encoded below:

- ``--output-format stream-json`` requires V2 or V3, so ``--v3`` is mandatory, not a preference.
- ``KIRO_HOME`` is *silently ignored* unless it is an absolute path that is neither a filesystem
  root, nor the home directory, nor an ancestor of home — a rejected value scatters state
  somewhere unpredictable and breaks resume without any error. Validated before use.
- ``--trust-all-tools`` rather than ``--trust-tools=``: the least-privilege form takes exact
  internal tool ids that change between CLI versions, so pinning them would break on upgrade in
  the fail-open direction. The container plus its scoped IAM role is the isolation boundary
  (ADR-0002), which is what makes blanket tool trust acceptable here and nowhere else.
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
from harness.base import HarnessAdapter, HarnessError, PreflightResult

BINARY = "kiro-cli"

#: Absolute path, pointed at by ``KIRO_HOME``, checkpointed to S3 between jobs.
STATE_DIR = "/state/kiro"

# MCP: nothing on this argv. Kiro discovers MCP servers from ``KIRO_HOME/settings/mcp.json``,
# which Dockerfile.kiro bakes from ``container/config/mcp-aws-docs.json`` — the docs-only
# AWS-documentation server (no AWS credentials, ADR-0007). Baking it inside the checkpointed
# state dir is deliberate and safe: session restore untars *over* ``/state/kiro`` without
# clearing it, and the file rides along in the first checkpoint, so it survives resumes.

#: Secrets Manager key (docs/CONTRACT.md §4.4) and the env var the CLI reads — same name here,
#: unlike Codex.
SECRET_KEY = "KIRO_API_KEY"  # nosec B105 - an env var NAME, not a value
API_KEY_ENV = "KIRO_API_KEY"

#: Reasoning effort. ``high`` because these are unattended multi-file changes where a wrong
#: answer costs a human review cycle, which is far more expensive than the extra tokens.
EFFORT = "high"

#: How many touched-file basenames a ``tool_call`` event carries. Three orients a dashboard
#: reader; the full ``locations`` list is in ``harness.jsonl`` anyway.
TOOL_PATHS_MAX = 3

#: Documented exit codes, mapped to something an operator can act on.
EXIT_CODE_DETAIL: dict[int, str] = {
    0: "kiro-cli exited cleanly",
    1: (
        "kiro-cli exited 1: general failure — bad credentials, invalid arguments, or an "
        "incomplete run. NOTE kiro-cli also exits nonzero if its stdout was closed before the "
        "run finished, so confirm the runner read the stream to EOF before blaming the job"
    ),
    3: "kiro-cli exited 3: a required MCP server did not start within 30s",
    4: "kiro-cli exited 4: the agent named by --agent is unavailable",
}


def validated_kiro_home(path: str = STATE_DIR) -> str:
    """Return ``path`` if the CLI will honour it as ``KIRO_HOME``, else raise.

    Kiro silently ignores a ``KIRO_HOME`` that is relative, a filesystem root, the home
    directory, or an ancestor of home. "Silently" is the problem: state lands somewhere we do
    not checkpoint, resume stops working, and nothing anywhere says why. Raising
    :class:`HarnessError` turns that into a failed preflight instead.
    """
    candidate = Path(path)
    if not candidate.is_absolute():
        raise HarnessError(f"KIRO_HOME must be an absolute path, got {path!r}")
    resolved = candidate.resolve()
    if resolved.parent == resolved:
        raise HarnessError(f"KIRO_HOME must not be a filesystem root, got {path!r}")
    try:
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        # No resolvable home means none of the home-related rules can be violated.
        return str(resolved)
    if resolved == home or resolved in home.parents:
        raise HarnessError(
            f"KIRO_HOME must not be the home directory or an ancestor of it, got {path!r}"
        )
    return str(resolved)


class KiroAdapter(HarnessAdapter):
    """Kiro CLI. Authenticates with an API key from Secrets Manager."""

    name = "kiro"
    state_subdir = STATE_DIR
    # Kiro treats a root AGENTS.md as always-on steering, so the portable filename works here
    # without also having to generate anything under `.kiro/steering/`.
    instruction_filename = AGENTS_MD_FILENAME

    binary = BINARY

    def preflight(self) -> PreflightResult:
        """Check the CLI *and* that ``KIRO_HOME`` is a value the CLI will not discard."""
        try:
            validated_kiro_home()
        except HarnessError as exc:
            return PreflightResult(ok=False, detail=str(exc))
        # Literal program name on purpose: the adapter owns its binary, and a literal argv
        # head is auditable at a glance. probe_version interprets the outcome.
        return probe_version(
            self.binary,
            lambda: subprocess.run(  # noqa: S603, S607 - literal argv, no shell  # nosec B603 B607
                ["kiro-cli", "--version"],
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
            ["kiro-cli", *args],
            cwd=str(workdir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

    def credentials_env(self, secrets: dict[str, str]) -> dict[str, str]:
        """``KIRO_HOME`` plus the API key, if the secret carries one.

        A missing key omits ``KIRO_API_KEY`` rather than raising, so the runner reports an empty
        harness secret from one place for all three harnesses. The key's value is copied into
        the returned mapping and never formatted into a message, so it cannot reach a log.
        """
        env = {
            "KIRO_HOME": validated_kiro_home(),
            # Kiro otherwise copies its binary per session, which costs real space in a
            # storage-constrained container for no benefit when the image is already pinned.
            "KIRO_SKIP_BINARY_PINNING": "1",
        }
        api_key = secrets.get(SECRET_KEY)
        if api_key:
            env[API_KEY_ENV] = api_key
        return env

    def runtime_env(self, job: JobSpec) -> dict[str, str]:
        """Per-job environment, merged over :meth:`credentials_env` by the runner.

        Kiro's headless workflow timeout has to match the job's own budget: shorter and the
        harness gives up on work the platform was still willing to pay for, longer and it keeps
        going past the point where AgentCore will SIGTERM the session anyway.
        """
        return {"KIRO_HEADLESS_WORKFLOW_TIMEOUT_SECS": str(job.max_duration_sec)}

    def build_command(
        self,
        job: JobSpec,
        workdir: Path,
        *,
        resume_id: str | None,
        prior_session_cost_usd: float = 0.0,
    ) -> list[str]:
        """argv for one unattended run.

        ``workdir`` does not appear: ``kiro-cli chat`` has no directory flag and works on the
        process cwd, so the runner launches this argv with ``cwd=workdir``.

        BUDGET: ``job.max_budget_usd`` is deliberately NOT translated into anything here. The
        Kiro CLI exposes no spend-cap flag — and Kiro bills subscription credits, not dollars,
        so a USD cap has nothing to meter against anyway (docs/CONTRACT.md §4.1).
        ``maxDurationSec`` remains this harness's only cap.
        """
        argv = [
            self.binary,
            "chat",
            # Mandatory: stream-json output requires V2 or V3.
            "--v3",
            "--no-interactive",
            "--trust-all-tools",
            "--output-format",
            "stream-json",
        ]
        model = resolve_model(job)
        # Only when non-empty: Kiro's own default model id can be blank, and `--model ""` is an
        # argument error rather than a no-op.
        if model:
            argv += ["--model", model]
        argv += ["--effort", EFFORT]
        if resume_id:
            argv += ["--resume-id", resume_id]
        # Prompt last, as its own argv element: never interpolated into a shell string.
        argv.append(job.prompt)
        return argv

    def parse_event(self, line: str) -> HarnessEvent | None:
        """Map one ACP stream line to a normalised event.

        Only three shapes in a run are events: ``runStarted`` (HARNESS_STARTED), each
        ``tool_call`` sessionUpdate (TOOL_USED), and ``runFinished`` (HARNESS_FINISHED).
        Everything else — token chunks, context-occupancy updates, tool status transitions,
        ``[INFO]`` log lines — returns ``None``; the full transcript is persisted to
        ``harness.jsonl`` in S3 regardless.
        """
        try:
            return self._parse(line)
        # Total by design: no single line of an hours-long run is worth failing the job over,
        # and a CLI upgrade may reshape the stream before anyone re-characterises it.
        except Exception:
            return None

    def _parse(self, line: str) -> HarnessEvent | None:
        event = safe_json_object(line)
        if event is None:
            # Non-JSON lines are expected, not exceptional: kiro interleaves plain
            # `[INFO] kas.server...` log lines with its JSONL (14 of 103 in the transcript).
            return None
        kind = event.get("type")
        if not isinstance(kind, str) or not kind:
            return None
        raw_data = event.get("data")
        data = raw_data if isinstance(raw_data, dict) else {}

        if kind == "runStarted":
            return self._run_started(data)
        if kind == "sessionUpdate":
            return self._session_update(data)
        if kind == "runFinished":
            return self._run_finished(data)
        # Forward-compat escape hatch: a NEW top-level type is where a schema change would show
        # up, and those are rare enough to surface. New sessionUpdate SUBTYPES are where the
        # volume lives (51 token chunks per reply in the characterised run), so those stay
        # silent — see _session_update.
        return HarnessEvent(
            type=EventType.HEARTBEAT,
            message=f"kiro emitted {kind}",
            data={"kind": kind, "unmapped": True},
        )

    def _run_started(self, data: dict[str, Any]) -> HarnessEvent:
        version = data.get("acpProtocolVersion")
        engine = data.get("engine")
        detail = []
        if version is not None:
            detail.append(f"acp v{version}")
        if isinstance(engine, str) and engine:
            detail.append(f"engine {engine}")
        suffix = f" ({', '.join(detail)})" if detail else ""
        return HarnessEvent(
            type=EventType.HARNESS_STARTED,
            message=f"kiro session started{suffix}",
            data={
                "payloadSchema": data.get("payloadSchema"),
                "acpProtocolVersion": version,
                "engine": engine,
            },
        )

    def _session_update(self, data: dict[str, Any]) -> HarnessEvent | None:
        update = data.get("update")
        if not isinstance(update, dict):
            return None
        # Observed subtypes, with per-run counts from the characterised transcript:
        #   agent_message_chunk (51)       one reply token each; the full text arrives again in
        #                                  runFinished.finalText — mapping these flooded the
        #                                  dashboard with heartbeats once already
        #   session_info_update (23)       context occupancy; extract_usage reads these
        #   tool_call_update (6)           in_progress/completed transitions of a reported call
        #   tool_call (3)                  the one subtype that IS an event
        #   available_commands_update (2), config_option_update (2)   capability chatter
        # Unknown subtypes deliberately return None too: subtype volume scales with run length,
        # so the forward-compat heartbeat lives on unknown TOP-LEVEL types only.
        if update.get("sessionUpdate") != "tool_call":
            return None
        title = update.get("title")
        return HarnessEvent(
            type=EventType.TOOL_USED,
            message=title if isinstance(title, str) and title.strip() else "kiro used a tool",
            data={
                "kind": update.get("kind"),
                "toolCallId": update.get("toolCallId"),
                "paths": _location_basenames(update),
            },
        )

    def _run_finished(self, data: dict[str, Any]) -> HarnessEvent:
        final_text = data.get("finalText")
        # finalText can be the whole reply; HarnessEvent truncates its message at 1024.
        message = (
            final_text if isinstance(final_text, str) and final_text.strip() else "kiro finished"
        )
        return HarnessEvent(
            type=EventType.HARNESS_FINISHED,
            message=message,
            data={"status": data.get("status"), "stopReason": data.get("stopReason")},
        )

    def extract_usage(self, lines: list[str]) -> Usage:
        """Context occupancy and reply size — the only accounting the ACP stream carries.

        Kiro bills subscription credits, not dollars, and reports no price anywhere in its
        output, so ``cost_usd`` stays ``"0"`` — do NOT fabricate a price from a token rate
        card. The numbers that do exist need their caveats stated plainly:

        - ``input_tokens`` is the sum of the per-category top-level ``tokens`` counts in the
          LAST ``session_info_update``'s ``_meta.kiro.breakdown``. That is CONTEXT occupancy —
          how full the window was at the end of the run — which approximates input scale; it
          is not a billed input-token count.
        - ``output_tokens`` is the COUNT of streamed ``agent_message_chunk`` events. The stream
          carries no output token figure, but the production transcript showed each chunk
          carrying roughly one model token, so chunk count is the closest honest estimate — a
          character sum would overstate it ~4x.
        """
        breakdown_total: int | None = None
        output_chunks = 0
        for line in lines:
            event = safe_json_object(line)
            if event is None or event.get("type") != "sessionUpdate":
                continue
            data = event.get("data")
            update = data.get("update") if isinstance(data, dict) else None
            if not isinstance(update, dict):
                continue
            subtype = update.get("sessionUpdate")
            if subtype == "session_info_update":
                found = _breakdown_tokens(update)
                if found is not None:
                    # Occupancy is cumulative, so the last report wins; summing the 23 updates
                    # of one run would overstate it more than twentyfold.
                    breakdown_total = found
            elif subtype == "agent_message_chunk":
                content = update.get("content")
                if isinstance(content, dict) and isinstance(content.get("text"), str):
                    output_chunks += 1
        return Usage(
            input_tokens=breakdown_total if breakdown_total is not None else 0,
            output_tokens=output_chunks,
            cost_usd="0",
        )

    def session_id_from_output(self, lines: list[str]) -> str | None:
        """The ``sess_...`` id that ``--resume-id`` takes.

        Every ``sessionUpdate`` and the ``runFinished`` line carry ``data.sessionId``. Scanned
        backwards so a run that re-established a session reports the live one.
        """
        for line in reversed(lines):
            event = safe_json_object(line)
            if event is None:
                continue
            data = event.get("data")
            if not isinstance(data, dict):
                continue
            session_id = data.get("sessionId")
            if isinstance(session_id, str) and session_id:
                return session_id
        return None

    def instruction_files(self, job: JobSpec, *, workspace: Path | None = None) -> dict[str, str]:
        """Just ``AGENTS.md``, which Kiro treats as always-on steering."""
        return steering_files(job, workspace)

    def exit_code_is_success(self, code: int) -> bool:
        """Exit 0 only. See :attr:`EXIT_CODE_DETAIL` for what the others mean.

        Worth repeating because it has bitten people: a *successful* run also exits nonzero if
        its stdout was closed early, so this is only a valid verdict when the runner drained the
        stream to EOF.
        """
        return code == 0

    def run_succeeded(self, exit_code: int, lines: list[str]) -> bool:
        """Exit 0, gated on the last ``runFinished`` verdict when the stream reached one.

        ``runFinished.data.status`` is the harness's own verdict (``"success"`` in the
        characterised run), so when the line exists it decides. A stream with no ``runFinished``
        at all means the process died mid-run or an upgraded CLI reshaped the stream; then fall
        back to the pre-characterisation behaviour — exit 0 and no ERROR event — rather than
        failing every healthy job over a renamed terminal line.
        """
        if not self.exit_code_is_success(exit_code):
            return False
        finished = _last_run_finished(lines)
        if finished is not None:
            return finished.get("status") == "success"
        return not any(
            (event := self.parse_event(line)) is not None and event.type is EventType.ERROR
            for line in lines
        )

    def exit_code_detail(self, code: int) -> str:
        """A human-readable reason for an exit code, for the job record's error message."""
        return EXIT_CODE_DETAIL.get(code, f"kiro-cli exited {code} (undocumented exit code)")


def _location_basenames(update: dict[str, Any], limit: int = TOOL_PATHS_MAX) -> list[str]:
    """Basenames of at most ``limit`` files from a ``tool_call``'s ``locations``.

    Basenames rather than full paths: the event message is for a dashboard, and the transcript
    in S3 keeps the absolute paths.
    """
    locations = update.get("locations")
    if not isinstance(locations, list):
        return []
    names: list[str] = []
    for location in locations:
        if len(names) == limit:
            break
        path = location.get("path") if isinstance(location, dict) else None
        if isinstance(path, str) and path:
            names.append(Path(path).name)
    return names


def _breakdown_tokens(update: dict[str, Any]) -> int | None:
    """Sum of each category's top-level ``tokens`` in ``_meta.kiro.breakdown``, or ``None``.

    Top level only: the ``items`` inside a category (e.g. ``contextFiles.items[].tokens``) are
    the per-file split of that category's own total, so adding them in would double-count.
    """
    meta = update.get("_meta")
    kiro = meta.get("kiro") if isinstance(meta, dict) else None
    breakdown = kiro.get("breakdown") if isinstance(kiro, dict) else None
    if not isinstance(breakdown, dict):
        return None
    return sum(
        as_int(category.get("tokens"))
        for category in breakdown.values()
        if isinstance(category, dict)
    )


def _last_run_finished(lines: list[str]) -> dict[str, Any] | None:
    # Backwards: a resumed or retried stream can hold more than one, of which the last is live.
    for line in reversed(lines):
        event = safe_json_object(line)
        if event is not None and event.get("type") == "runFinished":
            data = event.get("data")
            return data if isinstance(data, dict) else {}
    return None
