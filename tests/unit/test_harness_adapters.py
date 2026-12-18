# SPDX-License-Identifier: MIT-0
"""Unit tests for the three harness adapters.

The things asserted here are the ones that fail *silently* in production if they regress: a
missing non-interactive flag (the harness waits forever, or edits nothing and exits 0), a
parse_event that raises on a malformed line (an hour of work lost to a log artefact), a secret
mapped to the wrong env var (an auth failure with no useful message), or a generated AGENTS.md
big enough to starve the repository's own steering files out of the harness's doc budget.
"""

from __future__ import annotations

import json
import random
import subprocess  # nosec B404
import tomllib
import uuid
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired  # nosec B404
from typing import Any

import harness
import pytest
from forge.models import EventType, JobSpec, Usage
from harness import ADAPTERS, AGENTS_MD_FILENAME, AGENTS_MD_MAX_BYTES, get_adapter
from harness.base import HarnessAdapter, HarnessError
from harness.claude import MCP_CONFIG_PATH, ClaudeAdapter, session_uuid
from harness.codex import CodexAdapter
from harness.kiro import KiroAdapter, validated_kiro_home


class _Completed(CompletedProcess[str]):
    """Canned harness-CLI result; the subclass constructor keeps `subprocess` member calls
    out of fakes that execute nothing."""

    def __init__(
        self, args: list[str], returncode: int, stdout: str = "", stderr: str = ""
    ) -> None:
        super().__init__(args, returncode, stdout=stdout, stderr=stderr)


class _Timeout(TimeoutExpired):
    """Still caught by the adapter's `except subprocess.TimeoutExpired` (it IS one)."""

    def __init__(self, argv: list[str], timeout: float) -> None:
        super().__init__(argv, timeout)


#: The baked harness configs as committed, so the assertions below cover what ships.
CONFIG_DIR = Path(__file__).resolve().parents[2] / "container" / "config"

# Flags that must never appear: `--full-auto` is removed from Codex and `untrusted` retired as
# an approval mode (either is an argument error), and `--dangerously-skip-permissions` would
# discard the one in-harness guard we keep on top of the container boundary.
FORBIDDEN_FRAGMENTS = ("--full-auto", "--dangerously-skip-permissions", "untrusted")

ADAPTER_CLASSES = (ClaudeAdapter, CodexAdapter, KiroAdapter)


def make_job(**overrides: Any) -> JobSpec:
    """A JobSpec built through its wire aliases, as the container receives it."""
    payload: dict[str, Any] = {
        "jobId": "job-abc123",
        "harness": "claude",
        "prompt": "Implement the tasks in .kiro/specs/foo/tasks.md",
        "repo": "acme/widgets",
        "baseRef": "main",
        "workBranch": "forge/ab12cd34",
        "specPath": ".kiro/specs/foo",
        "model": "test-model-id",
        "maxDurationSec": 7200,
    }
    payload.update(overrides)
    return JobSpec.model_validate(payload)


@pytest.fixture(params=ADAPTER_CLASSES, ids=lambda cls: cls.name)
def adapter(request: pytest.FixtureRequest) -> HarnessAdapter:
    return request.param()


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


def test_registry_covers_the_three_supported_harnesses() -> None:
    assert set(ADAPTERS) == {"claude", "codex", "kiro"}


@pytest.mark.parametrize("name", ["claude", "codex", "kiro"])
def test_get_adapter_returns_an_instance_whose_name_matches_its_key(name: str) -> None:
    instance = get_adapter(name)
    assert isinstance(instance, HarnessAdapter)
    assert instance.name == name


def test_get_adapter_rejects_an_unknown_name() -> None:
    with pytest.raises(HarnessError) as excinfo:
        get_adapter("gemini")
    # The message must list what *is* supported; a bare KeyError sends the operator reading code.
    assert "gemini" in str(excinfo.value)
    assert "claude" in str(excinfo.value)


def test_every_adapter_declares_an_absolute_state_dir_and_the_portable_steering_file(
    adapter: HarnessAdapter,
) -> None:
    assert Path(adapter.state_subdir).is_absolute()
    # One filename across all three is what lets a single repo drive every harness.
    assert adapter.instruction_filename == AGENTS_MD_FILENAME


# ---------------------------------------------------------------------------
# build_command — mandatory flags and forbidden flags
# ---------------------------------------------------------------------------


def test_claude_build_command_has_the_mandatory_unattended_flags() -> None:
    job = make_job()
    argv = ClaudeAdapter().build_command(job, Path("/work"), resume_id=None)

    assert argv[0] == "claude"
    # The prompt travels as its own argv element, never spliced into a string.
    assert argv[1:3] == ["-p", job.prompt]
    assert _flag_value(argv, "--output-format") == "stream-json"
    assert "--verbose" in argv
    # Without both of these a `-p` run starts in Manual mode and silently denies every tool
    # call while still exiting 0 — the failure mode this assertion exists for.
    assert _flag_value(argv, "--permission-mode") == "acceptEdits"
    assert _flag_value(argv, "--permission-prompts") == "none"
    # Regression (2026-10-28): acceptEdits only auto-approves file edits; without this explicit
    # allow, Bash (pytest/cdk synth), WebFetch, and the baked aws_docs MCP tools were silently
    # DENIED under --permission-prompts none — the first real audit job returned every lookup
    # as "not determined". Full Bash is safe: the git token never enters the harness env.
    assert _flag_value(argv, "--allowedTools") == "Bash,WebFetch,mcp__aws_docs"
    assert _flag_value(argv, "--model") == "test-model-id"
    assert int(_flag_value(argv, "--max-turns")) > 0
    assert _flag_value(argv, "--session-id") == session_uuid(job.job_id)
    assert "--resume" not in argv
    # `--bare` would skip the AGENTS.md this platform generates to steer the run.
    assert "--bare" not in argv


def test_claude_appends_the_workspace_agents_md_to_the_system_prompt(tmp_path: Path) -> None:
    # Regression (job ac971b1e, 2026-10-28): 501 transcript records, ZERO occurrences of any
    # distinctive string from the platform-generated AGENTS.md — `-p` mode never auto-loaded
    # it. Steering is therefore passed explicitly whenever the file exists at command-build
    # time (the runner writes instruction files before building the argv), as a path relative
    # to the job's cwd, which is the workspace.
    (tmp_path / "AGENTS.md").write_text("# Project steering\n")
    argv = ClaudeAdapter().build_command(make_job(), tmp_path, resume_id=None)
    assert _flag_value(argv, "--append-system-prompt-file") == "AGENTS.md"


def test_claude_omits_the_system_prompt_flag_when_the_workspace_has_no_agents_md(
    tmp_path: Path,
) -> None:
    argv = ClaudeAdapter().build_command(make_job(), tmp_path, resume_id=None)
    assert "--append-system-prompt-file" not in argv


def test_claude_build_command_resumes_with_the_given_id() -> None:
    argv = ClaudeAdapter().build_command(make_job(), Path("/work"), resume_id="sess-9")
    assert _flag_value(argv, "--resume") == "sess-9"
    # Regression (2026-10-26): Claude Code hard-errors on `--session-id` + `--resume` unless the
    # session is forked. Without this flag every resumed job dies in seconds with exit 1.
    assert "--fork-session" in argv


def test_claude_fresh_run_does_not_fork() -> None:
    argv = ClaudeAdapter().build_command(make_job(), Path("/work"), resume_id=None)
    assert "--fork-session" not in argv


def test_claude_review_jobs_load_user_settings_only() -> None:
    # A review checkout is the PR head: project/local settings there (hooks, permissions, env)
    # would let the change under review configure its own reviewer (CONTRACT §4.6).
    argv = ClaudeAdapter().build_command(
        make_job(jobType="review", reviewPr=7), Path("/work"), resume_id=None
    )
    assert argv.count("--setting-sources") == 1
    assert _flag_value(argv, "--setting-sources") == "user"


def test_claude_author_jobs_keep_the_default_setting_sources() -> None:
    # A repository's own Claude config is a feature for the jobs that author in it.
    argv = ClaudeAdapter().build_command(make_job(), Path("/work"), resume_id=None)
    assert "--setting-sources" not in argv


def test_claude_passes_the_budget_cap_exactly_once_as_a_plain_decimal() -> None:
    # CONTRACT §4.1: maxBudgetUsd is enforced natively by this harness via --max-budget-usd.
    argv = ClaudeAdapter().build_command(
        make_job(maxBudgetUsd=2.5), Path("/work"), resume_id=None
    )
    assert argv.count("--max-budget-usd") == 1
    assert _flag_value(argv, "--max-budget-usd") == "2.50"


def test_claude_omits_the_budget_flag_when_the_job_carries_no_cap() -> None:
    argv = ClaudeAdapter().build_command(make_job(), Path("/work"), resume_id=None)
    assert "--max-budget-usd" not in argv
    assert not any("budget" in element for element in argv)


def test_claude_offsets_a_resumed_budget_cap_by_the_sessions_prior_spend() -> None:
    """Regression (2026-10-28): the CLI's budget counter is session-cumulative — the same
    counter as its total_cost_usd report — so an un-offset cap makes a resumed chain hit the
    limit after a few rounds regardless of what each round costs. CONTRACT §4.1: maxBudgetUsd
    bounds THIS job's increment."""
    argv = ClaudeAdapter().build_command(
        make_job(maxBudgetUsd=10.0),
        Path("/work"),
        resume_id="sess-9",
        prior_session_cost_usd=4.53,
    )
    assert _flag_value(argv, "--max-budget-usd") == "14.53"


def test_claude_does_not_offset_the_cap_on_a_fresh_session() -> None:
    # A prior-cost figure without a resume id means stale manifest data for a session this run
    # does not continue; the cap must stay the caller's own number.
    argv = ClaudeAdapter().build_command(
        make_job(maxBudgetUsd=10.0),
        Path("/work"),
        resume_id=None,
        prior_session_cost_usd=4.53,
    )
    assert _flag_value(argv, "--max-budget-usd") == "10.00"


def test_claude_declares_its_cost_counter_session_cumulative() -> None:
    # The runner keys the per-job cost split (CONTRACT §2.1) off this attribute.
    assert ClaudeAdapter().cost_is_session_cumulative is True
    assert CodexAdapter().cost_is_session_cumulative is False
    assert KiroAdapter().cost_is_session_cumulative is False


@pytest.mark.parametrize("adapter_cls", [CodexAdapter, KiroAdapter], ids=["codex", "kiro"])
def test_codex_and_kiro_never_emit_a_budget_flag_even_when_the_job_carries_one(
    adapter_cls: type[HarnessAdapter],
) -> None:
    """CONTRACT §4.1: maxBudgetUsd is advisory for these harnesses — their CLIs expose no
    budget flag, so inventing one would be an argument error that kills every capped job."""
    instance = adapter_cls()
    argv = instance.build_command(
        make_job(harness=instance.name, maxBudgetUsd=2.5), Path("/work"), resume_id=None
    )
    assert not any("budget" in element for element in argv)


def test_codex_build_command_has_the_mandatory_unattended_flags() -> None:
    job = make_job(harness="codex")
    workdir = Path("/work/repo")
    argv = CodexAdapter().build_command(job, workdir, resume_id=None)

    # Global flag before the subcommand: codex-cli 0.167 rejects --ask-for-approval after `exec`.
    assert argv[:4] == ["codex", "--ask-for-approval", "never", "exec"]
    assert _flag_value(argv, "--sandbox") == "workspace-write"
    assert _flag_value(argv, "--ask-for-approval") == "never"
    assert "--skip-git-repo-check" in argv
    assert _flag_value(argv, "--cd") == str(workdir)
    assert "--json" in argv
    last_message = Path(_flag_value(argv, "--output-last-message"))
    # Outside the workspace so it can never be committed, and outside the checkpointed state
    # dir so it never bloats the S3 session tarball.
    assert workdir not in last_message.parents
    assert Path(CodexAdapter.state_subdir) not in last_message.parents
    assert argv[-1] == job.prompt


def test_codex_build_command_puts_the_resume_subcommand_before_the_flags() -> None:
    argv = CodexAdapter().build_command(make_job(harness="codex"), Path("/w"), resume_id="th_1")
    assert argv[:6] == ["codex", "--ask-for-approval", "never", "exec", "resume", "th_1"]


def test_kiro_build_command_has_the_mandatory_unattended_flags() -> None:
    job = make_job(harness="kiro")
    argv = KiroAdapter().build_command(job, Path("/work"), resume_id=None)

    assert argv[:2] == ["kiro-cli", "chat"]
    # stream-json output requires V2 or V3, so --v3 is mandatory rather than a preference.
    assert "--v3" in argv
    assert "--no-interactive" in argv
    assert "--trust-all-tools" in argv
    assert _flag_value(argv, "--output-format") == "stream-json"
    assert _flag_value(argv, "--model") == "test-model-id"
    assert _flag_value(argv, "--effort") == "high"
    assert "--resume-id" not in argv
    assert argv[-1] == job.prompt


def test_kiro_omits_model_when_the_job_names_none(monkeypatch: pytest.MonkeyPatch) -> None:
    # Kiro's own default model id can be blank, and `--model ""` is an argument error there.
    monkeypatch.delenv("FORGE_MODEL_DEFAULT", raising=False)
    argv = KiroAdapter().build_command(
        make_job(harness="kiro", model=None), Path("/work"), resume_id=None
    )
    assert "--model" not in argv


def test_kiro_build_command_resumes_with_the_given_id() -> None:
    argv = KiroAdapter().build_command(make_job(harness="kiro"), Path("/w"), resume_id="k-7")
    assert _flag_value(argv, "--resume-id") == "k-7"


@pytest.mark.parametrize("resume_id", [None, "prior-session"])
def test_no_adapter_emits_a_forbidden_flag(adapter: HarnessAdapter, resume_id: str | None) -> None:
    argv = adapter.build_command(
        make_job(harness=adapter.name, prompt="neutral prompt"), Path("/work"), resume_id=resume_id
    )
    joined = " ".join(argv)
    for fragment in FORBIDDEN_FRAGMENTS:
        assert fragment not in joined, f"{adapter.name} emitted forbidden fragment {fragment}"


def test_no_adapter_builds_a_shell_string(adapter: HarnessAdapter) -> None:
    """Every element must be a plain str, so the runner can only ever use an argv list."""
    argv = adapter.build_command(
        make_job(harness=adapter.name, prompt='rm -rf / ; echo "$(whoami)"'),
        Path("/work"),
        resume_id=None,
    )
    assert all(isinstance(element, str) for element in argv)
    # The shell metacharacters stay confined to the single prompt element.
    assert sum(1 for element in argv if ";" in element) == 1


@pytest.mark.parametrize("resume_id", [None, "prior-session"])
def test_no_adapter_points_an_mcp_flag_outside_etc_forge(
    adapter: HarnessAdapter, resume_id: str | None
) -> None:
    """An MCP config loaded from the workspace or /tmp would let the checkout (or the agent's
    own earlier run) redefine the job's tool surface; the only legitimate source is the
    read-only file baked into the image under /etc/forge (ADR-0007)."""
    argv = adapter.build_command(
        make_job(harness=adapter.name, prompt="neutral prompt"), Path("/work"), resume_id=resume_id
    )
    for flag, value in zip(argv, [*argv[1:], ""]):
        if flag.startswith("--") and "mcp" in flag and value.startswith("/"):
            assert value.startswith("/etc/forge/"), (
                f"{adapter.name} passed {flag} {value}, which points outside /etc/forge"
            )


# ---------------------------------------------------------------------------
# Docs-only MCP tier (ADR-0007)
# ---------------------------------------------------------------------------


def test_claude_build_command_loads_the_baked_mcp_config_exactly_once() -> None:
    argv = ClaudeAdapter().build_command(make_job(), Path("/work"), resume_id=None)
    # Once, not "at least once": the CLI accepts repeated --mcp-config flags and merges them,
    # so a duplicate would be a sign two code paths both think they own MCP wiring.
    assert argv.count("--mcp-config") == 1
    assert _flag_value(argv, "--mcp-config") == MCP_CONFIG_PATH == "/etc/forge/mcp-aws-docs.json"
    # Strict, so the cloned repository's own .mcp.json (which an unattended run could never
    # approve anyway) cannot add servers the image did not bake.
    assert argv.count("--strict-mcp-config") == 1


def test_the_baked_mcp_configs_parse_and_name_the_same_docs_server() -> None:
    """Claude/Kiro (JSON) and Codex (TOML) must launch the identical server binary, or which
    harness you pick starts changing what a job can look up."""
    claude_config = json.loads((CONFIG_DIR / "mcp-aws-docs.json").read_text(encoding="utf-8"))
    servers = claude_config["mcpServers"]
    # Docs-only by design: exactly one server, and it is the documentation one (ADR-0007).
    assert list(servers) == ["aws_docs"]
    command = servers["aws_docs"]["command"]
    # Installed into the image's venv at build time — an absolute path there is what guarantees
    # no network fetch at job start and no resolution through a job-writable PATH.
    assert command == "/app/.venv/bin/awslabs.aws-documentation-mcp-server"

    codex_config = tomllib.loads((CONFIG_DIR / "codex-config.toml").read_text(encoding="utf-8"))
    aws_docs = codex_config["mcp_servers"]["aws_docs"]
    assert aws_docs["command"] == command
    # A broken docs server must degrade a Codex job, never block it.
    assert aws_docs["required"] is False
    # Docs-only for Codex too: no second, more capable server hiding in the TOML.
    assert list(codex_config["mcp_servers"]) == ["aws_docs"]


# ---------------------------------------------------------------------------
# Claude: deterministic session id
# ---------------------------------------------------------------------------


def test_claude_session_id_is_deterministic_and_a_valid_uuid() -> None:
    first = session_uuid("job-abc123")
    assert first == session_uuid("job-abc123")
    assert uuid.UUID(first).version == 5
    assert first != session_uuid("job-abc124")


def test_claude_session_id_matches_between_build_command_calls() -> None:
    # The S3 checkpoint key is derived from the same value, so drift here orphans session state.
    job = make_job()
    adapter = ClaudeAdapter()
    first = _flag_value(adapter.build_command(job, Path("/work"), resume_id=None), "--session-id")
    second = _flag_value(adapter.build_command(job, Path("/work"), resume_id=None), "--session-id")
    assert first == second == session_uuid(job.job_id)


# ---------------------------------------------------------------------------
# parse_event — robustness
# ---------------------------------------------------------------------------

MALFORMED_LINES = [
    "",
    " ",
    "\n",
    "\t\t",
    "not json at all",
    "Warning: something happened on stderr",
    "{",
    "}",
    '{"type":',
    '{"type": }',
    '{"type": "result"',
    '{"type": "result",}',
    "[1, 2, 3]",
    "null",
    "123",
    '"a bare string"',
    "{}",
    '{"type": null}',
    '{"type": 42}',
    '{"type": {"nested": {"deeper": []}}}',
    '{"type": "assistant", "message": "not-an-object"}',
    '{"type": "assistant", "message": {"content": "not-a-list"}}',
    '{"type": "assistant", "message": {"content": [null, 7, {"type": "tool_use"}]}}',
    '{"type": "result", "usage": "not-an-object"}',
    '{"type": "turn.completed", "usage": [1, 2]}',
    '{"type": "item.completed", "item": null}',
    '{"usage": {"input_tokens": "lots"}}',
    "\x00\x01\x02",
    "\ud800",  # Lone surrogate: survives in a str, cannot be encoded.
    "{" * 200,
    '{"a":' * 200,
    "{" + '"k": "' + "x" * 20_000 + '"}',
]


@pytest.mark.parametrize("line", MALFORMED_LINES)
def test_parse_event_never_raises_on_malformed_input(adapter: HarnessAdapter, line: str) -> None:
    result = adapter.parse_event(line)
    assert result is None or result.type in set(EventType)


def test_parse_event_survives_fuzzed_mutations_of_real_event_lines(
    adapter: HarnessAdapter,
) -> None:
    """Truncate, splice, and corrupt genuine event lines — none of it may raise.

    Partially-flushed lines are the realistic failure: a harness writing JSONL under load can
    hand us the first 40 bytes of an object and the tail of the previous one.
    """
    rng = random.Random(20261023)  # nosec B311
    seeds = [line for lines in SAMPLE_STREAMS.values() for line in lines] + MALFORMED_LINES
    alphabet = '{}[]",:\\ \nabc01é\U0001f600'
    for _ in range(600):
        seed = rng.choice(seeds)
        mutation = rng.randrange(5)
        if mutation == 0:
            candidate = seed[: rng.randrange(len(seed) + 1)]
        elif mutation == 1:
            candidate = seed[rng.randrange(len(seed) + 1) :]
        elif mutation == 2:
            cut = rng.randrange(len(seed) + 1)
            candidate = seed[:cut] + rng.choice(alphabet) + seed[cut:]
        elif mutation == 3:
            candidate = seed + rng.choice(seeds)
        else:
            candidate = "".join(rng.choice(alphabet) for _ in range(rng.randrange(40)))
        result = adapter.parse_event(candidate)
        assert result is None or result.type in set(EventType)


def test_parse_event_ignores_an_unparseable_line_rather_than_inventing_an_event(
    adapter: HarnessAdapter,
) -> None:
    assert adapter.parse_event("harness progress text, not JSON") is None
    assert adapter.parse_event('{"truncated": ') is None
    assert adapter.parse_event("[]") is None


# ---------------------------------------------------------------------------
# parse_event — realistic mappings
# ---------------------------------------------------------------------------

CLAUDE_INIT = json.dumps(
    {
        "type": "system",
        "subtype": "init",
        "session_id": "11111111-2222-3333-4444-555555555555",
        "model": "test-model-id",
        "tools": ["Bash", "Read", "Edit"],
        "mcp_server_errors": [],
    }
)
CLAUDE_TOOL_USE = json.dumps(
    {
        "type": "assistant",
        "parent_tool_use_id": None,
        "message": {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "I'll edit the file."},
                {"type": "tool_use", "id": "toolu_1", "name": "Edit", "input": {}},
            ],
        },
    }
)
CLAUDE_TEXT_ONLY = json.dumps(
    {"type": "assistant", "message": {"content": [{"type": "text", "text": "Thinking."}]}}
)
CLAUDE_PERMISSION_DENIED = json.dumps(
    {"type": "permission_denied", "tool_name": "Bash", "reason": "not permitted"}
)
CLAUDE_RESULT = json.dumps(
    {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "result": "Implemented the tasks and ran the test suite.",
        "session_id": "11111111-2222-3333-4444-555555555555",
        "total_cost_usd": 0.4213,
        "duration_ms": 123_456,
        "num_turns": 17,
        "usage": {
            "input_tokens": 1_000,
            "output_tokens": 2_500,
            "cache_read_input_tokens": 40_000,
            "cache_creation_input_tokens": 3_000,
        },
        "modelUsage": {"test-model-id": {"inputTokens": 1_000}},
        "permission_denials": [],
    }
)

CODEX_THREAD_STARTED = json.dumps({"type": "thread.started", "thread_id": "th_0199abc"})
CODEX_COMMAND_ITEM = json.dumps(
    {
        "type": "item.completed",
        "item": {"id": "item_3", "type": "command_execution", "command": "pytest -q"},
    }
)
CODEX_FILE_CHANGE_ITEM = json.dumps(
    {"type": "item.completed", "item": {"id": "item_4", "type": "file_change", "path": "src/a.py"}}
)
CODEX_AGENT_MESSAGE = json.dumps(
    {"type": "item.completed", "item": {"id": "item_5", "type": "agent_message", "text": "Done."}}
)
CODEX_TURN_COMPLETED = json.dumps(
    {
        "type": "turn.completed",
        "usage": {
            "input_tokens": 12_000,
            "cached_input_tokens": 9_000,
            "output_tokens": 3_400,
            "reasoning_output_tokens": 1_200,
        },
    }
)
CODEX_TURN_FAILED = json.dumps(
    {"type": "turn.failed", "error": {"message": "model refused the request"}}
)

# Kiro's ACP stream, reconstructed verbatim from the characterised production transcript (job
# 2703f417, 2026-10-26): top-level {"type", "data"}, sessionUpdate subtypes under
# data.update.sessionUpdate, non-JSON `[INFO] kas.server` log lines interleaved.

KIRO_SESSION_ID = "sess_2703f417aa914c0e"


def _kiro_update(update: dict[str, Any]) -> str:
    return json.dumps(
        {"type": "sessionUpdate", "data": {"sessionId": KIRO_SESSION_ID, "update": update}}
    )


def _kiro_chunk(text: str) -> str:
    return _kiro_update(
        {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}}
    )


KIRO_RUN_STARTED = json.dumps(
    {
        "type": "runStarted",
        "data": {"payloadSchema": "acp", "acpProtocolVersion": 1, "engine": "v3"},
    }
)
KIRO_CHUNK = _kiro_chunk(" the")
# Breakdown categories sum to 494 + 2110 + 3817 + 1905 = 8326; the `items` are the per-file
# split of their category's own total, so counting them too would double-count.
KIRO_INFO_UPDATE = _kiro_update(
    {
        "sessionUpdate": "session_info_update",
        "_meta": {
            "kiro": {
                "contextUsage": {"usagePercentage": 4.8, "summarizationThreshold": 80},
                "breakdown": {
                    "contextFiles": {
                        "tokens": 494,
                        "items": [{"name": "AGENTS.md", "tokens": 494}],
                    },
                    "systemPrompt": {"tokens": 2_110, "items": []},
                    "messages": {"tokens": 3_817, "items": []},
                    "tools": {"tokens": 1_905, "items": []},
                },
            }
        },
    }
)
KIRO_TOOL_CALL = _kiro_update(
    {
        "sessionUpdate": "tool_call",
        "toolCallId": "call_8f3a91",
        "title": "Read File",
        "kind": "read",
        "status": "in_progress",
        "locations": [{"path": "/work/src/app/main.py"}],
        "rawInput": {"path": "/work/src/app/main.py"},
    }
)
KIRO_TOOL_CALL_UPDATE = _kiro_update(
    {"sessionUpdate": "tool_call_update", "toolCallId": "call_8f3a91", "status": "completed"}
)
KIRO_COMMANDS_UPDATE = _kiro_update(
    {"sessionUpdate": "available_commands_update", "availableCommands": []}
)
KIRO_CONFIG_UPDATE = _kiro_update({"sessionUpdate": "config_option_update", "configOptions": []})
KIRO_RUN_FINISHED = json.dumps(
    {
        "type": "runFinished",
        "data": {
            "sessionId": KIRO_SESSION_ID,
            "status": "success",
            "stopReason": "end_turn",
            "finalText": "Implemented the change and ran the unit suite; all tests pass.",
        },
    }
)
KIRO_INFO_LOG = "[INFO] kas.server: request completed in 142ms"


def kiro_real_transcript() -> list[str]:
    """The production transcript's exact per-type line counts (103 lines total).

    1 runStarted, 51 agent_message_chunk, 23 session_info_update, 3 tool_call,
    6 tool_call_update, 2 available_commands_update, 2 config_option_update, 1 runFinished,
    and 14 non-JSON ``[INFO] kas.server`` log lines.
    """
    lines = [
        "[INFO] kas.server: listening on 127.0.0.1:52119",
        KIRO_RUN_STARTED,
        KIRO_COMMANDS_UPDATE,
        KIRO_CONFIG_UPDATE,
        KIRO_COMMANDS_UPDATE,
        KIRO_CONFIG_UPDATE,
    ]
    for _ in range(3):
        lines += [KIRO_TOOL_CALL, KIRO_TOOL_CALL_UPDATE, KIRO_TOOL_CALL_UPDATE]
    lines += [KIRO_INFO_LOG] * 13
    lines += [_kiro_chunk(f" word{index}") for index in range(51)]
    lines += [KIRO_INFO_UPDATE] * 23
    lines.append(KIRO_RUN_FINISHED)
    assert len(lines) == 103
    return lines


SAMPLE_STREAMS: dict[str, list[str]] = {
    "claude": [
        CLAUDE_INIT,
        CLAUDE_TOOL_USE,
        CLAUDE_TEXT_ONLY,
        CLAUDE_PERMISSION_DENIED,
        CLAUDE_RESULT,
    ],
    "codex": [
        CODEX_THREAD_STARTED,
        CODEX_COMMAND_ITEM,
        CODEX_FILE_CHANGE_ITEM,
        CODEX_AGENT_MESSAGE,
        CODEX_TURN_COMPLETED,
    ],
    "kiro": [
        KIRO_RUN_STARTED,
        KIRO_COMMANDS_UPDATE,
        KIRO_TOOL_CALL,
        KIRO_CHUNK,
        KIRO_INFO_UPDATE,
        KIRO_RUN_FINISHED,
    ],
}


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (CLAUDE_INIT, EventType.HARNESS_STARTED),
        (CLAUDE_TOOL_USE, EventType.TOOL_USED),
        (CLAUDE_PERMISSION_DENIED, EventType.TOOL_DENIED),
        (CLAUDE_RESULT, EventType.HARNESS_FINISHED),
        (json.dumps({"type": "system", "subtype": "api_retry"}), EventType.HEARTBEAT),
    ],
)
def test_claude_parse_event_mappings(line: str, expected: EventType) -> None:
    event = ClaudeAdapter().parse_event(line)
    assert event is not None
    assert event.type is expected


def test_claude_reports_the_tool_name_and_mcp_errors() -> None:
    adapter = ClaudeAdapter()
    tool_event = adapter.parse_event(CLAUDE_TOOL_USE)
    assert tool_event is not None
    assert tool_event.data["tools"] == ["Edit"]

    init_event = adapter.parse_event(CLAUDE_INIT)
    assert init_event is not None
    assert init_event.data["mcpServerErrors"] == []
    assert init_event.data["toolCount"] == 3


def test_claude_ignores_chatter_that_would_flood_the_event_log() -> None:
    adapter = ClaudeAdapter()
    assert adapter.parse_event(CLAUDE_TEXT_ONLY) is None
    assert adapter.parse_event(json.dumps({"type": "stream_event", "event": {}})) is None
    tool_result = json.dumps({"type": "user", "parent_tool_use_id": "toolu_1"})
    assert adapter.parse_event(tool_result) is None


def test_claude_permission_denied_is_tool_denied_and_non_fatal() -> None:
    # TOOL_DENIED, not ERROR: the harness carries on and the job may still succeed, but a
    # denial is nearly always an --allowedTools misconfiguration worth seeing live.
    event = ClaudeAdapter().parse_event(CLAUDE_PERMISSION_DENIED)
    assert event is not None
    assert event.type is EventType.TOOL_DENIED
    assert event.data["fatal"] is False
    assert event.data["toolName"] == "Bash"
    assert "Bash" in event.message


def test_claude_system_permission_denied_maps_to_tool_denied_too() -> None:
    # The CLI has moved messages under `system` before, so both shapes must map identically.
    line = json.dumps(
        {"type": "system", "subtype": "permission_denied", "tool_name": "WebFetch"}
    )
    event = ClaudeAdapter().parse_event(line)
    assert event is not None
    assert event.type is EventType.TOOL_DENIED
    assert event.data["toolName"] == "WebFetch"


def test_claude_result_summarises_permission_denials_into_count_and_tool_names() -> None:
    denials = [
        {"tool_name": "Bash", "tool_use_id": f"toolu_{index}", "tool_input": {"command": "x"}}
        for index in range(3)
    ] + [{"tool_name": "WebFetch", "tool_use_id": "toolu_9", "tool_input": {}}]
    line = json.loads(CLAUDE_RESULT)
    line["permission_denials"] = denials
    event = ClaudeAdapter().parse_event(json.dumps(line))
    assert event is not None
    assert event.type is EventType.HARNESS_FINISHED
    # Count plus deduped names, never the raw list: each raw entry carries the full tool_input.
    assert event.data["permissionDenials"] == {"count": 4, "tools": ["Bash", "WebFetch"]}


def test_claude_result_caps_the_denied_tool_names_at_ten_but_keeps_the_exact_count() -> None:
    line = json.loads(CLAUDE_RESULT)
    line["permission_denials"] = [{"tool_name": f"Tool{index:02d}"} for index in range(14)]
    event = ClaudeAdapter().parse_event(json.dumps(line))
    assert event is not None
    assert event.data["permissionDenials"]["count"] == 14
    assert len(event.data["permissionDenials"]["tools"]) == 10


def test_claude_result_without_denials_carries_no_denial_key() -> None:
    # CLAUDE_RESULT has `"permission_denials": []`; absent must behave the same way.
    for line in (CLAUDE_RESULT, json.dumps({"type": "result", "subtype": "success"})):
        event = ClaudeAdapter().parse_event(line)
        assert event is not None
        assert "permissionDenials" not in event.data


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (CODEX_THREAD_STARTED, EventType.HARNESS_STARTED),
        (CODEX_COMMAND_ITEM, EventType.TOOL_USED),
        (CODEX_FILE_CHANGE_ITEM, EventType.TOOL_USED),
        (CODEX_TURN_COMPLETED, EventType.HARNESS_FINISHED),
        (CODEX_TURN_FAILED, EventType.ERROR),
        (json.dumps({"type": "error", "message": "boom"}), EventType.ERROR),
        (
            json.dumps(
                {"type": "item.completed", "item": {"type": "mcp_tool_call", "tool": "search"}}
            ),
            EventType.TOOL_USED,
        ),
    ],
)
def test_codex_parse_event_mappings(line: str, expected: EventType) -> None:
    event = CodexAdapter().parse_event(line)
    assert event is not None
    assert event.type is expected


def test_codex_emits_one_tool_event_per_call_not_two() -> None:
    # item.started would double-count; completion is also where the outcome is known.
    adapter = CodexAdapter()
    started = json.dumps(
        {"type": "item.started", "item": {"type": "command_execution", "command": "pytest -q"}}
    )
    assert adapter.parse_event(started) is None
    assert adapter.parse_event(CODEX_COMMAND_ITEM) is not None


def test_codex_ignores_narration() -> None:
    adapter = CodexAdapter()
    assert adapter.parse_event(CODEX_AGENT_MESSAGE) is None
    assert (
        adapter.parse_event(
            json.dumps({"type": "item.completed", "item": {"type": "reasoning", "text": "hmm"}})
        )
        is None
    )
    assert adapter.parse_event(json.dumps({"type": "turn.started"})) is None


def test_codex_surfaces_the_failure_message_from_a_nested_error() -> None:
    event = CodexAdapter().parse_event(CODEX_TURN_FAILED)
    assert event is not None
    assert event.message == "model refused the request"
    assert event.data["fatal"] is True


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (KIRO_RUN_STARTED, EventType.HARNESS_STARTED),
        (KIRO_TOOL_CALL, EventType.TOOL_USED),
        (KIRO_RUN_FINISHED, EventType.HARNESS_FINISHED),
    ],
)
def test_kiro_parse_event_mappings(line: str, expected: EventType) -> None:
    event = KiroAdapter().parse_event(line)
    assert event is not None
    assert event.type is expected


def test_kiro_run_started_names_the_protocol_and_engine() -> None:
    event = KiroAdapter().parse_event(KIRO_RUN_STARTED)
    assert event is not None
    assert event.message == "kiro session started (acp v1, engine v3)"
    assert event.data == {"payloadSchema": "acp", "acpProtocolVersion": 1, "engine": "v3"}


def test_kiro_tool_call_reports_the_title_kind_and_touched_files() -> None:
    event = KiroAdapter().parse_event(KIRO_TOOL_CALL)
    assert event is not None
    assert event.message == "Read File"
    assert event.data == {"kind": "read", "toolCallId": "call_8f3a91", "paths": ["main.py"]}


def test_kiro_tool_call_paths_are_basenames_capped_at_three() -> None:
    line = _kiro_update(
        {
            "sessionUpdate": "tool_call",
            "toolCallId": "call_x",
            "title": "Edit Files",
            "kind": "edit",
            "locations": [{"path": f"/work/deep/nested/file{index}.py"} for index in range(5)],
        }
    )
    event = KiroAdapter().parse_event(line)
    assert event is not None
    assert event.data["paths"] == ["file0.py", "file1.py", "file2.py"]


def test_kiro_run_finished_carries_the_final_text_and_verdict() -> None:
    event = KiroAdapter().parse_event(KIRO_RUN_FINISHED)
    assert event is not None
    assert event.message == "Implemented the change and ran the unit suite; all tests pass."
    assert event.data == {"status": "success", "stopReason": "end_turn"}


@pytest.mark.parametrize(
    "line",
    [
        KIRO_CHUNK,
        KIRO_INFO_UPDATE,
        KIRO_TOOL_CALL_UPDATE,
        KIRO_COMMANDS_UPDATE,
        KIRO_CONFIG_UPDATE,
        _kiro_update({"sessionUpdate": "some_future_subtype_v4", "x": 1}),
    ],
    ids=["chunk", "info_update", "tool_call_update", "commands", "config", "unknown_subtype"],
)
def test_kiro_session_update_noise_returns_none(line: str) -> None:
    """Subtypes are where the volume lives, so an unknown one must NEVER become a heartbeat —
    51 chunk heartbeats per reply is the dashboard flood this parser rewrite exists to end."""
    assert KiroAdapter().parse_event(line) is None


def test_kiro_the_51_chunk_flood_produces_zero_events() -> None:
    adapter = KiroAdapter()
    chunks = [_kiro_chunk(f" tok{index}") for index in range(51)]
    assert [adapter.parse_event(line) for line in chunks] == [None] * 51


def test_kiro_real_transcript_produces_exactly_five_events() -> None:
    """The whole 103-line production stream maps to start, three tool calls, and finish."""
    adapter = KiroAdapter()
    events = [
        event
        for line in kiro_real_transcript()
        if (event := adapter.parse_event(line)) is not None
    ]
    assert [event.type for event in events] == [
        EventType.HARNESS_STARTED,
        EventType.TOOL_USED,
        EventType.TOOL_USED,
        EventType.TOOL_USED,
        EventType.HARNESS_FINISHED,
    ]


def test_kiro_skips_the_interleaved_log_lines_silently() -> None:
    adapter = KiroAdapter()
    assert adapter.parse_event(KIRO_INFO_LOG) is None
    assert adapter.parse_event("[INFO] kas.server: listening on 127.0.0.1:52119") is None


def test_kiro_unknown_top_level_type_is_the_one_forward_compat_heartbeat() -> None:
    """A NEW top-level type is rare and worth surfacing; a new subtype is not (volume)."""
    event = KiroAdapter().parse_event(json.dumps({"type": "runPaused", "data": {}}))
    assert event is not None
    assert event.type is EventType.HEARTBEAT
    assert event.data == {"kind": "runPaused", "unmapped": True}


def test_kiro_does_not_invent_events_from_ordinary_json() -> None:
    # No usable top-level `type`: a plain JSON log line must not become a progress event.
    adapter = KiroAdapter()
    assert adapter.parse_event(json.dumps({"foo": "bar", "count": 3})) is None
    assert adapter.parse_event(json.dumps({"type": 42})) is None
    assert adapter.parse_event(json.dumps({"type": None, "data": {}})) is None


# ---------------------------------------------------------------------------
# extract_usage
# ---------------------------------------------------------------------------


def test_claude_extract_usage_reads_only_the_final_result_line() -> None:
    usage = ClaudeAdapter().extract_usage(SAMPLE_STREAMS["claude"])
    # input_tokens excludes cache reads/writes in Anthropic's accounting, so they are added in.
    assert usage.input_tokens == 1_000 + 40_000 + 3_000
    # ... and the cache shares are also broken out on their own: reads are billed at a fraction
    # of fresh input (explains a large-but-cheap job), writes at a premium over it.
    assert usage.cache_read_input_tokens == 40_000
    assert usage.cache_creation_input_tokens == 3_000
    assert usage.output_tokens == 2_500
    assert usage.cost_usd == "0.421300"
    assert usage.duration_sec == 123
    assert isinstance(usage, Usage)


def test_claude_extract_usage_cache_reads_default_to_zero_when_absent() -> None:
    line = json.loads(CLAUDE_RESULT)
    del line["usage"]["cache_read_input_tokens"]
    usage = ClaudeAdapter().extract_usage([json.dumps(line)])
    assert usage.cache_read_input_tokens == 0
    assert usage.input_tokens == 1_000 + 3_000


def test_claude_extract_usage_cache_writes_default_to_zero_when_absent() -> None:
    line = json.loads(CLAUDE_RESULT)
    del line["usage"]["cache_creation_input_tokens"]
    usage = ClaudeAdapter().extract_usage([json.dumps(line)])
    assert usage.cache_creation_input_tokens == 0
    assert usage.input_tokens == 1_000 + 40_000


def test_claude_extract_usage_ignores_the_placeholder_per_step_token_counts() -> None:
    # Per-step output_tokens on assistant messages is a placeholder; summing it is always wrong.
    noisy = json.dumps(
        {
            "type": "assistant",
            "message": {"content": [{"type": "text", "text": "x"}], "usage": {"output_tokens": 1}},
        }
    )
    usage = ClaudeAdapter().extract_usage([noisy, noisy, CLAUDE_RESULT])
    assert usage.output_tokens == 2_500


def test_claude_extract_usage_is_zero_without_a_result_line() -> None:
    assert ClaudeAdapter().extract_usage([CLAUDE_INIT, CLAUDE_TOOL_USE]) == Usage()


def test_codex_extract_usage_reads_turn_completed_without_double_counting() -> None:
    usage = CodexAdapter().extract_usage(SAMPLE_STREAMS["codex"])
    # cached_input_tokens and reasoning_output_tokens are subsets, so they are NOT added on.
    assert usage.input_tokens == 12_000
    assert usage.output_tokens == 3_400
    # Codex reports tokens only; this zero means "unpriced", not "free".
    assert usage.cost_usd == "0"


def test_codex_extract_usage_sums_across_turns_of_a_resumed_run() -> None:
    usage = CodexAdapter().extract_usage([CODEX_TURN_COMPLETED, CODEX_TURN_COMPLETED])
    assert usage.input_tokens == 24_000
    assert usage.output_tokens == 6_800


def test_kiro_extract_usage_sums_the_context_breakdown_categories() -> None:
    usage = KiroAdapter().extract_usage([KIRO_RUN_STARTED, KIRO_INFO_UPDATE, KIRO_RUN_FINISHED])
    # 494 + 2110 + 3817 + 1905: top-level category tokens only; the per-file `items` are the
    # split of their category's own total, so counting them would double-count.
    assert usage.input_tokens == 8_326
    # Kiro bills subscription credits, not dollars: "0" means unpriced, never free.
    assert usage.cost_usd == "0"


def test_kiro_extract_usage_takes_the_last_info_update_not_a_sum() -> None:
    # Occupancy is cumulative; summing the 23 updates of the characterised run would overstate
    # it more than twentyfold.
    earlier = _kiro_update(
        {
            "sessionUpdate": "session_info_update",
            "_meta": {"kiro": {"breakdown": {"messages": {"tokens": 100, "items": []}}}},
        }
    )
    adapter = KiroAdapter()
    assert adapter.extract_usage([earlier, KIRO_INFO_UPDATE]).input_tokens == 8_326
    assert adapter.extract_usage([KIRO_INFO_UPDATE, earlier]).input_tokens == 100


def test_kiro_extract_usage_output_is_the_chunk_count() -> None:
    # The stream carries no output token figure. Production transcript: each chunk carries
    # ~one model token, so chunk COUNT is the estimate — a character sum would overstate ~4x.
    chunks = [_kiro_chunk("He"), _kiro_chunk("llo"), _kiro_chunk(" world")]
    usage = KiroAdapter().extract_usage([KIRO_RUN_STARTED, *chunks, KIRO_RUN_FINISHED])
    assert usage.output_tokens == 3


def test_kiro_extract_usage_returns_zeros_when_nothing_is_reported() -> None:
    """Zeros mean "not reported"; a stream with no info updates or chunks must not raise."""
    assert KiroAdapter().extract_usage([KIRO_RUN_STARTED, KIRO_TOOL_CALL]) == Usage()


def test_extract_usage_never_raises_on_malformed_output(adapter: HarnessAdapter) -> None:
    assert isinstance(adapter.extract_usage(MALFORMED_LINES), Usage)
    assert isinstance(adapter.extract_usage([]), Usage)


# ---------------------------------------------------------------------------
# session_id_from_output
# ---------------------------------------------------------------------------


def test_claude_session_id_comes_from_the_result_line() -> None:
    assert (
        ClaudeAdapter().session_id_from_output(SAMPLE_STREAMS["claude"])
        == "11111111-2222-3333-4444-555555555555"
    )


def test_claude_falls_back_to_the_init_line_when_the_job_was_killed_mid_run() -> None:
    assert (
        ClaudeAdapter().session_id_from_output([CLAUDE_INIT, CLAUDE_TOOL_USE])
        == "11111111-2222-3333-4444-555555555555"
    )


def test_codex_session_id_comes_from_thread_started() -> None:
    assert CodexAdapter().session_id_from_output(SAMPLE_STREAMS["codex"]) == "th_0199abc"


def test_kiro_session_id_comes_from_data_session_id() -> None:
    # Every sessionUpdate and the runFinished line carry data.sessionId ("sess_...") — the
    # value `--resume-id` takes.
    assert KiroAdapter().session_id_from_output(kiro_real_transcript()) == KIRO_SESSION_ID


def test_kiro_session_id_takes_the_last_reported_id() -> None:
    older = json.dumps(
        {"type": "runFinished", "data": {"sessionId": "sess_old", "status": "success"}}
    )
    # A run that re-established a session must report the live id, not the first one seen.
    assert KiroAdapter().session_id_from_output([older, KIRO_CHUNK]) == KIRO_SESSION_ID


def test_session_id_is_none_when_the_harness_reported_none(adapter: HarnessAdapter) -> None:
    assert adapter.session_id_from_output(MALFORMED_LINES) is None


# ---------------------------------------------------------------------------
# credentials_env
# ---------------------------------------------------------------------------


def test_codex_maps_the_contract_secret_key_to_the_env_var_the_cli_reads() -> None:
    env = CodexAdapter().credentials_env({"OPENAI_API_KEY": "sk-secret-value"})
    # The secret is keyed OPENAI_API_KEY per contract §4.4, but only CODEX_API_KEY is read
    # directly by `codex exec`; OPENAI_API_KEY needs an interactive login pipe.
    assert env["CODEX_API_KEY"] == "sk-secret-value"
    assert "OPENAI_API_KEY" not in env
    assert env["CODEX_HOME"] == "/state/codex"


def test_codex_omits_the_api_key_var_when_the_secret_is_absent() -> None:
    for secrets in ({}, {"OPENAI_API_KEY": ""}, {"SOMETHING_ELSE": "x"}):
        env = CodexAdapter().credentials_env(secrets)
        assert "CODEX_API_KEY" not in env
        assert env["CODEX_HOME"] == "/state/codex"


def test_kiro_maps_its_api_key_and_omits_it_when_absent() -> None:
    env = KiroAdapter().credentials_env({"KIRO_API_KEY": "kiro-secret-value"})
    assert env["KIRO_API_KEY"] == "kiro-secret-value"
    assert env["KIRO_SKIP_BINARY_PINNING"] == "1"
    assert Path(env["KIRO_HOME"]).is_absolute()

    assert "KIRO_API_KEY" not in KiroAdapter().credentials_env({})


def test_claude_authenticates_through_bedrock_and_ignores_any_secret() -> None:
    env = ClaudeAdapter().credentials_env({"ANTHROPIC_API_KEY": "leaked-value"})
    assert env["CLAUDE_CODE_USE_BEDROCK"] == "1"
    assert env["CLAUDE_CONFIG_DIR"] == "/state/claude"
    assert env["CLAUDE_CODE_PROJECT_DIR_NAME"] == "work"
    assert env["DISABLE_UPDATES"] == "1"
    # A stray key in this harness's secret must not be forwarded: it would route prompts to the
    # Anthropic API instead of to Bedrock under the job's audited role.
    assert "leaked-value" not in " ".join(env.values())
    assert "ANTHROPIC_API_KEY" not in env


def test_credentials_env_never_echoes_a_secret_value_in_a_raised_message(
    adapter: HarnessAdapter,
) -> None:
    sentinel = "SUPER-SECRET-SENTINEL"
    secrets = {key: sentinel for key in ("OPENAI_API_KEY", "KIRO_API_KEY", "ANTHROPIC_API_KEY")}
    try:
        env = adapter.credentials_env(secrets)
    except Exception as exc:  # noqa: BLE001 - the assertion is about the message, not the type.
        assert sentinel not in str(exc)
        return
    # Where the value is legitimately present it is a value, never embedded in a var name.
    assert sentinel not in " ".join(env)


def test_claude_project_dir_name_satisfies_the_cli_validation_rule() -> None:
    # An invalid value is silently ignored, scattering session state and breaking resume.
    import re

    from harness.claude import PROJECT_DIR_NAME

    assert re.fullmatch(r"[A-Za-z0-9_-]{1,64}", PROJECT_DIR_NAME)


@pytest.mark.parametrize("bad", ["relative/path", "/", ""])
def test_kiro_home_guardrail_rejects_values_the_cli_would_silently_ignore(bad: str) -> None:
    with pytest.raises(HarnessError):
        validated_kiro_home(bad)


def test_kiro_home_guardrail_rejects_an_ancestor_of_home() -> None:
    ancestor = str(Path.home().resolve().parent)
    with pytest.raises(HarnessError):
        validated_kiro_home(ancestor)
    with pytest.raises(HarnessError):
        validated_kiro_home(str(Path.home()))


def test_kiro_home_guardrail_accepts_the_configured_state_dir() -> None:
    assert validated_kiro_home() == "/state/kiro"


# ---------------------------------------------------------------------------
# runtime_env (per-job environment, merged over credentials_env)
# ---------------------------------------------------------------------------


def test_claude_runtime_env_pins_the_model_for_subagents() -> None:
    env = ClaudeAdapter().runtime_env(make_job(model="pinned-model"))
    assert env["ANTHROPIC_MODEL"] == "pinned-model"


def test_kiro_runtime_env_matches_the_headless_timeout_to_the_job_budget() -> None:
    env = KiroAdapter().runtime_env(make_job(harness="kiro", maxDurationSec=5_400))
    assert env["KIRO_HEADLESS_WORKFLOW_TIMEOUT_SECS"] == "5400"


# ---------------------------------------------------------------------------
# instruction_files / AGENTS.md
# ---------------------------------------------------------------------------


def test_every_adapter_generates_only_agents_md(adapter: HarnessAdapter, tmp_path: Path) -> None:
    files = adapter.instruction_files(make_job(harness=adapter.name), workspace=tmp_path)
    # Exactly one file, under the portable name — no CLAUDE.md, no .kiro/steering duplicate to
    # drift out of sync with it.
    assert list(files) == [AGENTS_MD_FILENAME]


def test_generated_agents_md_stays_inside_the_harness_doc_budget(
    adapter: HarnessAdapter, tmp_path: Path
) -> None:
    # Codex caps total project docs at 32 KiB and reads the root file first, so a fat root file
    # starves the repository's own nested AGENTS.md files.
    files = adapter.instruction_files(
        make_job(harness=adapter.name, prompt="x" * 32_768), workspace=tmp_path
    )
    content = files[AGENTS_MD_FILENAME]
    assert len(content.encode("utf-8")) <= AGENTS_MD_MAX_BYTES
    assert AGENTS_MD_MAX_BYTES == 8 * 1024


def test_generated_agents_md_is_small_for_a_normal_prompt(tmp_path: Path) -> None:
    content = ClaudeAdapter().instruction_files(make_job(), workspace=tmp_path)[AGENTS_MD_FILENAME]
    assert len(content.encode("utf-8")) < AGENTS_MD_MAX_BYTES


def test_generated_agents_md_points_at_the_spec_and_states_the_house_rules(
    tmp_path: Path,
) -> None:
    job = make_job(specPath=".kiro/specs/foo")
    content = CodexAdapter().instruction_files(job, workspace=tmp_path)[AGENTS_MD_FILENAME]
    assert ".kiro/specs/foo" in content
    assert job.work_branch in content
    assert job.base_ref in content
    assert job.prompt in content
    for rule in ("inside this checkout", "reviewable commits", "CI secrets", "tests"):
        assert rule in content


def test_generated_agents_md_tells_the_agent_the_platform_publishes(tmp_path: Path) -> None:
    # Field feedback (2026-10-28): an agent's final summary said "I couldn't push (no GitHub
    # credentials), so the commit is local" for work the platform then pushed and PR'd. The
    # credential isolation is correct; the agent just has to be told the publishing contract so
    # it stops reporting a false caveat.
    content = ClaudeAdapter().instruction_files(make_job(), workspace=tmp_path)[
        AGENTS_MD_FILENAME
    ]
    assert "the platform publishes" in content
    assert "the platform pushes your branch" in content


def test_generated_agents_md_handles_a_job_without_a_spec_path(tmp_path: Path) -> None:
    files = KiroAdapter().instruction_files(
        make_job(harness="kiro", specPath=None), workspace=tmp_path
    )
    assert "No spec path was supplied" in files[AGENTS_MD_FILENAME]


def test_generation_is_skipped_when_the_repository_ships_its_own_agents_md(
    adapter: HarnessAdapter, tmp_path: Path
) -> None:
    hand_written = tmp_path / AGENTS_MD_FILENAME
    hand_written.write_text("# Our own house rules\n", encoding="utf-8")

    assert adapter.instruction_files(make_job(harness=adapter.name), workspace=tmp_path) == {}
    # And it is genuinely untouched, not rewritten with identical-looking content.
    assert hand_written.read_text(encoding="utf-8") == "# Our own house rules\n"


def test_all_three_adapters_generate_byte_identical_steering(tmp_path: Path) -> None:
    """One repo must drive all three harnesses, so the steering cannot vary by adapter."""
    job = make_job()
    rendered = {
        cls.name: cls().instruction_files(job, workspace=tmp_path)[AGENTS_MD_FILENAME]
        for cls in ADAPTER_CLASSES
    }
    assert len(set(rendered.values())) == 1


def _write_steering(workspace: Path, *names: str) -> None:
    steering = workspace / ".kiro" / "steering"
    steering.mkdir(parents=True)
    for name in names:
        (steering / name).write_text(f"# {name}\n", encoding="utf-8")


def test_agents_md_lists_the_repos_kiro_steering_files(tmp_path: Path) -> None:
    # Kiro reads .kiro/steering natively; the section exists so the same conventions reach
    # claude and codex instead of steering only one of the three harnesses.
    _write_steering(tmp_path, "tech.md", "structure.md")
    content = ClaudeAdapter().instruction_files(make_job(), workspace=tmp_path)[AGENTS_MD_FILENAME]
    assert "## Project steering" in content
    assert "`.kiro/steering/structure.md`" in content
    assert "`.kiro/steering/tech.md`" in content
    assert "Read these before starting" in content


def test_agents_md_omits_the_steering_section_without_the_directory(tmp_path: Path) -> None:
    # No dir, and an empty dir (no *.md), must both render without the section.
    job = make_job()
    assert "Project steering" not in ClaudeAdapter().instruction_files(
        job, workspace=tmp_path
    )[AGENTS_MD_FILENAME]
    (tmp_path / ".kiro" / "steering").mkdir(parents=True)
    assert "Project steering" not in ClaudeAdapter().instruction_files(
        job, workspace=tmp_path
    )[AGENTS_MD_FILENAME]


def test_agents_md_steering_listing_is_capped_and_stays_inside_the_budget(
    tmp_path: Path,
) -> None:
    _write_steering(tmp_path, *(f"convention-{index:02d}.md" for index in range(15)))
    content = ClaudeAdapter().instruction_files(
        make_job(prompt="x" * 32_768), workspace=tmp_path
    )[AGENTS_MD_FILENAME]
    assert content.count("`.kiro/steering/") == 10
    assert len(content.encode("utf-8")) <= AGENTS_MD_MAX_BYTES


def test_agents_md_steering_section_is_byte_identical_across_adapters(tmp_path: Path) -> None:
    # The section is a pure function of (job, workspace contents), so the one-repo-drives-all
    # property must survive it.
    _write_steering(tmp_path, "tech.md", "structure.md")
    job = make_job()
    rendered = {
        cls().instruction_files(job, workspace=tmp_path)[AGENTS_MD_FILENAME]
        for cls in ADAPTER_CLASSES
    }
    assert len(rendered) == 1
    assert "## Project steering" in next(iter(rendered))


def test_agents_md_always_requires_running_the_repos_tests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The ALWAYS tier of "Testing your work" exists regardless of sandbox configuration.
    monkeypatch.delenv("FORGE_SANDBOX_ROLE_ARN", raising=False)
    content = ClaudeAdapter().instruction_files(make_job(), workspace=tmp_path)[AGENTS_MD_FILENAME]
    assert "## Testing your work" in content
    assert "state the result" in content


def test_agents_md_states_the_outcome_protocol(tmp_path: Path) -> None:
    # CONTRACT §4.5: a run that changes nothing must say why. The section is what gives the
    # runner's FAILED-by-default no-change classification its escape hatch.
    content = ClaudeAdapter().instruction_files(make_job(), workspace=tmp_path)[AGENTS_MD_FILENAME]
    assert "## Reporting your outcome" in content
    assert ".forge/outcome.json" in content
    assert "no_change_needed" in content
    assert "blocked" in content


def test_agents_md_omits_the_sandbox_tier_when_no_sandbox_is_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ADR-0009: an agent must never be told about a capability `forge-sandbox-creds` would
    # refuse. Empty and unset must behave identically (the CDK side injects "" when unset).
    for absent in (None, "", "   "):
        if absent is None:
            monkeypatch.delenv("FORGE_SANDBOX_ROLE_ARN", raising=False)
        else:
            monkeypatch.setenv("FORGE_SANDBOX_ROLE_ARN", absent)
        content = ClaudeAdapter().instruction_files(make_job(), workspace=tmp_path)[
            AGENTS_MD_FILENAME
        ]
        assert "forge-sandbox-creds" not in content
        assert "sandbox account" not in content
        assert "agenttest-" not in content


def test_agents_md_renders_the_sandbox_tier_when_the_role_arn_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(
        "FORGE_SANDBOX_ROLE_ARN", "arn:aws:iam::111122223333:role/agent-forge-dev-sandbox-agent"
    )
    content = ClaudeAdapter().instruction_files(make_job(), workspace=tmp_path)[AGENTS_MD_FILENAME]
    # The section names the mechanism, the stack-name convention, the cleanup duty, and the
    # nightly sweep — the four things ADR-0009 makes the agent responsible for.
    assert 'eval "$(forge-sandbox-creds)"' in content
    assert "`agenttest-`" in content
    assert "Destroy what you created" in content
    assert "swept nightly" in content
    # And it still fits the hard harness doc budget, even with a maximal prompt.
    big = ClaudeAdapter().instruction_files(
        make_job(prompt="x" * 32_768), workspace=tmp_path
    )[AGENTS_MD_FILENAME]
    assert len(big.encode("utf-8")) <= AGENTS_MD_MAX_BYTES
    assert 'eval "$(forge-sandbox-creds)"' in big


def test_agents_md_sandbox_tier_is_byte_identical_across_adapters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reading os.environ in render_agents_md is safe precisely because the variable is a
    # deployment constant, so the one-repo-drives-all-harnesses property must survive it.
    monkeypatch.setenv(
        "FORGE_SANDBOX_ROLE_ARN", "arn:aws:iam::111122223333:role/agent-forge-dev-sandbox-agent"
    )
    job = make_job()
    rendered = {
        cls().instruction_files(job, workspace=tmp_path)[AGENTS_MD_FILENAME]
        for cls in ADAPTER_CLASSES
    }
    assert len(rendered) == 1


# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------


def test_preflight_reports_the_version_on_success(
    adapter: HarnessAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded["argv"] = argv
        recorded["kwargs"] = kwargs
        return _Completed(argv, 0, stdout="1.2.3 (build 9)\n", stderr="")

    monkeypatch.setattr(harness.subprocess, "run", fake_run)
    result = adapter.preflight()

    assert result.ok is True
    assert result.version == "1.2.3 (build 9)"
    assert recorded["argv"] == [adapter.binary, "--version"]
    # Never a shell, and never without a timeout — preflight must not wedge container startup.
    assert "shell" not in recorded["kwargs"]
    assert recorded["kwargs"]["timeout"] > 0


def test_preflight_reports_a_missing_binary_rather_than_raising(
    adapter: HarnessAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError(2, "No such file or directory", argv[0])

    monkeypatch.setattr(harness.subprocess, "run", fake_run)
    result = adapter.preflight()

    assert result.ok is False
    assert adapter.binary in result.detail


def test_preflight_reports_a_timeout_rather_than_hanging(
    adapter: HarnessAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise _Timeout(argv, kwargs["timeout"])

    monkeypatch.setattr(harness.subprocess, "run", fake_run)
    assert adapter.preflight().ok is False


def test_preflight_reports_a_nonzero_version_exit_with_its_diagnostic(
    adapter: HarnessAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return _Completed(argv, 127, stdout="", stderr="libfoo.so missing\n")

    monkeypatch.setattr(harness.subprocess, "run", fake_run)
    result = adapter.preflight()

    assert result.ok is False
    assert "libfoo.so missing" in result.detail


# ---------------------------------------------------------------------------
# Exit codes and success gating
# ---------------------------------------------------------------------------


def test_every_adapter_treats_only_exit_zero_as_a_success_precondition(
    adapter: HarnessAdapter,
) -> None:
    assert adapter.exit_code_is_success(0) is True
    for code in (1, 2, 3, 4, 124, 143):
        assert adapter.exit_code_is_success(code) is False


def test_claude_requires_a_clean_result_line_not_just_exit_zero() -> None:
    adapter = ClaudeAdapter()
    assert adapter.run_succeeded(0, SAMPLE_STREAMS["claude"]) is True
    # Exit 0 with an error result is the real failure mode: max-turns exhaustion, API errors.
    errored = json.dumps(
        {"type": "result", "subtype": "error_max_turns", "is_error": True, "session_id": "s"}
    )
    assert adapter.run_succeeded(0, [CLAUDE_INIT, errored]) is False
    # A stream that never reached a result means the process died mid-run.
    assert adapter.run_succeeded(0, [CLAUDE_INIT]) is False
    assert adapter.run_succeeded(143, SAMPLE_STREAMS["claude"]) is False


def test_claude_exit_code_detail_names_sigterm() -> None:
    assert "SIGTERM" in ClaudeAdapter().exit_code_detail(143)


def test_codex_gates_success_on_the_terminal_event_because_exit_codes_are_undocumented() -> None:
    adapter = CodexAdapter()
    assert adapter.run_succeeded(0, SAMPLE_STREAMS["codex"]) is True
    # No turn.completed: the process was killed mid-stream but happened to exit 0.
    assert adapter.run_succeeded(0, [CODEX_THREAD_STARTED, CODEX_COMMAND_ITEM]) is False
    # A failure anywhere in the stream outweighs a later completed turn.
    assert adapter.run_succeeded(0, [CODEX_TURN_FAILED, CODEX_TURN_COMPLETED]) is False
    assert adapter.run_succeeded(1, SAMPLE_STREAMS["codex"]) is False


def test_codex_exit_code_detail_admits_the_codes_are_undocumented() -> None:
    detail = CodexAdapter().exit_code_detail(7)
    assert "7" in detail
    assert "does not document" in detail


@pytest.mark.parametrize(
    ("code", "fragment"),
    [
        (0, "cleanly"),
        (1, "general failure"),
        (3, "MCP server"),
        (4, "--agent"),
        (99, "undocumented"),
    ],
)
def test_kiro_exit_code_detail_is_actionable_per_documented_code(
    code: int, fragment: str
) -> None:
    assert fragment in KiroAdapter().exit_code_detail(code)


def test_kiro_exit_code_one_warns_about_the_closed_stdout_trap() -> None:
    # A *successful* kiro run also exits nonzero if stdout closed early, so the message must
    # send the reader to check that before blaming the job.
    assert "stdout" in KiroAdapter().exit_code_detail(1)


def test_kiro_run_succeeded_gates_on_the_run_finished_verdict() -> None:
    adapter = KiroAdapter()
    assert adapter.run_succeeded(0, kiro_real_transcript()) is True
    failed = json.dumps(
        {"type": "runFinished", "data": {"sessionId": KIRO_SESSION_ID, "status": "error"}}
    )
    assert adapter.run_succeeded(0, [KIRO_RUN_STARTED, failed]) is False
    # The last runFinished of a resumed or retried stream is the live verdict.
    assert adapter.run_succeeded(0, [failed, KIRO_RUN_FINISHED]) is True
    assert adapter.run_succeeded(1, kiro_real_transcript()) is False


def test_kiro_run_succeeded_without_a_run_finished_falls_back_to_the_exit_code() -> None:
    # Killed mid-run, or an upgraded CLI renamed the terminal line: exit 0 with no verdict must
    # not fail a healthy job, matching the pre-characterisation no-ERROR-event behaviour.
    adapter = KiroAdapter()
    assert adapter.run_succeeded(0, [KIRO_RUN_STARTED, KIRO_TOOL_CALL]) is True
    assert adapter.run_succeeded(1, [KIRO_RUN_STARTED, KIRO_TOOL_CALL]) is False


def test_kiro_adapter_docstring_warns_the_runner_to_drain_stdout() -> None:
    """The gotcha is only safe if it stays written down where the next reader will look."""
    import harness.kiro as kiro_module

    assert kiro_module.__doc__ is not None
    assert "stdout" in kiro_module.__doc__
    # The schema is characterised from one specific production transcript; the citation is what
    # lets the next person diff a future CLI's stream against something concrete.
    assert "2703f417" in kiro_module.__doc__


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _flag_value(argv: list[str], flag: str) -> str:
    """The value immediately following ``flag`` in ``argv``."""
    index = argv.index(flag)
    assert index + 1 < len(argv), f"{flag} has no value"
    return argv[index + 1]


def test_claude_tool_used_carries_a_truncated_salient_input() -> None:
    # CONTRACT §2.3: `forge logs --verbose` needs WHICH command, not the transcript.
    line = json.dumps(
        {
            "type": "assistant",
            "message": {
                "content": [
                    {
                        "type": "tool_use",
                        "name": "Bash",
                        "input": {"command": "pytest -x " + "a" * 400},
                    }
                ]
            },
        }
    )
    event = ClaudeAdapter().parse_event(line)
    assert event is not None
    tool_input = event.data["toolInput"]
    assert tool_input.startswith("pytest -x ")
    assert len(tool_input) <= 160


def test_claude_tool_used_omits_the_input_for_prompt_shaped_payloads() -> None:
    line = json.dumps(
        {
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "tool_use", "name": "Task", "input": {"prompt": "a huge prompt"}}
                ]
            },
        }
    )
    event = ClaudeAdapter().parse_event(line)
    assert event is not None
    assert "toolInput" not in event.data
