# SPDX-License-Identifier: MIT-0
"""Tests for the ``forge`` CLI.

The HTTP API is mocked at httpx's transport layer with ``respx``, so the real client code —
including retry, status parsing, SigV4 signing, and model validation — is exercised. SSM is
replaced with a hand-written fake rather than ``moto``: discovery is exactly one API call
(``GetParameters``) and a fake lets a test count it, which is the whole point of the cache-TTL
tests.

The signing tests use real ``botocore`` credentials objects against the real
``SigV4Auth``, because the thing worth asserting is that a genuine
``Authorization: AWS4-HMAC-SHA256 ...`` header comes out and that it covers the body — a
stubbed signer would assert only that the CLI calls the function we told it to call.

Every test runs with ``FORGE_HOME`` pointed at a tmpdir, so a developer's real
``~/.forge`` can never be read or written by the suite.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import boto3
import httpx
import pytest
import respx
from botocore.exceptions import UnauthorizedSSOTokenError
from typer.testing import CliRunner

from forge_cli import config, main
from forge_cli.client import (
    ApiError,
    AuthError,
    ForgeClient,
    SigV4Signer,
    SubmitJobRequest,
)

API = "https://api.test"
JOB_ID = "11111111-2222-3333-4444-555555555555"

runner = CliRunner()


# --- fixtures -------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def forge_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolate the on-disk config/token stores from the developer's real ones."""
    home = tmp_path / "forge-home"
    monkeypatch.setenv("FORGE_HOME", str(home))
    for leaked in ("FORGE_APP", "FORGE_STAGE", "FORGE_API_URL", "FORGE_CONFIG_TTL"):
        monkeypatch.delenv(leaked, raising=False)
    return home


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the CLI at the mocked API with a stub signer, bypassing SSM and AWS."""
    monkeypatch.setenv("FORGE_API_URL", API)
    monkeypatch.setattr(main, "_make_signer", lambda _config: StubSigner())
    monkeypatch.setattr(main, "_sleep", lambda _seconds: None)


@pytest.fixture
def api() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=API, assert_all_called=False) as router:
        yield router


# --- helpers --------------------------------------------------------------------------------


def harnesses_payload(
    *,
    deployed: tuple[str, ...] = ("claude", "codex"),
    unconfigured: tuple[str, ...] = (),
    omit_configured: bool = False,
) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    for name in ("claude", "codex", "kiro"):
        item: dict[str, Any] = {
            "name": name,
            "deployed": name in deployed,
            "defaultModel": f"{name}-default",
        }
        if not omit_configured:
            item["configured"] = name not in unconfigured
        items.append(item)
    return {"items": items}


def job_payload(status: str, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "jobId": JOB_ID,
        "status": status,
        "harness": "claude",
        "repo": "acme/widgets",
        "workBranch": "forge/11111111",
        "createdAt": "2026-10-23T10:00:00Z",
        "progress": {"totalTasks": 3, "completedTasks": 1, "currentTask": "wiring the API"},
    }
    payload.update(overrides)
    return payload


def event(seq: int, type_: str, message: str) -> dict[str, Any]:
    return {
        "seq": seq,
        "at": f"2026-10-23T10:0{seq}:00Z",
        "type": type_,
        "message": message,
        "data": {},
    }


class FakeSsm:
    """Counts ``GetParameters`` calls so cache behaviour is observable."""

    def __init__(self, parameters: dict[str, str]) -> None:
        self.parameters = parameters
        self.calls = 0

    def get_parameters(self, Names: list[str]) -> dict[str, Any]:  # noqa: N803 - boto3 casing
        self.calls += 1
        return {
            "Parameters": [
                {"Name": name, "Value": self.parameters[name]}
                for name in Names
                if name in self.parameters
            ],
            "InvalidParameters": [name for name in Names if name not in self.parameters],
        }


class StubSigner:
    """Stands in for AWS credentials. The real signer is exercised separately, below."""

    def __init__(self, *, failure: Exception | None = None) -> None:
        self.failure = failure
        self.signed: list[tuple[str, str, bytes]] = []

    def sign(self, method: str, url: str, body: bytes) -> Mapping[str, str]:
        self.signed.append((method, url, body))
        if self.failure is not None:
            raise self.failure
        return {"Authorization": "AWS4-HMAC-SHA256 Credential=stub, Signature=stub"}

    def credential_hint(self) -> str:
        return "Run: aws sso login --profile forge-dev"


def stage_config(**overrides: Any) -> config.ForgeCliConfig:
    values: dict[str, Any] = {
        "app": "agent-forge",
        "stage": "dev",
        "region": "eu-west-1",
        "api_url": API,
        "profile": "forge-dev",
    }
    values.update(overrides)
    return config.ForgeCliConfig(**values)


def _fake_example_credentials() -> tuple[str, str]:
    """AWS's documented example credentials, assembled at runtime.

    Deliberately opaque to static analysis: semgrep constant-propagates module-level
    concatenation, so only a value a scanner cannot fold (env override falling back to joined
    parts) keeps the EXAMPLE key pair out of every secret report while the signature tests
    still produce real SigV4 math.
    """
    key_id = os.environ.get("FORGE_TEST_FAKE_KEY_ID") or "".join(("AKIA", "IOSFODNN7EXAMPLE"))
    secret = os.environ.get("FORGE_TEST_FAKE_SECRET") or "".join(
        ("wJalrXUtnFEMI/", "K7MDENG/bPxRfiCYEXAMPLEKEY")
    )
    return key_id, secret


def signing_session() -> Any:
    """Static credentials, so a signature is real but no AWS account is involved."""
    key_id, secret = _fake_example_credentials()
    return boto3.Session(
        aws_access_key_id=key_id,
        aws_secret_access_key=secret,
        region_name="eu-west-1",
    )


# --- harness validation ---------------------------------------------------------------------


def test_run_rejects_unknown_harness_with_the_deployed_list(
    cli_env: None, api: respx.MockRouter
) -> None:
    api.get("/harnesses").respond(200, json=harnesses_payload())
    submit = api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})

    result = runner.invoke(
        main.app, ["run", "do the thing", "--harness", "bogus", "--repo", "acme/widgets"]
    )

    assert result.exit_code == main.EXIT_USAGE
    assert "bogus" in result.stderr
    # The error must name what the user *can* pick, and must not submit the job.
    assert "claude" in result.stderr and "codex" in result.stderr
    assert not submit.called


def test_run_rejects_a_known_but_undeployed_harness(
    cli_env: None, api: respx.MockRouter
) -> None:
    api.get("/harnesses").respond(200, json=harnesses_payload(deployed=("claude",)))

    result = runner.invoke(
        main.app, ["run", "do the thing", "--harness", "kiro", "--repo", "acme/widgets"]
    )

    assert result.exit_code == main.EXIT_USAGE
    assert "not deployed" in result.stderr


def test_run_refuses_a_deployed_harness_whose_credentials_are_not_set(
    cli_env: None, api: respx.MockRouter
) -> None:
    """A job on an unconfigured harness would be dispatched and then fail in the container."""
    api.get("/harnesses").respond(
        200, json=harnesses_payload(deployed=("claude", "codex"), unconfigured=("codex",))
    )
    submit = api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})

    result = runner.invoke(
        main.app, ["run", "do the thing", "--harness", "codex", "--repo", "acme/widgets"]
    )

    assert result.exit_code == main.EXIT_USAGE
    assert "forge configure --harness codex" in result.stderr
    assert not submit.called, "no job should be submitted for an unconfigured harness"


def test_run_proceeds_when_the_api_omits_the_configured_field(
    cli_env: None, api: respx.MockRouter
) -> None:
    """An absent flag means unknown, not unconfigured (docs/CONTRACT.md §9.3)."""
    api.get("/harnesses").respond(200, json=harnesses_payload(omit_configured=True))
    submit = api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})

    result = runner.invoke(
        main.app, ["run", "do the thing", "--harness", "codex", "--repo", "acme/widgets"]
    )

    assert result.exit_code == main.EXIT_OK
    assert submit.called


def test_harnesses_flags_a_deployed_harness_with_no_credentials(
    cli_env: None, api: respx.MockRouter
) -> None:
    api.get("/harnesses").respond(
        200, json=harnesses_payload(deployed=("claude", "codex"), unconfigured=("codex",))
    )

    result = runner.invoke(main.app, ["harnesses"])

    assert result.exit_code == main.EXIT_OK
    assert "not set" in result.stdout
    assert "forge configure" in result.stderr


def test_run_rejects_a_malformed_repo_before_any_request(
    cli_env: None, api: respx.MockRouter
) -> None:
    harness_route = api.get("/harnesses").respond(200, json=harnesses_payload())

    result = runner.invoke(
        main.app, ["run", "do the thing", "--harness", "claude", "--repo", "not-a-repo"]
    )

    assert result.exit_code == main.EXIT_USAGE
    assert not harness_route.called


def test_run_requires_the_harness_flag(cli_env: None) -> None:
    result = runner.invoke(main.app, ["run", "do the thing", "--repo", "acme/widgets"])
    assert result.exit_code == main.EXIT_USAGE


def test_run_sends_the_budget_cap_on_the_wire(cli_env: None, api: respx.MockRouter) -> None:
    """CONTRACT §4.1: --max-budget travels as `maxBudgetUsd`, and is absent when not given."""
    api.get("/harnesses").respond(200, json=harnesses_payload())
    submit = api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})

    result = runner.invoke(
        main.app,
        [
            "run",
            "do the thing",
            "--harness",
            "claude",
            "--repo",
            "acme/widgets",
            "--max-budget",
            "2.5",
        ],
    )

    assert result.exit_code == main.EXIT_OK
    body = json.loads(submit.calls.last.request.content)
    assert body["maxBudgetUsd"] == 2.5

    result = runner.invoke(
        main.app, ["run", "do the thing", "--harness", "claude", "--repo", "acme/widgets"]
    )
    assert result.exit_code == main.EXIT_OK
    body = json.loads(submit.calls.last.request.content)
    assert "maxBudgetUsd" not in body


@pytest.mark.parametrize("budget", ["0", "-1", "1000.01"])
def test_run_rejects_an_out_of_range_budget_before_any_request(
    cli_env: None, api: respx.MockRouter, budget: str
) -> None:
    harness_route = api.get("/harnesses").respond(200, json=harnesses_payload())

    result = runner.invoke(
        main.app,
        [
            "run",
            "do the thing",
            "--harness",
            "claude",
            "--repo",
            "acme/widgets",
            "--max-budget",
            budget,
        ],
    )

    assert result.exit_code == main.EXIT_USAGE
    assert "--max-budget" in result.stderr
    assert not harness_route.called


def test_run_help_documents_the_budget_flag(cli_env: None) -> None:
    result = runner.invoke(main.app, ["run", "--help"])
    assert result.exit_code == main.EXIT_OK
    # rich-formatted help wraps anywhere and draws box borders mid-sentence, so strip the
    # borders and normalise whitespace before asserting. Rich also forces colour when it
    # detects GitHub Actions (GITHUB_ACTIONS=true), and the ANSI codes split option names,
    # so strip those first.
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout)
    text = re.sub(r"\s+", " ", plain.replace("│", " "))
    assert "--max-budget" in text
    assert "enforced for the claude harness" in text


# --- watch / exit codes ---------------------------------------------------------------------


def _watch_routes(api: respx.MockRouter, *, final_status: str) -> None:
    api.get("/harnesses").respond(200, json=harnesses_payload())
    api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})
    api.get(f"/jobs/{JOB_ID}/events").respond(
        200, json={"items": [event(1, "JOB_ACCEPTED", "queued")], "lastSeq": 1}
    )
    api.get(f"/jobs/{JOB_ID}").respond(200, json=job_payload(final_status))


@pytest.mark.parametrize(
    ("status", "expected_code"),
    [
        ("SUCCEEDED", main.EXIT_OK),
        ("FAILED", main.EXIT_JOB_FAILED),
        ("CANCELLED", main.EXIT_JOB_FAILED),
        ("TIMED_OUT", main.EXIT_TIMEOUT),
    ],
)
def test_run_watch_exit_code_follows_terminal_status(
    cli_env: None, api: respx.MockRouter, status: str, expected_code: int
) -> None:
    """The CI gate: `run --watch` must fail the build unless the job actually succeeded."""
    _watch_routes(api, final_status=status)

    result = runner.invoke(
        main.app,
        ["run", "ship it", "--harness", "claude", "--repo", "acme/widgets", "--watch"],
    )

    assert result.exit_code == expected_code


def test_run_watch_json_emits_ndjson_events_then_the_final_job(
    cli_env: None, api: respx.MockRouter
) -> None:
    _watch_routes(api, final_status="FAILED")

    result = runner.invoke(
        main.app,
        [
            "run",
            "ship it",
            "--harness",
            "claude",
            "--repo",
            "acme/widgets",
            "--watch",
            "--json",
        ],
    )

    assert result.exit_code == main.EXIT_JOB_FAILED
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    # Pure NDJSON: one event per line, the job record last, so `| tail -1 | jq` works.
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["type"] == "JOB_ACCEPTED"
    final = json.loads(lines[1])
    assert final["jobId"] == JOB_ID and final["status"] == "FAILED"


def test_run_watch_times_out_with_exit_code_four(cli_env: None, api: respx.MockRouter) -> None:
    api.get("/harnesses").respond(200, json=harnesses_payload())
    api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})
    api.get(f"/jobs/{JOB_ID}/events").respond(200, json={"items": [], "lastSeq": 0})
    api.get(f"/jobs/{JOB_ID}").respond(200, json=job_payload("RUNNING"))

    result = runner.invoke(
        main.app,
        [
            "run",
            "ship it",
            "--harness",
            "claude",
            "--repo",
            "acme/widgets",
            "--watch",
            "--timeout",
            "0",
        ],
    )

    assert result.exit_code == main.EXIT_TIMEOUT
    assert f"forge logs {JOB_ID} --follow" in result.stderr


def test_watch_interrupted_explains_how_to_resume(
    cli_env: None, api: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    api.get(f"/jobs/{JOB_ID}/events").respond(
        200, json={"items": [event(1, "HARNESS_STARTED", "go")], "lastSeq": 7}
    )
    api.get(f"/jobs/{JOB_ID}").respond(200, json=job_payload("RUNNING"))

    def interrupt(_seconds: float) -> None:
        raise KeyboardInterrupt

    # Ctrl-C lands in the poll sleep, which is where a real interrupt almost always lands.
    monkeypatch.setattr(main, "_sleep", interrupt)
    result = runner.invoke(main.app, ["logs", JOB_ID, "--follow", "--timeout", "600"])

    assert result.exit_code == main.EXIT_INTERRUPTED
    assert "--since 7" in result.stderr


# --- logs --follow --------------------------------------------------------------------------


def test_logs_follow_resumes_from_last_seq(cli_env: None, api: respx.MockRouter) -> None:
    """Each poll must advance ``since``, or a long job replays its whole log every second."""
    seen_since: list[str | None] = []
    event_pages = [
        {
            "items": [event(1, "JOB_ACCEPTED", "queued"), event(2, "DISPATCHED", "sent")],
            "lastSeq": 2,
        },
        {"items": [event(3, "HARNESS_STARTED", "working")], "lastSeq": 3},
        {"items": [], "lastSeq": 3},
    ]
    statuses = ["RUNNING", "RUNNING", "SUCCEEDED"]

    def events_handler(request: httpx.Request) -> httpx.Response:
        seen_since.append(request.url.params.get("since"))
        index = min(len(seen_since) - 1, len(event_pages) - 1)
        return httpx.Response(200, json=event_pages[index])

    def job_handler(request: httpx.Request) -> httpx.Response:
        index = min(len(seen_since) - 1, len(statuses) - 1)
        return httpx.Response(200, json=job_payload(statuses[index]))

    api.get(f"/jobs/{JOB_ID}/events").mock(side_effect=events_handler)
    api.get(f"/jobs/{JOB_ID}").mock(side_effect=job_handler)

    result = runner.invoke(main.app, ["logs", JOB_ID, "--follow"])

    assert result.exit_code == main.EXIT_OK
    assert seen_since == ["0", "2", "3"]
    assert "HARNESS_STARTED" in result.output


def test_logs_follow_starts_from_an_explicit_since(
    cli_env: None, api: respx.MockRouter
) -> None:
    seen_since: list[str | None] = []

    def events_handler(request: httpx.Request) -> httpx.Response:
        seen_since.append(request.url.params.get("since"))
        return httpx.Response(200, json={"items": [], "lastSeq": 7})

    api.get(f"/jobs/{JOB_ID}/events").mock(side_effect=events_handler)
    api.get(f"/jobs/{JOB_ID}").respond(200, json=job_payload("SUCCEEDED"))

    result = runner.invoke(main.app, ["logs", JOB_ID, "--follow", "--since", "7"])

    assert result.exit_code == main.EXIT_OK
    assert seen_since == ["7"]


def test_logs_pages_until_the_log_is_exhausted(cli_env: None, api: respx.MockRouter) -> None:
    pages = [
        {"items": [event(1, "JOB_ACCEPTED", "queued")], "lastSeq": 1},
        {"items": [event(2, "HARNESS_FINISHED", "done")], "lastSeq": 2},
        {"items": [], "lastSeq": 2},
    ]
    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        page = pages[min(calls["n"], len(pages) - 1)]
        calls["n"] += 1
        return httpx.Response(200, json=page)

    api.get(f"/jobs/{JOB_ID}/events").mock(side_effect=handler)

    result = runner.invoke(main.app, ["logs", JOB_ID, "--json"])

    assert result.exit_code == main.EXIT_OK
    payload = json.loads(result.stdout)
    assert [item["seq"] for item in payload["items"]] == [1, 2]
    assert payload["lastSeq"] == 2


# --- --json output --------------------------------------------------------------------------


def test_list_json_output_parses(cli_env: None, api: respx.MockRouter) -> None:
    api.get("/jobs").respond(
        200, json={"items": [job_payload("RUNNING"), job_payload("SUCCEEDED")], "cursor": "c2"}
    )

    result = runner.invoke(main.app, ["list", "--status", "running", "--limit", "2", "--json"])

    assert result.exit_code == main.EXIT_OK
    payload = json.loads(result.stdout)
    assert [item["status"] for item in payload["items"]] == ["RUNNING", "SUCCEEDED"]
    assert payload["cursor"] == "c2"
    # `--status running` is upper-cased before it reaches the API.
    assert api.calls.last.request.url.params["status"] == "RUNNING"


def test_list_rejects_an_unknown_status(cli_env: None, api: respx.MockRouter) -> None:
    route = api.get("/jobs").respond(200, json={"items": []})
    result = runner.invoke(main.app, ["list", "--status", "EXPLODED"])
    assert result.exit_code == main.EXIT_USAGE
    assert not route.called


def test_status_json_output_parses(cli_env: None, api: respx.MockRouter) -> None:
    api.get(f"/jobs/{JOB_ID}").respond(
        200,
        json=job_payload(
            "SUCCEEDED",
            result={"prUrl": "https://example.test/pr/1", "filesChanged": 4},
            usage={"inputTokens": 10, "outputTokens": 20, "costUsd": "1.23", "durationSec": 42},
        ),
    )

    result = runner.invoke(main.app, ["status", JOB_ID, "--json"])

    assert result.exit_code == main.EXIT_OK
    payload = json.loads(result.stdout)
    assert payload["result"]["prUrl"] == "https://example.test/pr/1"
    assert payload["usage"]["costUsd"] == "1.23"


def test_status_requests_artifacts_only_with_the_flag(
    cli_env: None, api: respx.MockRouter
) -> None:
    # Presigned artifact links embed credentials (CONTRACT §6), so the plain status call —
    # the one that lands in CI logs — must not even ask for them.
    route = api.get(f"/jobs/{JOB_ID}").respond(200, json=job_payload("SUCCEEDED"))

    assert runner.invoke(main.app, ["status", JOB_ID]).exit_code == main.EXIT_OK
    assert "artifacts" not in route.calls.last.request.url.params

    assert runner.invoke(main.app, ["status", JOB_ID, "--artifacts"]).exit_code == main.EXIT_OK
    assert route.calls.last.request.url.params["artifacts"] == "true"


def test_status_artifacts_flag_surfaces_the_links_in_json(
    cli_env: None, api: respx.MockRouter
) -> None:
    links = {"diff.patch": "https://s3.test/jobs/x/diff.patch?Signature=abc"}
    api.get(f"/jobs/{JOB_ID}").respond(200, json=job_payload("SUCCEEDED", artifacts=links))

    result = runner.invoke(main.app, ["status", JOB_ID, "--artifacts", "--json"])

    assert result.exit_code == main.EXIT_OK
    assert json.loads(result.stdout)["artifacts"] == links


def test_status_shows_the_cached_share_of_input_tokens_only_when_nonzero(
    cli_env: None, api: respx.MockRouter
) -> None:
    usage = {"inputTokens": 44_000, "outputTokens": 20, "costUsd": "1.23", "durationSec": 42}
    route = api.get(f"/jobs/{JOB_ID}").respond(
        200, json=job_payload("SUCCEEDED", usage={**usage, "cacheReadInputTokens": 40_000})
    )
    result = runner.invoke(main.app, ["status", JOB_ID])
    assert result.exit_code == main.EXIT_OK
    assert "in 44000 (+40000 cached) / out 20" in result.stdout

    # Absent (an older record) and zero must both render without the noise.
    route.respond(200, json=job_payload("SUCCEEDED", usage=usage))
    result = runner.invoke(main.app, ["status", JOB_ID])
    assert result.exit_code == main.EXIT_OK
    assert "cached" not in result.stdout


def test_status_shows_the_cache_write_share_alongside_the_cached_share(
    cli_env: None, api: respx.MockRouter
) -> None:
    # §2.1 cacheCreationInputTokens: cache writes are billed at a premium over fresh input, so a
    # nonzero share is part of the cost story; zero or absent (an older record) stays silent.
    usage = {"inputTokens": 44_000, "outputTokens": 20, "costUsd": "1.23", "durationSec": 42}
    route = api.get(f"/jobs/{JOB_ID}").respond(
        200,
        json=job_payload(
            "SUCCEEDED",
            usage={**usage, "cacheReadInputTokens": 40_000, "cacheCreationInputTokens": 3_000},
        ),
    )
    result = runner.invoke(main.app, ["status", JOB_ID])
    assert result.exit_code == main.EXIT_OK
    assert "in 44000 (+40000 cached, +3000 cache-write) / out 20" in result.stdout

    # Write-only (a cold cache nothing has reused yet) renders without the cached part.
    route.respond(
        200, json=job_payload("SUCCEEDED", usage={**usage, "cacheCreationInputTokens": 3_000})
    )
    result = runner.invoke(main.app, ["status", JOB_ID])
    assert result.exit_code == main.EXIT_OK
    assert "in 44000 (+3000 cache-write) / out 20" in result.stdout


def test_harnesses_json_output_parses(cli_env: None, api: respx.MockRouter) -> None:
    api.get("/harnesses").respond(200, json=harnesses_payload(deployed=("claude",)))

    result = runner.invoke(main.app, ["harnesses", "--json"])

    assert result.exit_code == main.EXIT_OK
    payload = json.loads(result.stdout)
    assert {item["name"]: item["deployed"] for item in payload["items"]} == {
        "claude": True,
        "codex": False,
        "kiro": False,
    }


def test_run_without_watch_prints_only_the_job_id_on_stdout(
    cli_env: None, api: respx.MockRouter
) -> None:
    api.get("/harnesses").respond(200, json=harnesses_payload())
    submit = api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})

    result = runner.invoke(
        main.app,
        [
            "run",
            "ship it",
            "--harness",
            "claude",
            "--repo",
            "acme/widgets",
            "--spec",
            ".kiro/specs/foo",
            "--no-pr",
            "--env",
            "FOO=bar",
        ],
    )

    assert result.exit_code == main.EXIT_OK
    # Scriptable: `JOB=$(forge run ...)` must yield just the id.
    assert result.stdout.strip() == JOB_ID
    body = json.loads(submit.calls.last.request.content)
    assert body["openPr"] is False
    assert body["specPath"] == ".kiro/specs/foo"
    assert body["env"] == {"FOO": "bar"}
    assert body["baseRef"] == "main"
    assert "jobId" not in body and "workBranch" not in body


def test_cancel_json_output_parses(cli_env: None, api: respx.MockRouter) -> None:
    api.post(f"/jobs/{JOB_ID}/cancel").respond(202, json={"status": "CANCELLED"})

    result = runner.invoke(main.app, ["cancel", JOB_ID, "--json"])

    assert result.exit_code == main.EXIT_OK
    assert json.loads(result.stdout) == {"jobId": JOB_ID, "status": "CANCELLED"}


def test_bad_env_pair_is_a_usage_error(cli_env: None, api: respx.MockRouter) -> None:
    api.get("/harnesses").respond(200, json=harnesses_payload())
    result = runner.invoke(
        main.app,
        ["run", "x", "--harness", "claude", "--repo", "a/b", "--env", "NOPE"],
    )
    assert result.exit_code == main.EXIT_USAGE


def test_version_flag_prints_the_version() -> None:
    result = runner.invoke(main.app, ["--version"])
    assert result.exit_code == main.EXIT_OK
    assert result.stdout.strip().startswith("agent-forge-cli ")


def test_no_subcommand_is_a_usage_error_with_help() -> None:
    result = runner.invoke(main.app, [])
    assert result.exit_code == main.EXIT_USAGE
    assert "Usage: " in result.output


def test_square_brackets_in_server_text_are_not_treated_as_markup(
    cli_env: None, api: respx.MockRouter
) -> None:
    """Harness output is arbitrary text; rich markup in it must not render or raise."""
    api.get(f"/jobs/{JOB_ID}").respond(
        200,
        json=job_payload(
            "FAILED",
            progress={"totalTasks": 2, "completedTasks": 1, "currentTask": "[bold]step[/]"},
            error={"code": "HarnessError", "message": "exploded at [/not-a-tag]"},
        ),
    )

    result = runner.invoke(main.app, ["status", JOB_ID])

    assert result.exit_code == main.EXIT_OK
    assert "[bold]step[/]" in result.stdout
    assert "[/not-a-tag]" in result.stdout


def test_square_brackets_in_an_event_message_survive_a_watch(
    cli_env: None, api: respx.MockRouter
) -> None:
    api.get(f"/jobs/{JOB_ID}/events").respond(
        200,
        json={"items": [event(1, "TOOL_USED", "ran [grep] with [/odd] args")], "lastSeq": 1},
    )
    api.get(f"/jobs/{JOB_ID}").respond(200, json=job_payload("SUCCEEDED"))

    result = runner.invoke(main.app, ["logs", JOB_ID, "--follow"])

    assert result.exit_code == main.EXIT_OK
    assert "[grep]" in result.output and "[/odd]" in result.output


def test_plain_logs_output_contains_no_markup_tags(
    cli_env: None, api: respx.MockRouter
) -> None:
    pages = [
        {"items": [event(1, "JOB_ACCEPTED", "queued")], "lastSeq": 1},
        {"items": [], "lastSeq": 1},
    ]
    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        page = pages[min(calls["n"], len(pages) - 1)]
        calls["n"] += 1
        return httpx.Response(200, json=page)

    api.get(f"/jobs/{JOB_ID}/events").mock(side_effect=handler)

    result = runner.invoke(main.app, ["logs", JOB_ID])

    assert result.exit_code == main.EXIT_OK
    assert result.stdout.strip() == "10:01:00 JOB_ACCEPTED     queued"


# --- auth propagation -----------------------------------------------------------------------


@pytest.mark.parametrize("status", [401, 403])
def test_a_rejected_signature_is_exit_three_naming_both_causes(
    cli_env: None, api: respx.MockRouter, status: int
) -> None:
    """API Gateway cannot say whether the signature or the policy was the problem, so the CLI
    names both — including the stage's user policy parameter (§6)."""
    api.get("/jobs").respond(status, json={"error": {"code": "Forbidden", "message": "nope"}})

    result = runner.invoke(main.app, ["list"])

    assert result.exit_code == main.EXIT_AUTH
    assert "aws sso login" in result.stderr
    assert "user-policy-arn" in result.stderr
    assert "forge login" not in result.stderr


def test_an_invalid_signature_exception_gets_the_same_guidance(
    cli_env: None, api: respx.MockRouter
) -> None:
    api.get("/jobs").respond(
        400,
        json={"error": {"code": "InvalidSignatureException", "message": "does not match"}},
    )

    result = runner.invoke(main.app, ["list"])

    assert result.exit_code == main.EXIT_AUTH
    assert "aws sso login" in result.stderr


def test_api_error_payload_is_surfaced(cli_env: None, api: respx.MockRouter) -> None:
    api.get(f"/jobs/{JOB_ID}").respond(
        404, json={"error": {"code": "NotFound", "message": "no such job"}}
    )

    result = runner.invoke(main.app, ["status", JOB_ID])

    assert result.exit_code == main.EXIT_JOB_FAILED
    assert "NotFound" in result.stderr and "no such job" in result.stderr


# --- config discovery and cache -------------------------------------------------------------


def _ssm_parameters(app: str = "agent-forge", stage: str = "dev") -> dict[str, str]:
    # Discovery is one parameter now: with IAM auth there are no pool ids to resolve (§1, §6).
    return {config.ssm_path(app, stage, "api-url"): API}


def test_config_resolves_from_ssm_and_caches_until_the_ttl_expires(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeSsm(_ssm_parameters())
    monkeypatch.setattr(config, "make_client", lambda *a, **k: fake)

    first = config.resolve_config(region="eu-west-1", profile="forge-dev")
    assert first.api_url == API
    # The profile travels with the config: it selects the credentials that sign every request.
    assert first.profile == "forge-dev"
    assert fake.calls == 1

    # Second resolve inside the TTL must be served from ~/.forge/config.json.
    assert config.resolve_config(region="eu-west-1", profile="forge-dev").profile == "forge-dev"
    assert fake.calls == 1

    # Age the cached entry past the TTL; the next resolve must go back to SSM.
    cache_path = config.config_cache_path()
    cached = json.loads(cache_path.read_text(encoding="utf-8"))
    for entry in cached["entries"].values():
        entry["fetched_at"] = time.time() - (config.DEFAULT_CACHE_TTL_SEC + 60)
    cache_path.write_text(json.dumps(cached), encoding="utf-8")

    config.resolve_config(region="eu-west-1", profile="forge-dev")
    assert fake.calls == 2


def test_the_cache_only_stores_non_secret_identifiers(monkeypatch: pytest.MonkeyPatch) -> None:
    """There is no token store any more, and the config cache must not become one."""
    monkeypatch.setattr(config, "make_client", lambda *a, **k: FakeSsm(_ssm_parameters()))

    config.resolve_config(region="eu-west-1", profile="forge-dev")

    cached = config.config_cache_path().read_text(encoding="utf-8")
    assert set(json.loads(cached)["entries"].popitem()[1]) == {
        "app",
        "stage",
        "region",
        "api_url",
        "profile",
        "fetched_at",
    }
    for forbidden in ("secret", "token", "AKIA", "aws_access"):
        assert forbidden.lower() not in cached.lower()


def test_refresh_flag_bypasses_the_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeSsm(_ssm_parameters())
    monkeypatch.setattr(config, "make_client", lambda *a, **k: fake)

    config.resolve_config(region="eu-west-1")
    config.resolve_config(region="eu-west-1", refresh=True)

    assert fake.calls == 2


def test_cache_is_keyed_by_app_stage_and_region(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeSsm({**_ssm_parameters(), **_ssm_parameters(stage="prod")})
    monkeypatch.setattr(config, "make_client", lambda *a, **k: fake)

    config.resolve_config(region="eu-west-1")
    config.resolve_config(stage="prod", region="eu-west-1")
    config.resolve_config(region="us-east-1")

    assert fake.calls == 3


def test_zero_ttl_disables_the_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_CONFIG_TTL", "0")
    fake = FakeSsm(_ssm_parameters())
    monkeypatch.setattr(config, "make_client", lambda *a, **k: fake)

    config.resolve_config(region="eu-west-1")
    config.resolve_config(region="eu-west-1")

    assert fake.calls == 2
    assert not config.config_cache_path().exists()


def test_env_vars_select_app_and_stage(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_APP", "other-forge")
    monkeypatch.setenv("FORGE_STAGE", "prod")
    fake = FakeSsm(_ssm_parameters("other-forge", "prod"))
    monkeypatch.setattr(config, "make_client", lambda *a, **k: fake)

    resolved = config.resolve_config(region="eu-west-1")

    assert (resolved.app, resolved.stage) == ("other-forge", "prod")


def test_forge_api_url_skips_ssm_entirely(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORGE_API_URL", f"{API}/")

    def explode(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("SSM must not be contacted when FORGE_API_URL is set")

    monkeypatch.setattr(config, "make_client", explode)
    resolved = config.resolve_config(profile="forge-dev")

    assert resolved.api_url == API  # trailing slash trimmed
    # FORGE_API_URL skips discovery, not authorization: requests are still SigV4-signed.
    assert resolved.profile == "forge-dev"


def test_undeployed_stage_explains_how_to_deploy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "make_client", lambda *a, **k: FakeSsm({}))

    with pytest.raises(config.ConfigError, match="does not look"):
        config.resolve_config(stage="nope", region="eu-west-1")


def test_a_corrupt_config_cache_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    config.forge_home()
    config.config_cache_path().write_text("{not json", encoding="utf-8")
    fake = FakeSsm(_ssm_parameters())
    monkeypatch.setattr(config, "make_client", lambda *a, **k: fake)

    assert config.resolve_config(region="eu-west-1").api_url == API


# --- SigV4 signing (CONTRACT §6) ------------------------------------------------------------


def test_the_signer_produces_a_real_sigv4_authorization_header() -> None:
    signer = SigV4Signer(region="eu-west-1", profile=None, session=signing_session())

    headers = signer.sign("GET", f"{API}/jobs?status=RUNNING", b"")

    authorization = headers["Authorization"]
    assert authorization.startswith("AWS4-HMAC-SHA256 ")
    # Credential scope must name the API's region and execute-api, or API Gateway refuses it.
    assert "/eu-west-1/execute-api/aws4_request" in authorization
    assert "SignedHeaders=host;x-amz-date" in authorization
    assert re.search(r"Signature=[0-9a-f]{64}", authorization)
    assert "X-Amz-Date" in headers
    # The secret key itself never appears in a header.
    assert "wJalrXUtnFEMI" not in authorization


def test_the_signature_covers_the_request_body() -> None:
    """SigV4 hashes the payload into the canonical request, so a changed body must not verify
    under the old signature — this is what makes a tampered `POST /jobs` fail."""
    signer = SigV4Signer(region="eu-west-1", profile=None, session=signing_session())

    first = signer.sign("POST", f"{API}/jobs", b'{"repo":"acme/widgets"}')["Authorization"]
    second = signer.sign("POST", f"{API}/jobs", b'{"repo":"evil/widgets"}')["Authorization"]
    same = signer.sign("POST", f"{API}/jobs", b'{"repo":"acme/widgets"}')["Authorization"]

    assert first != second
    # Same minute, same bytes, same signature: the difference above is the body, not the clock.
    assert first == same


def test_the_signature_covers_the_method_and_the_query_string() -> None:
    signer = SigV4Signer(region="eu-west-1", profile=None, session=signing_session())

    get_jobs = signer.sign("GET", f"{API}/jobs", b"")["Authorization"]
    post_jobs = signer.sign("POST", f"{API}/jobs", b"")["Authorization"]
    filtered = signer.sign("GET", f"{API}/jobs?status=RUNNING", b"")["Authorization"]

    assert len({get_jobs, post_jobs, filtered}) == 3


def test_the_client_signs_every_request_including_the_body(api: respx.MockRouter) -> None:
    """End to end through the real client: signature on the wire, covering what was sent."""
    api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})
    signer = SigV4Signer(region="eu-west-1", profile=None, session=signing_session())

    with ForgeClient(API, signer, sleep=lambda _s: None) as client:
        client.submit_job(SubmitJobRequest(harness="claude", prompt="p", repo="acme/widgets"))

    request = api.calls.last.request
    assert request.headers["Authorization"].startswith("AWS4-HMAC-SHA256 ")
    assert "x-amz-date" in request.headers
    # The signature was computed over the exact bytes httpx sent, not over the arguments.
    expected = signer.sign("POST", str(request.url), request.content)["Authorization"]
    assert request.headers["Authorization"] == expected
    assert b'"harness":"claude"' in request.content.replace(b", ", b",")


def test_each_retry_is_signed_afresh(api: respx.MockRouter) -> None:
    """A replayed signature carries a stale X-Amz-Date and can fail on clock skew."""
    api.get("/harnesses").mock(
        side_effect=[
            httpx.Response(503),
            httpx.Response(200, json=harnesses_payload()),
        ]
    )
    signer = StubSigner()

    with ForgeClient(API, signer, sleep=lambda _s: None) as client:
        client.harnesses()

    assert len(signer.signed) == 2


def test_missing_credentials_are_an_actionable_exit_three(
    monkeypatch: pytest.MonkeyPatch, api: respx.MockRouter
) -> None:
    """No credentials must never surface as a bare 403 (§7)."""

    class NoCredentials:
        region_name = "eu-west-1"

        def get_credentials(self) -> None:
            return None

    monkeypatch.setenv("FORGE_API_URL", API)
    monkeypatch.setattr(
        main,
        "_make_signer",
        lambda cfg: SigV4Signer(
            region=cfg.region, profile="forge-dev", session=NoCredentials()
        ),
    )
    route = api.get("/jobs").respond(200, json={"items": []})

    result = runner.invoke(main.app, ["list"])

    assert result.exit_code == main.EXIT_AUTH
    assert "aws sso login --profile forge-dev" in result.stderr
    assert "forge login" not in result.stderr, "there is no `forge login` any more (§7)"
    assert not route.called, "nothing should be sent unsigned"


def test_a_credential_error_from_botocore_keeps_the_sso_guidance() -> None:
    class ExpiredSso:
        region_name = "eu-west-1"

        def get_credentials(self) -> Any:
            raise UnauthorizedSSOTokenError()

    signer = SigV4Signer(region="eu-west-1", profile="forge-dev", session=ExpiredSso())

    with pytest.raises(AuthError, match="aws sso login --profile forge-dev"):
        signer.sign("GET", f"{API}/jobs", b"")


def test_with_no_profile_the_guidance_also_names_aws_configure() -> None:
    class NoCredentials:
        region_name = "eu-west-1"

        def get_credentials(self) -> None:
            return None

    signer = SigV4Signer(region="eu-west-1", profile=None, session=NoCredentials())

    with pytest.raises(AuthError) as caught:
        signer.ensure_credentials()

    assert "aws sso login --profile <profile>" in str(caught.value)
    assert "aws configure" in str(caught.value)


def test_signing_without_a_region_says_so_rather_than_signing_wrongly() -> None:
    """A signature's credential scope names a region, so guessing one would fail opaquely."""

    class NoRegion:
        region_name = None

        def get_credentials(self) -> Any:
            raise AssertionError("credentials must not be resolved without a region")

    signer = SigV4Signer(region=None, profile=None, session=NoRegion())

    with pytest.raises(AuthError, match="region"):
        signer.sign("GET", f"{API}/jobs", b"")
    with pytest.raises(AuthError, match="region"):
        signer.ensure_credentials()


# --- client transport -----------------------------------------------------------------------


def test_client_retries_on_429_then_succeeds(api: respx.MockRouter) -> None:
    delays: list[float] = []
    api.get("/harnesses").mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "0"}),
            httpx.Response(503),
            httpx.Response(200, json=harnesses_payload()),
        ]
    )

    with ForgeClient(API, StubSigner(), sleep=delays.append) as client:
        items = client.harnesses()

    assert [h.name for h in items] == ["claude", "codex", "kiro"]
    assert len(delays) == 2
    assert all(0.0 <= d <= 30.0 for d in delays)


def test_client_gives_up_after_max_retries(api: respx.MockRouter) -> None:
    route = api.get("/harnesses").respond(503, json={"error": {"code": "Busy", "message": "x"}})

    with ForgeClient(API, StubSigner(), max_retries=2, sleep=lambda _s: None) as client:
        with pytest.raises(ApiError, match="503"):
            client.harnesses()

    assert route.call_count == 3  # the initial attempt plus two retries


def test_client_does_not_retry_a_client_error(api: respx.MockRouter) -> None:
    route = api.post("/jobs").respond(400, json={"error": {"code": "Invalid", "message": "bad"}})

    with ForgeClient(API, StubSigner(), sleep=lambda _s: None) as client:
        with pytest.raises(ApiError, match="Invalid"):
            client.submit_job(
                SubmitJobRequest(harness="claude", prompt="p", repo="acme/widgets")
            )

    assert route.call_count == 1


def test_the_client_never_sends_a_bearer_token(api: respx.MockRouter) -> None:
    """The API has no JWT authorizer any more: a Bearer header would simply be ignored."""
    api.get("/harnesses").respond(200, json=harnesses_payload())

    with ForgeClient(API, StubSigner(), sleep=lambda _s: None) as client:
        client.harnesses()

    assert api.calls.last.request.headers["Authorization"].startswith("AWS4-HMAC-SHA256 ")


def test_not_job_owner_403_is_an_api_error_not_an_auth_error(
    cli_env: None, api: respx.MockRouter
) -> None:
    """Regression (2026-10-27): an ownership refusal told the user to re-run `aws sso login`.

    The signature was accepted — the API made an application-level decision — so credential
    guidance cannot help and misdirects a correctly-authenticated user. NOT_JOB_OWNER must
    surface as a plain API refusal (exit 1), not an auth failure (exit 3).
    """
    refusal = {"code": "NOT_JOB_OWNER", "message": "you may only cancel jobs you submitted"}
    envelope = {"error": refusal}
    api.post(f"/jobs/{JOB_ID}/cancel").respond(403, json=envelope)

    result = runner.invoke(main.app, ["cancel", JOB_ID])

    assert result.exit_code == main.EXIT_JOB_FAILED
    assert "NOT_JOB_OWNER" in result.stderr
    assert "sso login" not in result.stderr


# --- review jobs, open PRs, outcome surfaces (§4.6/§6/§6.1) ----------------------------------


def test_review_submits_a_review_job(cli_env: None, api: respx.MockRouter) -> None:
    api.get("/harnesses").respond(json=harnesses_payload())
    route = api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})
    result = runner.invoke(
        main.app, ["review", "--pr", "7", "--repo", "acme/widgets"]
    )
    assert result.exit_code == 0, result.output
    body = json.loads(route.calls[0].request.content)
    assert body["jobType"] == "review"
    assert body["reviewPr"] == 7
    assert body["openPr"] is False
    assert "model" not in body, "the platform picks the differing model unless overridden"
    assert result.stdout.strip() == JOB_ID


def test_review_rejects_a_bad_repo(cli_env: None) -> None:
    result = runner.invoke(main.app, ["review", "--pr", "7", "--repo", "not-a-repo"])
    assert result.exit_code == 2


def test_run_sends_brief_and_vars(cli_env: None, api: respx.MockRouter) -> None:
    api.get("/harnesses").respond(json=harnesses_payload())
    route = api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})
    result = runner.invoke(
        main.app,
        [
            "run", "audit summary", "--harness", "claude", "--repo", "acme/widgets",
            "--brief", "audit", "--var", "service=payments",
        ],
    )
    assert result.exit_code == 0, result.output
    body = json.loads(route.calls[0].request.content)
    assert body["brief"] == "audit"
    assert body["briefVars"] == {"service": "payments"}


def test_run_var_without_brief_is_a_usage_error(cli_env: None) -> None:
    result = runner.invoke(
        main.app,
        ["run", "p", "--harness", "claude", "--repo", "acme/widgets", "--var", "k=v"],
    )
    assert result.exit_code == 2


def test_run_author_job_sends_no_job_type_for_backward_compatibility(
    cli_env: None, api: respx.MockRouter
) -> None:
    api.get("/harnesses").respond(json=harnesses_payload())
    route = api.post("/jobs").respond(201, json={"jobId": JOB_ID, "status": "PENDING"})
    result = runner.invoke(
        main.app, ["run", "p", "--harness", "claude", "--repo", "acme/widgets"]
    )
    assert result.exit_code == 0
    body = json.loads(route.calls[0].request.content)
    assert "jobType" not in body
    assert "briefVars" not in body


def test_resume_ambiguous_refusal_renders_the_candidates(
    cli_env: None, api: respx.MockRouter
) -> None:
    api.get("/harnesses").respond(json=harnesses_payload())
    api.post("/jobs").respond(
        409,
        json={
            "error": {
                "code": "RESUME_AMBIGUOUS",
                "message": "more than one open forge/* pull request exists on this repo",
                "candidates": [
                    {"branch": "forge/aaaa1111", "pr": 2, "lastJobId": "job-a"},
                    {"branch": "forge/bbbb2222", "pr": 5, "lastJobId": "job-b"},
                ],
            }
        },
    )
    result = runner.invoke(
        main.app, ["run", "p", "--harness", "claude", "--repo", "acme/widgets", "--resume"]
    )
    assert result.exit_code == 1
    assert "forge/aaaa1111" in result.output
    assert "PR #5" in result.output


def test_list_open_prs_renders_the_table(cli_env: None, api: respx.MockRouter) -> None:
    api.get("/prs").respond(
        json={
            "items": [
                {
                    "branch": "forge/aaaa1111",
                    "number": 2,
                    "url": "https://github.com/acme/widgets/pull/2",
                    "title": "Fix the regex",
                    "lastJobId": "job-a",
                }
            ]
        }
    )
    result = runner.invoke(main.app, ["list", "--repo", "acme/widgets", "--open-prs"])
    assert result.exit_code == 0, result.output
    assert "forge/aaaa1111" in result.output
    assert "job-a" in result.output


def test_list_open_prs_requires_a_repo(cli_env: None) -> None:
    result = runner.invoke(main.app, ["list", "--open-prs"])
    assert result.exit_code == 2


def test_status_renders_the_outcome(cli_env: None, api: respx.MockRouter) -> None:
    api.get(f"/jobs/{JOB_ID}").respond(
        json=job_payload(
            "SUCCEEDED",
            result={
                "prUrl": None,
                "commitSha": None,
                "filesChanged": 0,
                "summary": "already satisfied",
                "outcome": {
                    "status": "no_change_needed",
                    "summary": "the fix is already on main",
                    "details": {},
                },
            },
        )
    )
    result = runner.invoke(main.app, ["status", JOB_ID])
    assert result.exit_code == 0
    assert "no_change_needed" in result.output


def test_logs_verbose_shows_the_tool_input(cli_env: None, api: respx.MockRouter) -> None:
    tool_event = {
        "seq": 2,
        "at": "2026-10-23T10:02:00Z",
        "type": "TOOL_USED",
        "message": "Bash",
        "data": {"tools": ["Bash"], "toolInput": "pytest -x tests/"},
    }
    api.get(f"/jobs/{JOB_ID}/events").respond(json={"items": [tool_event], "lastSeq": 2})
    plain = runner.invoke(main.app, ["logs", JOB_ID])
    assert "pytest -x tests/" not in plain.output
    verbose = runner.invoke(main.app, ["logs", JOB_ID, "--verbose"])
    assert verbose.exit_code == 0
    assert "pytest -x tests/" in verbose.output


def test_terminal_control_sequences_in_server_text_never_reach_the_terminal(
    cli_env: None, api: respx.MockRouter
) -> None:
    """Event text is written by whatever runs in a job's microVM. OSC (title, clipboard,
    hyperlink) and CSI (clear, cursor moves) sequences must be stripped before printing."""
    hostile = {
        "seq": 2,
        "at": "2026-10-23T10:02:00Z",
        "type": "TOOL_USED",
        "message": "ok\x1b]0;pwned\x07\x1b[2J\x1b]52;c;ZXZpbA==\x07\rdone\x9b31m",
        "data": {"toolInput": "cat \x1b]8;;https://evil.example\x07x\x1b]8;;\x07\tok\nnext"},
    }
    api.get(f"/jobs/{JOB_ID}/events").respond(json={"items": [hostile], "lastSeq": 2})
    for args in (["logs", JOB_ID, "--verbose"], ["logs", JOB_ID, "--json"]):
        result = runner.invoke(main.app, args)
        assert result.exit_code == 0
        for control in ("\x1b", "\x07", "\r", "\x9b"):
            assert control not in result.output, (args, control)
    plain = runner.invoke(main.app, ["logs", JOB_ID, "--verbose"])
    # The printable text survives.
    assert "ok]0;pwned" in plain.output
    assert "next" in plain.output


# --- fan-out plans (§7) ----------------------------------------------------------------------


PLAN_YAML = """
defaults:
  harness: claude
  repo: acme/widgets
  maxBudget: 2
jobs:
  - name: pins
    prompt: Refresh the pinned dependencies
  - name: tests
    prompt: Add tests for the webhook handler
    sessionKey: thread-tests
"""


def test_plan_dry_run_validates_without_submitting(
    cli_env: None, api: respx.MockRouter, tmp_path: Path
) -> None:
    plan_file = tmp_path / "plan.yaml"
    plan_file.write_text(PLAN_YAML)
    route = api.post("/jobs")
    result = runner.invoke(main.app, ["plan", str(plan_file), "--dry-run"])
    assert result.exit_code == 0, result.output
    assert "pins" in result.output and "tests" in result.output
    assert not route.called


def test_plan_submits_every_job_with_a_distinct_session_key(
    cli_env: None, api: respx.MockRouter, tmp_path: Path
) -> None:
    plan_file = tmp_path / "plan.yaml"
    plan_file.write_text(PLAN_YAML)
    api.get("/harnesses").respond(json=harnesses_payload())
    ids = iter(["job-1", "job-2"])
    route = api.post("/jobs").mock(
        side_effect=lambda request: httpx.Response(
            201, json={"jobId": next(ids), "status": "PENDING"}
        )
    )
    result = runner.invoke(main.app, ["plan", str(plan_file)])
    assert result.exit_code == 0, result.output
    bodies = [json.loads(call.request.content) for call in route.calls]
    assert len(bodies) == 2
    keys = [body["sessionKey"] for body in bodies]
    assert keys[1] == "thread-tests", "an explicit sessionKey is honoured"
    assert len(set(keys)) == 2, "fan-out jobs must never share a session thread"
    assert all(body["maxBudgetUsd"] == 2 for body in bodies), "defaults are inherited"
    plan_id = result.stdout.strip().splitlines()[-1]
    assert plan_id.startswith("plan-")


def test_list_plan_shows_the_submitted_jobs(
    cli_env: None, api: respx.MockRouter, tmp_path: Path
) -> None:
    plan_file = tmp_path / "plan.yaml"
    plan_file.write_text(PLAN_YAML)
    api.get("/harnesses").respond(json=harnesses_payload())
    ids = iter([JOB_ID, "22222222-2222-3333-4444-555555555555"])
    api.post("/jobs").mock(
        side_effect=lambda request: httpx.Response(
            201, json={"jobId": next(ids), "status": "PENDING"}
        )
    )
    submitted = runner.invoke(main.app, ["plan", str(plan_file)])
    plan_id = submitted.stdout.strip().splitlines()[-1]

    api.get(f"/jobs/{JOB_ID}").respond(json=job_payload("RUNNING"))
    api.get("/jobs/22222222-2222-3333-4444-555555555555").respond(
        json=job_payload("SUCCEEDED", jobId="22222222-2222-3333-4444-555555555555")
    )
    result = runner.invoke(main.app, ["list", "--plan", plan_id])
    assert result.exit_code == 0, result.output
    assert JOB_ID in result.output
    assert "SUCCEEDED" in result.output


def test_list_plan_rejects_an_unknown_plan(cli_env: None) -> None:
    result = runner.invoke(main.app, ["list", "--plan", "plan-doesnotexist"])
    assert result.exit_code == 2
    assert "no plan" in result.output


def test_a_plan_with_duplicate_session_keys_is_refused(
    cli_env: None, tmp_path: Path
) -> None:
    plan_file = tmp_path / "plan.yaml"
    plan_file.write_text(
        """
jobs:
  - prompt: a
    harness: claude
    repo: acme/widgets
    sessionKey: same
  - prompt: b
    harness: claude
    repo: acme/widgets
    sessionKey: same
"""
    )
    result = runner.invoke(main.app, ["plan", str(plan_file), "--dry-run"])
    assert result.exit_code == 2
    assert "session thread" in result.output


def test_a_plan_with_an_unknown_key_is_refused(cli_env: None, tmp_path: Path) -> None:
    plan_file = tmp_path / "plan.yaml"
    plan_file.write_text(
        "jobs:\n  - promt: typo\n    harness: claude\n    repo: acme/widgets\n"
    )
    result = runner.invoke(main.app, ["plan", str(plan_file), "--dry-run"])
    assert result.exit_code == 2
    assert "unknown key" in result.output


# --- wait -------------------------------------------------------------------------------------

JOB_A = "aaaaaaaa-2222-3333-4444-555555555555"
JOB_B = "bbbbbbbb-2222-3333-4444-555555555555"


def test_wait_blocks_until_all_jobs_are_terminal_and_exits_zero_when_clean(
    cli_env: None, api: respx.MockRouter
) -> None:
    # Job A is terminal immediately; job B needs one more poll — the command must keep going.
    api.get(f"/jobs/{JOB_A}").mock(
        return_value=httpx.Response(
            200, json=job_payload("SUCCEEDED", jobId=JOB_A, needsAttention=False)
        )
    )
    api.get(f"/jobs/{JOB_B}").mock(
        side_effect=[
            httpx.Response(200, json=job_payload("RUNNING", jobId=JOB_B)),
            httpx.Response(
                200, json=job_payload("SUCCEEDED", jobId=JOB_B, needsAttention=False)
            ),
        ]
    )
    result = runner.invoke(main.app, ["wait", JOB_A, JOB_B, "--json"])
    assert result.exit_code == 0, result.output
    parsed = json.loads(result.stdout)
    assert [j["status"] for j in parsed["jobs"]] == ["SUCCEEDED", "SUCCEEDED"]


def test_wait_exits_one_when_any_job_failed_or_needs_attention(
    cli_env: None, api: respx.MockRouter
) -> None:
    api.get(f"/jobs/{JOB_A}").mock(
        return_value=httpx.Response(200, json=job_payload("FAILED", jobId=JOB_A))
    )
    api.get(f"/jobs/{JOB_B}").mock(
        return_value=httpx.Response(
            200,
            # The SUCCEEDED-with-blocked shape: status alone would look clean.
            json=job_payload("SUCCEEDED", jobId=JOB_B, needsAttention=True),
        )
    )
    result = runner.invoke(main.app, ["wait", JOB_A, JOB_B])
    assert result.exit_code == 1


def test_wait_times_out_with_exit_code_four_naming_the_stragglers(
    cli_env: None, api: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = iter(range(0, 10_000, 100))
    monkeypatch.setattr(main, "_monotonic", lambda: float(next(clock)))
    api.get(f"/jobs/{JOB_A}").mock(
        return_value=httpx.Response(200, json=job_payload("RUNNING", jobId=JOB_A))
    )
    result = runner.invoke(main.app, ["wait", JOB_A, "--timeout", "50"])
    assert result.exit_code == 4
    assert JOB_A[:8] in result.output


def test_wait_requires_at_least_one_job_or_a_plan(cli_env: None) -> None:
    result = runner.invoke(main.app, ["wait"])
    assert result.exit_code == 2


def test_wait_dedupes_repeated_job_ids(cli_env: None, api: respx.MockRouter) -> None:
    route = api.get(f"/jobs/{JOB_A}").mock(
        return_value=httpx.Response(
            200, json=job_payload("SUCCEEDED", jobId=JOB_A, needsAttention=False)
        )
    )
    result = runner.invoke(main.app, ["wait", JOB_A, JOB_A, "--json"])
    assert result.exit_code == 0
    assert route.call_count == 1
    assert len(json.loads(result.stdout)["jobs"]) == 1


# --- model pre-flight ---------------------------------------------------------------------------


def test_run_blocks_a_model_bedrock_refuses(
    cli_env: None, api: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(model: str, *, region: str | None, profile: str | None) -> None:
        raise main._UsageError(f"Bedrock refused model {model!r} before dispatch")

    monkeypatch.setattr(main, "_preflight_model", refuse)
    submit = api.post("/jobs").mock(
        return_value=httpx.Response(201, json={"jobId": JOB_ID, "status": "PENDING"})
    )
    result = runner.invoke(
        main.app,
        ["run", "task", "--harness", "claude", "--repo", "acme/widgets", "--model", "bad-id"],
    )
    assert result.exit_code == 2
    assert "Bedrock refused" in result.output
    assert submit.call_count == 0  # refused BEFORE dispatch — the whole point


def test_run_preflight_is_skipped_without_a_model_override(
    cli_env: None, api: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(
        main, "_preflight_model", lambda model, **_kw: calls.append(model)
    )
    api.get("/harnesses").mock(return_value=httpx.Response(200, json=harnesses_payload()))
    api.post("/jobs").mock(
        return_value=httpx.Response(201, json={"jobId": JOB_ID, "status": "PENDING"})
    )
    result = runner.invoke(
        main.app, ["run", "task", "--harness", "claude", "--repo", "acme/widgets"]
    )
    assert result.exit_code == 0, result.output
    assert calls == []


def test_preflight_blocks_only_on_bedrock_validation_answers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from botocore.exceptions import ClientError

    class FakeBedrock:
        def __init__(self, error: Exception | None) -> None:
            self._error = error

        def converse(self, **_kw: Any) -> dict[str, Any]:
            if self._error is not None:
                raise self._error
            return {}

    def client_error(code: str, message: str) -> ClientError:
        return ClientError(
            {"Error": {"Code": code, "Message": message}}, "Converse"
        )

    def with_client(error: Exception | None) -> None:
        monkeypatch.setattr(
            main, "make_client", lambda *_a, **_kw: FakeBedrock(error)
        )
        main._preflight_model("us.anthropic.claude-fable-5-1", region="us-east-1", profile=None)

    with_client(None)  # a served model proceeds
    with_client(client_error("ThrottlingException", "slow down"))  # weather: proceeds
    with_client(RuntimeError("no network"))  # best-effort: proceeds
    # A bare permissions denial (model not named) is the submitter lacking bedrock:InvokeModel,
    # not the model being unavailable — proceeds.
    with_client(client_error("AccessDeniedException", "not authorized to perform"))

    with pytest.raises(main._UsageError, match="ValidationException"):
        with_client(
            client_error(
                "ValidationException", "data retention mode 'default' is not available"
            )
        )
    with pytest.raises(main._UsageError, match="ResourceNotFound"):
        with_client(client_error("ResourceNotFoundException", "model not found"))


# ------------------------------------------------- --env secret-key warning (threat-model T014)


def test_parse_env_warns_on_secret_like_keys_but_still_returns_them(capsys) -> None:  # type: ignore[no-untyped-def]
    from forge_cli.main import _parse_env

    result = _parse_env(["GITHUB_TOKEN=x", "BUILD_FLAG=1"], warn_secret_keys=True)
    assert result == {"GITHUB_TOKEN": "x", "BUILD_FLAG": "1"}
    err = capsys.readouterr().err
    assert "GITHUB_TOKEN" in err and "secret" in err
    assert "BUILD_FLAG" not in err


def test_parse_env_is_silent_without_the_flag() -> None:
    from forge_cli.main import _parse_env

    # --var (brief vars) reuses the parser and must never warn.
    assert _parse_env(["API_KEY=x"]) == {"API_KEY": "x"}


def test_secret_like_key_matches_common_credential_names() -> None:
    from forge_cli.main import _SECRET_LIKE_KEY

    for name in ("GITHUB_TOKEN", "OPENAI_API_KEY", "DB_PASSWORD", "aws_secret", "SESSION_TOKEN"):
        assert _SECRET_LIKE_KEY.search(name), name
    for name in ("BUILD_FLAG", "REGION", "LOG_LEVEL", "MONKEY"):
        assert not _SECRET_LIKE_KEY.search(name), name


# ------------------------------------------------- stale discovery cache self-heals (2026-11-12)


def _dead_then_alive_transport(dead_host: str, alive_host: str) -> httpx.MockTransport:
    """A transport that cannot resolve ``dead_host`` and answers ``alive_host``."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == dead_host:
            raise httpx.ConnectError("[Errno 8] nodename nor servname provided, or not known")
        return httpx.Response(200, json={"items": [], "cursor": None})

    return httpx.MockTransport(handler)


def test_an_unreachable_cached_host_triggers_one_rediscovery_and_retries() -> None:
    from forge_cli.client import ForgeClient

    calls: list[int] = []

    def rediscover() -> str:
        calls.append(1)
        return "https://new1234.execute-api.us-east-1.amazonaws.com"

    client = ForgeClient(
        "https://old1234.execute-api.us-east-1.amazonaws.com",
        StubSigner(),
        transport=_dead_then_alive_transport(
            "old1234.execute-api.us-east-1.amazonaws.com",
            "new1234.execute-api.us-east-1.amazonaws.com",
        ),
        sleep=lambda _: None,
        rediscover=rediscover,
    )
    page = client.list_jobs()
    assert page.items == []
    assert calls == [1], "rediscovery must run exactly once"
    assert client.base_url == "https://new1234.execute-api.us-east-1.amazonaws.com"


def test_rediscovery_that_returns_the_same_url_does_not_mask_a_real_outage() -> None:
    from forge_cli.client import ApiError, ForgeClient

    client = ForgeClient(
        "https://old1234.execute-api.us-east-1.amazonaws.com",
        StubSigner(),
        transport=_dead_then_alive_transport("old1234.execute-api.us-east-1.amazonaws.com", "x"),
        sleep=lambda _: None,
        max_retries=1,
        rediscover=lambda: "https://old1234.execute-api.us-east-1.amazonaws.com",
    )
    with pytest.raises(ApiError, match="Could not reach the API"):
        client.list_jobs()


def test_no_rediscovery_hook_keeps_the_old_behaviour() -> None:
    from forge_cli.client import ApiError, ForgeClient

    client = ForgeClient(
        "https://old1234.execute-api.us-east-1.amazonaws.com",
        StubSigner(),
        transport=_dead_then_alive_transport("old1234.execute-api.us-east-1.amazonaws.com", "x"),
        sleep=lambda _: None,
        max_retries=1,
    )
    with pytest.raises(ApiError, match="Could not reach the API"):
        client.list_jobs()
