# SPDX-License-Identifier: MIT-0
"""Tests for the AgentCore Runtime HTTP contract (docs/CONTRACT.md §4, ADR-0004).

The ``/ping`` assertions here are the most load-bearing in the repository. AgentCore terminates
any session that has reported ``Healthy`` for the idle timeout, so if ``/ping`` ever answers
``Healthy`` while work is in flight, every job longer than 15 minutes dies — silently, and only
in deployed environments. These tests pin that behaviour down.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

import pytest

ENV = {
    "FORGE_HARNESS": "claude",
    "FORGE_APP": "agent-forge",
    "FORGE_STAGE": "test",
    "FORGE_JOBS_TABLE": "agent-forge-test-jobs",
    "FORGE_ARTIFACTS_BUCKET": "agent-forge-test-artifacts",
    "FORGE_GIT_BROKER_ARN": "arn:aws:lambda:us-east-1:123456789012:function:forge-test-broker",
    "FORGE_JOB_LOOKUP_ARN": "arn:aws:lambda:us-east-1:123456789012:function:forge-test-lookup",
    "FORGE_HARNESS_SECRET_ARN": "",
    "FORGE_MODEL_DEFAULT": "us.anthropic.claude-sonnet-5-5",
    "FORGE_HEARTBEAT_SEC": "30",
    "FORGE_MAX_DURATION_SEC": "10800",
    "AWS_REGION": "us-east-1",
}


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Import the server with a valid environment and a neutral tracker.

    ``get_settings`` is lru_cached, so the cache is cleared per test to stop one test's
    environment leaking into the next.
    """
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)

    import forge.settings as settings_module
    import server as server_module

    settings_module.get_settings.cache_clear()
    server_module.tracker = server_module.JobTracker()
    server_module._shutting_down.clear()
    return server_module


@pytest.fixture
def client(server: Any) -> Any:
    from fastapi.testclient import TestClient

    # The startup hook runs the harness preflight, which shells out to a CLI that is not
    # installed here; it logs rather than raising, but skipping it keeps the test hermetic.
    return TestClient(server.app, raise_server_exceptions=True)


def _job_payload(**overrides: Any) -> dict[str, Any]:
    payload = {
        "jobId": "11111111-2222-3333-4444-555555555555",
        "harness": "claude",
        "prompt": "Implement the tasks in .kiro/specs/foo/tasks.md",
        "repo": "acme/widgets",
        "baseRef": "main",
        "workBranch": "forge/11111111",
        "openPr": True,
    }
    payload.update(overrides)
    return payload


# --- /ping: the session-survival contract (ADR-0004) -------------------------


def test_ping_reports_healthy_when_idle(client: Any) -> None:
    response = client.get("/ping")
    assert response.status_code == 200
    assert response.json()["status"] == "Healthy"


def test_ping_reports_healthy_busy_while_a_job_is_in_flight(server: Any, client: Any) -> None:
    # CONTRACT §4.2: HealthyBusy is what keeps a session alive past the 15-minute idle timeout.
    server.tracker.start("job-1")
    assert client.get("/ping").json()["status"] == "HealthyBusy"


def test_ping_returns_to_healthy_only_after_every_job_finishes(server: Any, client: Any) -> None:
    # A warm session can be handed a second job. Reporting Healthy because the first finished
    # would let AgentCore reclaim the session out from under the second.
    server.tracker.start("job-1")
    server.tracker.start("job-2")
    server.tracker.finish("job-1")
    assert client.get("/ping").json()["status"] == "HealthyBusy"

    server.tracker.finish("job-2")
    assert client.get("/ping").json()["status"] == "Healthy"


def test_ping_time_of_last_update_does_not_advance_on_repeated_pings(client: Any) -> None:
    # ADR-0004: advancing this on every ping stops the idle timeout from ever firing and leaks
    # sessions until the account's active-session quota is exhausted.
    first = client.get("/ping").json()["timeOfLastUpdate"]
    time.sleep(1.1)
    second = client.get("/ping").json()["timeOfLastUpdate"]
    assert first == second


def test_ping_time_of_last_update_advances_on_an_idle_to_busy_transition(
    server: Any, client: Any
) -> None:
    first = client.get("/ping").json()["timeOfLastUpdate"]
    time.sleep(1.1)
    server.tracker.start("job-1")
    assert client.get("/ping").json()["timeOfLastUpdate"] > first


def test_ping_stays_responsive_while_a_job_occupies_a_worker_thread(
    server: Any, client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job must never run on the request path (ADR-0004 consequence 1)."""
    release = threading.Event()
    started = threading.Event()

    class BlockingRunner:
        def run(self, job: Any, session_id: str) -> Any:
            started.set()
            release.wait(timeout=10)
            return type("R", (), {"status": type("S", (), {"value": "SUCCEEDED"})()})()

    monkeypatch.setattr(server, "_build_runner", lambda session_id, job_id: BlockingRunner())

    accepted = client.post("/invocations", json=_job_payload())
    assert accepted.status_code == 202
    assert started.wait(timeout=5), "job should have begun on a background thread"

    # The job is still blocked, yet the health check must answer immediately and say busy.
    assert client.get("/ping").json()["status"] == "HealthyBusy"
    release.set()


# --- /invocations ------------------------------------------------------------


def test_invocations_accepts_and_returns_202_without_waiting(
    server: Any, client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # CONTRACT §4.2: accept-and-detach, because the synchronous timeout is 15 minutes.
    recorded: dict[str, Any] = {}

    class Runner:
        def run(self, job: Any, session_id: str) -> Any:
            recorded["jobId"] = job.job_id
            recorded["sessionId"] = session_id
            return type("R", (), {"status": type("S", (), {"value": "SUCCEEDED"})()})()

    monkeypatch.setattr(server, "_build_runner", lambda session_id, job_id: Runner())

    response = client.post("/invocations", json=_job_payload())
    assert response.status_code == 202
    body = response.json()
    assert body["jobId"] == "11111111-2222-3333-4444-555555555555"
    assert body["status"] == "RUNNING"
    assert body["harness"] == "claude"
    assert 33 <= len(body["runtimeSessionId"]) <= 100


def test_invocations_rejects_a_job_for_a_different_harness(client: Any) -> None:
    # Each runtime serves exactly one harness (ADR-0002); a mismatch is a dispatcher wiring bug.
    response = client.post("/invocations", json=_job_payload(harness="codex"))
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "HarnessMismatch"


def test_invocations_rejects_malformed_json(client: Any) -> None:
    response = client.post(
        "/invocations", content=b"{not json", headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "InvalidJSON"


def test_invocations_rejects_an_invalid_payload_without_echoing_its_values(client: Any) -> None:
    secret_ish = "ghp_thislookslikeatoken"  # nosec B105
    response = client.post(
        "/invocations",
        json=_job_payload(repo="not-a-valid-repo", env={"TOKEN": secret_ish}),
    )
    assert response.status_code == 400
    detail = response.json()["error"]
    assert detail["code"] == "ValidationError"
    # Field names are useful for debugging; submitted values may include credentials.
    assert "repo" in detail["message"]
    assert secret_ish not in response.text


def test_invocations_rejects_a_spec_path_escaping_the_repository(client: Any) -> None:
    response = client.post("/invocations", json=_job_payload(specPath="../../etc/passwd"))
    assert response.status_code == 400
    assert "specPath" in response.json()["error"]["message"]


def test_invocations_refuses_new_work_while_draining(server: Any, client: Any) -> None:
    server._shutting_down.set()
    response = client.post("/invocations", json=_job_payload())
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "ShuttingDown"


# --- session id derivation ---------------------------------------------------


def test_session_id_uses_the_agentcore_header_when_it_is_in_range(server: Any) -> None:
    supplied = "a" * 40
    request = _FakeRequest({"X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": supplied})
    assert server._session_id(request, "job-1") == supplied


@pytest.mark.parametrize("header", ["", "too-short", "x" * 200])
def test_session_id_is_derived_when_the_header_is_absent_or_out_of_range(
    server: Any, header: str
) -> None:
    # The usable window is the intersection of the invoke request (33-256) and the response
    # model (1-100), so anything outside 33..100 must not be passed through.
    request = _FakeRequest({"X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": header})
    derived = server._session_id(request, "11111111-2222-3333-4444-555555555555")
    assert 33 <= len(derived) <= 100
    assert derived != header


def test_derived_session_id_matches_the_charset_agentcore_accepts(server: Any) -> None:
    import re

    request = _FakeRequest({})
    derived = server._session_id(request, "11111111-2222-3333-4444-555555555555")
    assert re.match(r"^[a-zA-Z0-9][a-zA-Z0-9-_]*$", derived)


# --- JobTracker --------------------------------------------------------------


def test_tracker_is_safe_under_concurrent_starts_and_finishes(server: Any) -> None:
    tracker = server.JobTracker()

    def churn(index: int) -> None:
        for _ in range(50):
            tracker.start(f"job-{index}")
            tracker.finish(f"job-{index}")

    threads = [threading.Thread(target=churn, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not tracker.busy
    assert tracker.snapshot()["active"] == 0


def test_tracker_finish_is_idempotent_for_an_unknown_job(server: Any) -> None:
    tracker = server.JobTracker()
    tracker.finish("never-started")
    assert not tracker.busy


# --- settings validation -----------------------------------------------------


def test_settings_requires_the_jobs_table(monkeypatch: pytest.MonkeyPatch) -> None:
    import forge.settings as settings_module

    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("FORGE_JOBS_TABLE")
    settings_module.get_settings.cache_clear()

    with pytest.raises(settings_module.SettingsError, match="FORGE_JOBS_TABLE"):
        settings_module.get_settings()
    settings_module.get_settings.cache_clear()


def test_settings_allows_an_empty_harness_secret_arn(monkeypatch: pytest.MonkeyPatch) -> None:
    """A Bedrock-authenticated harness has no vendor key, which is valid (CONTRACT §4.3)."""
    import forge.settings as settings_module

    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    settings_module.get_settings.cache_clear()
    assert settings_module.get_settings().harness_secret_arn == ""  # nosec B105
    settings_module.get_settings.cache_clear()


def test_settings_rejects_an_implausible_heartbeat(monkeypatch: pytest.MonkeyPatch) -> None:
    import forge.settings as settings_module

    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("FORGE_HEARTBEAT_SEC", "1")
    settings_module.get_settings.cache_clear()

    with pytest.raises(settings_module.SettingsError, match="at least 5"):
        settings_module.get_settings()
    settings_module.get_settings.cache_clear()


class _FakeRequest:
    """Minimal stand-in for a Starlette request exposing only ``headers``."""

    def __init__(self, headers: dict[str, str]) -> None:
        self.headers = headers


@pytest.fixture(autouse=True)
def _isolate_aws(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make sure no test can reach real AWS even if a client is constructed."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    os.environ.pop("AWS_PROFILE", None)


def test_build_runner_gives_the_artifact_store_this_job_id_and_the_lookup(server: Any) -> None:
    # T006: the store stamps this job's id into every session/cache key it writes (the only
    # segment the session-scoped role may PutObject under) and verifies other writers through
    # the same lookup the runner uses, so both must be wired from the invocation's job id.
    job_id = "11111111-2222-3333-4444-555555555555"
    runner = server._build_runner("s" * 40, job_id)
    assert runner.artifacts.job_id == job_id
    assert runner.artifacts._lookup is runner.lookup
