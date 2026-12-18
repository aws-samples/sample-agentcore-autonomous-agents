# SPDX-License-Identifier: MIT-0
"""AgentCore Runtime HTTP entry point: ``GET /ping`` and ``POST /invocations``.

The whole async design of this platform rests on the two endpoints below, so the reasoning is
worth stating plainly:

``InvokeAgentRuntime`` has a hard 15-minute synchronous request timeout, but a real development
job runs for tens of minutes to hours. So ``/invocations`` accepts the job, starts it on a
background thread, and returns within seconds. The session that keeps that thread alive
survives only because ``/ping`` reports ``HealthyBusy`` the entire time work is in flight —
AgentCore reclaims any session that has reported ``Healthy`` for the idle timeout (15 minutes),
up to ``maxLifetime``.

Three consequences that are easy to get wrong and fatal if you do:

1. ``/ping`` MUST keep answering while a job runs. The job therefore runs on a worker thread,
   never on the request path, and the ping handler touches nothing that can block on it.
2. ``timeOfLastUpdate`` changes only on a real status *transition*. Advancing it on every ping
   means the idle timeout never fires and sessions leak until the account's quota is exhausted.
3. Job status goes to DynamoDB, not to the HTTP response. By the time a job finishes, nobody is
   listening on the connection that started it.
"""

from __future__ import annotations

import contextlib
import logging
import os
import signal
import sys
import threading
import time
import uuid
from collections.abc import AsyncIterator
from types import FrameType
from typing import Any

import boto3
from botocore.config import Config
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from forge.artifacts import ArtifactStore
from forge.models import JobSpec, JobStatus, utcnow
from forge.platform_calls import GitCredentialBroker, JobAttestation, JobLookup
from forge.runner import JobRunner
from forge.secrets import SecretResolver
from forge.settings import get_settings
from forge.store import JobStore
from harness import get_adapter
from pydantic import ValidationError

logging.basicConfig(
    level=os.environ.get("FORGE_LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("forge.server")

@contextlib.asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Run the harness preflight once, before the first request is served."""
    preflight()
    yield


# docs_url/redoc_url disabled: this service is reached only by the dispatcher over SigV4, and
# an interactive schema browser is attack surface with no audience.
app = FastAPI(
    title="agent-forge harness runtime",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=_lifespan,
)


class JobTracker:
    """Tracks in-flight jobs so ``/ping`` can report busy accurately.

    Counts rather than a boolean: a warm session may be handed a second job while the first is
    still running, and reporting ``Healthy`` because one of them finished would let AgentCore
    reclaim the session out from under the other.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: dict[str, float] = {}
        self._last_transition = time.time()
        self._completed = 0

    def start(self, job_id: str) -> None:
        with self._lock:
            was_idle = not self._active
            self._active[job_id] = time.time()
            if was_idle:
                self._last_transition = time.time()

    def finish(self, job_id: str) -> None:
        with self._lock:
            self._active.pop(job_id, None)
            self._completed += 1
            if not self._active:
                self._last_transition = time.time()

    @property
    def busy(self) -> bool:
        with self._lock:
            return bool(self._active)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active": len(self._active),
                "completed": self._completed,
                "lastTransition": self._last_transition,
            }


tracker = JobTracker()
_shutting_down = threading.Event()


@app.get("/ping")
def ping() -> JSONResponse:
    """Health check AgentCore polls to decide whether the session is still needed.

    Returns ``HealthyBusy`` while any job is in flight, which is what buys a long job more than
    the 15-minute idle window.
    """
    snapshot = tracker.snapshot()
    status = "HealthyBusy" if snapshot["active"] else "Healthy"
    return JSONResponse(
        {
            "status": status,
            # Only reflects an idle<->busy transition, never "now" — see module docstring.
            "timeOfLastUpdate": int(snapshot["lastTransition"]),
        }
    )


@app.post("/invocations")
async def invocations(request: Request) -> JSONResponse:
    """Accept a job, start it on a worker thread, and return immediately.

    Returns 202 rather than streaming to completion, because a job outlives the 15-minute
    request timeout (docs/CONTRACT.md §4.2).
    """
    if _shutting_down.is_set():
        return JSONResponse(
            {"error": {"code": "ShuttingDown", "message": "runtime is draining"}},
            status_code=503,
        )

    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(
            {"error": {"code": "InvalidJSON", "message": "request body is not valid JSON"}},
            status_code=400,
        )

    try:
        job = JobSpec.model_validate(payload)
    except ValidationError as error:
        # Surface which fields failed, but not the submitted values: a prompt can be large and
        # a job's env map can carry build tokens.
        fields = [".".join(str(p) for p in err["loc"]) for err in error.errors()]
        return JSONResponse(
            {
                "error": {
                    "code": "ValidationError",
                    "message": f"invalid job payload; check: {', '.join(fields)}",
                }
            },
            status_code=400,
        )

    settings = get_settings()
    if job.harness != settings.harness:
        # Each runtime serves exactly one harness (ADR-0002); a mismatch means the dispatcher
        # resolved the wrong runtime ARN, which is a wiring bug worth failing loudly.
        return JSONResponse(
            {
                "error": {
                    "code": "HarnessMismatch",
                    "message": (
                        f"this runtime executes {settings.harness!r} jobs but the request "
                        f"asked for {job.harness!r}"
                    ),
                }
            },
            status_code=400,
        )

    session_id = _session_id(request, job.job_id)
    runner = _build_runner(session_id, job.job_id)

    tracker.start(job.job_id)

    def work() -> None:
        try:
            result = runner.run(job, session_id)
            logger.info("job %s finished with %s", job.job_id, result.status.value)
        finally:
            tracker.finish(job.job_id)

    threading.Thread(
        target=work, daemon=True, name=f"job-{job.job_id[:8]}"
    ).start()

    return JSONResponse(
        {
            "jobId": job.job_id,
            "status": JobStatus.RUNNING.value,
            "runtimeSessionId": session_id,
            "acceptedAt": utcnow(),
            "harness": settings.harness,
        },
        status_code=202,
    )


def _build_runner(session_id: str, job_id: str) -> JobRunner:
    """One runner per invocation, with AWS clients built from a *fresh* boto3 session.

    AgentCore restores the microVM from a snapshot taken before any session existed. Clients
    created at import time loaded credentials before that snapshot, and those credentials lack
    the session context keys (``aws:AgentCoreRuntimeSourceSid``) that session-scoped IAM
    conditions on (ADR-0012). ``boto3.client()`` would reuse the default session's cached
    credentials, so every client here comes from a new ``boto3.Session()`` created inside the
    request — the pattern AWS documents for this.
    """
    settings = get_settings()
    aws = boto3.Session()
    config = Config(retries={"max_attempts": 5, "mode": "adaptive"})
    attestation = JobAttestation(
        settings.artifacts_bucket, job_id, client=aws.client("s3", config=config)
    )
    lambda_client = aws.client("lambda", config=config)
    lookup = JobLookup(
        settings.job_lookup_arn, job_id, attestation=attestation, client=lambda_client
    )
    return JobRunner(
        settings=settings,
        adapter=get_adapter(settings.harness),
        store=JobStore(settings.jobs_table, client=aws.client("dynamodb", config=config)),
        # job_id is the writer id stamped into session/cache keys — the only one this
        # session's role may PutObject under — and the lookup is what confirms another
        # writer was a job of this repository before its shared state is restored (T006).
        artifacts=ArtifactStore(
            settings.artifacts_bucket,
            settings.harness,
            client=aws.client("s3", config=config),
            job_id=job_id,
            lookup=lookup,
        ),
        secrets=SecretResolver(client=aws.client("secretsmanager", config=config)),
        git_broker=GitCredentialBroker(
            settings.git_broker_arn, attestation=attestation, client=lambda_client
        ),
        lookup=lookup,
        runtime_arn=os.environ.get("FORGE_RUNTIME_ARN", ""),
    )


def _session_id(request: Request, job_id: str) -> str:
    """The AgentCore session this job runs in.

    AgentCore supplies the session id as a request header; when absent (local testing) a
    deterministic id is derived from the job so logs still correlate. The 33-100 character
    window is the intersection of what the invoke request accepts and what the response
    model allows.
    """
    header = str(request.headers.get("X-Amzn-Bedrock-AgentCore-Runtime-Session-Id", "")).strip()
    if 33 <= len(header) <= 100:
        return header
    derived = f"forge-{job_id}-{uuid.uuid4().hex}"
    return derived[:100]


def _handle_sigterm(signum: int, frame: FrameType | None) -> None:
    """Drain on SIGTERM instead of dropping in-flight work on the floor.

    AgentCore signals before reclaiming a session. A job killed mid-flight would otherwise be
    left RUNNING in DynamoDB with no explanation, so we stop accepting new work and give the
    current job a bounded window to record its own terminal status.
    """
    logger.info("received signal %s; draining", signum)
    _shutting_down.set()
    deadline = time.time() + 120
    while tracker.busy and time.time() < deadline:
        time.sleep(1)  # nosemgrep: arbitrary-sleep
    if tracker.busy:
        logger.warning("exiting with jobs still in flight; they will be reported as stalled")
    sys.exit(0)


signal.signal(signal.SIGTERM, _handle_sigterm)
signal.signal(signal.SIGINT, _handle_sigterm)


def preflight() -> None:
    """Report at startup whether the harness CLI is usable.

    Checked once here rather than per job so a broken image surfaces the problem in its startup
    logs instead of failing every job it accepts. Logged rather than raised: refusing to start
    would make the container crash-loop with no way to read the reason from the outside, and
    jobs will fail with a clear harness error anyway.
    """
    settings = get_settings()
    adapter = get_adapter(settings.harness)
    result = adapter.preflight()
    if not result.ok:
        logger.error("preflight failed for harness %s: %s", settings.harness, result.detail)
    else:
        logger.info("harness %s ready (%s)", settings.harness, result.version)
