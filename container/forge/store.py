# SPDX-License-Identifier: MIT-0
"""DynamoDB access for job status and the append-only event log.

The container — not the HTTP caller — is the authoritative writer of job state. A job's
invocation response returns within seconds while the work runs for minutes to hours, so the
record here is the only thing that tells the truth about a job (docs/CONTRACT.md §4.2).

Every status write is guarded by a conditional expression. Two writers genuinely race: a
container finishing its work and an operator cancelling the same job. The condition makes the
first terminal write win instead of letting a late writer resurrect a cancelled job.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from forge.models import (
    ALLOWED_TRANSITIONS,
    HarnessEvent,
    JobResult,
    JobStatus,
    utcnow,
)

logger = logging.getLogger(__name__)

EVENT_TTL_SECONDS = 90 * 24 * 60 * 60

# Adaptive retries: a long job writes a heartbeat every 30s for hours, so transient throttles
# are expected and must not surface as job failures.
_BOTO_CONFIG = Config(retries={"max_attempts": 5, "mode": "adaptive"})


class TerminalStatusError(RuntimeError):
    """Raised when a write loses the race to an already-recorded terminal status."""


class JobStore:
    """Reads and writes one job's record and events."""

    def __init__(self, table_name: str, *, client: Any | None = None) -> None:
        self.table_name = table_name
        self._client = client or boto3.client("dynamodb", config=_BOTO_CONFIG)
        # Event sequence numbers must be gapless and monotonic per job; the container is the
        # only writer after acceptance, so an in-process counter is sufficient and avoids a
        # read-modify-write on every event.
        self._seq: dict[str, int] = {}

    # ---- keys -----------------------------------------------------------------

    @staticmethod
    def job_pk(job_id: str) -> str:
        return f"JOB#{job_id}"

    @staticmethod
    def event_sk(seq: int) -> str:
        # Zero-padded so lexicographic sort order matches numeric order, which is what makes
        # `since=<seq>` range queries work for the dashboard's live tail.
        return f"EVENT#{seq:06d}"

    # ---- reads ----------------------------------------------------------------

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        response = self._client.get_item(
            TableName=self.table_name,
            Key={"pk": {"S": self.job_pk(job_id)}, "sk": {"S": "META"}},
            ConsistentRead=True,
        )
        item = response.get("Item")
        return _from_dynamo(item) if item else None

    def current_status(self, job_id: str) -> JobStatus | None:
        job = self.get_job(job_id)
        if job is None:
            return None
        try:
            return JobStatus(job["status"])
        except (KeyError, ValueError):
            return None

    def cancel_requested(self, job_id: str) -> bool:
        """Whether a cancel has been recorded for this job.

        Polled by the runner every few seconds while a job runs, so it must be cheap and exact.

        Reads the single META item rather than scanning the event log, which is both cheaper and
        correct. An earlier version queried for a ``CANCEL_REQUESTED`` event with
        ``Limit=1`` plus a ``FilterExpression`` — that is always false in practice, because
        DynamoDB applies ``Limit`` *before* the filter: the one item read is the ``JOB_ACCEPTED``
        event at seq 1, which the filter then discards. A cancel would never have been noticed.
        """
        job = self.get_job(job_id)
        if job is None:
            return False
        # The API sets `cancelRequestedAt` on the META item for a RUNNING job (leaving the
        # terminal status for this container to write), and cancels PENDING/DISPATCHING jobs
        # outright. Both shapes must stop the work.
        if job.get("cancelRequestedAt"):
            return True
        return job.get("status") == JobStatus.CANCELLED.value

    # Cross-job reads (the prior job of a chain, the newest job on a branch or with a PR) are
    # NOT here: with session-scoped IAM (ADR-0012) this role reaches only JOB#<own id>, so they
    # go through forge.platform_calls.JobLookup and the lookup Lambda instead.

    # ---- status writes --------------------------------------------------------

    def transition(
        self,
        job_id: str,
        target: JobStatus,
        *,
        extra: dict[str, Any] | None = None,
    ) -> None:
        """Move a job to ``target``, refusing to overwrite a terminal status.

        The condition lists the statuses from which ``target`` is reachable, so the check is
        enforced by DynamoDB rather than by a read-then-write in application code.
        """
        sources = sorted(
            source.value for source, allowed in ALLOWED_TRANSITIONS.items() if target in allowed
        )
        if not sources:
            raise ValueError(f"{target} is not reachable from any status")

        names = {"#status": "status", "#gsi1pk": "gsi1pk"}
        values: dict[str, Any] = {
            ":status": {"S": target.value},
            ":gsi1pk": {"S": f"STATUS#{target.value}"},
        }
        sets = ["#status = :status", "#gsi1pk = :gsi1pk"]

        for index, source in enumerate(sources):
            values[f":src{index}"] = {"S": source}
        condition = "#status IN (" + ", ".join(f":src{i}" for i in range(len(sources))) + ")"

        for key, value in (extra or {}).items():
            names[f"#{key}"] = key
            values[f":{key}"] = _to_dynamo(value)
            sets.append(f"#{key} = :{key}")

        try:
            self._client.update_item(
                TableName=self.table_name,
                Key={"pk": {"S": self.job_pk(job_id)}, "sk": {"S": "META"}},
                UpdateExpression="SET " + ", ".join(sets),
                ConditionExpression=condition,
                ExpressionAttributeNames=names,
                ExpressionAttributeValues=values,
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
                raise TerminalStatusError(
                    f"job {job_id} could not move to {target.value}: its status is already "
                    "terminal or not a legal source for this transition"
                ) from error
            raise

    def mark_running(self, job_id: str, *, session_id: str, runtime_arn: str) -> None:
        self.transition(
            job_id,
            JobStatus.RUNNING,
            extra={
                "startedAt": utcnow(),
                "runtimeSessionId": session_id,
                "runtimeArn": runtime_arn,
            },
        )

    def mark_finished(self, job_id: str, result: JobResult) -> None:
        extra: dict[str, Any] = {
            "finishedAt": utcnow(),
            "result": result.to_result_item(),
            "usage": result.usage.to_item(),
            # Top-level so one field answers "does a human need to look?" — status and
            # result.outcome.status each tell half the story (SUCCEEDED-with-blocked).
            "needsAttention": result.needs_attention,
        }
        error_item = result.to_error_item()
        if error_item is not None:
            extra["error"] = error_item
        self.transition(job_id, result.status, extra=extra)

    def update_progress(self, job_id: str, progress: dict[str, Any]) -> None:
        """Update the progress map without touching status.

        Deliberately not a transition: progress arrives continuously and must never fail
        because the job has since been cancelled.
        """
        self._client.update_item(
            TableName=self.table_name,
            Key={"pk": {"S": self.job_pk(job_id)}, "sk": {"S": "META"}},
            UpdateExpression="SET #progress = :progress",
            ExpressionAttributeNames={"#progress": "progress"},
            ExpressionAttributeValues={":progress": _to_dynamo(progress)},
        )

    def update_fields(self, job_id: str, fields: dict[str, Any]) -> None:
        """Unconditionally SET the given attributes on the META record, status untouched.

        Mirrors :meth:`update_progress`: not a transition, no condition expression. Used by the
        runner when a resumed job continues a *prior* job's work branch, so the record's
        ``workBranch`` names the branch the work actually lands on rather than the generated
        one that was never used.
        """
        if not fields:
            return
        names = {f"#f{index}": key for index, key in enumerate(fields)}
        values = {f":v{index}": _to_dynamo(value) for index, value in enumerate(fields.values())}
        sets = ", ".join(f"#f{index} = :v{index}" for index in range(len(fields)))
        self._client.update_item(
            TableName=self.table_name,
            Key={"pk": {"S": self.job_pk(job_id)}, "sk": {"S": "META"}},
            UpdateExpression=f"SET {sets}",
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )

    # ---- events ---------------------------------------------------------------

    def append_event(self, job_id: str, event: HarnessEvent) -> int:
        """Append one event and return its sequence number.

        Never raises on a write failure: losing a progress event must not fail the job it is
        reporting on. The authoritative transcript is in S3 either way.
        """
        seq = self._seq.get(job_id, 0) + 1
        self._seq[job_id] = seq
        item = {
            "pk": {"S": self.job_pk(job_id)},
            "sk": {"S": self.event_sk(seq)},
            "seq": {"N": str(seq)},
            "at": {"S": utcnow()},
            "type": {"S": event.type.value},
            "message": {"S": event.message},
            "data": _to_dynamo(event.data),
            "ttl": {"N": str(int(time.time()) + EVENT_TTL_SECONDS)},
        }
        try:
            self._client.put_item(TableName=self.table_name, Item=item)
        except ClientError:
            logger.warning("failed to append event %s for job %s", event.type.value, job_id)
        return seq

    def sync_sequence(self, job_id: str) -> int:
        """Align the in-process counter with what is already stored.

        Called once when the container picks up a job, because the API wrote the
        ``JOB_ACCEPTED`` event before the container existed.
        """
        response = self._client.query(
            TableName=self.table_name,
            KeyConditionExpression="pk = :pk AND begins_with(sk, :prefix)",
            ExpressionAttributeValues={
                ":pk": {"S": self.job_pk(job_id)},
                ":prefix": {"S": "EVENT#"},
            },
            ScanIndexForward=False,
            Limit=1,
            ProjectionExpression="seq",
        )
        items = response.get("Items") or []
        highest = int(items[0]["seq"]["N"]) if items else 0
        self._seq[job_id] = highest
        return highest


# ---- DynamoDB value marshalling ----------------------------------------------
# Hand-rolled rather than using boto3.dynamodb.types so the container image does not need the
# resource API, and so `None` becomes NULL instead of raising.


def _to_dynamo(value: Any) -> dict[str, Any]:
    if value is None:
        return {"NULL": True}
    if isinstance(value, bool):
        return {"BOOL": value}
    if isinstance(value, (int, float)):
        return {"N": str(value)}
    if isinstance(value, str):
        # DynamoDB rejects empty strings in key attributes and historically round-tripped them
        # poorly in maps; NULL is unambiguous.
        return {"NULL": True} if value == "" else {"S": value}
    if isinstance(value, dict):
        return {"M": {k: _to_dynamo(v) for k, v in value.items()}}
    if isinstance(value, (list, tuple)):
        return {"L": [_to_dynamo(v) for v in value]}
    return {"S": str(value)}


def _from_dynamo(item: dict[str, Any]) -> dict[str, Any]:
    return {key: _unwrap(value) for key, value in item.items()}


def _unwrap(value: dict[str, Any]) -> Any:
    if "S" in value:
        return value["S"]
    if "N" in value:
        text = value["N"]
        return int(text) if "." not in text else float(text)
    if "BOOL" in value:
        return value["BOOL"]
    if "NULL" in value:
        return None
    if "M" in value:
        return {k: _unwrap(v) for k, v in value["M"].items()}
    if "L" in value:
        return [_unwrap(v) for v in value["L"]]
    return None
