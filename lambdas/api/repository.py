# SPDX-License-Identifier: MIT-0
"""Single-table data access for the job API, and the rules that protect a job record.

Isolated from ``handler`` so the two things that are easy to get wrong — the key layout of
docs/CONTRACT.md §2 and the status machine of §2.2 — live in one place and can be unit-tested
without an HTTP event. Nothing here knows about API Gateway, and nothing here raises an HTTP
status: callers map the exceptions below onto responses.

Two design decisions worth stating:

* ``eventSeq`` is a counter on the META item, incremented with ``ADD`` in the same conditional
  update that changes the status. That makes the "monotonic per job, starts at 1" guarantee of
  §2.3 hold without reading the event list first, which is what lets the cancel role get by with
  ``dynamodb:UpdateItem`` and nothing else.
* Every status write carries a condition expression, so a terminal status is never overwritten
  (§2.2) — the check cannot be lost to a read-then-write race.
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import boto3
from boto3.dynamodb.conditions import Attr, Key
from botocore.exceptions import ClientError


def repo_is_allowed(repo: str, patterns: tuple[str, ...]) -> bool:
    """Whether ``repo`` (``owner/name``) matches any allow glob (threat-model T018).

    An empty pattern tuple means no restriction — the default, so a stage that sets no
    ``allowedRepos`` behaves exactly as before. Matching is case-sensitive ``fnmatch``, so
    ``owner/*`` covers one owner and ``*/*`` everything.
    """
    if not patterns:
        return True
    return any(fnmatch.fnmatchcase(repo, pattern) for pattern in patterns)

# ---------------------------------------------------------------- key layout (§2)

META_SK: Final = "META"
EVENT_SK_PREFIX: Final = "EVENT#"
# Zero-padded so the lexical order of `sk` matches the numeric order of `seq`.
EVENT_SEQ_WIDTH: Final = 6
EVENT_SEQ_MAX: Final = 10**EVENT_SEQ_WIDTH - 1

STATUS_INDEX: Final = "gsi1"
REPO_INDEX: Final = "gsi2"

EVENT_TTL_DAYS: Final = 90

DEFAULT_LIMIT: Final = 25
MAX_LIMIT: Final = 100

# ------------------------------------------------------------------ status machine

PENDING: Final = "PENDING"
DISPATCHING: Final = "DISPATCHING"
RUNNING: Final = "RUNNING"
SUCCEEDED: Final = "SUCCEEDED"
FAILED: Final = "FAILED"
TIMED_OUT: Final = "TIMED_OUT"
CANCELLED: Final = "CANCELLED"

JOB_STATUSES: Final[tuple[str, ...]] = (
    PENDING,
    DISPATCHING,
    RUNNING,
    SUCCEEDED,
    FAILED,
    TIMED_OUT,
    CANCELLED,
)
TERMINAL_STATUSES: Final[frozenset[str]] = frozenset({SUCCEEDED, FAILED, TIMED_OUT, CANCELLED})

# docs/CONTRACT.md §2.2, read literally: the happy path plus the early-abort edges.
LEGAL_TRANSITIONS: Final[dict[str, frozenset[str]]] = {
    PENDING: frozenset({DISPATCHING, FAILED, CANCELLED}),
    DISPATCHING: frozenset({RUNNING, FAILED, CANCELLED}),
    RUNNING: frozenset({SUCCEEDED, FAILED, TIMED_OUT, CANCELLED}),
    SUCCEEDED: frozenset(),
    FAILED: frozenset(),
    TIMED_OUT: frozenset(),
    CANCELLED: frozenset(),
}

EVENT_TYPES: Final[tuple[str, ...]] = (
    "JOB_ACCEPTED",
    "DISPATCHED",
    "WORKSPACE_READY",
    "HARNESS_STARTED",
    "TASK_STARTED",
    "TASK_COMPLETED",
    "TOOL_USED",
    "TOOL_DENIED",
    "COMMIT_PUSHED",
    "PR_OPENED",
    "PR_UPDATED",
    "HARNESS_FINISHED",
    "ERROR",
    "HEARTBEAT",
    "CANCEL_REQUESTED",
)

MAX_EVENT_MESSAGE_CHARS: Final = 1024


class RepositoryError(Exception):
    """Base class for the failures a caller is expected to translate into a response."""


class JobNotFound(RepositoryError):
    pass


class JobAlreadyExists(RepositoryError):
    pass


class IllegalTransition(RepositoryError):
    """A status change that docs/CONTRACT.md §2.2 does not allow."""

    def __init__(self, current: str, target: str) -> None:
        super().__init__(f"cannot move a job from {current} to {target}")
        self.current = current
        self.target = target


class InvalidCursor(RepositoryError):
    pass


class NotJobOwner(RepositoryError):
    """A cancel from a principal that neither owns the job nor holds the admin override (§6).

    The message deliberately never names the job's actual owner: telling a stranger whose job
    this is would leak exactly the identity information the 403 exists to protect.
    """

    def __init__(self, message: str = "you may only cancel jobs you submitted") -> None:
        super().__init__(message)


def is_terminal(status: str) -> bool:
    return status in TERMINAL_STATUSES


def is_legal_transition(current: str, target: str) -> bool:
    """True when ``current -> target`` is allowed. Unknown statuses are never allowed."""
    return target in LEGAL_TRANSITIONS.get(current, frozenset())


def assert_legal_transition(current: str, target: str) -> None:
    if not is_legal_transition(current, target):
        raise IllegalTransition(current, target)


def sources_for(target: str) -> tuple[str, ...]:
    """Statuses a job may legally move into ``target`` from, in enum order."""
    return tuple(s for s in JOB_STATUSES if target in LEGAL_TRANSITIONS[s])


def clamp_limit(value: int | None) -> int:
    """Keep page sizes inside 1..100 (docs/CONTRACT.md §6) instead of rejecting the request."""
    if value is None:
        return DEFAULT_LIMIT
    return max(1, min(MAX_LIMIT, int(value)))


def job_pk(job_id: str) -> str:
    return f"JOB#{job_id}"


def event_sk(seq: int) -> str:
    return f"{EVENT_SK_PREFIX}{seq:0{EVENT_SEQ_WIDTH}d}"


def status_pk(status: str) -> str:
    return f"STATUS#{status}"


def repo_pk(repo: str) -> str:
    return f"REPO#{repo}"


def work_branch_for(job_id: str) -> str:
    """``forge/<first 8 chars of jobId>`` (docs/CONTRACT.md §2.1)."""
    return f"forge/{job_id[:8]}"


def utc_now() -> str:
    """ISO 8601 UTC with a ``Z`` suffix, millisecond precision."""
    return datetime.now(tz=UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def event_ttl(at: str | None = None) -> int:
    """Epoch seconds 90 days after ``at`` (docs/CONTRACT.md §2.3)."""
    moment = datetime.fromisoformat(at.replace("Z", "+00:00")) if at else datetime.now(tz=UTC)
    return int((moment + timedelta(days=EVENT_TTL_DAYS)).timestamp())


def build_event(
    job_id: str,
    seq: int,
    event_type: str,
    *,
    message: str = "",
    data: dict[str, Any] | None = None,
    at: str | None = None,
) -> dict[str, Any]:
    """One append-only event item. ``message`` is truncated to the §2.3 ceiling."""
    moment = at or utc_now()
    return {
        "pk": job_pk(job_id),
        "sk": event_sk(seq),
        "seq": seq,
        "at": moment,
        "type": event_type,
        "message": message[:MAX_EVENT_MESSAGE_CHARS],
        "data": data or {},
        "ttl": event_ttl(moment),
    }


# ----------------------------------------------------------------------- cursors


def encode_cursor(scope: str, last_key: dict[str, Any]) -> str:
    """Opaque page token.

    The query shape is baked in so a cursor from a status query cannot be replayed against a
    repo query, where its key would silently select the wrong partition.
    """
    raw = json.dumps({"s": scope, "k": last_key}, separators=(",", ":"), sort_keys=True)
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def decode_cursor(scope: str, cursor: str) -> dict[str, Any]:
    padded = cursor + "=" * (-len(cursor) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded.encode()).decode())
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise InvalidCursor("cursor is not a valid page token") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("k"), dict):
        raise InvalidCursor("cursor is not a valid page token")
    if payload.get("s") != scope:
        raise InvalidCursor("cursor does not belong to this query")
    return dict(payload["k"])


@dataclass(frozen=True)
class Page:
    """One page of items plus the token for the next, or ``None`` at the end of the list."""

    items: list[dict[str, Any]] = field(default_factory=list)
    cursor: str | None = None


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", ""))


def _is_conditional_failure(exc: ClientError) -> bool:
    return _error_code(exc) == "ConditionalCheckFailedException"


class JobRepository:
    """Every DynamoDB call the API makes, and nothing else."""

    def __init__(self, table_name: str, *, region_name: str | None = None) -> None:
        self.table_name = table_name
        resource = boto3.resource("dynamodb", region_name=region_name)
        self._table = resource.Table(table_name)
        # The resource's client, not a bare one: it carries boto3's document-layer transform, so
        # transactions take and return plain Python values just like `Table` calls do.
        self._client = resource.meta.client

    # ------------------------------------------------------------------- reads

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        response = self._table.get_item(Key={"pk": job_pk(job_id), "sk": META_SK})
        item = response.get("Item")
        return dict(item) if item else None

    def list_jobs(
        self,
        *,
        status: str | None = None,
        repo: str | None = None,
        harness: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Page:
        """List job META items, newest first.

        ``status`` and ``repo`` map onto gsi1 and gsi2. With neither, every status partition on
        gsi1 is queried and the results merged — NOT a table scan. The scan this used to do was
        quietly broken in production: DynamoDB applies ``Limit`` to items *scanned*, not items
        *matched*, and event items outnumber META items by ~100:1 (one Kiro job wrote 95), so a
        page of scan returned almost no jobs and the dashboard showed an arbitrary subset
        (found 2026-10-26 when the board stopped showing Kiro runs). The fan-out reads at most
        ``page_size`` METAs per status — seven bounded index queries, no events touched.

        The merged listing has no single cursor, so the unfiltered path returns ``cursor=None``;
        it is a "latest N jobs" view by construction. Status- and repo-scoped listings keep
        real pagination.
        """
        page_size = clamp_limit(limit)
        filter_expression = Attr("harness").eq(harness) if harness else None

        if status is not None:
            scope = f"{STATUS_INDEX}:{status}"
            request: dict[str, Any] = {
                "IndexName": STATUS_INDEX,
                "KeyConditionExpression": Key("gsi1pk").eq(status_pk(status)),
                "ScanIndexForward": False,
            }
        elif repo is not None:
            scope = f"{REPO_INDEX}:{repo}"
            request = {
                "IndexName": REPO_INDEX,
                "KeyConditionExpression": Key("gsi2pk").eq(repo_pk(repo)),
                "ScanIndexForward": False,
            }
        else:
            return self._list_all_statuses(page_size, filter_expression)

        request["Limit"] = page_size
        if filter_expression is not None:
            request["FilterExpression"] = filter_expression
        if cursor:
            request["ExclusiveStartKey"] = decode_cursor(scope, cursor)

        response = self._table.query(**request)
        items = [dict(item) for item in response.get("Items", [])]

        last_key = response.get("LastEvaluatedKey")
        return Page(items=items, cursor=encode_cursor(scope, last_key) if last_key else None)

    def _list_all_statuses(
        self, page_size: int, filter_expression: Any | None
    ) -> Page:
        """Merge one bounded gsi1 query per status into a newest-first page.

        Seven queries instead of one scan, each touching only META items in its own status
        partition. The harness filter stays a FilterExpression per partition; it can under-fill
        a partition's page but never hide a job entirely, because every partition is visited.
        """
        merged: list[dict[str, Any]] = []
        for status_name in JOB_STATUSES:
            request: dict[str, Any] = {
                "IndexName": STATUS_INDEX,
                "KeyConditionExpression": Key("gsi1pk").eq(status_pk(status_name)),
                "ScanIndexForward": False,
                "Limit": page_size,
            }
            if filter_expression is not None:
                request["FilterExpression"] = filter_expression
            response = self._table.query(**request)
            merged.extend(dict(item) for item in response.get("Items", []))

        merged.sort(key=lambda item: str(item.get("createdAt", "")), reverse=True)
        return Page(items=merged[:page_size], cursor=None)

    def list_events(
        self, job_id: str, *, since: int = 0, limit: int | None = None
    ) -> tuple[list[dict[str, Any]], int]:
        """Events with ``seq > since``, oldest first, plus the highest seq on the page.

        The key condition is a ``between`` rather than a ``>`` because ``META`` sorts after
        ``EVENT#…`` and would otherwise be returned as if it were an event.
        """
        first = min(max(0, since) + 1, EVENT_SEQ_MAX)
        response = self._table.query(
            KeyConditionExpression=Key("pk").eq(job_pk(job_id))
            & Key("sk").between(event_sk(first), event_sk(EVENT_SEQ_MAX)),
            Limit=clamp_limit(limit),
            ScanIndexForward=True,
        )
        items = [dict(item) for item in response.get("Items", [])]
        last_seq = int(items[-1]["seq"]) if items else max(0, since)
        return items, last_seq

    def latest_job_for_branch(self, repo: str, branch: str) -> dict[str, Any] | None:
        """The newest job on ``repo`` whose work branch is ``branch`` (§6.2 resume routing)."""
        response = self._table.query(
            IndexName=REPO_INDEX,
            KeyConditionExpression=Key("gsi2pk").eq(repo_pk(repo)),
            ScanIndexForward=False,
            Limit=50,
        )
        for item in response.get("Items", []):
            if item.get("workBranch") == branch:
                return dict(item)
        return None

    def claim_marker(self, marker_pk: str, *, ttl_epoch: int) -> bool:
        """Write a one-shot marker item; False when it already exists (webhook idempotency,
        §6.2 rule 1)."""
        try:
            self._table.put_item(
                Item={"pk": marker_pk, "sk": "MARKER", "at": utc_now(), "ttl": ttl_epoch},
                ConditionExpression="attribute_not_exists(pk)",
            )
            return True
        except ClientError as exc:
            if _is_conditional_failure(exc):
                return False
            raise

    def increment_counter(self, counter_pk: str, *, ttl_epoch: int) -> int:
        """Atomically bump and return a named counter (the §6.2 per-PR loop bound)."""
        response = self._table.update_item(
            Key={"pk": counter_pk, "sk": "COUNTER"},
            UpdateExpression="ADD #rounds :one SET #ttl = :ttl",
            ExpressionAttributeNames={"#rounds": "rounds", "#ttl": "ttl"},
            ExpressionAttributeValues={":one": 1, ":ttl": ttl_epoch},
            ReturnValues="ALL_NEW",
        )
        return int(response["Attributes"]["rounds"])

    # ------------------------------------------------------------------ writes

    def create_job(self, job: dict[str, Any], accepted_event: dict[str, Any]) -> None:
        """Write the META item and its first event atomically.

        A transaction rather than two puts: a job record with no ``JOB_ACCEPTED`` event would
        show up on the board with an empty timeline and no explanation.
        """
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Put": {
                            "TableName": self.table_name,
                            "Item": job,
                            # Guards against the (astronomically unlikely) uuid4 collision, and
                            # against a retried submit creating a second record.
                            "ConditionExpression": "attribute_not_exists(pk)",
                        }
                    },
                    {"Put": {"TableName": self.table_name, "Item": accepted_event}},
                ]
            )
        except ClientError as exc:
            if _error_code(exc) == "TransactionCanceledException":
                raise JobAlreadyExists(f"job {job.get('jobId')} already exists") from exc
            raise

    def record_ci(
        self, job_id: str, ci: dict[str, Any], *, needs_attention: bool | None = None
    ) -> int:
        """SET the job's CI summary on META and bump ``eventSeq``; returns the new seq.

        CI runs on GitHub after the job is terminal, so this is deliberately NOT a status
        transition: the summary rides alongside whatever terminal status the container wrote.
        ``needs_attention`` is only ever set to ``True`` (a failed suite demands a look) or left
        untouched — a green suite must not clear a flag the job itself raised.
        """
        attributes: dict[str, Any] = {"ci": ci}
        if needs_attention:
            attributes["needsAttention"] = True
        expression, names, values = _set_expression(attributes)
        names["#eventSeq"] = "eventSeq"
        values[":one"] = 1
        response = self._table.update_item(
            Key={"pk": job_pk(job_id), "sk": META_SK},
            UpdateExpression=expression + " ADD #eventSeq :one",
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
            ReturnValues="ALL_NEW",
        )
        return int(response["Attributes"]["eventSeq"])

    def append_event(self, event: dict[str, Any]) -> None:
        """Add an event with ``UpdateItem``, so a writer needs no ``PutItem`` permission.

        An upsert on a key that does not exist creates the item, and the condition keeps a retry
        from rewriting an event that is already there.
        """
        attributes = {k: v for k, v in event.items() if k not in ("pk", "sk")}
        expression, names, values = _set_expression(attributes)
        names["#sk"] = "sk"
        try:
            self._table.update_item(
                Key={"pk": event["pk"], "sk": event["sk"]},
                UpdateExpression=expression,
                ExpressionAttributeNames=names,
                ExpressionAttributeValues=values,
                ConditionExpression="attribute_not_exists(#sk)",
            )
        except ClientError as exc:
            if not _is_conditional_failure(exc):
                raise

    def request_cancel(
        self, job_id: str, *, required_owner: str | None = None
    ) -> tuple[str, int]:
        """Cancel a job, or record that a cancel was requested. Returns ``(status, seq)``.

        A job that has not reached a runtime yet is cancelled outright. A ``RUNNING`` job is only
        marked — the container is the authoritative writer of status (§4.2) and has to unwind the
        workspace first — so the API answers 202 and leaves the status alone.

        ``required_owner`` carries the §6 ownership rule into the condition expression: when set,
        the write applies only if the job's ``createdBy`` equals it exactly, and a mismatch
        raises :class:`NotJobOwner`. It is enforced here rather than with a read in the handler
        because the cancel role holds ``dynamodb:UpdateItem`` and nothing else — the condition
        expression is the only "read" that role is allowed, and it cannot race a concurrent
        write the way read-then-cancel would. ``None`` means the caller holds the admin
        override and may cancel anyone's job.
        """
        now = utc_now()
        early = sources_for(CANCELLED)
        not_yet_running = tuple(s for s in early if s != RUNNING)

        cancelled = self._conditional_status_update(
            job_id,
            allowed_sources=not_yet_running,
            attributes={
                "status": CANCELLED,
                "gsi1pk": status_pk(CANCELLED),
                "finishedAt": now,
                "cancelRequestedAt": now,
            },
            required_owner=required_owner,
        )
        if cancelled is not None:
            return CANCELLED, int(cancelled["eventSeq"])

        marked = self._conditional_status_update(
            job_id,
            allowed_sources=(RUNNING,),
            attributes={"cancelRequestedAt": now},
            required_owner=required_owner,
            raise_on_failure=True,
        )
        if marked is None:  # pragma: no cover - raise_on_failure always raises instead
            raise JobNotFound(f"no job {job_id}")
        return str(marked["status"]), int(marked["eventSeq"])

    def mark_failed(self, job_id: str, code: str, message: str) -> int | None:
        """Move a job to ``FAILED``. Returns the new event seq, or ``None`` if already terminal."""
        now = utc_now()
        updated = self._conditional_status_update(
            job_id,
            allowed_sources=sources_for(FAILED),
            attributes={
                "status": FAILED,
                "gsi1pk": status_pk(FAILED),
                "finishedAt": now,
                "error": {"code": code, "message": message, "retryable": True},
            },
        )
        return None if updated is None else int(updated["eventSeq"])

    def _conditional_status_update(
        self,
        job_id: str,
        *,
        allowed_sources: tuple[str, ...],
        attributes: dict[str, Any],
        required_owner: str | None = None,
        raise_on_failure: bool = False,
    ) -> dict[str, Any] | None:
        """Apply ``attributes`` only if the job's current status is in ``allowed_sources``.

        Also bumps ``eventSeq`` in the same atomic update, so the caller can write the event that
        explains the change without a second read. ``required_owner``, when set, additionally
        requires the job's ``createdBy`` to equal it exactly (see :meth:`request_cancel`).
        """
        expression, names, values = _set_expression(attributes)
        names["#status"] = "status"
        names["#pk"] = "pk"
        names["#eventSeq"] = "eventSeq"
        values[":one"] = 1
        source_placeholders = []
        for index, source in enumerate(allowed_sources):
            placeholder = f":src{index}"
            values[placeholder] = source
            source_placeholders.append(placeholder)

        condition = f"attribute_exists(#pk) AND #status IN ({', '.join(source_placeholders)})"
        if required_owner is not None:
            names["#createdBy"] = "createdBy"
            values[":owner"] = required_owner
            condition += " AND #createdBy = :owner"

        try:
            response = self._table.update_item(
                Key={"pk": job_pk(job_id), "sk": META_SK},
                UpdateExpression=f"{expression} ADD #eventSeq :one",
                ExpressionAttributeNames=names,
                ExpressionAttributeValues=values,
                ConditionExpression=condition,
                ReturnValues="ALL_NEW",
                ReturnValuesOnConditionCheckFailure="ALL_OLD",
            )
        except ClientError as exc:
            if not _is_conditional_failure(exc):
                raise
            if not raise_on_failure:
                return None
            existing = exc.response.get("Item")
            if not existing:
                raise JobNotFound(f"no job {job_id}") from exc
            # Ownership is checked before the transition so a non-owner learns nothing about the
            # job's state from the error — a 403 reads the same for RUNNING and for SUCCEEDED.
            owner = _plain_string(existing, "createdBy")
            if required_owner is not None and owner != required_owner:
                raise NotJobOwner() from exc
            current = _plain_status(existing)
            raise IllegalTransition(current, str(attributes.get("status", CANCELLED))) from exc
        return dict(response["Attributes"])


def _set_expression(attributes: dict[str, Any]) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Build a ``SET`` expression with every attribute name aliased.

    Aliasing unconditionally rather than only for known reserved words (``status``, ``data``,
    ``type``, ``ttl``, …) means adding an attribute can never reintroduce a reserved-word error.
    """
    names: dict[str, str] = {}
    values: dict[str, Any] = {}
    assignments = []
    for index, (attribute, value) in enumerate(sorted(attributes.items())):
        name_placeholder = f"#a{index}"
        value_placeholder = f":a{index}"
        names[name_placeholder] = attribute
        values[value_placeholder] = value
        assignments.append(f"{name_placeholder} = {value_placeholder}")
    return "SET " + ", ".join(assignments), names, values


def _plain_string(item: dict[str, Any], attribute: str) -> str:
    """Read a string attribute out of a raw (``ReturnValuesOnConditionCheckFailure``) item."""
    value = item.get(attribute)
    if isinstance(value, dict):
        return str(value.get("S", ""))
    return str(value or "")


def _plain_status(item: dict[str, Any]) -> str:
    return _plain_string(item, "status")
