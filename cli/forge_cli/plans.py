# SPDX-License-Identifier: MIT-0
"""``forge plan`` — fan out a file of independent jobs, then track them as a group.

Why a *local* plan record rather than a new job-record attribute: a plan is a client-side
grouping of jobs that are otherwise completely independent, and adding a server-side `planId`
would mean a contract field, a new index to query it by, and a migration — for something a
file in ``$FORGE_HOME`` answers exactly as well. The jobs themselves are ordinary jobs; the
plan is only how one operator remembers which ids went together.

The one thing this module insists on is **a distinct session key per job** (docs/CONTRACT.md
§6.1): the default key is the repository, so a fan-out left on defaults would put several
concurrent jobs on one session thread and make every later ``--resume`` ambiguous.
"""

from __future__ import annotations

import json as jsonlib
import re
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import forge_home

#: Plan ids are generated, short, and filesystem-safe — they name a local file.
_PLAN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

#: Keys a plan file may use at the top level and per job. Unknown keys are refused rather than
#: ignored: a typo'd `promt:` would otherwise fan out a plan with a missing task.
_TOP_LEVEL_KEYS = frozenset({"defaults", "jobs"})
_JOB_KEYS = frozenset(
    {
        "prompt",
        "harness",
        "repo",
        "base",
        "spec",
        "model",
        "sessionKey",
        "maxBudget",
        "maxDuration",
        "brief",
        "vars",
        "env",
        "noPr",
        "name",
    }
)


class PlanError(Exception):
    """The plan file is not usable. The message names the offending entry."""


@dataclass
class PlannedJob:
    """One job a plan will submit, with every default already applied."""

    prompt: str
    harness: str
    repo: str
    session_key: str
    name: str
    base: str = "main"
    spec: str | None = None
    model: str | None = None
    max_budget: float | None = None
    max_duration: int | None = None
    brief: str | None = None
    brief_vars: dict[str, str] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    open_pr: bool = True


def load_plan(path: Path) -> list[PlannedJob]:
    """Parse and validate a plan file (YAML or JSON — YAML is a superset).

    Every job inherits ``defaults`` and may override any of it. ``sessionKey`` defaults to a
    distinct per-job value (see the module docstring), never to the repository.
    """
    try:
        text = path.read_text()
    except OSError as exc:
        raise PlanError(f"could not read the plan file {path}: {exc}") from exc
    try:
        import yaml

        document = yaml.safe_load(text)
    except ImportError as exc:  # pragma: no cover - PyYAML is a declared dependency
        raise PlanError("PyYAML is required to read plan files") from exc
    except Exception as exc:
        raise PlanError(f"{path} is not valid YAML or JSON: {exc}") from exc

    if not isinstance(document, dict):
        raise PlanError(f"{path} must be a mapping with a `jobs:` list")
    unknown = set(document) - _TOP_LEVEL_KEYS
    if unknown:
        raise PlanError(f"unknown top-level key(s) in {path}: {sorted(unknown)}")
    defaults = document.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise PlanError("`defaults:` must be a mapping")
    raw_jobs = document.get("jobs")
    if not isinstance(raw_jobs, list) or not raw_jobs:
        raise PlanError(f"{path} must carry a non-empty `jobs:` list")

    planned: list[PlannedJob] = []
    seen_keys: set[str] = set()
    for index, raw in enumerate(raw_jobs, start=1):
        if not isinstance(raw, dict):
            raise PlanError(f"job {index} must be a mapping")
        merged: dict[str, Any] = {**defaults, **raw}
        unknown = set(merged) - _JOB_KEYS
        if unknown:
            raise PlanError(f"job {index}: unknown key(s) {sorted(unknown)}")
        prompt = str(merged.get("prompt") or "").strip()
        brief = merged.get("brief")
        if not prompt and not brief:
            raise PlanError(f"job {index}: needs a `prompt:` (or a `brief:`)")
        for required in ("harness", "repo"):
            if not merged.get(required):
                raise PlanError(
                    f"job {index}: `{required}:` is required (set it per job or in `defaults:`)"
                )
        name = str(merged.get("name") or f"job-{index}")
        # A distinct thread per job unless the author named one deliberately.
        session_key = str(merged.get("sessionKey") or f"plan-{uuid.uuid4().hex[:8]}-{name}")
        if session_key in seen_keys:
            raise PlanError(
                f"job {index}: sessionKey {session_key!r} is already used by another job in this "
                "plan; fan-out jobs must not share a session thread"
            )
        seen_keys.add(session_key)
        planned.append(
            PlannedJob(
                prompt=prompt or f"Run the {brief} brief",
                harness=str(merged["harness"]),
                repo=str(merged["repo"]),
                session_key=session_key,
                name=name,
                base=str(merged.get("base") or "main"),
                spec=_optional_str(merged.get("spec")),
                model=_optional_str(merged.get("model")),
                max_budget=float(merged["maxBudget"]) if merged.get("maxBudget") else None,
                max_duration=int(merged["maxDuration"]) if merged.get("maxDuration") else None,
                brief=_optional_str(brief),
                brief_vars={str(k): str(v) for k, v in (merged.get("vars") or {}).items()},
                env={str(k): str(v) for k, v in (merged.get("env") or {}).items()},
                open_pr=not bool(merged.get("noPr")),
            )
        )
    return planned


def _optional_str(value: Any) -> str | None:
    return str(value) if value not in (None, "") else None


def plans_dir() -> Path:
    directory = forge_home() / "plans"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory


def save_plan(plan_id: str, entries: list[dict[str, Any]], *, source: str) -> Path:
    """Record which job ids this plan submitted, so ``--plan`` can find them again."""
    path = plans_dir() / f"{plan_id}.json"
    path.write_text(
        jsonlib.dumps(
            {"planId": plan_id, "createdAt": time.time(), "source": source, "jobs": entries},
            indent=2,
        )
    )
    return path


def load_plan_record(plan_id: str) -> dict[str, Any]:
    """The saved plan, or a :class:`PlanError` naming what is available instead."""
    if not _PLAN_ID_RE.fullmatch(plan_id):
        raise PlanError(f"{plan_id!r} is not a plan id")
    path = plans_dir() / f"{plan_id}.json"
    try:
        parsed = jsonlib.loads(path.read_text())
    except OSError:
        known = sorted(p.stem for p in plans_dir().glob("*.json"))
        hint = f" Known plans: {', '.join(known)}" if known else " No plans recorded yet."
        raise PlanError(f"no plan {plan_id!r} recorded on this machine.{hint}") from None
    except ValueError as exc:
        raise PlanError(f"the plan record for {plan_id!r} is corrupt: {exc}") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("jobs"), list):
        raise PlanError(f"the plan record for {plan_id!r} is not a plan")
    return parsed


def new_plan_id() -> str:
    return f"plan-{uuid.uuid4().hex[:8]}"
