# SPDX-License-Identifier: MIT-0
"""The ``forge`` command (docs/CONTRACT.md §7).

Two audiences share this surface, which drives most of the design decisions below:

* a human at a terminal, who wants a progress bar and a readable table; and
* a CI job, which wants ``--json`` on stdout and a meaningful exit code.

Hence the exit-code contract, which is as much a part of the interface as the flags:

===== ==================================================================================
Code  Meaning
===== ==================================================================================
0     Success — the command worked and, for ``--watch``, the job SUCCEEDED
1     The job did not succeed (FAILED / CANCELLED), or the command hit an API error
2     Usage or configuration error — bad flags, unknown harness, stage not deployed, no bundle
3     AWS credential error — none found, expired, or the signed request was rejected (401/403)
4     Timeout — the job ended TIMED_OUT, or ``--watch``/``--follow`` hit ``--timeout``
130   Interrupted with Ctrl-C (128 + SIGINT, the shell convention)
===== ==================================================================================

``forge run --harness claude --repo o/n "..." --watch`` is therefore usable directly as a CI
gate: it blocks until the job is terminal and fails the build unless it succeeded.
"""

from __future__ import annotations

import json as jsonlib
import os
import re
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import wraps
from pathlib import Path
from typing import Annotated, Any, Final

import typer
from rich.console import Console
from rich.markup import escape
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from . import __version__
from .client import (
    ApiError,
    AuthError,
    ForgeClient,
    Job,
    JobEvent,
    JobStatus,
    RequestSigner,
    SigV4Signer,
    SubmitJobRequest,
)
from .config import ConfigError, ForgeCliConfig, make_client, resolve_config, ssm_path

EXIT_OK: Final[int] = 0
EXIT_JOB_FAILED: Final[int] = 1
EXIT_USAGE: Final[int] = 2
EXIT_AUTH: Final[int] = 3
EXIT_TIMEOUT: Final[int] = 4
EXIT_INTERRUPTED: Final[int] = 130

# §4.1: `repo` must be `owner/name`. Checked locally so a typo costs no network round-trip.
_REPO_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_MAX_PROMPT_CHARS: Final[int] = 32768
_MAX_DURATION_SEC: Final[int] = 28800
_MAX_BUDGET_USD: Final[int] = 1000

# Event polling: start responsive, decay while nothing happens so a 3-hour job does not make
# 10k requests, and snap back to fast polling as soon as the harness emits something.
_POLL_MIN_SEC: Final[float] = 1.0
_POLL_MAX_SEC: Final[float] = 10.0
_POLL_DECAY: Final[float] = 1.5

# Indirection so tests can replace the clock without a global `time.sleep` patch.
_sleep: Callable[[float], None] = time.sleep
_monotonic: Callable[[], float] = time.monotonic

_STATUS_STYLE: Final[dict[str, str]] = {
    JobStatus.PENDING: "dim",
    JobStatus.DISPATCHING: "cyan",
    JobStatus.RUNNING: "bold cyan",
    JobStatus.SUCCEEDED: "bold green",
    JobStatus.FAILED: "bold red",
    JobStatus.TIMED_OUT: "bold yellow",
    JobStatus.CANCELLED: "yellow",
}

# Piped output (CI logs, `| less`) makes rich fall back to 80 columns, which crushes the job
# table's columns to nothing. CI log viewers handle 160 comfortably; a real terminal still
# gets its true width.
_PIPED_WIDTH: Final[int | None] = None if sys.stdout.isatty() else 160

# Human-facing chatter goes to stderr so `--json` keeps stdout a clean, pipeable document.
_err = Console(stderr=True, width=_PIPED_WIDTH)
_out = Console(width=_PIPED_WIDTH)

app = typer.Typer(
    name="forge",
    help="Submit and supervise autonomous development jobs on agent-forge.",
    add_completion=False,
    no_args_is_help=True,
    # Needed so `forge --version` reaches the callback instead of failing on the missing
    # subcommand; the callback itself re-reports a missing command as a usage error.
    invoke_without_command=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)

# --- shared options -------------------------------------------------------------------------
# Declared once as Annotated aliases and reused across subcommands: the discovery flags belong
# after the verb (`forge status --stage prod <id>`), which is where users reach for them.

AppOpt = Annotated[
    str | None,
    typer.Option("--app", envvar="FORGE_APP", help="App name used in resource/SSM names."),
]
StageOpt = Annotated[
    str | None,
    typer.Option("--stage", envvar="FORGE_STAGE", help="Deployment stage, e.g. dev or prod."),
]
RegionOpt = Annotated[
    str | None,
    typer.Option("--region", envvar="FORGE_REGION", help="AWS region holding the stack."),
]
ProfileOpt = Annotated[
    str | None,
    typer.Option("--profile", envvar="AWS_PROFILE", help="AWS profile used for SSM discovery."),
]
RefreshOpt = Annotated[
    bool,
    typer.Option("--refresh", help="Bypass the cached ~/.forge/config.json and re-read SSM."),
]
JsonOpt = Annotated[
    bool,
    typer.Option("--json", help="Emit JSON on stdout instead of a rendered view."),
]


@dataclass
class _WatchState:
    """Mutable cursor so a Ctrl-C handler can tell the user where to resume from."""

    last_seq: int = 0
    job: Job | None = None


@dataclass(frozen=True)
class _Discovery:
    """The five flags every command shares, bundled for the helpers below."""

    app: str | None = None
    stage: str | None = None
    region: str | None = None
    profile: str | None = None
    refresh: bool = False


class _UsageError(Exception):
    """Raised for a caller mistake the parser cannot catch; maps to exit code 2."""


class _WatchTimeout(Exception):
    """``--watch``/``--follow`` gave up before the job reached a terminal status."""

    def __init__(self, waited_sec: float, state: _WatchState) -> None:
        super().__init__(f"Gave up watching after {waited_sec:.0f}s")
        self.state = state


def _handles_errors[F: Callable[..., Any]](func: F) -> F:
    """Translate domain exceptions into the documented exit codes.

    Applied per command rather than around ``app()`` so ``CliRunner`` in the tests observes
    exactly the exit codes a shell would.
    """

    @wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return func(*args, **kwargs)
        except _UsageError as exc:
            _print_error("error", str(exc))
            raise typer.Exit(EXIT_USAGE) from exc
        except AuthError as exc:
            _print_error("aws auth error", str(exc))
            raise typer.Exit(EXIT_AUTH) from exc
        except ConfigError as exc:
            _print_error("configuration error", str(exc))
            raise typer.Exit(EXIT_USAGE) from exc
        except ApiError as exc:
            _print_error("api error", str(exc))
            raise typer.Exit(EXIT_JOB_FAILED) from exc
        except KeyboardInterrupt as exc:
            _err.print("\n[yellow]Interrupted.[/]")
            raise typer.Exit(EXIT_INTERRUPTED) from exc

    return wrapper  # type: ignore[return-value]  # nosemgrep: code-after-unconditional-return, return-not-in-function


@app.callback()
def _root(
    ctx: typer.Context,
    version: Annotated[
        bool, typer.Option("--version", help="Show the CLI version and exit.")
    ] = False,
) -> None:
    if version:
        _write_line(f"agent-forge-cli {__version__}")
        raise typer.Exit(EXIT_OK)
    if ctx.invoked_subcommand is None:
        _err.print(ctx.get_help())
        raise typer.Exit(EXIT_USAGE)


# --- commands -------------------------------------------------------------------------------


@app.command()
@_handles_errors
def run(
    prompt: Annotated[str, typer.Argument(help="The task instruction for the harness.")],
    harness: Annotated[
        str,
        typer.Option("--harness", help="Harness to run on (validated against GET /harnesses)."),
    ],
    repo: Annotated[str, typer.Option("--repo", help="Target repository as owner/name.")],
    base: Annotated[str, typer.Option("--base", help="Ref the job branches from.")] = "main",
    spec: Annotated[
        str | None, typer.Option("--spec", help="Spec directory given to the harness as context.")
    ] = None,
    model: Annotated[
        str | None, typer.Option("--model", help="Model id override for this harness.")
    ] = None,
    resume: Annotated[
        bool, typer.Option("--resume", help="Resume the harness session for --session-key.")
    ] = False,
    session_key: Annotated[
        str | None, typer.Option("--session-key", help="Session bucket to use (default: --repo).")
    ] = None,
    no_pr: Annotated[
        bool, typer.Option("--no-pr", help="Push the work branch but do not open a PR.")
    ] = False,
    watch: Annotated[
        bool,
        typer.Option(
            "--watch",
            help="Tail events until terminal; exit non-zero unless the job succeeded.",
        ),
    ] = False,
    max_duration: Annotated[
        int | None, typer.Option("--max-duration", help="Server-side job budget in seconds.")
    ] = None,
    max_budget: Annotated[
        float | None,
        typer.Option(
            "--max-budget",
            help="Per-job spend cap in USD; enforced for the claude harness, ignored by others.",
        ),
    ] = None,
    timeout: Annotated[
        int | None,
        typer.Option("--timeout", help="Client-side --watch budget in seconds (exit 4)."),
    ] = None,
    env: Annotated[
        list[str] | None,
        typer.Option("--env", help="Extra container env var as KEY=VALUE; repeatable."),
    ] = None,
    brief: Annotated[
        str | None,
        typer.Option(
            "--brief",
            help="Run .forge/briefs/<name>.md from the target repo as the prompt (§4.1); "
            "the positional prompt then serves as the summary/PR title.",
        ),
    ] = None,
    var: Annotated[
        list[str] | None,
        typer.Option(
            "--var", help="Brief {{key}} substitution as key=value; repeatable, needs --brief."
        ),
    ] = None,
    notify: Annotated[
        str | None,
        typer.Option(
            "--notify",
            help="Subscribe an email (or an SQS/Lambda ARN) to this job's terminal "
            "notification (§6.3; email needs the usual SNS confirmation).",
        ),
    ] = None,
    json_output: JsonOpt = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    refresh: RefreshOpt = False,
) -> None:
    """Submit a job and optionally watch it to completion."""
    _validate_submission(
        prompt=prompt, repo=repo, max_duration=max_duration, max_budget=max_budget
    )
    if var and not brief:
        raise _UsageError("--var substitutes {{key}} placeholders in a brief; it needs --brief.")
    config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
    if model and harness == "claude":
        _preflight_model(model, region=config.region, profile=profile)
    with client:
        _require_deployed_harness(client, harness)
        request = SubmitJobRequest(
            harness=harness,
            prompt=prompt,
            repo=repo,
            base_ref=base,
            spec_path=spec,
            model=model,
            max_duration_sec=max_duration,
            max_budget_usd=max_budget,
            session_key=session_key,
            resume=resume,
            open_pr=not no_pr,
            env=_parse_env(env, warn_secret_keys=True),
            brief=brief,
            brief_vars=_parse_env(var) if var else None,
        )
        submitted = client.submit_job(request)
        if notify:
            _subscribe_notify(config, notify, submitted.job_id, json_output=json_output)

        if not watch:
            if json_output:
                _emit_json(submitted.model_dump(mode="json", by_alias=True))
            else:
                job_ref = escape(submitted.job_id)
                _err.print(
                    f"Submitted [bold]{job_ref}[/] ({escape(submitted.status)}) on "
                    f"[cyan]{escape(harness)}[/] for [cyan]{escape(repo)}[/]\n"
                    f"  follow: forge logs {job_ref} --follow\n"
                    f"  status: forge status {job_ref}"
                )
                _write_line(submitted.job_id)
            return

        job = _watch_job(
            client,
            submitted.job_id,
            json_output=json_output,
            timeout_sec=_watch_budget(timeout, max_duration),
        )
    _finish_with_job(job, json_output=json_output)


@app.command()
@_handles_errors
def plan(
    plan_file: Annotated[
        Path, typer.Argument(help="YAML (or JSON) file describing independent jobs to fan out.")
    ],
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Validate and print the plan without submitting.")
    ] = False,
    json_output: JsonOpt = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    refresh: RefreshOpt = False,
) -> None:
    """Submit a file of independent jobs as one plan (CONTRACT §7).

    Each job gets its OWN session key unless the file names one, so concurrent fan-out jobs
    never share a resume thread. The plan id is recorded locally; `forge list --plan <id>`
    shows the group afterwards.
    """
    from .plans import PlanError, load_plan, new_plan_id, save_plan

    try:
        planned = load_plan(plan_file)
    except PlanError as exc:
        raise _UsageError(str(exc)) from exc

    for job in planned:
        _validate_submission(
            prompt=job.prompt,
            repo=job.repo,
            max_duration=job.max_duration,
            max_budget=job.max_budget,
        )

    if dry_run:
        table = Table(header_style="bold", title=f"{plan_file} — {len(planned)} job(s)")
        for column in ("name", "harness", "repo", "session key", "task"):
            table.add_column(column, no_wrap=column != "task")
        for job in planned:
            table.add_row(
                Text(job.name),
                Text(job.harness),
                Text(job.repo),
                Text(job.session_key),
                Text((job.brief and f"brief:{job.brief}") or job.prompt[:60]),
            )
        _err.print(table)
        return

    plan_id = new_plan_id()
    config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
    entries: list[dict[str, Any]] = []
    failures: list[tuple[str, str]] = []
    with client:
        for job in planned:
            _require_deployed_harness(client, job.harness)
        for job in planned:
            try:
                submitted = client.submit_job(
                    SubmitJobRequest(
                        harness=job.harness,
                        prompt=job.prompt,
                        repo=job.repo,
                        base_ref=job.base,
                        spec_path=job.spec,
                        model=job.model,
                        max_duration_sec=job.max_duration,
                        max_budget_usd=job.max_budget,
                        session_key=job.session_key,
                        open_pr=job.open_pr,
                        env=job.env,
                        brief=job.brief,
                        brief_vars=job.brief_vars or None,
                    )
                )
            except (ApiError, AuthError) as exc:
                # Partial fan-out is reported, never silently dropped: the jobs that DID start
                # are real and already costing money, so the operator has to learn both halves.
                failures.append((job.name, str(exc)))
                continue
            entries.append(
                {
                    "name": job.name,
                    "jobId": submitted.job_id,
                    "harness": job.harness,
                    "repo": job.repo,
                    "sessionKey": job.session_key,
                }
            )

    record_path = save_plan(plan_id, entries, source=str(plan_file)) if entries else None
    if json_output:
        _emit_json(
            {
                "planId": plan_id,
                "submitted": entries,
                "failed": [{"name": name, "error": error} for name, error in failures],
            }
        )
    else:
        for name, error in failures:
            _print_error(f"plan job {name}", error)
        if entries:
            _err.print(
                f"Submitted [bold]{len(entries)}[/] job(s) as plan [bold]{escape(plan_id)}[/]"
                f" (recorded in {escape(str(record_path))})\n"
                f"  track: forge list --plan {escape(plan_id)}"
            )
            _write_line(plan_id)
    if failures:
        raise typer.Exit(EXIT_JOB_FAILED)


@app.command()
@_handles_errors
def review(
    pr: Annotated[int, typer.Option("--pr", help="Pull request number to review.")],
    repo: Annotated[str, typer.Option("--repo", help="Repository as owner/name.")],
    harness: Annotated[
        str, typer.Option("--harness", help="Harness to run the reviewer on.")
    ] = "claude",
    model: Annotated[
        str | None,
        typer.Option(
            "--model",
            help="Reviewer model. Default: the platform picks one DIFFERENT from the "
            "author job's (§4.6).",
        ),
    ] = None,
    rubric: Annotated[
        str | None,
        typer.Option("--rubric", help="Path of a rubric file inside the target repository."),
    ] = None,
    max_budget: Annotated[
        float | None, typer.Option("--max-budget", help="Spend cap in USD for the review.")
    ] = None,
    watch: Annotated[
        bool, typer.Option("--watch", help="Tail the review until its verdict lands.")
    ] = False,
    json_output: JsonOpt = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    refresh: RefreshOpt = False,
) -> None:
    """Start an independent review of a pull request (CONTRACT §4.6).

    The reviewer runs a FRESH session on a different model from the author job, judges the PR
    against its brief, and publishes the verdict as a PR review plus the `forge/review` commit
    status. Forge never merges; the verdict feeds the repo's own branch protection.
    """
    if not _REPO_RE.fullmatch(repo):
        raise _UsageError("--repo must be owner/name.")
    if pr < 1:
        raise _UsageError("--pr must be a positive pull request number.")
    config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
    with client:
        _require_deployed_harness(client, harness)
        submitted = client.submit_job(
            SubmitJobRequest(
                harness=harness,
                prompt=f"Review PR #{pr} on {repo}",
                repo=repo,
                model=model,
                max_budget_usd=max_budget,
                open_pr=False,
                job_type="review",
                review_pr=pr,
                rubric_path=rubric,
            )
        )
        if not watch:
            if json_output:
                _emit_json(submitted.model_dump(mode="json", by_alias=True))
            else:
                job_ref = escape(submitted.job_id)
                _err.print(
                    f"Review [bold]{job_ref}[/] started for [cyan]{escape(repo)}[/]#{pr}\n"
                    f"  follow: forge logs {job_ref} --follow"
                )
                _write_line(submitted.job_id)
            return
        job = _watch_job(client, submitted.job_id, json_output=json_output, timeout_sec=None)
    _finish_with_job(job, json_output=json_output)


@app.command()
@_handles_errors
def status(
    job_id: Annotated[str, typer.Argument(help="Job id returned by `forge run`.")],
    artifacts: Annotated[
        bool,
        typer.Option(
            "--artifacts",
            help="Also fetch presigned artifact links (they embed credentials and expire "
            "in 15 minutes — keep them out of logs).",
        ),
    ] = False,
    json_output: JsonOpt = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    refresh: RefreshOpt = False,
) -> None:
    """Show one job with its progress, result, and usage."""
    _config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
    with client:
        job = client.get_job(job_id, artifacts=artifacts)
    if json_output:
        _emit_json(job.model_dump(mode="json", by_alias=True, exclude_none=True))
        return
    _render_job(job)


# `forge wait` polling: jobs run minutes to hours, so start gentler than the event watcher and
# decay further — a 10-job fan-out at 5s would otherwise make 7k requests over an hour.
_WAIT_MIN_SEC: Final[float] = 5.0
_WAIT_MAX_SEC: Final[float] = 30.0


@app.command()
@_handles_errors
def wait(
    job_ids: Annotated[
        list[str] | None, typer.Argument(help="Job ids to wait for (any number).")
    ] = None,
    plan_id: Annotated[
        str | None,
        typer.Option(
            "--plan", help="Also wait for every job of a plan submitted with `forge plan`."
        ),
    ] = None,
    timeout: Annotated[
        int | None, typer.Option("--timeout", help="Give up after this many seconds (exit 4).")
    ] = None,
    json_output: JsonOpt = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    refresh: RefreshOpt = False,
) -> None:
    """Block until EVERY named job is terminal, then print one status table.

    The fan-out companion to `forge status`: submit a wave, `forge wait <id> <id> …` (or
    `--plan <planId>`), and read one table instead of hand-polling N jobs. Exit 0 only when
    every job SUCCEEDED and none needs attention; any failure, timeout, cancellation, or
    needs-attention flag exits 1, so a script can gate on the whole wave with `&&`.
    """
    ids: list[str] = list(job_ids or [])
    if plan_id:
        from .plans import PlanError, load_plan_record

        try:
            record = load_plan_record(plan_id)
        except PlanError as exc:
            raise _UsageError(str(exc)) from exc
        ids.extend(
            str(entry.get("jobId")) for entry in record.get("jobs", []) if entry.get("jobId")
        )
    # Dedupe, order preserved: `forge wait $(…) --plan p` may name a job twice.
    ids = list(dict.fromkeys(ids))
    if not ids:
        raise _UsageError("Name at least one job id, or pass --plan <planId>.")

    _config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
    done: dict[str, Job] = {}
    started = _monotonic()
    interval = _WAIT_MIN_SEC
    with client:
        while True:
            finished_this_pass = False
            for job_id in ids:
                if job_id in done:
                    continue
                job = client.get_job(job_id)
                if job.is_terminal:  # nosemgrep: is-function-without-parentheses
                    done[job_id] = job
                    finished_this_pass = True
                    if not json_output:
                        _err.print(
                            f"[dim]{escape(job_id[:8])}[/] "
                            f"[{_STATUS_STYLE.get(job.status, 'white')}]{escape(job.status)}[/]"
                            f" — {len(done)}/{len(ids)} terminal"
                        )
            if len(done) == len(ids):
                break
            waited = _monotonic() - started
            if timeout is not None and waited >= timeout:
                still_running = [job_id for job_id in ids if job_id not in done]
                _err.print(
                    f"[bold yellow]timeout:[/] {len(still_running)} job(s) still running "
                    f"after {waited:.0f}s: {escape(', '.join(j[:8] for j in still_running))}\n"
                    f"  resume with: forge wait {escape(' '.join(still_running))}"
                )
                raise typer.Exit(EXIT_TIMEOUT)
            interval = (
                _WAIT_MIN_SEC
                if finished_this_pass
                else min(_WAIT_MAX_SEC, interval * _POLL_DECAY)
            )
            _sleep(interval)

    jobs = [done[job_id] for job_id in ids]
    if json_output:
        _emit_json(
            {
                "jobs": [
                    job.model_dump(mode="json", by_alias=True, exclude_none=True) for job in jobs
                ]
            }
        )
    else:
        _render_wait_table(jobs)
    all_clean = all(job.succeeded and not job.needs_attention for job in jobs)
    raise typer.Exit(EXIT_OK if all_clean else EXIT_JOB_FAILED)


def _render_wait_table(jobs: Sequence[Job]) -> None:
    table = Table(header_style="bold")
    for column in ("job", "status", "attention", "cost $", "min", "pr / error"):
        table.add_column(column, no_wrap=column != "pr / error")
    for job in jobs:
        usage = job.usage
        cost = (usage.cost_usd if usage else None) or ""
        minutes = f"{(usage.duration_sec or 0) / 60:.1f}" if usage else ""
        story = ""
        if job.result and job.result.pr_url:
            story = job.result.pr_url
        elif job.error:
            story = f"{job.error.code}: {job.error.message or ''}"
        elif job.result and job.result.summary:
            story = job.result.summary
        attention = "LOOK" if job.needs_attention else ""
        ci = job.ci or {}
        if ci.get("conclusion") and ci["conclusion"] != "success":
            attention = (attention + " ci:" + str(ci["conclusion"])).strip()
        table.add_row(
            Text(job.job_id[:8]),
            Text(job.status, style=_STATUS_STYLE.get(job.status, "white")),
            Text(attention, style="bold yellow" if attention else ""),
            Text(cost),
            Text(minutes),
            Text(story),
        )
    _out.print(table)


@app.command("list")
@_handles_errors
def list_jobs(
    status_filter: Annotated[
        str | None, typer.Option("--status", help="Filter by job status, e.g. RUNNING.")
    ] = None,
    harness: Annotated[str | None, typer.Option("--harness", help="Filter by harness.")] = None,
    repo: Annotated[str | None, typer.Option("--repo", help="Filter by owner/name.")] = None,
    limit: Annotated[int, typer.Option("--limit", help="Page size, max 100.")] = 20,
    cursor: Annotated[
        str | None, typer.Option("--cursor", help="Opaque cursor from a previous page.")
    ] = None,
    plan_id: Annotated[
        str | None,
        typer.Option("--plan", help="Show the jobs of a plan submitted with `forge plan`."),
    ] = None,
    open_prs: Annotated[
        bool,
        typer.Option(
            "--open-prs",
            help="List the repo's open forge/* pull requests instead of jobs (needs --repo); "
            "the view that disambiguates a refused --resume (§6.1).",
        ),
    ] = False,
    json_output: JsonOpt = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    refresh: RefreshOpt = False,
) -> None:
    """List jobs, newest first — or a repo's open forge PRs with --open-prs."""
    if plan_id:
        if open_prs:
            raise _UsageError("--plan and --open-prs are different views; pick one.")
        from .plans import PlanError, load_plan_record

        try:
            record = load_plan_record(plan_id)
        except PlanError as exc:
            raise _UsageError(str(exc)) from exc
        _config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
        jobs: list[Job] = []
        with client:
            for entry in record["jobs"]:
                try:
                    jobs.append(client.get_job(str(entry.get("jobId"))))
                except ApiError as exc:
                    _print_error(f"plan job {entry.get('name')}", str(exc))
        if json_output:
            _emit_json(
                {
                    "planId": plan_id,
                    "source": record.get("source"),
                    "items": [
                        job.model_dump(mode="json", by_alias=True, exclude_none=True)
                        for job in jobs
                    ],
                }
            )
            return
        _render_job_table(jobs, cursor=None)
        return
    if open_prs:
        if not repo:
            raise _UsageError("--open-prs needs --repo owner/name.")
        _config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
        with client:
            prs = client.open_prs(repo)
        if json_output:
            _emit_json(
                {"items": [pr.model_dump(mode="json", by_alias=True) for pr in prs]}
            )
            return
        if not prs:
            _err.print(f"No open forge/* pull requests on {escape(repo)}.")
            return
        table = Table(header_style="bold")
        table.add_column("pr", no_wrap=True)
        table.add_column("branch", no_wrap=True)
        table.add_column("title")
        table.add_column("last job", no_wrap=True)
        for pr in prs:
            table.add_row(
                Text(f"#{pr.number}"),
                Text(pr.branch),
                Text(pr.title or "-"),
                Text(pr.last_job_id or "-"),
            )
        _out.print(table)
        return
    if not 1 <= limit <= 100:
        raise _UsageError("--limit must be between 1 and 100 (the API's maximum).")
    if status_filter is not None:
        status_filter = status_filter.upper()
        _validate_status(status_filter)
    _config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
    with client:
        page = client.list_jobs(
            status=status_filter, harness=harness, repo=repo, limit=limit, cursor=cursor
        )
    if json_output:
        _emit_json(page.model_dump(mode="json", by_alias=True, exclude_none=True))
        return
    _render_job_table(page.items, cursor=page.cursor)


@app.command()
@_handles_errors
def logs(
    job_id: Annotated[str, typer.Argument(help="Job id whose event log to read.")],
    follow: Annotated[
        bool, typer.Option("--follow", "-f", help="Keep polling until the job is terminal.")
    ] = False,
    since: Annotated[
        int, typer.Option("--since", help="Resume after this event seq (see --follow output).")
    ] = 0,
    limit: Annotated[
        int | None, typer.Option("--limit", help="Return at most one page of this size.")
    ] = None,
    timeout: Annotated[
        int | None, typer.Option("--timeout", help="Client-side --follow budget in seconds.")
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose", "-v", help="Show each TOOL_USED event's truncated input (§2.3)."
        ),
    ] = False,
    json_output: JsonOpt = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    refresh: RefreshOpt = False,
) -> None:
    """Print a job's event log, optionally following it live."""
    _config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
    with client:
        if follow:
            job = _watch_job(
                client,
                job_id,
                json_output=json_output,
                timeout_sec=float(timeout) if timeout else None,
                since=since,
                show_progress=False,
                verbose=verbose,
            )
            # `logs` reports the log faithfully; it is not a CI gate, so a FAILED job that was
            # successfully followed exits 0. Use `forge run --watch` or `forge status` to gate.
            if not json_output:
                _err.print(f"Job finished with status [bold]{escape(job.status)}[/].")
            return

        events, last_seq = _read_log(client, job_id, since=since, limit=limit)
        if json_output:
            _emit_json({"items": [_event_json(e) for e in events], "lastSeq": last_seq})
            return
        for event in events:
            _write_line(_format_event(event, verbose=verbose))


@app.command()
@_handles_errors
def cancel(
    job_id: Annotated[str, typer.Argument(help="Job id to cancel.")],
    json_output: JsonOpt = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    refresh: RefreshOpt = False,
) -> None:
    """Request cancellation of a running job."""
    _config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
    with client:
        response = client.cancel_job(job_id)
    if json_output:
        _emit_json({"jobId": job_id, **response.model_dump(mode="json", by_alias=True)})
        return
    _err.print(
        f"Cancellation requested for [bold]{escape(job_id)}[/]; "
        f"status is now {escape(response.status)}."
    )


@app.command()
@_handles_errors
def harnesses(
    json_output: JsonOpt = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    refresh: RefreshOpt = False,
) -> None:
    """Show which harnesses this stage has deployed."""
    _config, client = _connect(_Discovery(app_name, stage, region, profile, refresh))
    with client:
        items = client.harnesses()
    if json_output:
        _emit_json({"items": [h.model_dump(mode="json", by_alias=True) for h in items]})
        return
    table = Table(title="Harnesses", header_style="bold")
    table.add_column("name")
    table.add_column("deployed")
    table.add_column("credentials")
    table.add_column("default model")
    for harness in items:
        # Credentials are only interesting for a deployed harness, and the readiness flag is
        # advisory (docs/CONTRACT.md §9.3) — `forge configure --check` is authoritative.
        if not harness.deployed:
            credentials = "[dim]-[/]"
        elif harness.configured:
            credentials = "[green]set[/]"
        else:
            credentials = "[red]not set[/]"
        table.add_row(
            harness.name,
            "[green]yes[/]" if harness.deployed else "[red]no[/]",
            credentials,
            harness.default_model or "-",
        )
    _out.print(table)
    if any(h.deployed and not h.configured for h in items):
        _err.print(
            "Some deployed harnesses have no credentials set. Run [bold]forge configure[/] "
            "(or [bold]forge configure --check[/] for an authoritative report)."
        )


@app.command()
@_handles_errors
def dashboard(
    port: Annotated[
        int,
        typer.Option(
            "--port",
            help="Pin the local port. Default 0 = an ephemeral port chosen by the OS.",
        ),
    ] = 0,
    no_browser: Annotated[
        bool, typer.Option("--no-browser", help="Print the URL instead of opening a browser.")
    ] = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
) -> None:
    """Serve the dashboard on 127.0.0.1 and sign its API calls for it (CONTRACT §8).

    Nothing is hosted: the bundle ships inside this package and the local server is also a
    SigV4 signing proxy, because a browser can neither sign a request nor safely hold AWS
    credentials. It binds loopback only and requires a per-launch token — see
    ``forge_cli.dashboard`` for the §8.2 requirements and why each one is there.
    """
    # Lazy, like `configure` below: `forge_cli.dashboard` imports this module's exit codes and
    # renderers, so importing it from the command body is what keeps that from being a cycle.
    # It also keeps `http.server` and the proxy out of the import path of `forge status`.
    from .dashboard import run_dashboard

    run_dashboard(
        port=port,
        open_browser=not no_browser,
        app=app_name,
        stage=stage,
        region=region,
        profile=profile,
    )


@app.command()
@_handles_errors
def configure(
    harness: Annotated[
        list[str] | None,
        typer.Option("--harness", help="Configure only this harness's API key; repeatable."),
    ] = None,
    git: Annotated[
        bool, typer.Option("--git", help="Configure only the git token.")
    ] = False,
    webhook: Annotated[
        bool,
        typer.Option(
            "--webhook",
            help="Provision only the GitHub webhook secret (§6.2), leaving the git credential "
            "untouched; add --yes to rotate an existing one.",
        ),
    ] = False,
    check: Annotated[
        bool,
        typer.Option("--check", help="Read-only readiness report; exit 1 if incomplete."),
    ] = False,
    repo: Annotated[
        str | None,
        typer.Option(
            "--repo",
            help="With --check: probe the stored git credential against this owner/name "
            "(read via ls-remote, write, PR permission) before a job is spent on it.",
        ),
    ] = None,
    from_env: Annotated[
        bool,
        typer.Option("--from-env", help="Non-interactive: read values from FORGE_* env vars."),
    ] = False,
    no_validate: Annotated[
        bool, typer.Option("--no-validate", help="Skip the vendor validation calls.")
    ] = False,
    yes: Annotated[
        bool,
        typer.Option(
            "--yes",
            "-y",
            help="Replace credentials that are already configured, and assume yes at prompts.",
        ),
    ] = False,
    json_output: JsonOpt = False,
    app_name: AppOpt = None,
    stage: StageOpt = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
) -> None:
    """Populate the git and harness secrets for a deployed stage (CONTRACT §9).

    Deliberately has no option that takes a credential: a value comes from a no-echo prompt,
    from the §9.2 environment variables with ``--from-env``, or from stdin. See
    ``forge_cli.configure`` for the rest of the rules this command enforces.
    """
    # Imported here, not at module scope: `forge_cli.configure` imports this module's exit
    # codes and renderers, and a lazy import is what keeps that from being a cycle.
    from .configure import run_configure

    run_configure(
        harnesses=harness,
        git=git,
        webhook=webhook,
        repo=repo,
        check=check,
        from_env=from_env,
        no_validate=no_validate,
        assume_yes=yes,
        json_output=json_output,
        app=app_name,
        stage=stage,
        region=region,
        profile=profile,
    )


# --- plumbing -------------------------------------------------------------------------------


def _make_signer(config: ForgeCliConfig) -> RequestSigner:
    """The one place the CLI binds itself to AWS credentials; a seam for the tests."""
    return SigV4Signer(region=config.region, profile=config.profile)


def _connect(discovery: _Discovery) -> tuple[ForgeCliConfig, ForgeClient]:
    config = resolve_config(
        app=discovery.app,
        stage=discovery.stage,
        region=discovery.region,
        profile=discovery.profile,
        refresh=discovery.refresh,
    )

    def rediscover() -> str | None:
        # Bypass ~/.forge/config.json and re-read SSM: after a from-scratch redeploy the API
        # id changes and the hour-long cache still names the dead host (found 2026-11-12).
        try:
            return resolve_config(
                app=discovery.app,
                stage=discovery.stage,
                region=discovery.region,
                profile=discovery.profile,
                refresh=True,
            ).api_url
        except ConfigError:
            return None

    client = ForgeClient(
        config.api_url,
        _make_signer(config),
        user_policy_path=config.user_policy_path,
        rediscover=rediscover,
    )
    return config, client


def _validate_submission(
    *, prompt: str, repo: str, max_duration: int | None, max_budget: float | None = None
) -> None:
    """Enforce §4.1's client-checkable rules before spending a network round-trip."""
    if not prompt.strip():
        raise _UsageError("The prompt argument cannot be empty.")
    if len(prompt) > _MAX_PROMPT_CHARS:
        raise _UsageError(
            f"The prompt is {len(prompt)} characters; the API accepts at most {_MAX_PROMPT_CHARS}."
        )
    if not _REPO_RE.fullmatch(repo):
        raise _UsageError(f"--repo must look like owner/name, got {repo!r}.")
    if max_duration is not None and not 60 <= max_duration <= _MAX_DURATION_SEC:
        raise _UsageError(
            f"--max-duration must be between 60 and {_MAX_DURATION_SEC} seconds "
            "(the AgentCore Runtime session ceiling)."
        )
    # Floor of one cent: the platform renders the cap with two decimals, so a sub-cent value
    # would reach the harness as "0.00" — a zero budget.
    if max_budget is not None and not 0.01 <= max_budget <= _MAX_BUDGET_USD:
        raise _UsageError(
            f"--max-budget must be between 0.01 and {_MAX_BUDGET_USD} USD."
        )


def _validate_status(value: str) -> None:
    known = {s.value for s in JobStatus}
    if value not in known:
        raise _UsageError(f"--status must be one of {sorted(known)}, got {value!r}.")


def _preflight_model(model: str, *, region: str | None, profile: str | None) -> None:
    """Best-effort check that Bedrock will actually serve ``model`` before a job is dispatched.

    A bad model id — or an account-level refusal like ``data retention mode 'default' is not
    available`` — otherwise surfaces only AFTER dispatch, costing a container start and a failed
    job to learn one sentence (field feedback, 2026-10-31). One 1-token Converse call with the
    submitter's own credentials answers it up front for a fraction of a cent.

    Strictly best-effort in every direction that is not the model's fault: no bedrock
    permissions, throttling, networking — all proceed silently, because the gate must never be
    flakier than the thing it guards. Only Bedrock's *validation* answers (bad id, model not
    enabled, account policy refusals) block the submit.
    """
    from botocore.exceptions import ClientError  # deferred: only this path needs it

    try:
        bedrock = make_client("bedrock-runtime", region=region, profile=profile)
        bedrock.converse(
            modelId=model,
            messages=[{"role": "user", "content": [{"text": "ping"}]}],
            inferenceConfig={"maxTokens": 1},
        )
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        message = str(exc.response.get("Error", {}).get("Message", exc))
        if code in ("ValidationException", "ResourceNotFoundException", "AccessDeniedException"):
            # AccessDenied is ambiguous — the submitter may simply lack bedrock:InvokeModel while
            # the runtime has it. Block only when Bedrock names the model in its refusal, which
            # is the model-not-enabled shape; a bare permissions denial proceeds.
            if code == "AccessDeniedException" and model not in message:
                return
            raise _UsageError(
                f"Bedrock refused model {model!r} before dispatch ({code}): {message}\n"
                "Fix the --model id (or enable the model in this account/region), then resubmit."
            ) from exc
        return  # throttling, networking, anything else: never block on the gate's own weather
    except Exception:  # noqa: BLE001 - best-effort by contract
        return


def _require_deployed_harness(client: ForgeClient, harness: str) -> None:
    """Fail fast with the deployed list rather than let the API 400 later.

    A stage may deploy a subset of the supported harnesses, so the authoritative answer lives
    behind ``GET /harnesses``, not in a constant compiled into the CLI.

    Also refuses a harness that is deployed but whose credentials were never provisioned. Such a
    job would be accepted, dispatched, and then fail inside the container on an unpopulated
    secret, so catching it here turns a wasted job and a confusing failure into one actionable
    sentence. The API's flag is advisory (docs/CONTRACT.md §9.3), so this blocks only on a
    definite ``False`` and never on a field an older API did not send.
    """
    available = client.harnesses()
    deployed = [h.name for h in available if h.deployed]
    if harness in deployed:
        selected = next(h for h in available if h.name == harness)
        if not selected.configured:
            raise _UsageError(
                f"Harness {harness!r} is deployed but its credentials are not set up, so this "
                f"job would fail in the container. Run: forge configure --harness {harness}"
            )
        return
    if harness in {h.name for h in available}:
        raise _UsageError(
            f"Harness {harness!r} is known but not deployed in this stage. "
            f"Deployed: {', '.join(deployed) or 'none'}."
        )
    raise _UsageError(
        f"Unknown harness {harness!r}. Deployed harnesses: {', '.join(deployed) or 'none'}."
    )


def _parse_env(pairs: Sequence[str] | None, *, warn_secret_keys: bool = False) -> dict[str, str]:
    result: dict[str, str] = {}
    for pair in pairs or []:
        key, separator, value = pair.partition("=")
        if not separator or not key:
            raise _UsageError(f"--env expects KEY=VALUE, got {pair!r}.")
        result[key] = value
    if warn_secret_keys:
        suspect = sorted(k for k in result if _SECRET_LIKE_KEY.search(k))
        if suspect:
            _err.print(
                f"[yellow]warning:[/] --env {', '.join(suspect)} looks like a secret. "
                "--env is passed to the harness process and is not a secret channel; a harness "
                "credential belongs in `forge configure`, not here."
            )
    return result


#: Env key names that usually name a credential. Used only to warn (`forge run --env`); the
#: value is never inspected. --env reaches the harness process environment, so a secret put
#: there is readable by every command the agent runs.
_SECRET_LIKE_KEY = re.compile(
    r"(?i)(?:^|_)(?:token|secret|password|passwd|credential|apikey|api_key|key|auth)(?:$|_)"
)


def _watch_budget(timeout: int | None, max_duration: int | None) -> float | None:
    """Default the client-side budget to the job's own budget plus dispatch slack.

    Without this a ``--watch`` in CI can hang forever if the container dies without writing a
    terminal status; with it the CLI gives up and exits 4.
    """
    if timeout is not None:
        return float(timeout)
    if max_duration is not None:
        return float(max_duration) + 600.0
    return float(_MAX_DURATION_SEC) + 600.0


def _read_log(
    client: ForgeClient, job_id: str, *, since: int, limit: int | None
) -> tuple[list[JobEvent], int]:
    """Read the event log once. With no ``--limit``, page until the log is exhausted."""
    if limit is not None:
        page = client.get_events(job_id, since=since, limit=limit)
        events = sorted(page.items, key=lambda e: e.seq)
        return events, _advance(page.last_seq, events, since)

    collected: list[JobEvent] = []
    cursor = since
    while True:
        page = client.get_events(job_id, since=cursor)
        events = sorted(page.items, key=lambda e: e.seq)
        if not events:
            return collected, cursor
        collected.extend(events)
        advanced = _advance(page.last_seq, events, cursor)
        # Guard against a server that echoes a page without moving the cursor: print what we
        # have rather than spin forever.
        if advanced <= cursor:
            return collected, cursor
        cursor = advanced


def _advance(last_seq: int | None, events: Sequence[JobEvent], current: int) -> int:
    highest = max((e.seq for e in events), default=current)
    return max(current, highest, last_seq or 0)


def _watch_job(
    client: ForgeClient,
    job_id: str,
    *,
    json_output: bool,
    timeout_sec: float | None,
    since: int = 0,
    show_progress: bool = True,
    verbose: bool = False,
    sleep: Callable[[float], None] | None = None,
    monotonic: Callable[[], float] | None = None,
) -> Job:
    """Poll events and status until the job is terminal, rendering as we go.

    Two polls per iteration is deliberate: the event log is the narrative, but the job record
    is the authority on terminal status (the container writes it even if its HTTP stream to
    the dispatcher drops, §4.2), so a watch that trusted only events could hang forever.
    """
    sleep = sleep or _sleep
    monotonic = monotonic or _monotonic
    state = _WatchState(last_seq=since)
    started = monotonic()
    interval = _POLL_MIN_SEC
    renderer = _ProgressRenderer(enabled=show_progress and not json_output)
    try:
        with renderer:
            while True:
                page = client.get_events(job_id, since=state.last_seq)
                events = sorted(page.items, key=lambda e: e.seq)
                state.last_seq = _advance(page.last_seq, events, state.last_seq)
                for event in events:
                    if json_output:
                        _emit_json_line(_event_json(event))
                    else:
                        renderer.log(_event_text(event, verbose=verbose))

                job = client.get_job(job_id)
                state.job = job
                renderer.update(job)
                if job.is_terminal:  # nosemgrep: is-function-without-parentheses
                    return job

                waited = monotonic() - started
                if timeout_sec is not None and waited >= timeout_sec:
                    raise _WatchTimeout(waited, state)
                interval = _POLL_MIN_SEC if events else min(_POLL_MAX_SEC, interval * _POLL_DECAY)
                sleep(interval)
    except KeyboardInterrupt:
        job_ref = escape(job_id)
        _err.print(
            "\n[yellow]Stopped watching.[/] The job keeps running. Resume with:\n"
            f"  forge logs {job_ref} --follow --since {state.last_seq}\n"
            f"  forge status {job_ref}"
        )
        raise typer.Exit(EXIT_INTERRUPTED) from None
    except _WatchTimeout as exc:
        _err.print(
            f"[bold yellow]timeout:[/] {escape(str(exc))}. The job is still running; "
            "resume with:\n"
            f"  forge logs {escape(job_id)} --follow --since {exc.state.last_seq}"
        )
        raise typer.Exit(EXIT_TIMEOUT) from None


def _finish_with_job(job: Job, *, json_output: bool) -> None:
    """Emit the final view of a watched job and exit with its CI-meaningful code.

    The JSON form is one compact line so a watched run is valid NDJSON end to end and
    ``... --watch --json | tail -1 | jq`` gets the job record.
    """
    if json_output:
        _emit_json_line(job.model_dump(mode="json", by_alias=True, exclude_none=True))
    else:
        _render_job(job)
    if job.succeeded:
        raise typer.Exit(EXIT_OK)
    if job.status == JobStatus.TIMED_OUT:
        raise typer.Exit(EXIT_TIMEOUT)
    raise typer.Exit(EXIT_JOB_FAILED)


class _ProgressRenderer:
    """``rich`` progress for a watched job; a no-op when output must stay machine-readable.

    Event lines are printed through the ``Progress`` console so they scroll above the bar
    instead of fighting it for the last terminal line.
    """

    def __init__(self, *, enabled: bool) -> None:
        self.enabled = enabled
        self._progress: Progress | None = None
        self._task_id: TaskID | None = None

    def __enter__(self) -> _ProgressRenderer:
        if self.enabled:
            self._progress = Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                TimeElapsedColumn(),
                console=_out,
                transient=False,
            )
            self._progress.start()
            self._task_id = self._progress.add_task("waiting for dispatch", total=None)
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._progress is not None:
            self._progress.stop()
            self._progress = None

    def log(self, line: Text) -> None:
        # Printing through the Progress console keeps the bar pinned to the last line.
        console = self._progress.console if self._progress is not None else _err
        console.print(line, highlight=False)

    def update(self, job: Job) -> None:
        if self._progress is None or self._task_id is None:
            return
        style = _STATUS_STYLE.get(job.status, "white")
        description = f"[{style}]{escape(job.status)}[/]"
        progress = job.progress
        if progress and progress.current_task:
            # escape(): the harness chooses this string, and rich would parse `[...]` in it.
            description = f"{description} {escape(progress.current_task)}"
        total = progress.total_tasks if progress else None
        completed = (progress.completed_tasks if progress else None) or 0
        self._progress.update(
            self._task_id,
            description=description,
            total=float(total) if total else None,
            completed=float(completed),
        )


# --- rendering ------------------------------------------------------------------------------


def _event_json(event: JobEvent) -> dict[str, Any]:
    return event.model_dump(mode="json", by_alias=True, exclude_none=True)


def _format_event(event: JobEvent, *, verbose: bool = False) -> str:
    """Plain-text event line for stdout — no markup, so it is safe to pipe anywhere."""
    at = (event.at or "")[11:19] or "--:--:--"
    line = f"{at} {event.type or 'EVENT':<16} {event.message or ''}"
    detail = _tool_input(event) if verbose else None
    return f"{line}  [{detail}]" if detail else line


def _event_text(event: JobEvent, *, verbose: bool = False) -> Text:
    """Styled event line. Built as spans, never markup: harness messages are arbitrary text
    and a stray ``[/]`` in one must not corrupt the render or raise ``MarkupError``."""
    at = (event.at or "")[11:19] or "--:--:--"
    line = Text()
    line.append(f"{at} ", style="dim")
    line.append(f"{event.type or 'EVENT':<16} ", style="bold")
    line.append(event.message or "")
    if verbose:
        detail = _tool_input(event)
        if detail:
            line.append(f"  {detail}", style="dim")
    return line


def _tool_input(event: JobEvent) -> str | None:
    """The §2.3 ``toolInput`` excerpt a TOOL_USED event may carry."""
    if not isinstance(event.data, dict):
        return None
    value = event.data.get("toolInput")
    return str(value) if value else None


def _print_error(label: str, message: str) -> None:
    """Error output that is immune to markup in server/exception text."""
    line = Text()
    line.append(f"{label}: ", style="bold red")
    line.append(message)
    _err.print(line)


def _render_job(job: Job) -> None:
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="dim")
    table.add_column(overflow="fold")
    rows: list[tuple[str, Text | None]] = [
        ("job", Text(job.job_id)),
        ("status", Text(job.status, style=_STATUS_STYLE.get(job.status, "white"))),
        ("harness", _text_or_none(job.harness)),
        ("model", _text_or_none(job.model)),
        ("repo", _text_or_none(job.repo)),
        ("branch", _text_or_none(job.work_branch)),
        ("spec", _text_or_none(job.spec_path)),
        ("created", _text_or_none(job.created_at)),
        ("started", _text_or_none(job.started_at)),
        ("finished", _text_or_none(job.finished_at)),
    ]
    if job.progress:
        done = job.progress.completed_tasks
        total = job.progress.total_tasks
        if done is not None or total is not None:
            rows.append(("tasks", Text(f"{done if done is not None else '?'}/{total or '?'}")))
        rows.append(("current", _text_or_none(job.progress.current_task)))
    if job.result:
        files = job.result.files_changed
        rows.extend(
            [
                ("pr", _text_or_none(job.result.pr_url)),
                ("commit", _text_or_none(job.result.commit_sha)),
                ("files", _text_or_none(str(files) if files is not None else None)),
                ("summary", _text_or_none(job.result.summary)),
            ]
        )
        if job.result.outcome_status:
            outcome = job.result.outcome or {}
            rows.append(
                (
                    "outcome",
                    Text(
                        f"{job.result.outcome_status}"
                        + (f" — {outcome.get('summary')}" if outcome.get("summary") else "")
                    ),
                )
            )
    if job.usage:
        usage = job.usage
        # Cache reads are a subset of input tokens at a fraction of the price, and cache writes
        # a subset at a premium over it, so when present they are the numbers that explain the
        # cost; a zero would only be noise.
        cache_parts = []
        if usage.cache_read_input_tokens:
            cache_parts.append(f"+{usage.cache_read_input_tokens} cached")
        if usage.cache_creation_input_tokens:
            cache_parts.append(f"+{usage.cache_creation_input_tokens} cache-write")
        cached = f" ({', '.join(cache_parts)})" if cache_parts else ""
        rows.append(
            (
                "usage",
                Text(
                    f"in {usage.input_tokens or 0}{cached} / out {usage.output_tokens or 0} tokens"
                    f" · ${usage.cost_usd or '0'}"
                    # The session total earns a mention only when it differs — i.e. the job
                    # resumed a session that had already spent something (§2.1).
                    + (
                        f" (session ${usage.session_cost_usd})"
                        if usage.session_cost_usd and usage.session_cost_usd != usage.cost_usd
                        else ""
                    )
                    + f" · {usage.duration_sec or 0}s"
                ),
            )
        )
    if job.ci:
        conclusion = str(job.ci.get("conclusion") or "unknown")
        sha = str(job.ci.get("sha") or "")[:12]
        app_slug = str(job.ci.get("app") or "")
        rows.append(
            (
                "ci",
                Text(
                    f"{conclusion}" + (f" ({app_slug})" if app_slug else "") + f" on {sha}",
                    style="green" if conclusion == "success" else "red",
                ),
            )
        )
    if job.needs_attention:
        rows.append(("attention", Text("needs a human look", style="bold yellow")))
    if job.error:
        rows.append(
            ("error", Text(f"{job.error.code}: {job.error.message}", style="red"))
        )
    for label, value in rows:
        if value is not None and value.plain:
            table.add_row(label, value)
    _out.print(table)


def _text_or_none(value: str | None) -> Text | None:
    return None if value is None else Text(value)


def _render_job_table(jobs: Sequence[Job], *, cursor: str | None) -> None:
    if not jobs:
        _err.print("No jobs matched.")
        return
    table = Table(header_style="bold")
    table.add_column("job id", no_wrap=True)
    table.add_column("status", no_wrap=True)
    table.add_column("outcome", no_wrap=True)
    table.add_column("harness", no_wrap=True)
    table.add_column("repo")
    table.add_column("tasks", no_wrap=True)
    table.add_column("created", no_wrap=True)
    for job in jobs:
        progress = job.progress
        tasks = "-"
        if progress and (progress.total_tasks or progress.completed_tasks):
            tasks = f"{progress.completed_tasks or 0}/{progress.total_tasks or '?'}"
        outcome = job.result.outcome_status if job.result else None
        table.add_row(
            Text(job.job_id),
            Text(job.status, style=_STATUS_STYLE.get(job.status, "white")),
            Text(outcome or "-"),
            Text(job.harness or "-"),
            Text(job.repo or "-"),
            Text(tasks),
            Text((job.created_at or "")[:19]),
        )
    _out.print(table)
    if cursor:
        _err.print(Text(f"More results: --cursor {cursor}"))


def _subscribe_notify(
    config: ForgeCliConfig, target: str, job_id: str, *, json_output: bool
) -> None:
    """Subscribe ``target`` to this job's terminal notification (§6.3).

    Best effort by design: the job is already submitted, so a subscription failure is reported
    and must not fail the run. The topic ARN comes from SSM discovery; the filter policy pins
    the subscription to this job's id, so the subscriber sees one message, not the firehose.
    """
    if target.startswith("arn:"):
        try:
            protocol = {"sqs": "sqs", "lambda": "lambda"}[target.split(":")[2]]
        except (IndexError, KeyError):
            _print_error("notify", f"unsupported --notify ARN {target!r} (sqs or lambda only)")
            return
    elif "@" in target:
        protocol = "email"
    else:
        _print_error(
            "notify", f"--notify needs an email address or an SQS/Lambda ARN, got {target!r}"
        )
        return
    try:
        ssm = make_client("ssm", region=config.region, profile=config.profile)
        topic_arn = ssm.get_parameter(
            Name=ssm_path(config.app, config.stage, "notifications-topic-arn")
        )["Parameter"]["Value"]
        sns = make_client("sns", region=config.region, profile=config.profile)
        sns.subscribe(
            TopicArn=topic_arn,
            Protocol=protocol,
            Endpoint=target,
            Attributes={"FilterPolicy": jsonlib.dumps({"jobId": [job_id]})},
            ReturnSubscriptionArn=True,
        )
    except Exception as exc:  # noqa: BLE001 - the job is in; a failed subscription must not kill it
        _print_error("notify", f"could not subscribe {target!r}: {exc}")
        return
    if not json_output:
        suffix = " (confirm the email SNS just sent)" if protocol == "email" else ""
        _err.print(f"Notification subscription created for this job{suffix}.")


def _emit_json(payload: Any) -> None:
    _write_line(jsonlib.dumps(payload, indent=2, default=str))


def _emit_json_line(payload: Any) -> None:
    """One compact JSON object per line — NDJSON, for streaming consumers."""
    _write_line(jsonlib.dumps(payload, default=str))


def _write_line(text: str) -> None:
    """Write to stdout unmediated: ``rich`` would wrap and style, corrupting JSON and ids."""
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def main() -> int:
    """Console-script entry point. Returns a process exit code; never raises a traceback."""
    # Typer's rich help renders through its own console, which falls back to 80 columns when
    # stdout is not a TTY and wraps flag tables illegibly (field feedback 2026-10-28). The
    # width the data consoles already use is the right one for help too.
    if not sys.stdout.isatty():
        os.environ.setdefault("COLUMNS", "160")
    try:
        app()
    except SystemExit as exc:  # typer/click signal their exit code this way
        code = exc.code
        if code is None:
            return EXIT_OK
        return code if isinstance(code, int) else EXIT_USAGE
    except KeyboardInterrupt:
        # Ctrl-C outside a command body (during a prompt, say): stay quiet and conventional.
        _err.print("\n[yellow]Interrupted.[/]")
        return EXIT_INTERRUPTED
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
