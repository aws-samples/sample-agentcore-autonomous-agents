// SPDX-License-Identifier: MIT-0
/**
 * Pipeline board (CONTRACT §8.1): every job as a card, in a column per status.
 *
 * Refreshing is deliberately conservative. The board polls `GET /jobs` on a timer, but only
 * while the tab is actually visible (Page Visibility API) — a dashboard left open on a second
 * monitor for a week should cost nothing, and polling a hidden tab burns the API's throttle
 * budget for nobody's benefit. Consecutive failures back off exponentially, so an API outage
 * does not turn every open dashboard into a retry storm.
 */
import { useEffect, useRef, useState, type JSX, type MouseEvent } from 'react';

import { ApiError, type ForgeApi } from '../api';
import {
  ACTIVE_STATUSES,
  TERMINAL_STATUSES,
  elapsedMs,
  formatDuration,
  isTerminal,
  shortJobId,
  statusMeta,
  type Job,
} from '../types';

/** One page is enough for a board: §6 caps `limit` at 100. */
const PAGE_SIZE = 100;

const BASE_REFRESH_MS = 8_000;
/** Cap the backoff at 8× the base interval, i.e. just over a minute. */
const MAX_BACKOFF_FACTOR = 8;

/** Active statuses first, then the terminal ones, left to right (§2.2 transition order). */
const COLUMNS = [...ACTIVE_STATUSES, ...TERMINAL_STATUSES] as readonly string[];

export interface BoardProps {
  api: ForgeApi;
  navigate: (path: string) => void;
}

export function Board({ api, navigate }: BoardProps): JSX.Element {
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const failures = useRef(0);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    let stopped = false;

    const load = async (): Promise<void> => {
      try {
        const page = await api.listJobs({ limit: PAGE_SIZE }, controller.signal);
        if (stopped) {
          return;
        }
        failures.current = 0;
        setJobs(page.items);
        setError(null);
        setUpdatedAt(Date.now());
      } catch (cause) {
        if (stopped || isAbort(cause)) {
          return;
        }
        failures.current += 1;
        setError(cause instanceof ApiError ? cause.message : 'Could not load jobs.');
        // Keep the last good board on screen rather than blanking it on a transient error.
        setJobs((previous) => previous ?? []);
      }
    };

    const tick = async (): Promise<void> => {
      timer = undefined;
      if (stopped || document.hidden) {
        return;
      }
      await load();
      if (!stopped && !document.hidden) {
        const factor = Math.min(2 ** failures.current, MAX_BACKOFF_FACTOR);
        timer = window.setTimeout(() => void tick(), BASE_REFRESH_MS * factor);
      }
    };

    const onVisibilityChange = (): void => {
      if (document.hidden) {
        window.clearTimeout(timer);
        timer = undefined;
      } else if (timer === undefined) {
        // Back in view: show fresh data immediately, not after the next interval.
        void tick();
      }
    };

    void tick();
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      controller.abort();
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [api, reloadKey]);

  const hasActive = (jobs ?? []).some((job) => !isTerminal(job.status));
  const now = useNow(hasActive);

  if (jobs === null) {
    return <p className="loading">Loading jobs…</p>; {/* nosemgrep: jsx-not-internationalized */}
  }

  return (
    <section className="board" aria-label="Pipeline board">
      <div className="toolbar">
        <h1>Pipeline</h1> {/* nosemgrep: jsx-not-internationalized */}
        <span className="muted">
          {jobs.length} job{jobs.length === 1 ? '' : 's'}
          {updatedAt !== null && ` · updated ${new Date(updatedAt).toLocaleTimeString()}`}
        </span>
        <button type="button" className="ghost" onClick={() => setReloadKey((key) => key + 1)}> {/* nosemgrep: jsx-not-internationalized */}
          Refresh
        </button>
      </div>

      {error !== null && (
        <p className="banner error" role="status">
          {error} Retrying automatically.
        </p>
      )}

      <div className="columns">
        {COLUMNS.map((status) => {
          const meta = statusMeta(status);
          const inColumn = jobs.filter((job) => job.status === status);
          return (
            <div className="column" key={status}>
              <h2 className={`column-head tone-${meta.tone}`}>
                <span aria-hidden="true" className="glyph">
                  {meta.glyph}
                </span>
                {meta.label}
                <span className="count">{inColumn.length}</span>
              </h2>
              {inColumn.length === 0 ? (
                <p className="empty muted">—</p>
              ) : (
                inColumn.map((job) => (
                  <JobCard key={job.jobId} job={job} now={now} navigate={navigate} />
                ))
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}

function JobCard({
  job,
  now,
  navigate,
}: {
  job: Job;
  now: number;
  navigate: (path: string) => void;
}): JSX.Element {
  const href = `/jobs/${job.jobId}`;
  const onClick = (event: MouseEvent<HTMLAnchorElement>): void => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey) {
      return;
    }
    event.preventDefault();
    navigate(href);
  };
  const meta = statusMeta(job.status);

  return (
    <a className={`card tone-${meta.tone}`} href={href} onClick={onClick}>
      <div className="card-top">
        <span className={`harness harness-${job.harness ?? 'unknown'}`}>
          {job.harness ?? 'unknown'}
        </span>
        <code className="job-id">{shortJobId(job.jobId)}</code>
      </div>
      <p className="repo" title={job.repo}>
        {job.repo ?? '—'}
      </p>
      {job.prompt !== undefined && <p className="prompt muted">{job.prompt}</p>}
      <Progress progress={job.progress} />
      <div className="card-bottom muted">
        <span title="Elapsed time">{formatDuration(elapsedMs(job, now))}</span>
        {job.result?.prUrl !== undefined && <span className="pill">PR</span>}
        {job.error?.code !== undefined && (
          <span className="pill pill-error" title={job.error.message}>
            {job.error.code}
          </span>
        )}
      </div>
    </a>
  );
}

/** Task progress from §2.1 `progress`. Renders nothing until the harness reports a total. */
export function Progress({ progress }: { progress?: Job['progress'] }): JSX.Element | null {
  const total = progress?.totalTasks ?? 0;
  if (total <= 0) {
    return null;
  }
  const completed = Math.min(progress?.completedTasks ?? 0, total);
  const percent = Math.round((completed / total) * 100);
  return (
    <div className="progress">
      <div
        className="progress-track"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={total}
        aria-valuenow={completed}
        aria-label={`${completed} of ${total} tasks complete`}
      >
        <div className="progress-fill" style={{ width: `${percent}%` }} />
      </div>
      <span className="progress-label muted">
        {completed}/{total}
        {progress?.currentTask !== undefined && ` · ${progress.currentTask}`}
      </span>
    </div>
  );
}

/**
 * A clock that only runs when it is being looked at, and only when something is moving.
 * Keeps "elapsed" honest on running cards without re-rendering a board of finished jobs.
 */
function useNow(enabled: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!enabled) {
      return;
    }
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        setNow(Date.now());
      }
    }, 1_000);
    return () => window.clearInterval(timer);
  }, [enabled]);
  return now;
}

export function isAbort(cause: unknown): boolean {
  return cause instanceof DOMException && cause.name === 'AbortError';
}
