// SPDX-License-Identifier: MIT-0
/**
 * Job detail (CONTRACT §8.2): the record, the live event tail, and the one write the dashboard
 * is allowed to make.
 *
 * The tail is an incremental poll, not a re-read: each pass asks for
 * `GET /jobs/{id}/events?since=<lastSeq>` and appends, so a job with a thousand events costs
 * one small response per tick instead of the whole log (§6). Polling stops as soon as the job
 * reaches a terminal status — after one final pass, because the last few events are written
 * around the same moment as the status transition.
 */
import { useEffect, useRef, useState, type JSX } from 'react';

import { ApiError, type ForgeApi } from '../api';
import {
  elapsedMs,
  eventTone,
  formatCost,
  formatDateTime,
  formatDuration,
  formatTime,
  formatTokens,
  isTerminal,
  shortJobId,
  statusMeta,
  type Job,
  type JobEvent,
} from '../types';
import { Progress, isAbort } from './Board';

/** Fast enough to read as "live", slow enough to be polite to a throttled API. */
const TAIL_INTERVAL_MS = 3_000;
const EVENT_PAGE_SIZE = 100;
const MAX_BACKOFF_FACTOR = 8;

export interface JobDetailProps {
  api: ForgeApi;
  jobId: string;
  navigate: (path: string) => void;
}

export function JobDetail({ api, jobId, navigate }: JobDetailProps): JSX.Element {
  const [job, setJob] = useState<Job | null>(null);
  const [events, setEvents] = useState<JobEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [cancelError, setCancelError] = useState<string | null>(null);
  const [cancelState, setCancelState] = useState<'idle' | 'confirm' | 'sending' | 'sent'>('idle');
  const lastSeq = useRef(0);
  const failures = useRef(0);
  const terminal = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    let stopped = false;
    let timer: number | undefined;
    let finalPassDone = false;

    const load = async (): Promise<void> => {
      try {
        const [record, page] = await Promise.all([
          api.getJob(jobId, controller.signal),
          api.listEvents(
            jobId,
            { since: lastSeq.current, limit: EVENT_PAGE_SIZE },
            controller.signal,
          ),
        ]);
        if (stopped) {
          return;
        }
        failures.current = 0;
        setError(null);
        setJob(record);
        terminal.current = isTerminal(record.status);
        if (page.items.length > 0) {
          lastSeq.current = Math.max(lastSeq.current, page.lastSeq ?? 0, maxSeq(page.items));
          setEvents((previous) => merge(previous, page.items));
        }
      } catch (cause) {
        if (stopped || isAbort(cause)) {
          return;
        }
        failures.current += 1;
        setError(cause instanceof ApiError ? cause.message : 'Could not load this job.');
      }
    };

    const tick = async (): Promise<void> => {
      timer = undefined;
      if (stopped || document.hidden) {
        return;
      }
      await load();
      if (stopped || document.hidden) {
        return;
      }
      if (terminal.current) {
        // One more pass after the terminal transition, then leave the job alone forever.
        if (finalPassDone) {
          return;
        }
        finalPassDone = true;
      }
      const factor = Math.min(2 ** failures.current, MAX_BACKOFF_FACTOR);
      timer = window.setTimeout(() => void tick(), TAIL_INTERVAL_MS * factor);
    };

    const onVisibilityChange = (): void => {
      if (document.hidden) {
        window.clearTimeout(timer);
        timer = undefined;
      } else if (timer === undefined && !(terminal.current && finalPassDone)) {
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
  }, [api, jobId]);

  const active = job !== null && !isTerminal(job.status);
  const now = useTickingNow(active);

  const requestCancel = async (): Promise<void> => {
    setCancelState('sending');
    setCancelError(null);
    try {
      const response = await api.cancelJob(jobId);
      setCancelState('sent');
      // The API answers 202: the container stops when it notices the CANCEL_REQUESTED event
      // (§4.2), so show the status it moved to and let the poll pick up the rest.
      setJob((previous) =>
        previous === null ? previous : { ...previous, status: response.status },
      );
    } catch (cause) {
      setCancelState('idle');
      setCancelError(cause instanceof ApiError ? cause.message : 'Cancellation failed.');
    }
  };

  if (job === null) {
    return error === null ? ( /* nosemgrep: jsx-not-internationalized */
      <p className="loading">Loading job…</p>
    ) : (
      <p className="banner error" role="alert">
        {error}
      </p>
    );
  }

  const meta = statusMeta(job.status);

  return (
    <section className="detail" aria-label={`Job ${shortJobId(job.jobId)}`}>
      <div className="toolbar">
        <button type="button" className="ghost" onClick={() => navigate('/')}>
          ← Board
        </button>
        <h1>
          <code>{shortJobId(job.jobId)}</code> {job.repo ?? ''}
        </h1>
        <span className={`badge tone-${meta.tone}`}>
          <span aria-hidden="true" className="glyph">
            {meta.glyph}
          </span>
          {meta.label}
        </span>
        {active && cancelState !== 'sent' && (
          <span className="cancel">
            {cancelState === 'confirm' ? (
              <>
                <button type="button" className="danger" onClick={() => void requestCancel()}> {/* nosemgrep: jsx-not-internationalized */}
                  Confirm cancel
                </button>
                <button type="button" className="ghost" onClick={() => setCancelState('idle')}> {/* nosemgrep: jsx-not-internationalized */}
                  Keep running
                </button>
              </>
            ) : (
              <button
                type="button"
                className="danger"
                disabled={cancelState === 'sending'}
                onClick={() => setCancelState('confirm')}
              >
                {cancelState === 'sending' ? 'Cancelling…' : 'Cancel job'}
              </button>
            )}
          </span>
        )}
        {cancelState === 'sent' && <span className="muted">Cancellation requested.</span>} {/* nosemgrep: jsx-not-internationalized */}
      </div>

      {error !== null && (
        <p className="banner error" role="status">
          {error} Retrying automatically.
        </p>
      )}
      {cancelError !== null && (
        <p className="banner error" role="alert">
          {cancelError}
        </p>
      )}

      <div className="detail-grid">
        <div className="panel">
          <h2>Job</h2> {/* nosemgrep: jsx-not-internationalized */}
          <dl>
            <Field label="Harness" value={job.harness} />
            <Field label="Model" value={job.model} />
            <Field label="Repository" value={job.repo} />
            <Field label="Base ref" value={job.baseRef} />
            <Field label="Work branch" value={job.workBranch} />
            <Field label="Spec" value={job.specPath} />
            <Field label="Created" value={formatDateTime(job.createdAt)} />
            <Field label="Started" value={formatDateTime(job.startedAt)} />
            <Field label="Finished" value={formatDateTime(job.finishedAt)} />
            <Field label="Elapsed" value={formatDuration(elapsedMs(job, now))} />
            <Field
              label="Attempt"
              value={job.attempt === undefined ? undefined : String(job.attempt)}
            />
          </dl>
          <Progress progress={job.progress} />
          {job.prompt !== undefined && (
            <>
              <h3>Prompt</h3> {/* nosemgrep: jsx-not-internationalized */}
              <pre className="prompt-full">{job.prompt}</pre>
            </>
          )}
          {job.error !== undefined && (
            <>
              <h3>Error</h3> {/* nosemgrep: jsx-not-internationalized */}
              <p className="banner error">
                <strong>{job.error.code ?? 'ERROR'}</strong> {job.error.message ?? ''}
                {job.error.retryable === true && ' (retryable)'}
              </p>
            </>
          )}
        </div>

        <div className="panel">
          <h2>Result</h2> {/* nosemgrep: jsx-not-internationalized */}
          {job.result?.prUrl !== undefined ? (
            <p>
              <a href={job.result.prUrl} target="_blank" rel="noreferrer noopener"> {/* nosemgrep: jsx-not-internationalized */}
                Open pull request ↗
              </a>
            </p>
          ) : ( /* nosemgrep: jsx-not-internationalized */
            <p className="muted">No pull request yet.</p>
          )}
          <dl>
            <Field label="Commit" value={job.result?.commitSha?.slice(0, 12)} />
            <Field
              label="Files changed"
              value={
                job.result?.filesChanged === undefined
                  ? undefined
                  : String(job.result.filesChanged)
              }
            />
          </dl>
          {job.result?.summary !== undefined && <p>{job.result.summary}</p>}
          {job.result?.outcome?.status && (
            <p>
              <strong>Outcome:</strong> {job.result.outcome.status} {/* nosemgrep: jsx-not-internationalized */}
              {job.result.outcome.summary ? ` — ${job.result.outcome.summary}` : ''}
            </p>
          )}

          <h2>Usage</h2> {/* nosemgrep: jsx-not-internationalized */}
          <dl>
            <Field label="Input tokens" value={formatInputTokens(job.usage)} />
            <Field label="Output tokens" value={formatTokens(job.usage?.outputTokens)} />
            <Field label="Cost" value={formatCost(job.usage?.costUsd)} />
            {job.usage?.sessionCostUsd !== undefined &&
              job.usage.sessionCostUsd !== job.usage.costUsd && (
                <Field label="Session total" value={formatCost(job.usage.sessionCostUsd)} />
              )}
            <Field
              label="Duration"
              value={
                job.usage?.durationSec === undefined
                  ? undefined
                  : formatDuration(job.usage.durationSec * 1000)
              }
            />
          </dl>

          <h2>Artifacts</h2> {/* nosemgrep: jsx-not-internationalized */}
          <Artifacts artifacts={job.artifacts} />
        </div>
      </div>

      <Timeline events={events} live={active} />
    </section>
  );
}

/**
 * Input tokens, with the prompt-cache shares called out when the harness reported them (§2.1).
 * Cache reads are a subset of the input at a fraction of the price and cache writes a subset at
 * a premium, so `(+N cached, +M cache-write)` is what explains a surprising bill; a zero would
 * only be noise, so each part is omitted when absent.
 */
function formatInputTokens(usage: Job['usage']): string {
  const base = formatTokens(usage?.inputTokens);
  const parts: string[] = [];
  if (usage?.cacheReadInputTokens) {
    parts.push(`+${formatTokens(usage.cacheReadInputTokens)} cached`);
  }
  if (usage?.cacheCreationInputTokens) {
    parts.push(`+${formatTokens(usage.cacheCreationInputTokens)} cache-write`);
  }
  return parts.length > 0 ? `${base} (${parts.join(', ')})` : base;
}

/**
 * Presigned links from `GET /jobs/{jobId}?artifacts=true` (§3, §6). They are short-lived by
 * design, so they are rendered as plain links and never cached anywhere.
 */
function Artifacts({ artifacts }: { artifacts?: Record<string, string> }): JSX.Element {
  const entries = Object.entries(artifacts ?? {});
  if (entries.length === 0) {
    return <p className="muted">None yet.</p>; {/* nosemgrep: jsx-not-internationalized */}
  }
  return (
    <ul className="artifacts">
      {entries.map(([name, url]) => (
        <li key={name}>
          <a href={url} target="_blank" rel="noreferrer noopener">
            {name} ↗
          </a>
        </li>
      ))}
    </ul>
  );
}

/** Newest last, so the tail reads like a log and the newest line is where the eye already is. */
function Timeline({ events, live }: { events: JobEvent[]; live: boolean }): JSX.Element {
  const scroller = useRef<HTMLOListElement>(null);
  const pinned = useRef(true);

  useEffect(() => {
    const element = scroller.current;
    if (element !== null && pinned.current) {
      element.scrollTop = element.scrollHeight;
    }
  }, [events]);

  const onScroll = (): void => {
    const element = scroller.current;
    if (element !== null) {
      // Stop following as soon as the user scrolls up to read something.
      pinned.current = element.scrollHeight - element.scrollTop - element.clientHeight < 40;
    }
  };

  return (
    <div className="panel timeline-panel">
      <h2> {/* nosemgrep: jsx-not-internationalized */}
        Timeline{' '}
        <span className="muted">
          {events.length} event{events.length === 1 ? '' : 's'}
          {live && ' · live'}
        </span>
      </h2>
      {events.length === 0 ? ( /* nosemgrep: jsx-not-internationalized */
        <p className="muted">No events yet.</p>
      ) : (
        <ol className="timeline" ref={scroller} onScroll={onScroll} aria-live="polite">
          {events.map((event) => (
            <li key={event.seq} className={`event tone-${eventTone(event.type)}`}>
              <span className="event-time muted">{formatTime(event.at)}</span>
              <span className="event-type">{event.type ?? 'EVENT'}</span>
              <span className="event-message">{event.message ?? ''}</span>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

function Field({ label, value }: { label: string; value?: string }): JSX.Element | null {
  if (value === undefined || value === '' || value === '—') {
    return null;
  }
  return (
    <>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </>
  );
}

/** Append only events we have not seen; `seq` is monotonic per job (§2.3). */
function merge(previous: JobEvent[], incoming: JobEvent[]): JobEvent[] {
  const seen = new Set(previous.map((event) => event.seq));
  const added = incoming.filter((event) => !seen.has(event.seq));
  return added.length === 0 ? previous : [...previous, ...added].sort((a, b) => a.seq - b.seq);
}

function maxSeq(events: JobEvent[]): number {
  return events.reduce((highest, event) => Math.max(highest, event.seq), 0);
}

function useTickingNow(enabled: boolean): number {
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
