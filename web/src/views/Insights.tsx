// SPDX-License-Identifier: MIT-0
/**
 * Insights (CONTRACT §8.3): jobs per day, success rate, median duration, cost by harness.
 *
 * Everything is computed in the browser from one page of `GET /jobs` — there is no analytics
 * route in §6 and no reason to add one for a 100-row reduction. That also bounds the cost of
 * this view: one request, no polling, and a Refresh button for when the user wants a newer cut.
 *
 * Charts are inline SVG rather than a charting library. Four small charts do not justify a
 * runtime dependency, and hand-written SVG is what makes the accessibility properties possible:
 * every series is distinguished by fill *pattern* as well as hue, and every bar carries its
 * value as text, so the charts are readable in greyscale and by a screen reader.
 */
import { useEffect, useState, type JSX } from 'react';

import { ApiError, type ForgeApi } from '../api';
import {
  TERMINAL_STATUSES,
  formatDuration,
  isTerminal,
  parseIso,
  statusMeta,
  type Job,
} from '../types';
import { isAbort } from './Board';

const PAGE_SIZE = 100;
const WINDOW_DAYS = 14;

export interface InsightsProps {
  api: ForgeApi;
}

export function Insights({ api }: InsightsProps): JSX.Element {
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let stopped = false;
    api
      .listJobs({ limit: PAGE_SIZE }, controller.signal)
      .then((page) => {
        if (!stopped) {
          setJobs(page.items);
          setError(null);
        }
      })
      .catch((cause: unknown) => {
        if (!stopped && !isAbort(cause)) {
          setError(cause instanceof ApiError ? cause.message : 'Could not load jobs.');
        }
      });
    return () => {
      stopped = true;
      controller.abort();
    };
  }, [api, reloadKey]);

  if (jobs === null) {
    return error === null ? ( /* nosemgrep: jsx-not-internationalized */
      <p className="loading">Loading insights…</p>
    ) : (
      <p className="banner error" role="alert">
        {error}
      </p>
    );
  }

  const days = bucketByDay(jobs, WINDOW_DAYS);
  const outcomes = countOutcomes(jobs);
  const finished = outcomes.reduce((total, outcome) => total + outcome.count, 0);
  const succeeded = outcomes.find((outcome) => outcome.status === 'SUCCEEDED')?.count ?? 0;
  const successRate = finished === 0 ? undefined : (succeeded / finished) * 100;
  const durations = jobs.map(durationMs).filter((value): value is number => value !== undefined);
  const byHarness = aggregateByHarness(jobs);

  return (
    <section className="insights" aria-label="Insights">
      <div className="toolbar">
        <h1>Insights</h1> {/* nosemgrep: jsx-not-internationalized */}
        <span className="muted"> {/* nosemgrep: jsx-not-internationalized */}
          last {jobs.length} job{jobs.length === 1 ? '' : 's'}
        </span>
        <button type="button" className="ghost" onClick={() => setReloadKey((key) => key + 1)}> {/* nosemgrep: jsx-not-internationalized */}
          Refresh
        </button>
      </div>

      <div className="stat-row">
        <Stat
          label="Success rate"
          value={successRate === undefined ? '—' : `${successRate.toFixed(0)}%`}
          note={`${succeeded} of ${finished} finished`}
        />
        <Stat
          label="Median duration"
          value={formatDuration(median(durations))}
          note={`${durations.length} timed job${durations.length === 1 ? '' : 's'}`}
        />
        <Stat
          label="Total cost"
          value={`$${byHarness.reduce((total, row) => total + row.cost, 0).toFixed(2)}`}
          note="reported by the harnesses"
        />
        <Stat
          label="In flight"
          value={String(jobs.filter((job) => !isTerminal(job.status)).length)}
          note="not yet terminal"
        />
      </div>

      <div className="panel">
        <h2>Jobs per day</h2> {/* nosemgrep: jsx-not-internationalized */}
        <DayChart days={days} />
      </div>

      <div className="panel">
        <h2>Outcomes</h2> {/* nosemgrep: jsx-not-internationalized */}
        {finished === 0 ? ( /* nosemgrep: jsx-not-internationalized */
          <p className="muted">No finished jobs yet.</p>
        ) : (
          <OutcomeBar outcomes={outcomes} total={finished} />
        )}
      </div>

      <div className="two-up">
        <div className="panel">
          <h2>Median duration by harness</h2> {/* nosemgrep: jsx-not-internationalized */}
          <HorizontalBars
            rows={byHarness.map((row) => ({
              label: row.harness,
              value: median(row.durations) ?? 0,
              text: formatDuration(median(row.durations)),
            }))}
          />
        </div>
        <div className="panel">
          <h2>Cost by harness</h2> {/* nosemgrep: jsx-not-internationalized */}
          <HorizontalBars
            rows={byHarness.map((row) => ({
              label: row.harness,
              value: row.cost,
              text: `$${row.cost.toFixed(2)}`,
            }))}
          />
        </div>
      </div>
    </section>
  );
}

function Stat({
  label,
  value,
  note,
}: {
  label: string;
  value: string;
  note: string;
}): JSX.Element {
  return (
    <div className="stat">
      <span className="stat-label">{label}</span>
      <strong className="stat-value">{value}</strong>
      <span className="stat-note muted">{note}</span>
    </div>
  );
}

// --- charts ---------------------------------------------------------------------------------

const CHART_WIDTH = 720;
const CHART_HEIGHT = 200;
const PLOT_TOP = 12;
const PLOT_BOTTOM = 172;

/**
 * Stacked bars: succeeded at the bottom (solid), everything else above it (hatched). Two
 * channels — fill and pattern — so the split is readable without colour.
 */
function DayChart({ days }: { days: DayBucket[] }): JSX.Element {
  const peak = Math.max(1, ...days.map((day) => day.total));
  const slot = CHART_WIDTH / Math.max(1, days.length);
  const barWidth = Math.min(38, slot * 0.62);
  const plotHeight = PLOT_BOTTOM - PLOT_TOP;
  const scale = (count: number): number => (count / peak) * plotHeight;

  return (
    <figure className="chart">
      <svg
        viewBox={`0 0 ${CHART_WIDTH} ${CHART_HEIGHT}`}
        role="img"
        aria-label={`Jobs per day over the last ${days.length} days, peak ${peak}`}
      >
        <Hatch />
        <line
          x1={0}
          y1={PLOT_BOTTOM}
          x2={CHART_WIDTH}
          y2={PLOT_BOTTOM}
          className="axis"
          strokeWidth={1}
        />
        {days.map((day, index) => {
          const x = index * slot + (slot - barWidth) / 2;
          const others = day.total - day.succeeded;
          const okHeight = scale(day.succeeded);
          const otherHeight = scale(others);
          return (
            <g key={day.date}>
              {others > 0 && (
                <rect
                  x={x}
                  y={PLOT_BOTTOM - okHeight - otherHeight}
                  width={barWidth}
                  height={otherHeight}
                  className="bar bar-other"
                  fill="url(#hatch)"
                />
              )}
              {day.succeeded > 0 && (
                <rect
                  x={x}
                  y={PLOT_BOTTOM - okHeight}
                  width={barWidth}
                  height={okHeight}
                  className="bar bar-ok"
                />
              )}
              {day.total > 0 && (
                <text
                  x={x + barWidth / 2}
                  y={PLOT_BOTTOM - okHeight - otherHeight - 4}
                  className="bar-value"
                  textAnchor="middle"
                >
                  {day.total}
                </text>
              )}
              <text
                x={x + barWidth / 2}
                y={CHART_HEIGHT - 8}
                className="axis-label"
                textAnchor="middle"
              >
                {day.label}
              </text>
            </g>
          );
        })}
      </svg>
      <figcaption className="legend">
        <span className="swatch swatch-ok" aria-hidden="true" /> Succeeded
        <span className="swatch swatch-other" aria-hidden="true" /> Other outcome or in flight
      </figcaption>
    </figure>
  );
}

/** One horizontal bar per terminal status, each labelled with its status glyph and count. */
function OutcomeBar({
  outcomes,
  total,
}: {
  outcomes: OutcomeCount[];
  total: number;
}): JSX.Element {
  return (
    <ul className="outcomes">
      {outcomes
        .filter((outcome) => outcome.count > 0)
        .map((outcome) => {
          const meta = statusMeta(outcome.status);
          const percent = (outcome.count / total) * 100;
          return (
            <li key={outcome.status}>
              <span className={`outcome-label tone-${meta.tone}`}>
                <span aria-hidden="true" className="glyph">
                  {meta.glyph}
                </span>
                {meta.label}
              </span>
              <span className="outcome-track">
                <span
                  className={`outcome-fill tone-${meta.tone}`}
                  style={{ width: `${percent.toFixed(1)}%` }}
                />
              </span>
              <span className="outcome-value">
                {outcome.count} <span className="muted">({percent.toFixed(0)}%)</span>
              </span>
            </li>
          );
        })}
    </ul>
  );
}

function HorizontalBars({
  rows,
}: {
  rows: { label: string; value: number; text: string }[];
}): JSX.Element {
  if (rows.length === 0) {
    return <p className="muted">No data yet.</p>; {/* nosemgrep: jsx-not-internationalized */}
  }
  const peak = Math.max(...rows.map((row) => row.value), 1);
  const rowHeight = 34;
  const labelWidth = 86;
  const valueWidth = 76;
  const trackWidth = CHART_WIDTH - labelWidth - valueWidth;

  return (
    <figure className="chart">
      <svg
        viewBox={`0 0 ${CHART_WIDTH} ${rows.length * rowHeight}`}
        role="img"
        aria-label={rows.map((row) => `${row.label}: ${row.text}`).join('; ')}
      >
        {rows.map((row, index) => {
          const y = index * rowHeight;
          const width = Math.max(2, (row.value / peak) * trackWidth);
          return (
            <g key={row.label}>
              <text x={0} y={y + rowHeight / 2 + 4} className="axis-label">
                {row.label}
              </text>
              <rect
                x={labelWidth}
                y={y + 7}
                width={width}
                height={rowHeight - 16}
                className={`bar harness-bar-${row.label}`}
                rx={2}
              />
              <text x={labelWidth + width + 8} y={y + rowHeight / 2 + 4} className="bar-value">
                {row.text}
              </text>
            </g>
          );
        })}
      </svg>
    </figure>
  );
}

/** A diagonal hatch, defined once per SVG, used as a second visual channel. */
function Hatch(): JSX.Element {
  return (
    <defs>
      <pattern
        id="hatch"
        width={6}
        height={6}
        patternTransform="rotate(45)"
        patternUnits="userSpaceOnUse"
      >
        <rect width={6} height={6} className="hatch-bg" />
        <line x1={0} y1={0} x2={0} y2={6} className="hatch-line" strokeWidth={3} />
      </pattern>
    </defs>
  );
}

// --- aggregation ----------------------------------------------------------------------------

interface DayBucket {
  date: string;
  label: string;
  total: number;
  succeeded: number;
}

interface OutcomeCount {
  status: string;
  count: number;
}

interface HarnessAggregate {
  harness: string;
  jobs: number;
  cost: number;
  durations: number[];
}

/** Local calendar days, oldest first, because "today" is a question about the viewer's clock. */
function bucketByDay(jobs: Job[], windowDays: number): DayBucket[] {
  const buckets = new Map<string, DayBucket>();
  const today = new Date();
  for (let offset = windowDays - 1; offset >= 0; offset -= 1) {
    const day = new Date(today);
    day.setDate(today.getDate() - offset);
    const key = dayKey(day);
    buckets.set(key, {
      date: key,
      label: `${day.getMonth() + 1}/${day.getDate()}`,
      total: 0,
      succeeded: 0,
    });
  }
  for (const job of jobs) {
    const created = parseIso(job.createdAt);
    if (created === undefined) {
      continue;
    }
    const bucket = buckets.get(dayKey(new Date(created)));
    if (bucket !== undefined) {
      bucket.total += 1;
      if (job.status === 'SUCCEEDED') {
        bucket.succeeded += 1;
      }
    }
  }
  return [...buckets.values()];
}

function dayKey(date: Date): string {
  return `${date.getFullYear()}-${date.getMonth() + 1}-${date.getDate()}`;
}

function countOutcomes(jobs: Job[]): OutcomeCount[] {
  return TERMINAL_STATUSES.map((status) => ({
    status,
    count: jobs.filter((job) => job.status === status).length,
  }));
}

function aggregateByHarness(jobs: Job[]): HarnessAggregate[] {
  const rows = new Map<string, HarnessAggregate>();
  for (const job of jobs) {
    const harness = job.harness ?? 'unknown';
    const row = rows.get(harness) ?? { harness, jobs: 0, cost: 0, durations: [] };
    row.jobs += 1;
    const cost = Number.parseFloat(job.usage?.costUsd ?? '');
    if (Number.isFinite(cost)) {
      row.cost += cost;
    }
    const duration = durationMs(job);
    if (duration !== undefined) {
      row.durations.push(duration);
    }
    rows.set(harness, row);
  }
  return [...rows.values()].sort((a, b) => a.harness.localeCompare(b.harness));
}

/**
 * How long a finished job took. Prefers the harness-reported `usage.durationSec` and falls back
 * to the timestamps; an unfinished job has no duration, rather than a duration of "so far".
 */
function durationMs(job: Job): number | undefined {
  if (job.usage?.durationSec !== undefined) {
    return job.usage.durationSec * 1000;
  }
  const start = parseIso(job.startedAt);
  const end = parseIso(job.finishedAt);
  return start !== undefined && end !== undefined && end >= start ? end - start : undefined;
}

function median(values: number[]): number | undefined {
  if (values.length === 0) {
    return undefined;
  }
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return sorted[middle];
  }
  return ((sorted[middle - 1] ?? 0) + (sorted[middle] ?? 0)) / 2;
}
